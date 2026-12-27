//! 多语言本地化文案目录与复数/占位符契约增量补丁与安全合并校验引擎（Spec #297）。
//!
//! 本模块为多语言本地化文案目录清单提供确定性、零浮点、零墙钟、零新增依赖的增量补丁规划、
//! 离线预检、结构化诊断、原子应用与单步逆向回滚能力：
//! - **确定性增量补丁规划**：比较两版 [`LocaleCatalogManifest`]，生成绑定基线/目标摘要、
//!   零墙钟逻辑版本号（`logical_patch_version >= 1`）与域分离 BLAKE3 自摘要的
//!   [`LocaleCatalogDeltaPatch`]；
//! - **离线预检与结构化诊断**：严格拦截基线漂移、自摘要篡改、非规范 BCP-47 语种标签、
//!   命名占位符缺失/多余/格式错误/类型漂移、复数目录缺少必选 `other` 分支、译文超出字符宽度预算、
//!   `Locked` 或受保护文案无审批覆写/删除、非法或重复 `message_key`，并输出带域分离摘要的
//!   [`LocaleCatalogDeltaDiagnosticReport`]；
//! - **原子应用与单步逆向回滚**：非法补丁零副作用拒绝，合法补丁原子应用并生成可验证、
//!   可执行的 [`LocaleCatalogDeltaRollbackPlan`]，支持精确恢复至应用前基线；
//! - **纯确定性与严格序列化**：全程 `BTreeMap`/`BTreeSet`、零浮点、零墙钟，跨输入顺序与
//!   CRLF/LF 逐字节一致；支持规范 LF 结尾的严格 RON / JSON（`#[serde(deny_unknown_fields)]`）
//!   往返与 `*_into(&mut String)` 缓冲复用。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{
    DEFAULT_FALLBACK_LOCALE, MAX_I18N_KEY_LEN, MAX_I18N_LOCALE_LEN, extract_named_placeholders,
    normalize_locale_tag, validate_i18n_key,
};

/// 多语言本地化文案目录增量补丁引擎当前支持的模式版本号。
pub const I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION: u32 = 1;

/// 单个序列化载荷允许的最大字节数（16 MiB）。
pub const MAX_I18N_LOCALE_CATALOG_DELTA_BYTES: usize = 16 * 1024 * 1024;

/// 多语言本地化文案目录清单 BLAKE3 域分离前缀。
pub const I18N_LOCALE_CATALOG_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-catalog-manifest:v1\0";

/// 多语言本地化文案目录增量补丁 BLAKE3 域分离前缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-catalog-delta-patch:v1\0";

/// 离线预检验证报告 BLAKE3 域分离前缀。
pub const I18N_LOCALE_CATALOG_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-catalog-delta-verification:v1\0";

/// 单步逆向回滚计划 BLAKE3 域分离前缀。
pub const I18N_LOCALE_CATALOG_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-catalog-delta-rollback:v1\0";

/// 结构化诊断报告 BLAKE3 域分离前缀。
pub const I18N_LOCALE_CATALOG_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-locale-catalog-delta-diagnostic:v1\0";

const CATALOG_ID_MIN_LEN: usize = 2;
const CATALOG_ID_MAX_LEN: usize = 64;
const MESSAGE_KEY_MIN_LEN: usize = 2;
const MESSAGE_KEY_MAX_LEN: usize = 128;
const PLACEHOLDER_NAME_MAX_LEN: usize = 64;
const MAX_MESSAGES_PER_CATALOG: usize = 8192;
const MAX_PLACEHOLDERS_PER_MESSAGE: usize = 32;
const MAX_MESSAGE_TEXT_LEN: usize = 4096;
const MAX_NOTES_LEN: usize = 512;
const MAX_JSON_DEPTH: usize = 64;

mod hex32_serde {
    use serde::{Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut out);
        serializer.serialize_str(&out)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Hex32Visitor;

        impl de::Visitor<'_> for Hex32Visitor {
            type Value = [u8; 32];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a 64-character lowercase hexadecimal 32-byte digest")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_lower_hex_32(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Hex32Visitor)
    }
}

/// 多语言本地化文案目录增量补丁与安全合并校验引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocaleCatalogDeltaError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion { expected: u32, actual: u32 },
    /// 序列化载荷超出大小上限。
    SizeLimitExceeded { bytes: usize, max_bytes: usize },
    /// 反序列化失败。
    Deserialize {
        format: &'static str,
        message: String,
    },
    /// 逻辑补丁版本号非法（必须 >= 1）。
    InvalidPatchVersion { version: u64 },
    /// 目录标识符格式非法。
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    /// BCP-47 语种标签非法或未规范化。
    InvalidLocale { locale: String, reason: String },
    /// `message_key` 格式非法。
    InvalidMessageKey { message_key: String, reason: String },
    /// 存在重复的 `message_key` 或增量键。
    DuplicateMessageKey { message_key: String },
    /// 单条本地化文案条目字段非法。
    InvalidMessageEntry { message_key: String, reason: String },
    /// 复数分支表非空但缺少必选的 `other` 分支。
    MissingPluralOtherBranch { message_key: String },
    /// 文案模板中存在格式错误的占位符语法。
    MalformedPlaceholder {
        message_key: String,
        form: String,
        reason: String,
    },
    /// 文案或复数分支缺少契约声明的命名占位符。
    MissingPlaceholder {
        message_key: String,
        form: String,
        placeholder: String,
    },
    /// 文案或复数分支出现了契约未声明的多余命名占位符。
    UnexpectedPlaceholder {
        message_key: String,
        form: String,
        placeholder: String,
    },
    /// 修改已有文案时命名占位符类型契约发生未经审批的漂移。
    PlaceholderTypeDrift {
        message_key: String,
        placeholder: String,
        base_type: LocalePlaceholderType,
        target_type: LocalePlaceholderType,
    },
    /// 译文超出最大字符宽度预算。
    CharWidthBudgetExceeded {
        message_key: String,
        form: String,
        actual_width: u32,
        max_width: u32,
    },
    /// `Locked` 或受保护文案未经审批尝试覆写、降级或删除。
    LockedMessageMutationUnapproved {
        message_key: String,
        status: LocaleMessageStatus,
        protection_policy: LocaleMessageProtectionPolicy,
        op: LocaleCatalogDeltaOpKind,
        reason: String,
    },
    /// 条目或占位符数量超过安全上限。
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    /// 基线清单自身校验失败。
    BaseManifestInvalid { reason: String },
    /// 基线 `catalog_id` 与补丁期望不符。
    BaseCatalogIdMismatch { expected: String, actual: String },
    /// 基线 `locale` 与补丁期望不符。
    BaseLocaleMismatch { expected: String, actual: String },
    /// 基线 `fallback_locale` 与补丁期望不符。
    BaseFallbackLocaleMismatch { expected: String, actual: String },
    /// 基线清单 BLAKE3 摘要漂移。
    BaseDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 模拟应用后的目标清单摘要与补丁声明不符。
    TargetDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    /// 清单、补丁或回滚计划的域分离自摘要被篡改。
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    /// 单条增量操作前置条件漂移。
    PreconditionDrift { subject: String, reason: String },
    /// 增量条目结构非法。
    InvalidDeltaEntry { subject: String, reason: String },
    /// 增量条目未按规范字典序严格递增排列。
    NonCanonicalOrder { message: String },
    /// 补丁统计计数与增量明细不一致。
    StatsMismatch { reason: String },
}

impl fmt::Display for LocaleCatalogDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported i18n locale catalog delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "i18n locale catalog delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize i18n locale catalog delta {format}: {message}"
            ),
            Self::InvalidPatchVersion { version } => {
                write!(f, "logical patch version must be >= 1, got {version}")
            }
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid identifier `{value}` in `{field}`: {reason}"),
            Self::InvalidLocale { locale, reason } => {
                write!(f, "invalid locale tag `{locale}`: {reason}")
            }
            Self::InvalidMessageKey {
                message_key,
                reason,
            } => write!(f, "invalid message_key `{message_key}`: {reason}"),
            Self::DuplicateMessageKey { message_key } => {
                write!(f, "duplicate message_key `{message_key}`")
            }
            Self::InvalidMessageEntry {
                message_key,
                reason,
            } => write!(f, "invalid locale message `{message_key}`: {reason}"),
            Self::MissingPluralOtherBranch { message_key } => write!(
                f,
                "plural catalog entry `{message_key}` is missing required `other` branch"
            ),
            Self::MalformedPlaceholder {
                message_key,
                form,
                reason,
            } => write!(
                f,
                "malformed placeholder in `{message_key}` ({form}): {reason}"
            ),
            Self::MissingPlaceholder {
                message_key,
                form,
                placeholder,
            } => write!(
                f,
                "message `{message_key}` ({form}) is missing declared placeholder `{{{placeholder}}}`"
            ),
            Self::UnexpectedPlaceholder {
                message_key,
                form,
                placeholder,
            } => write!(
                f,
                "message `{message_key}` ({form}) contains undeclared placeholder `{{{placeholder}}}`"
            ),
            Self::PlaceholderTypeDrift {
                message_key,
                placeholder,
                base_type,
                target_type,
            } => write!(
                f,
                "unapproved placeholder type drift in `{message_key}` for `{{{placeholder}}}`: `{}` -> `{}`",
                base_type.as_str(),
                target_type.as_str()
            ),
            Self::CharWidthBudgetExceeded {
                message_key,
                form,
                actual_width,
                max_width,
            } => write!(
                f,
                "message `{message_key}` ({form}) width {actual_width} exceeds max_char_width budget {max_width}"
            ),
            Self::LockedMessageMutationUnapproved {
                message_key,
                status,
                protection_policy,
                op,
                reason,
            } => write!(
                f,
                "unapproved {} of protected message `{message_key}` (status `{}`, policy `{}`): {reason}",
                op.as_str(),
                status.as_str(),
                protection_policy.as_str()
            ),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "limit exceeded for `{field}`: actual {actual}, max allowed {max_allowed}"
            ),
            Self::BaseManifestInvalid { reason } => {
                write!(f, "base locale catalog manifest is invalid: {reason}")
            }
            Self::BaseCatalogIdMismatch { expected, actual } => write!(
                f,
                "base catalog_id mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseLocaleMismatch { expected, actual } => write!(
                f,
                "base locale mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseFallbackLocaleMismatch { expected, actual } => write!(
                f,
                "base fallback_locale mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base locale catalog manifest digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target locale catalog manifest digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PreconditionDrift { subject, reason } => {
                write!(f, "precondition drift at `{subject}`: {reason}")
            }
            Self::InvalidDeltaEntry { subject, reason } => {
                write!(f, "invalid delta entry `{subject}`: {reason}")
            }
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical locale catalog delta ordering: {message}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "locale catalog delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for LocaleCatalogDeltaError {}

/// CLDR 复数规则分支类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalePluralCategory {
    /// CLDR `zero` 分支。
    Zero,
    /// CLDR `one` 分支。
    One,
    /// CLDR `two` 分支。
    Two,
    /// CLDR `few` 分支。
    Few,
    /// CLDR `many` 分支。
    Many,
    /// CLDR `other` 必选兜底分支。
    Other,
}

impl LocalePluralCategory {
    /// 返回稳定 CLDR 字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::One => "one",
            Self::Two => "two",
            Self::Few => "few",
            Self::Many => "many",
            Self::Other => "other",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "zero" | "Zero" => Ok(Self::Zero),
            "one" | "One" => Ok(Self::One),
            "two" | "Two" => Ok(Self::Two),
            "few" | "Few" => Ok(Self::Few),
            "many" | "Many" => Ok(Self::Many),
            "other" | "Other" => Ok(Self::Other),
            other => Err(format!("unknown LocalePluralCategory `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Zero => 1,
            Self::One => 2,
            Self::Two => 3,
            Self::Few => 4,
            Self::Many => 5,
            Self::Other => 6,
        }
    }
}

/// 命名占位符类型契约。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocalePlaceholderType {
    /// 通用本地化文本字符串。
    String,
    /// 整数数值（如数量、伤害、等级）。
    Integer,
    /// 定点十进制数值（零浮点字符串表示，如百分比/冷却秒数）。
    FixedDecimal,
    /// 内部稳定标识符或按键/符号名。
    Identifier,
}

impl LocalePlaceholderType {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "String",
            Self::Integer => "Integer",
            Self::FixedDecimal => "FixedDecimal",
            Self::Identifier => "Identifier",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "String" => Ok(Self::String),
            "Integer" => Ok(Self::Integer),
            "FixedDecimal" => Ok(Self::FixedDecimal),
            "Identifier" => Ok(Self::Identifier),
            other => Err(format!("unknown LocalePlaceholderType `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::String => 1,
            Self::Integer => 2,
            Self::FixedDecimal => 3,
            Self::Identifier => 4,
        }
    }
}

/// 文案翻译审核状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocaleMessageStatus {
    /// 草稿态，允许常规迭代修改。
    Draft,
    /// 已审阅态，允许常规版本修订。
    Reviewed,
    /// 已锁定态，未经审批禁止覆写或删除。
    Locked,
    /// 已废弃态，允许在后续版本清理移除。
    Deprecated,
}

impl LocaleMessageStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::Reviewed => "Reviewed",
            Self::Locked => "Locked",
            Self::Deprecated => "Deprecated",
        }
    }

    /// 返回该翻译状态是否受锁定门禁保护。
    #[must_use]
    pub const fn is_locked(self) -> bool {
        matches!(self, Self::Locked)
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Draft" => Ok(Self::Draft),
            "Reviewed" => Ok(Self::Reviewed),
            "Locked" => Ok(Self::Locked),
            "Deprecated" => Ok(Self::Deprecated),
            other => Err(format!("unknown LocaleMessageStatus `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Draft => 1,
            Self::Reviewed => 2,
            Self::Locked => 3,
            Self::Deprecated => 4,
        }
    }
}

/// 文案保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocaleMessageProtectionPolicy {
    /// 常规策略：仅受 `status == Locked` 锁定门禁约束。
    Standard,
    /// 内容锁定：未经审批禁止修改译文内容/复数分支、降级保护策略或删除。
    LockContent,
    /// 契约锁定：未经审批禁止修改占位符契约/字符宽度预算、降级保护策略或删除。
    LockContract,
    /// 完全不可变：未经审批禁止任何修改或删除。
    Immutable,
}

impl LocaleMessageProtectionPolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::LockContent => "LockContent",
            Self::LockContract => "LockContract",
            Self::Immutable => "Immutable",
        }
    }

    /// 返回该保护策略是否启用了显式保护门禁。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        !matches!(self, Self::Standard)
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "LockContent" => Ok(Self::LockContent),
            "LockContract" => Ok(Self::LockContract),
            "Immutable" => Ok(Self::Immutable),
            other => Err(format!("unknown LocaleMessageProtectionPolicy `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::LockContent => 2,
            Self::LockContract => 3,
            Self::Immutable => 4,
        }
    }
}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocaleCatalogDeltaOpKind {
    /// 新增文案条目。
    Add,
    /// 修改已有文案条目。
    Modify,
    /// 删除已有文案条目。
    Remove,
}

impl LocaleCatalogDeltaOpKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "add" => Ok(Self::Add),
            "modify" => Ok(Self::Modify),
            "remove" => Ok(Self::Remove),
            other => Err(format!("unknown LocaleCatalogDeltaOpKind `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Modify => 2,
            Self::Remove => 3,
        }
    }
}

/// 离线诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocaleCatalogDeltaDiagnosticSeverity {
    /// 信息提示。
    Info,
    /// 告警。
    Warning,
    /// 阻断错误。
    Error,
}

impl LocaleCatalogDeltaDiagnosticSeverity {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

/// 离线诊断机器可读错误码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum LocaleCatalogDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    BaseManifestInvalid,
    BaseCatalogIdMismatch,
    BaseLocaleMismatch,
    BaseFallbackLocaleMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    SelfDigestMismatch,
    InvalidIdentifier,
    InvalidLocale,
    InvalidMessageKey,
    DuplicateMessageKey,
    InvalidMessageEntry,
    MissingPluralOtherBranch,
    MalformedPlaceholder,
    MissingPlaceholder,
    UnexpectedPlaceholder,
    PlaceholderTypeDrift,
    CharWidthBudgetExceeded,
    LockedMessageMutationUnapproved,
    LimitExceeded,
    NonCanonicalOrder,
    PreconditionDrift,
    StatsMismatch,
    InvalidDeltaEntry,
}

impl LocaleCatalogDeltaDiagnosticCode {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidPatchVersion => "InvalidPatchVersion",
            Self::BaseManifestInvalid => "BaseManifestInvalid",
            Self::BaseCatalogIdMismatch => "BaseCatalogIdMismatch",
            Self::BaseLocaleMismatch => "BaseLocaleMismatch",
            Self::BaseFallbackLocaleMismatch => "BaseFallbackLocaleMismatch",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::SelfDigestMismatch => "SelfDigestMismatch",
            Self::InvalidIdentifier => "InvalidIdentifier",
            Self::InvalidLocale => "InvalidLocale",
            Self::InvalidMessageKey => "InvalidMessageKey",
            Self::DuplicateMessageKey => "DuplicateMessageKey",
            Self::InvalidMessageEntry => "InvalidMessageEntry",
            Self::MissingPluralOtherBranch => "MissingPluralOtherBranch",
            Self::MalformedPlaceholder => "MalformedPlaceholder",
            Self::MissingPlaceholder => "MissingPlaceholder",
            Self::UnexpectedPlaceholder => "UnexpectedPlaceholder",
            Self::PlaceholderTypeDrift => "PlaceholderTypeDrift",
            Self::CharWidthBudgetExceeded => "CharWidthBudgetExceeded",
            Self::LockedMessageMutationUnapproved => "LockedMessageMutationUnapproved",
            Self::LimitExceeded => "LimitExceeded",
            Self::NonCanonicalOrder => "NonCanonicalOrder",
            Self::PreconditionDrift => "PreconditionDrift",
            Self::StatsMismatch => "StatsMismatch",
            Self::InvalidDeltaEntry => "InvalidDeltaEntry",
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidPatchVersion => 2,
            Self::BaseManifestInvalid => 3,
            Self::BaseCatalogIdMismatch => 4,
            Self::BaseLocaleMismatch => 5,
            Self::BaseFallbackLocaleMismatch => 6,
            Self::BaseDigestMismatch => 7,
            Self::TargetDigestMismatch => 8,
            Self::SelfDigestMismatch => 9,
            Self::InvalidIdentifier => 10,
            Self::InvalidLocale => 11,
            Self::InvalidMessageKey => 12,
            Self::DuplicateMessageKey => 13,
            Self::InvalidMessageEntry => 14,
            Self::MissingPluralOtherBranch => 15,
            Self::MalformedPlaceholder => 16,
            Self::MissingPlaceholder => 17,
            Self::UnexpectedPlaceholder => 18,
            Self::PlaceholderTypeDrift => 19,
            Self::CharWidthBudgetExceeded => 20,
            Self::LockedMessageMutationUnapproved => 21,
            Self::LimitExceeded => 22,
            Self::NonCanonicalOrder => 23,
            Self::PreconditionDrift => 24,
            Self::StatsMismatch => 25,
            Self::InvalidDeltaEntry => 26,
        }
    }
}

/// 单条多语言本地化文案目录条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleMessageEntry {
    /// 确定性文案键（`[a-z0-9][a-z0-9._-]{1,127}`）。
    pub message_key: String,
    /// 默认文本（去除首尾空白、非空、无控制字符）。
    pub default_text: String,
    /// 可选 CLDR 复数规则分支映射（一旦非空必须包含 `other` 兜底分支）。
    pub plural_forms: BTreeMap<LocalePluralCategory, String>,
    /// 命名占位符类型契约映射。
    pub placeholders: BTreeMap<String, LocalePlaceholderType>,
    /// 可选最大字符宽度预算（按 Unicode 标量字符数 `chars().count()` 确定性计算，若指定须 >= 1）。
    pub max_char_width: Option<u32>,
    /// 翻译状态。
    pub status: LocaleMessageStatus,
    /// 保护策略。
    pub protection_policy: LocaleMessageProtectionPolicy,
    /// 可选人工注释与语境说明。
    pub notes: String,
}

impl LocaleMessageEntry {
    /// 构造并规范化校验一条多语言本地化文案条目。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        message_key: impl Into<String>,
        default_text: impl Into<String>,
        plural_forms: BTreeMap<LocalePluralCategory, String>,
        placeholders: BTreeMap<String, LocalePlaceholderType>,
        max_char_width: Option<u32>,
        status: LocaleMessageStatus,
        protection_policy: LocaleMessageProtectionPolicy,
        notes: impl Into<String>,
    ) -> Result<Self, LocaleCatalogDeltaError> {
        let normalized_plurals = plural_forms
            .into_iter()
            .map(|(cat, text)| (cat, normalize_trimmed(&text)))
            .collect();
        let entry = Self {
            message_key: message_key.into(),
            default_text: normalize_trimmed(&default_text.into()),
            plural_forms: normalized_plurals,
            placeholders,
            max_char_width,
            status,
            protection_policy,
            notes: normalize_trimmed(&notes.into()),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验文案条目的键格式、复数必选 `other` 分支、占位符契约一致性、字符宽度预算与备注边界。
    pub fn validate(&self) -> Result<(), LocaleCatalogDeltaError> {
        validate_locale_message_key(&self.message_key)?;

        if self.placeholders.len() > MAX_PLACEHOLDERS_PER_MESSAGE {
            return Err(LocaleCatalogDeltaError::LimitExceeded {
                field: "entry.placeholders",
                actual: self.placeholders.len(),
                max_allowed: MAX_PLACEHOLDERS_PER_MESSAGE,
            });
        }
        for name in self.placeholders.keys() {
            if !is_valid_placeholder_contract_name(name) {
                return Err(LocaleCatalogDeltaError::InvalidMessageEntry {
                    message_key: self.message_key.clone(),
                    reason: format!(
                        "invalid placeholder contract name `{name}` (expected ASCII [a-zA-Z_][a-zA-Z0-9_.-]*, <= {PLACEHOLDER_NAME_MAX_LEN} bytes)"
                    ),
                });
            }
        }

        if let Some(budget) = self.max_char_width
            && budget == 0
        {
            return Err(LocaleCatalogDeltaError::InvalidMessageEntry {
                message_key: self.message_key.clone(),
                reason: String::from("max_char_width budget must be >= 1 when specified"),
            });
        }

        validate_message_text_form(
            &self.message_key,
            "default",
            &self.default_text,
            &self.placeholders,
            self.max_char_width,
        )?;

        if !self.plural_forms.is_empty()
            && !self.plural_forms.contains_key(&LocalePluralCategory::Other)
        {
            return Err(LocaleCatalogDeltaError::MissingPluralOtherBranch {
                message_key: self.message_key.clone(),
            });
        }

        for (category, text) in &self.plural_forms {
            let form_label = format!("plural:{}", category.as_str());
            validate_message_text_form(
                &self.message_key,
                &form_label,
                text,
                &self.placeholders,
                self.max_char_width,
            )?;
        }

        if self.notes.len() > MAX_NOTES_LEN
            || self.notes.chars().any(char::is_control)
            || self.notes.trim() != self.notes
        {
            return Err(LocaleCatalogDeltaError::InvalidMessageEntry {
                message_key: self.message_key.clone(),
                reason: format!(
                    "notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters"
                ),
            });
        }

        Ok(())
    }

    /// 返回该文案条目是否受锁定或保护策略约束。
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.status.is_locked() || self.protection_policy.is_protected()
    }
}

/// 多语言本地化文案目录清单（零浮点、零墙钟、域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogManifest {
    /// 模式版本号（当前固定为 [`I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 文案目录唯一标识符（`[a-z0-9][a-z0-9._-]{1,63}`）。
    pub catalog_id: String,
    /// 规范化 BCP-47 语种标签（如 `en-US`、`zh-Hans-CN`、`ja-JP`）。
    pub locale: String,
    /// 规范化 BCP-47 回退语种标签（默认 `en`）。
    pub fallback_locale: String,
    /// 按 `message_key` 确定性升序映射的本地化文案条目表。
    pub entries: BTreeMap<String, LocaleMessageEntry>,
    /// 域分离 BLAKE3 清单自摘要。
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

/// [`LocaleCatalogManifest`] 的确定性构建器（跨输入顺序逐字节一致）。
#[derive(Debug, Clone, Default)]
pub struct LocaleCatalogManifestBuilder {
    catalog_id: Option<String>,
    locale: Option<String>,
    fallback_locale: Option<String>,
    entries: Vec<LocaleMessageEntry>,
}

impl LocaleCatalogManifestBuilder {
    /// 创建空构建器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置文案目录标识符。
    #[must_use]
    pub fn with_catalog_id(mut self, catalog_id: impl Into<String>) -> Self {
        self.catalog_id = Some(catalog_id.into());
        self
    }

    /// 设置目录语种标签（支持自动规范化为标准 BCP-47）。
    #[must_use]
    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    /// 设置回退语种标签（支持自动规范化为标准 BCP-47）。
    #[must_use]
    pub fn with_fallback_locale(mut self, locale: impl Into<String>) -> Self {
        self.fallback_locale = Some(locale.into());
        self
    }

    /// 添加单条本地化文案条目。
    #[must_use]
    pub fn add_entry(mut self, entry: LocaleMessageEntry) -> Self {
        self.entries.push(entry);
        self
    }

    /// 批量添加本地化文案条目。
    #[must_use]
    pub fn add_entries(mut self, entries: impl IntoIterator<Item = LocaleMessageEntry>) -> Self {
        self.entries.extend(entries);
        self
    }

    /// 构建、校验并计算域分离 BLAKE3 自摘要的本地化文案目录清单。
    pub fn build(self) -> Result<LocaleCatalogManifest, LocaleCatalogDeltaError> {
        let catalog_id = self
            .catalog_id
            .unwrap_or_else(|| String::from("default-locale-catalog"));
        validate_locale_catalog_identifier("catalog_id", &catalog_id)?;
        let locale =
            normalize_delta_locale(self.locale.as_deref().unwrap_or(DEFAULT_FALLBACK_LOCALE))?;
        let fallback_locale = normalize_delta_locale(
            self.fallback_locale
                .as_deref()
                .unwrap_or(DEFAULT_FALLBACK_LOCALE),
        )?;

        if self.entries.len() > MAX_MESSAGES_PER_CATALOG {
            return Err(LocaleCatalogDeltaError::LimitExceeded {
                field: "entries",
                actual: self.entries.len(),
                max_allowed: MAX_MESSAGES_PER_CATALOG,
            });
        }

        let mut entries = BTreeMap::new();
        for entry in self.entries {
            validate_locale_message_key(&entry.message_key)?;
            let key = entry.message_key.clone();
            if entries.insert(key.clone(), entry).is_some() {
                return Err(LocaleCatalogDeltaError::DuplicateMessageKey { message_key: key });
            }
        }

        let mut manifest = LocaleCatalogManifest {
            schema_version: I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
            catalog_id,
            locale,
            fallback_locale,
            entries,
            manifest_digest_blake3: [0_u8; 32],
        };
        validate_manifest_semantics(&manifest)?;
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }
}

impl LocaleCatalogManifest {
    /// 创建清单构建器。
    #[must_use]
    pub fn builder() -> LocaleCatalogManifestBuilder {
        LocaleCatalogManifestBuilder::new()
    }

    /// 统计清单中所有文案的 CLDR 复数分支总数。
    #[must_use]
    pub fn total_plural_forms_count(&self) -> u64 {
        self.entries
            .values()
            .map(|entry| entry.plural_forms.len() as u64)
            .sum()
    }

    /// 统计清单中处于锁定或受保护状态的文案数量。
    #[must_use]
    pub fn protected_entry_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.is_protected())
            .count()
    }

    /// 将清单编码为确定性规范字节流（供域分离 BLAKE3 摘要计算）。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_LOCALE_CATALOG_MANIFEST_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, &self.catalog_id);
        encode_str(out, &self.locale);
        encode_str(out, &self.fallback_locale);

        encode_len(out, self.entries.len());
        for (key, entry) in &self.entries {
            encode_str(out, key);
            encode_message_entry(out, entry);
        }
    }

    /// 复用缓冲区计算清单的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验清单自摘要是否完整无篡改。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.manifest_digest_blake3
    }

    /// 返回清单 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        format_hex32(&self.manifest_digest_blake3)
    }

    /// 完整校验清单的 schema 版本、语义与占位符/复数/宽度约束及自摘要。
    pub fn validate_integrity(&self) -> Result<(), LocaleCatalogDeltaError> {
        if self.schema_version != I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION {
            return Err(LocaleCatalogDeltaError::UnsupportedSchemaVersion {
                expected: I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_manifest_semantics(self)?;
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            return Err(LocaleCatalogDeltaError::SelfDigestMismatch {
                subject: "locale catalog manifest",
                expected_hex: self.manifest_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串严格反序列化并校验清单（兼容 CRLF/LF 输入）。
    pub fn from_ron_str(raw: &str) -> Result<Self, LocaleCatalogDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| LocaleCatalogDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_manifest_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 字符串严格反序列化并校验清单（兼容 CRLF/LF 输入，拒绝未知字段与重复键）。
    pub fn from_json_str(raw: &str) -> Result<Self, LocaleCatalogDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| LocaleCatalogDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_manifest_json(&value).map_err(|message| {
            LocaleCatalogDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 离线预检与合并门禁选项。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaPreflightOptions {
    /// 是否全局放行对 `Locked` 或受保护文案的覆写、降级或删除（默认 `false`，严格拦截）。
    pub allow_locked_message_mutation: bool,
    /// 已获审批允许覆写或删除的锁定/受保护 `message_key` 白名单。
    pub approved_locked_message_keys: BTreeSet<String>,
    /// 是否全局放行命名占位符类型契约漂移（默认 `false`，严格拦截）。
    pub allow_placeholder_type_drift: bool,
    /// 已获审批允许占位符类型契约变更的 `message_key` 白名单。
    pub approved_placeholder_drift_keys: BTreeSet<String>,
}

impl LocaleCatalogDeltaPreflightOptions {
    /// 构造带指定锁定文案审批白名单的预检选项。
    #[must_use]
    pub fn with_approved_locked_messages(
        message_keys: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            allow_locked_message_mutation: false,
            approved_locked_message_keys: message_keys.into_iter().map(Into::into).collect(),
            allow_placeholder_type_drift: false,
            approved_placeholder_drift_keys: BTreeSet::new(),
        }
    }

    /// 构造带指定占位符类型漂移审批白名单的预检选项。
    #[must_use]
    pub fn with_approved_placeholder_drifts(
        message_keys: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            allow_locked_message_mutation: false,
            approved_locked_message_keys: BTreeSet::new(),
            allow_placeholder_type_drift: false,
            approved_placeholder_drift_keys: message_keys.into_iter().map(Into::into).collect(),
        }
    }

    /// 构造用于单步逆向回滚的预检选项（允许将已审批修改的锁定文案与占位符类型还原至应用前基线）。
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_locked_message_mutation: true,
            approved_locked_message_keys: BTreeSet::new(),
            allow_placeholder_type_drift: true,
            approved_placeholder_drift_keys: BTreeSet::new(),
        }
    }

    fn is_locked_mutation_approved(&self, message_key: &str) -> bool {
        self.allow_locked_message_mutation
            || self.approved_locked_message_keys.contains(message_key)
    }

    fn is_placeholder_drift_approved(&self, message_key: &str) -> bool {
        self.allow_placeholder_type_drift
            || self.approved_placeholder_drift_keys.contains(message_key)
    }
}

/// 单条离线诊断记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaDiagnostic {
    /// 严重级别。
    pub severity: LocaleCatalogDeltaDiagnosticSeverity,
    /// 机器可读错误码。
    pub code: LocaleCatalogDeltaDiagnosticCode,
    /// 问题主体标识（字段名或 `message_key`）。
    pub subject: String,
    /// 人类可读诊断详情。
    pub detail: String,
}

/// 离线诊断严重级别计数摘要。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

/// 离线预检结构化诊断报告（带域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaDiagnosticReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: LocaleCatalogDeltaDiagnosticSummary,
    pub diagnostics: Vec<LocaleCatalogDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl LocaleCatalogDeltaDiagnosticReport {
    /// 返回报告中是否包含任何错误级诊断。
    #[must_use]
    pub const fn has_errors(&self) -> bool {
        self.summary.error_count > 0
    }

    /// 返回报告 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    /// 将诊断报告编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_LOCALE_CATALOG_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.observed_base_digest_blake3);
        encode_len(out, self.summary.info_count);
        encode_len(out, self.summary.warning_count);
        encode_len(out, self.summary.error_count);
        encode_len(out, self.diagnostics.len());
        for diag in &self.diagnostics {
            out.push(diag.severity.discriminant());
            out.push(diag.code.discriminant());
            encode_str(out, &diag.subject);
            encode_str(out, &diag.detail);
        }
    }

    /// 复用缓冲区计算诊断报告的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验诊断报告自摘要是否完整。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_diagnostic_report_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

/// 单条本地化文案条目的增量变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleMessageEntryDelta {
    pub message_key: String,
    pub op: LocaleCatalogDeltaOpKind,
    pub base_entry: Option<LocaleMessageEntry>,
    pub target_entry: Option<LocaleMessageEntry>,
}

/// 增量补丁统计计数摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaStats {
    pub messages_added: usize,
    pub messages_modified: usize,
    pub messages_removed: usize,
    pub messages_unchanged: usize,
    pub locked_messages_modified: usize,
    pub locked_messages_removed: usize,
    pub placeholder_type_drifts: usize,
    pub catalog_id_changed: bool,
    pub locale_changed: bool,
    pub fallback_locale_changed: bool,
    pub base_total_plural_forms: u64,
    pub target_total_plural_forms: u64,
    pub net_plural_forms_delta: i64,
}

/// 多语言本地化文案目录确定性增量补丁。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub base_catalog_id: String,
    pub target_catalog_id: String,
    pub base_locale: String,
    pub target_locale: String,
    pub base_fallback_locale: String,
    pub target_fallback_locale: String,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub message_deltas: Vec<LocaleMessageEntryDelta>,
    pub stats: LocaleCatalogDeltaStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl LocaleCatalogDeltaPatch {
    /// 判断补丁是否为无变更空补丁。
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.base_catalog_id == self.target_catalog_id
            && self.base_locale == self.target_locale
            && self.base_fallback_locale == self.target_fallback_locale
            && self.message_deltas.is_empty()
    }

    /// 将增量补丁编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_LOCALE_CATALOG_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        encode_str(out, &self.base_catalog_id);
        encode_str(out, &self.target_catalog_id);
        encode_str(out, &self.base_locale);
        encode_str(out, &self.target_locale);
        encode_str(out, &self.base_fallback_locale);
        encode_str(out, &self.target_fallback_locale);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);

        encode_len(out, self.message_deltas.len());
        for delta in &self.message_deltas {
            encode_str(out, &delta.message_key);
            out.push(delta.op.discriminant());
            encode_opt_message_entry(out, delta.base_entry.as_ref());
            encode_opt_message_entry(out, delta.target_entry.as_ref());
        }

        encode_delta_stats(out, &self.stats);
    }

    /// 复用缓冲区计算增量补丁的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验补丁自摘要是否完整无篡改。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch) == self.patch_digest_blake3
    }

    /// 返回补丁 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        format_hex32(&self.patch_digest_blake3)
    }

    /// 返回基线清单 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn base_manifest_digest_hex(&self) -> String {
        format_hex32(&self.base_manifest_digest_blake3)
    }

    /// 返回目标清单 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn target_manifest_digest_hex(&self) -> String {
        format_hex32(&self.target_manifest_digest_blake3)
    }

    /// 严格校验补丁自身的结构、规范排序、统计一致性与域分离自摘要。
    pub fn validate_integrity(&self) -> Result<(), LocaleCatalogDeltaError> {
        if self.schema_version != I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION {
            return Err(LocaleCatalogDeltaError::UnsupportedSchemaVersion {
                expected: I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(LocaleCatalogDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        validate_locale_catalog_identifier("base_catalog_id", &self.base_catalog_id)?;
        validate_locale_catalog_identifier("target_catalog_id", &self.target_catalog_id)?;
        validate_canonical_locale(&self.base_locale)?;
        validate_canonical_locale(&self.target_locale)?;
        validate_canonical_locale(&self.base_fallback_locale)?;
        validate_canonical_locale(&self.target_fallback_locale)?;

        let mut prev_key: Option<&str> = None;
        let mut messages_added = 0_usize;
        let mut messages_modified = 0_usize;
        let mut messages_removed = 0_usize;
        let mut locked_messages_modified = 0_usize;
        let mut locked_messages_removed = 0_usize;
        let mut placeholder_type_drifts = 0_usize;

        for delta in &self.message_deltas {
            validate_locale_message_key(&delta.message_key)?;
            if let Some(prev) = prev_key {
                if delta.message_key.as_str() == prev {
                    return Err(LocaleCatalogDeltaError::DuplicateMessageKey {
                        message_key: delta.message_key.clone(),
                    });
                }
                if delta.message_key.as_str() < prev {
                    return Err(LocaleCatalogDeltaError::NonCanonicalOrder {
                        message: format!(
                            "message_deltas key `{}` must be strictly greater than `{prev}`",
                            delta.message_key
                        ),
                    });
                }
            }
            prev_key = Some(delta.message_key.as_str());
            validate_message_delta_structure(delta)?;
            match delta.op {
                LocaleCatalogDeltaOpKind::Add => messages_added += 1,
                LocaleCatalogDeltaOpKind::Modify => {
                    messages_modified += 1;
                    if let (Some(base), Some(target)) = (&delta.base_entry, &delta.target_entry) {
                        if requires_protected_mutation_approval(base, Some(target)) {
                            locked_messages_modified += 1;
                        }
                        if first_placeholder_type_drift(base, target).is_some() {
                            placeholder_type_drifts += 1;
                        }
                    }
                }
                LocaleCatalogDeltaOpKind::Remove => {
                    messages_removed += 1;
                    if let Some(base) = &delta.base_entry
                        && base.is_protected()
                    {
                        locked_messages_removed += 1;
                    }
                }
            }
        }

        let expected_net = clamp_i128_to_i64(
            i128::from(self.stats.target_total_plural_forms)
                - i128::from(self.stats.base_total_plural_forms),
        );
        let expected_catalog_changed = self.base_catalog_id != self.target_catalog_id;
        let expected_locale_changed = self.base_locale != self.target_locale;
        let expected_fallback_changed = self.base_fallback_locale != self.target_fallback_locale;

        if self.stats.messages_added != messages_added
            || self.stats.messages_modified != messages_modified
            || self.stats.messages_removed != messages_removed
            || self.stats.locked_messages_modified != locked_messages_modified
            || self.stats.locked_messages_removed != locked_messages_removed
            || self.stats.placeholder_type_drifts != placeholder_type_drifts
            || self.stats.catalog_id_changed != expected_catalog_changed
            || self.stats.locale_changed != expected_locale_changed
            || self.stats.fallback_locale_changed != expected_fallback_changed
            || self.stats.net_plural_forms_delta != expected_net
        {
            return Err(LocaleCatalogDeltaError::StatsMismatch {
                reason: format!(
                    "stats mismatch: expected messages=+{messages_added}/~{messages_modified}/-{messages_removed}, locked=~{locked_messages_modified}/-{locked_messages_removed}, placeholder_drifts={placeholder_type_drifts}, net_plurals={expected_net}"
                ),
            });
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(LocaleCatalogDeltaError::SelfDigestMismatch {
                subject: "locale catalog delta patch",
                expected_hex: self.patch_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串严格反序列化并校验补丁（兼容 CRLF/LF 输入）。
    pub fn from_ron_str(raw: &str) -> Result<Self, LocaleCatalogDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| LocaleCatalogDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_patch_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 字符串严格反序列化并校验补丁（兼容 CRLF/LF 输入，拒绝未知字段与重复键）。
    pub fn from_json_str(raw: &str) -> Result<Self, LocaleCatalogDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| LocaleCatalogDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed =
            decode_patch_json(&value).map_err(|message| LocaleCatalogDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 离线预检验证通过后的结构化验证报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaVerificationReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub message_ops_verified: usize,
    pub approved_locked_mutations: usize,
    pub approved_placeholder_type_drifts: usize,
    pub stats: LocaleCatalogDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl LocaleCatalogDeltaVerificationReport {
    /// 将验证报告编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_LOCALE_CATALOG_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.message_ops_verified);
        encode_len(out, self.approved_locked_mutations);
        encode_len(out, self.approved_placeholder_type_drifts);
        encode_delta_stats(out, &self.stats);
    }

    /// 复用缓冲区计算验证报告的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验验证报告自摘要是否完整。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    /// 返回验证报告 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_verification_report_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

/// 原子应用后生成的可验证、可执行单步逆向回滚计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_manifest_digest_blake3: [u8; 32],
    pub inverse_patch: LocaleCatalogDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl LocaleCatalogDeltaRollbackPlan {
    /// 将回滚计划编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_LOCALE_CATALOG_DELTA_ROLLBACK_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.forward_patch_digest_blake3);
        out.extend_from_slice(&self.pre_apply_manifest_digest_blake3);
        out.extend_from_slice(&self.post_apply_manifest_digest_blake3);
        out.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
    }

    /// 复用缓冲区计算回滚计划的域分离 BLAKE3 摘要。
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// 校验回滚计划自摘要是否完整。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.rollback_digest_blake3
    }

    /// 返回回滚计划 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        format_hex32(&self.rollback_digest_blake3)
    }

    /// 严格校验回滚计划及内嵌逆向补丁的摘要绑定与完整性。
    pub fn validate_integrity(&self) -> Result<(), LocaleCatalogDeltaError> {
        if self.schema_version != I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION {
            return Err(LocaleCatalogDeltaError::UnsupportedSchemaVersion {
                expected: I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(LocaleCatalogDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_manifest_digest_blake3 != self.post_apply_manifest_digest_blake3
        {
            return Err(LocaleCatalogDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.base_manifest_digest_hex(),
            });
        }
        if self.inverse_patch.target_manifest_digest_blake3 != self.pre_apply_manifest_digest_blake3
        {
            return Err(LocaleCatalogDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.target_manifest_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(LocaleCatalogDeltaError::SelfDigestMismatch {
                subject: "locale catalog delta rollback plan",
                expected_hex: self.rollback_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    /// 写入规范 LF 结尾 RON 至可复用字符串缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串严格反序列化并校验回滚计划（兼容 CRLF/LF 输入）。
    pub fn from_ron_str(raw: &str) -> Result<Self, LocaleCatalogDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| LocaleCatalogDeltaError::Deserialize {
                format: "RON",
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    /// 写入规范 LF 结尾确定性 JSON 至可复用字符串缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_rollback_plan_json(&mut writer, self);
        writer.finish_lf();
    }

    /// 导出规范 LF 结尾确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 字符串严格反序列化并校验回滚计划（兼容 CRLF/LF 输入）。
    pub fn from_json_str(raw: &str) -> Result<Self, LocaleCatalogDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| LocaleCatalogDeltaError::Deserialize {
                format: "JSON",
                message,
            })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            LocaleCatalogDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 原子应用增量补丁的完整返回结果（验证报告 + 可执行单步逆向回滚计划）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCatalogDeltaApplyOutcome {
    pub verification: LocaleCatalogDeltaVerificationReport,
    pub rollback: LocaleCatalogDeltaRollbackPlan,
}

/// 校验文案目录标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_locale_catalog_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), LocaleCatalogDeltaError> {
    let bytes = value.as_bytes();
    if bytes.len() < CATALOG_ID_MIN_LEN || bytes.len() > CATALOG_ID_MAX_LEN {
        return Err(LocaleCatalogDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!("length must be within {CATALOG_ID_MIN_LEN}..={CATALOG_ID_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(LocaleCatalogDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(LocaleCatalogDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 校验本地化文案键 `message_key` 格式（长度 2..=128，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_locale_message_key(key: &str) -> Result<(), LocaleCatalogDeltaError> {
    validate_i18n_key(key).map_err(|err| LocaleCatalogDeltaError::InvalidMessageKey {
        message_key: key.to_owned(),
        reason: err.to_string(),
    })?;
    let max_len = MESSAGE_KEY_MAX_LEN.min(MAX_I18N_KEY_LEN);
    let bytes = key.as_bytes();
    if bytes.len() < MESSAGE_KEY_MIN_LEN || bytes.len() > max_len {
        return Err(LocaleCatalogDeltaError::InvalidMessageKey {
            message_key: key.to_owned(),
            reason: format!("length must be within {MESSAGE_KEY_MIN_LEN}..={max_len}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(LocaleCatalogDeltaError::InvalidMessageKey {
            message_key: key.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(LocaleCatalogDeltaError::InvalidMessageKey {
            message_key: key.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 确定性规划两版多语言本地化文案目录清单之间的增量补丁。
pub fn plan_i18n_locale_catalog_delta(
    base: &LocaleCatalogManifest,
    target: &LocaleCatalogManifest,
    logical_patch_version: u64,
) -> Result<LocaleCatalogDeltaPatch, LocaleCatalogDeltaError> {
    if logical_patch_version == 0 {
        return Err(LocaleCatalogDeltaError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    validate_manifest_baseline(base, "base")?;
    validate_manifest_baseline(target, "target")?;

    let mut all_keys = BTreeSet::new();
    for key in base.entries.keys() {
        all_keys.insert(key.as_str());
    }
    for key in target.entries.keys() {
        all_keys.insert(key.as_str());
    }

    let mut message_deltas = Vec::new();
    let mut messages_added = 0_usize;
    let mut messages_modified = 0_usize;
    let mut messages_removed = 0_usize;
    let mut messages_unchanged = 0_usize;
    let mut locked_messages_modified = 0_usize;
    let mut locked_messages_removed = 0_usize;
    let mut placeholder_type_drifts = 0_usize;

    for key in all_keys {
        match (base.entries.get(key), target.entries.get(key)) {
            (None, Some(t)) => {
                messages_added += 1;
                message_deltas.push(LocaleMessageEntryDelta {
                    message_key: key.to_owned(),
                    op: LocaleCatalogDeltaOpKind::Add,
                    base_entry: None,
                    target_entry: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    messages_unchanged += 1;
                } else {
                    messages_modified += 1;
                    if requires_protected_mutation_approval(b, Some(t)) {
                        locked_messages_modified += 1;
                    }
                    if first_placeholder_type_drift(b, t).is_some() {
                        placeholder_type_drifts += 1;
                    }
                    message_deltas.push(LocaleMessageEntryDelta {
                        message_key: key.to_owned(),
                        op: LocaleCatalogDeltaOpKind::Modify,
                        base_entry: Some(b.clone()),
                        target_entry: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                messages_removed += 1;
                if b.is_protected() {
                    locked_messages_removed += 1;
                }
                message_deltas.push(LocaleMessageEntryDelta {
                    message_key: key.to_owned(),
                    op: LocaleCatalogDeltaOpKind::Remove,
                    base_entry: Some(b.clone()),
                    target_entry: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_total_plural_forms = base.total_plural_forms_count();
    let target_total_plural_forms = target.total_plural_forms_count();

    let stats = LocaleCatalogDeltaStats {
        messages_added,
        messages_modified,
        messages_removed,
        messages_unchanged,
        locked_messages_modified,
        locked_messages_removed,
        placeholder_type_drifts,
        catalog_id_changed: base.catalog_id != target.catalog_id,
        locale_changed: base.locale != target.locale,
        fallback_locale_changed: base.fallback_locale != target.fallback_locale,
        base_total_plural_forms,
        target_total_plural_forms,
        net_plural_forms_delta: clamp_i128_to_i64(
            i128::from(target_total_plural_forms) - i128::from(base_total_plural_forms),
        ),
    };

    let mut patch = LocaleCatalogDeltaPatch {
        schema_version: I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
        logical_patch_version,
        base_catalog_id: base.catalog_id.clone(),
        target_catalog_id: target.catalog_id.clone(),
        base_locale: base.locale.clone(),
        target_locale: target.locale.clone(),
        base_fallback_locale: base.fallback_locale.clone(),
        target_fallback_locale: target.fallback_locale.clone(),
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        message_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

/// 使用默认严格门禁选项对增量补丁执行离线预检（不修改当前清单）。
pub fn verify_i18n_locale_catalog_delta(
    current: &LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
) -> Result<LocaleCatalogDeltaVerificationReport, LocaleCatalogDeltaError> {
    verify_i18n_locale_catalog_delta_with_options(
        current,
        patch,
        &LocaleCatalogDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项对增量补丁执行离线预检（不修改当前清单）。
pub fn verify_i18n_locale_catalog_delta_with_options(
    current: &LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
    options: &LocaleCatalogDeltaPreflightOptions,
) -> Result<LocaleCatalogDeltaVerificationReport, LocaleCatalogDeltaError> {
    let (_, report) = simulate_and_verify_delta(current, patch, options)?;
    Ok(report)
}

/// 使用默认严格门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_i18n_locale_catalog_delta(
    current: &mut LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
) -> Result<LocaleCatalogDeltaApplyOutcome, LocaleCatalogDeltaError> {
    apply_i18n_locale_catalog_delta_with_options(
        current,
        patch,
        &LocaleCatalogDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_i18n_locale_catalog_delta_with_options(
    current: &mut LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
    options: &LocaleCatalogDeltaPreflightOptions,
) -> Result<LocaleCatalogDeltaApplyOutcome, LocaleCatalogDeltaError> {
    let (next_manifest, outcome) =
        apply_i18n_locale_catalog_delta_cloned_with_options(current, patch, options)?;
    *current = next_manifest;
    Ok(outcome)
}

/// 使用默认严格门禁选项在副本上原子应用增量补丁，返回新清单与应用结果。
pub fn apply_i18n_locale_catalog_delta_cloned(
    current: &LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
) -> Result<(LocaleCatalogManifest, LocaleCatalogDeltaApplyOutcome), LocaleCatalogDeltaError> {
    apply_i18n_locale_catalog_delta_cloned_with_options(
        current,
        patch,
        &LocaleCatalogDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项在副本上原子应用增量补丁，返回新清单与包含可执行单步逆向回滚计划的应用结果。
pub fn apply_i18n_locale_catalog_delta_cloned_with_options(
    current: &LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
    options: &LocaleCatalogDeltaPreflightOptions,
) -> Result<(LocaleCatalogManifest, LocaleCatalogDeltaApplyOutcome), LocaleCatalogDeltaError> {
    let (next_manifest, verification) = simulate_and_verify_delta(current, patch, options)?;
    let inverse_patch =
        plan_i18n_locale_catalog_delta(&next_manifest, current, patch.logical_patch_version)?;
    let mut rollback = LocaleCatalogDeltaRollbackPlan {
        schema_version: I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        forward_patch_digest_blake3: patch.patch_digest_blake3,
        pre_apply_manifest_digest_blake3: current.manifest_digest_blake3,
        post_apply_manifest_digest_blake3: next_manifest.manifest_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    rollback.rollback_digest_blake3 = rollback.compute_digest_blake3_into(&mut scratch);

    Ok((
        next_manifest,
        LocaleCatalogDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

/// 原地原子执行单步逆向回滚计划，精确恢复至应用前基线（失败时零副作用）。
pub fn apply_i18n_locale_catalog_delta_rollback(
    current: &mut LocaleCatalogManifest,
    rollback: &LocaleCatalogDeltaRollbackPlan,
) -> Result<LocaleCatalogDeltaVerificationReport, LocaleCatalogDeltaError> {
    let (restored, report) = apply_i18n_locale_catalog_delta_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

/// 在副本上原子执行单步逆向回滚计划，返回恢复后的清单与验证报告。
pub fn apply_i18n_locale_catalog_delta_rollback_cloned(
    current: &LocaleCatalogManifest,
    rollback: &LocaleCatalogDeltaRollbackPlan,
) -> Result<(LocaleCatalogManifest, LocaleCatalogDeltaVerificationReport), LocaleCatalogDeltaError>
{
    rollback.validate_integrity()?;
    if current.manifest_digest_blake3 != rollback.post_apply_manifest_digest_blake3 {
        return Err(LocaleCatalogDeltaError::BaseDigestMismatch {
            expected_hex: format_hex32(&rollback.post_apply_manifest_digest_blake3),
            actual_hex: current.manifest_digest_hex(),
        });
    }
    simulate_and_verify_delta(
        current,
        &rollback.inverse_patch,
        &LocaleCatalogDeltaPreflightOptions::for_rollback(),
    )
}

/// 使用默认严格门禁选项执行全量离线诊断，聚合所有问题并输出带自摘要的诊断报告。
#[must_use]
pub fn diagnose_i18n_locale_catalog_delta(
    current: &LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
) -> LocaleCatalogDeltaDiagnosticReport {
    diagnose_i18n_locale_catalog_delta_with_options(
        current,
        patch,
        &LocaleCatalogDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项执行全量离线诊断，聚合所有问题并输出带自摘要的诊断报告。
#[must_use]
pub fn diagnose_i18n_locale_catalog_delta_with_options(
    current: &LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
    options: &LocaleCatalogDeltaPreflightOptions,
) -> LocaleCatalogDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();

    if current.schema_version != I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.schema_version"),
            detail: format!(
                "unsupported base manifest schema version {} (expected {})",
                current.schema_version, I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !current.verify_self_digest() {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.manifest_digest_blake3"),
            detail: String::from("base locale catalog manifest self-digest verification failed"),
        });
    }
    if let Err(err) = validate_manifest_semantics(current) {
        push_error_diagnostic(&mut diagnostics, "base.manifest", &err);
    }

    if patch.schema_version != I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::InvalidPatchVersion,
            subject: String::from("patch.logical_patch_version"),
            detail: String::from("logical_patch_version must be >= 1"),
        });
    }

    if let Err(err) = validate_locale_catalog_identifier("base_catalog_id", &patch.base_catalog_id)
    {
        push_error_diagnostic(&mut diagnostics, "patch.base_catalog_id", &err);
    }
    if let Err(err) =
        validate_locale_catalog_identifier("target_catalog_id", &patch.target_catalog_id)
    {
        push_error_diagnostic(&mut diagnostics, "patch.target_catalog_id", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.base_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.base_locale", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.target_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.target_locale", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.base_fallback_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.base_fallback_locale", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.target_fallback_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.target_fallback_locale", &err);
    }

    if current.catalog_id != patch.base_catalog_id {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::BaseCatalogIdMismatch,
            subject: String::from("base.catalog_id"),
            detail: format!(
                "expected base catalog_id `{}`, observed `{}`",
                patch.base_catalog_id, current.catalog_id
            ),
        });
    }
    if current.locale != patch.base_locale {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::BaseLocaleMismatch,
            subject: String::from("base.locale"),
            detail: format!(
                "expected base locale `{}`, observed `{}`",
                patch.base_locale, current.locale
            ),
        });
    }
    if current.fallback_locale != patch.base_fallback_locale {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::BaseFallbackLocaleMismatch,
            subject: String::from("base.fallback_locale"),
            detail: format!(
                "expected base fallback_locale `{}`, observed `{}`",
                patch.base_fallback_locale, current.fallback_locale
            ),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::BaseDigestMismatch,
            subject: String::from("base.manifest_digest_blake3"),
            detail: format!(
                "expected base digest {}, observed {}",
                patch.base_manifest_digest_hex(),
                current.manifest_digest_hex()
            ),
        });
    }

    let mut scratch = Vec::with_capacity(512);
    let computed_patch_digest = patch.compute_digest_blake3_into(&mut scratch);
    if computed_patch_digest != patch.patch_digest_blake3 {
        diagnostics.push(LocaleCatalogDeltaDiagnostic {
            severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
            code: LocaleCatalogDeltaDiagnosticCode::SelfDigestMismatch,
            subject: String::from("patch.patch_digest_blake3"),
            detail: format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        });
    }

    diagnose_message_deltas(current, patch, options, &mut diagnostics);

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_delta(current, patch, options)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = LocaleCatalogDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            LocaleCatalogDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            LocaleCatalogDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            LocaleCatalogDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = LocaleCatalogDeltaDiagnosticReport {
        schema_version: I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        observed_base_digest_blake3: current.manifest_digest_blake3,
        summary,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn diagnose_message_deltas(
    current: &LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
    options: &LocaleCatalogDeltaPreflightOptions,
    diagnostics: &mut Vec<LocaleCatalogDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.message_deltas {
        if let Err(err) = validate_locale_message_key(&delta.message_key) {
            push_error_diagnostic(diagnostics, &delta.message_key, &err);
        }
        if let Some(p) = prev {
            if delta.message_key.as_str() == p {
                diagnostics.push(LocaleCatalogDeltaDiagnostic {
                    severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
                    code: LocaleCatalogDeltaDiagnosticCode::DuplicateMessageKey,
                    subject: delta.message_key.clone(),
                    detail: format!("duplicate message delta `{}`", delta.message_key),
                });
            } else if delta.message_key.as_str() < p {
                diagnostics.push(LocaleCatalogDeltaDiagnostic {
                    severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
                    code: LocaleCatalogDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.message_key.clone(),
                    detail: format!(
                        "message delta `{}` must be strictly greater than `{p}`",
                        delta.message_key
                    ),
                });
            }
        }
        prev = Some(delta.message_key.as_str());
        if let Err(err) = validate_message_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.message_key, &err);
        }
        let existing = current.entries.get(&delta.message_key);
        check_precondition_diagnostic(
            diagnostics,
            &delta.message_key,
            delta.op,
            existing,
            delta.base_entry.as_ref(),
        );
        if let Some(base_entry) = existing.or(delta.base_entry.as_ref()) {
            if let Err(err) = check_protected_message_mutation(
                &delta.message_key,
                delta.op,
                base_entry,
                delta.target_entry.as_ref(),
                options,
            ) {
                push_error_diagnostic(diagnostics, &delta.message_key, &err);
            }
            if delta.op == LocaleCatalogDeltaOpKind::Modify
                && let Some(target_entry) = &delta.target_entry
                && let Err(err) = check_placeholder_type_drift(
                    &delta.message_key,
                    base_entry,
                    target_entry,
                    options,
                )
            {
                push_error_diagnostic(diagnostics, &delta.message_key, &err);
            }
        }
    }
}

fn check_precondition_diagnostic(
    diagnostics: &mut Vec<LocaleCatalogDeltaDiagnostic>,
    subject: &str,
    op: LocaleCatalogDeltaOpKind,
    current_val: Option<&LocaleMessageEntry>,
    expected_base: Option<&LocaleMessageEntry>,
) {
    match op {
        LocaleCatalogDeltaOpKind::Add if current_val.is_some() => {
            diagnostics.push(LocaleCatalogDeltaDiagnostic {
                severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
                code: LocaleCatalogDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: String::from("locale message already exists before Add operation"),
            });
        }
        LocaleCatalogDeltaOpKind::Modify => match (current_val, expected_base) {
            (None, _) => diagnostics.push(LocaleCatalogDeltaDiagnostic {
                severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
                code: LocaleCatalogDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: String::from("locale message missing before Modify operation"),
            }),
            (Some(actual), Some(expected)) if actual != expected => {
                diagnostics.push(LocaleCatalogDeltaDiagnostic {
                    severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
                    code: LocaleCatalogDeltaDiagnosticCode::PreconditionDrift,
                    subject: subject.to_owned(),
                    detail: String::from("locale message drifted from expected base before Modify"),
                });
            }
            _ => {}
        },
        LocaleCatalogDeltaOpKind::Remove => match (current_val, expected_base) {
            (None, _) => diagnostics.push(LocaleCatalogDeltaDiagnostic {
                severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
                code: LocaleCatalogDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: String::from("locale message missing before Remove operation"),
            }),
            (Some(actual), Some(expected)) if actual != expected => {
                diagnostics.push(LocaleCatalogDeltaDiagnostic {
                    severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
                    code: LocaleCatalogDeltaDiagnosticCode::PreconditionDrift,
                    subject: subject.to_owned(),
                    detail: String::from("locale message drifted from expected base before Remove"),
                });
            }
            _ => {}
        },
        _ => {}
    }
}

fn requires_protected_mutation_approval(
    base: &LocaleMessageEntry,
    target: Option<&LocaleMessageEntry>,
) -> bool {
    if !base.is_protected() {
        return false;
    }
    let Some(next) = target else {
        return true;
    };
    if base.status.is_locked() || base.protection_policy == LocaleMessageProtectionPolicy::Immutable
    {
        return base != next;
    }
    match base.protection_policy {
        LocaleMessageProtectionPolicy::Standard => false,
        LocaleMessageProtectionPolicy::LockContent => {
            base.default_text != next.default_text
                || base.plural_forms != next.plural_forms
                || next.protection_policy != LocaleMessageProtectionPolicy::LockContent
                    && next.protection_policy != LocaleMessageProtectionPolicy::Immutable
        }
        LocaleMessageProtectionPolicy::LockContract => {
            base.placeholders != next.placeholders
                || base.max_char_width != next.max_char_width
                || next.protection_policy != LocaleMessageProtectionPolicy::LockContract
                    && next.protection_policy != LocaleMessageProtectionPolicy::Immutable
        }
        LocaleMessageProtectionPolicy::Immutable => base != next,
    }
}

fn check_protected_message_mutation(
    message_key: &str,
    op: LocaleCatalogDeltaOpKind,
    base: &LocaleMessageEntry,
    target: Option<&LocaleMessageEntry>,
    options: &LocaleCatalogDeltaPreflightOptions,
) -> Result<bool, LocaleCatalogDeltaError> {
    if op == LocaleCatalogDeltaOpKind::Add || !requires_protected_mutation_approval(base, target) {
        return Ok(false);
    }
    if !options.is_locked_mutation_approved(message_key) {
        let reason = match op {
            LocaleCatalogDeltaOpKind::Remove => String::from(
                "locked or protected message cannot be removed without explicit approval",
            ),
            LocaleCatalogDeltaOpKind::Modify => String::from(
                "locked or protected message cannot be overwritten or downgraded without explicit approval",
            ),
            LocaleCatalogDeltaOpKind::Add => String::new(),
        };
        return Err(LocaleCatalogDeltaError::LockedMessageMutationUnapproved {
            message_key: message_key.to_owned(),
            status: base.status,
            protection_policy: base.protection_policy,
            op,
            reason,
        });
    }
    Ok(true)
}

fn first_placeholder_type_drift(
    base: &LocaleMessageEntry,
    target: &LocaleMessageEntry,
) -> Option<(String, LocalePlaceholderType, LocalePlaceholderType)> {
    for (name, &base_ty) in &base.placeholders {
        if let Some(&target_ty) = target.placeholders.get(name)
            && base_ty != target_ty
        {
            return Some((name.clone(), base_ty, target_ty));
        }
    }
    None
}

fn check_placeholder_type_drift(
    message_key: &str,
    base: &LocaleMessageEntry,
    target: &LocaleMessageEntry,
    options: &LocaleCatalogDeltaPreflightOptions,
) -> Result<bool, LocaleCatalogDeltaError> {
    let Some((placeholder, base_type, target_type)) = first_placeholder_type_drift(base, target)
    else {
        return Ok(false);
    };
    if !options.is_placeholder_drift_approved(message_key) {
        return Err(LocaleCatalogDeltaError::PlaceholderTypeDrift {
            message_key: message_key.to_owned(),
            placeholder,
            base_type,
            target_type,
        });
    }
    Ok(true)
}

fn simulate_and_verify_delta(
    current: &LocaleCatalogManifest,
    patch: &LocaleCatalogDeltaPatch,
    options: &LocaleCatalogDeltaPreflightOptions,
) -> Result<(LocaleCatalogManifest, LocaleCatalogDeltaVerificationReport), LocaleCatalogDeltaError>
{
    validate_manifest_baseline(current, "current")?;
    patch.validate_integrity()?;

    if current.catalog_id != patch.base_catalog_id {
        return Err(LocaleCatalogDeltaError::BaseCatalogIdMismatch {
            expected: patch.base_catalog_id.clone(),
            actual: current.catalog_id.clone(),
        });
    }
    if current.locale != patch.base_locale {
        return Err(LocaleCatalogDeltaError::BaseLocaleMismatch {
            expected: patch.base_locale.clone(),
            actual: current.locale.clone(),
        });
    }
    if current.fallback_locale != patch.base_fallback_locale {
        return Err(LocaleCatalogDeltaError::BaseFallbackLocaleMismatch {
            expected: patch.base_fallback_locale.clone(),
            actual: current.fallback_locale.clone(),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        return Err(LocaleCatalogDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_manifest_digest_hex(),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let mut staged = current.entries.clone();
    let mut approved_locked_mutations = 0_usize;
    let mut approved_placeholder_type_drifts = 0_usize;

    for delta in &patch.message_deltas {
        match delta.op {
            LocaleCatalogDeltaOpKind::Add => {
                if staged.contains_key(&delta.message_key) {
                    return Err(LocaleCatalogDeltaError::PreconditionDrift {
                        subject: delta.message_key.clone(),
                        reason: String::from("locale message already exists before Add operation"),
                    });
                }
                let target = delta.target_entry.clone().ok_or_else(|| {
                    LocaleCatalogDeltaError::InvalidDeltaEntry {
                        subject: delta.message_key.clone(),
                        reason: String::from("Add message delta missing target_entry"),
                    }
                })?;
                staged.insert(delta.message_key.clone(), target);
            }
            LocaleCatalogDeltaOpKind::Modify => {
                let existing = staged.get(&delta.message_key).ok_or_else(|| {
                    LocaleCatalogDeltaError::PreconditionDrift {
                        subject: delta.message_key.clone(),
                        reason: String::from("locale message missing before Modify operation"),
                    }
                })?;
                let expected = delta.base_entry.as_ref().ok_or_else(|| {
                    LocaleCatalogDeltaError::InvalidDeltaEntry {
                        subject: delta.message_key.clone(),
                        reason: String::from("Modify message delta missing base_entry"),
                    }
                })?;
                if existing != expected {
                    return Err(LocaleCatalogDeltaError::PreconditionDrift {
                        subject: delta.message_key.clone(),
                        reason: String::from(
                            "locale message drifted from expected base before Modify",
                        ),
                    });
                }
                let target = delta.target_entry.clone().ok_or_else(|| {
                    LocaleCatalogDeltaError::InvalidDeltaEntry {
                        subject: delta.message_key.clone(),
                        reason: String::from("Modify message delta missing target_entry"),
                    }
                })?;
                if check_protected_message_mutation(
                    &delta.message_key,
                    delta.op,
                    existing,
                    Some(&target),
                    options,
                )? {
                    approved_locked_mutations += 1;
                }
                if check_placeholder_type_drift(&delta.message_key, existing, &target, options)? {
                    approved_placeholder_type_drifts += 1;
                }
                staged.insert(delta.message_key.clone(), target);
            }
            LocaleCatalogDeltaOpKind::Remove => {
                let existing = staged.get(&delta.message_key).ok_or_else(|| {
                    LocaleCatalogDeltaError::PreconditionDrift {
                        subject: delta.message_key.clone(),
                        reason: String::from("locale message missing before Remove operation"),
                    }
                })?;
                let expected = delta.base_entry.as_ref().ok_or_else(|| {
                    LocaleCatalogDeltaError::InvalidDeltaEntry {
                        subject: delta.message_key.clone(),
                        reason: String::from("Remove message delta missing base_entry"),
                    }
                })?;
                if existing != expected {
                    return Err(LocaleCatalogDeltaError::PreconditionDrift {
                        subject: delta.message_key.clone(),
                        reason: String::from(
                            "locale message drifted from expected base before Remove",
                        ),
                    });
                }
                if check_protected_message_mutation(
                    &delta.message_key,
                    delta.op,
                    existing,
                    None,
                    options,
                )? {
                    approved_locked_mutations += 1;
                }
                staged.remove(&delta.message_key);
            }
        }
    }

    let next_manifest = LocaleCatalogManifest::builder()
        .with_catalog_id(patch.target_catalog_id.clone())
        .with_locale(patch.target_locale.clone())
        .with_fallback_locale(patch.target_fallback_locale.clone())
        .add_entries(staged.into_values())
        .build()?;

    if next_manifest.manifest_digest_blake3 != patch.target_manifest_digest_blake3 {
        return Err(LocaleCatalogDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_manifest_digest_hex(),
            actual_hex: next_manifest.manifest_digest_hex(),
        });
    }

    let mut report = LocaleCatalogDeltaVerificationReport {
        schema_version: I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: current.manifest_digest_blake3,
        simulated_target_digest_blake3: next_manifest.manifest_digest_blake3,
        message_ops_verified: patch.message_deltas.len(),
        approved_locked_mutations,
        approved_placeholder_type_drifts,
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_manifest, report))
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<LocaleCatalogDeltaDiagnostic>,
    subject: &str,
    err: &LocaleCatalogDeltaError,
) {
    let code = match err {
        LocaleCatalogDeltaError::UnsupportedSchemaVersion { .. } => {
            LocaleCatalogDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        LocaleCatalogDeltaError::InvalidPatchVersion { .. } => {
            LocaleCatalogDeltaDiagnosticCode::InvalidPatchVersion
        }
        LocaleCatalogDeltaError::BaseManifestInvalid { .. } => {
            LocaleCatalogDeltaDiagnosticCode::BaseManifestInvalid
        }
        LocaleCatalogDeltaError::BaseCatalogIdMismatch { .. } => {
            LocaleCatalogDeltaDiagnosticCode::BaseCatalogIdMismatch
        }
        LocaleCatalogDeltaError::BaseLocaleMismatch { .. } => {
            LocaleCatalogDeltaDiagnosticCode::BaseLocaleMismatch
        }
        LocaleCatalogDeltaError::BaseFallbackLocaleMismatch { .. } => {
            LocaleCatalogDeltaDiagnosticCode::BaseFallbackLocaleMismatch
        }
        LocaleCatalogDeltaError::BaseDigestMismatch { .. } => {
            LocaleCatalogDeltaDiagnosticCode::BaseDigestMismatch
        }
        LocaleCatalogDeltaError::TargetDigestMismatch { .. } => {
            LocaleCatalogDeltaDiagnosticCode::TargetDigestMismatch
        }
        LocaleCatalogDeltaError::SelfDigestMismatch { .. } => {
            LocaleCatalogDeltaDiagnosticCode::SelfDigestMismatch
        }
        LocaleCatalogDeltaError::InvalidIdentifier { .. } => {
            LocaleCatalogDeltaDiagnosticCode::InvalidIdentifier
        }
        LocaleCatalogDeltaError::InvalidLocale { .. } => {
            LocaleCatalogDeltaDiagnosticCode::InvalidLocale
        }
        LocaleCatalogDeltaError::InvalidMessageKey { .. } => {
            LocaleCatalogDeltaDiagnosticCode::InvalidMessageKey
        }
        LocaleCatalogDeltaError::DuplicateMessageKey { .. } => {
            LocaleCatalogDeltaDiagnosticCode::DuplicateMessageKey
        }
        LocaleCatalogDeltaError::InvalidMessageEntry { .. } => {
            LocaleCatalogDeltaDiagnosticCode::InvalidMessageEntry
        }
        LocaleCatalogDeltaError::MissingPluralOtherBranch { .. } => {
            LocaleCatalogDeltaDiagnosticCode::MissingPluralOtherBranch
        }
        LocaleCatalogDeltaError::MalformedPlaceholder { .. } => {
            LocaleCatalogDeltaDiagnosticCode::MalformedPlaceholder
        }
        LocaleCatalogDeltaError::MissingPlaceholder { .. } => {
            LocaleCatalogDeltaDiagnosticCode::MissingPlaceholder
        }
        LocaleCatalogDeltaError::UnexpectedPlaceholder { .. } => {
            LocaleCatalogDeltaDiagnosticCode::UnexpectedPlaceholder
        }
        LocaleCatalogDeltaError::PlaceholderTypeDrift { .. } => {
            LocaleCatalogDeltaDiagnosticCode::PlaceholderTypeDrift
        }
        LocaleCatalogDeltaError::CharWidthBudgetExceeded { .. } => {
            LocaleCatalogDeltaDiagnosticCode::CharWidthBudgetExceeded
        }
        LocaleCatalogDeltaError::LockedMessageMutationUnapproved { .. } => {
            LocaleCatalogDeltaDiagnosticCode::LockedMessageMutationUnapproved
        }
        LocaleCatalogDeltaError::LimitExceeded { .. } => {
            LocaleCatalogDeltaDiagnosticCode::LimitExceeded
        }
        LocaleCatalogDeltaError::NonCanonicalOrder { .. } => {
            LocaleCatalogDeltaDiagnosticCode::NonCanonicalOrder
        }
        LocaleCatalogDeltaError::PreconditionDrift { .. } => {
            LocaleCatalogDeltaDiagnosticCode::PreconditionDrift
        }
        LocaleCatalogDeltaError::StatsMismatch { .. } => {
            LocaleCatalogDeltaDiagnosticCode::StatsMismatch
        }
        LocaleCatalogDeltaError::InvalidDeltaEntry { .. }
        | LocaleCatalogDeltaError::SizeLimitExceeded { .. }
        | LocaleCatalogDeltaError::Deserialize { .. } => {
            LocaleCatalogDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(LocaleCatalogDeltaDiagnostic {
        severity: LocaleCatalogDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
}

fn validate_message_text_form(
    message_key: &str,
    form: &str,
    text: &str,
    declared_placeholders: &BTreeMap<String, LocalePlaceholderType>,
    max_char_width: Option<u32>,
) -> Result<(), LocaleCatalogDeltaError> {
    if text.is_empty()
        || text.len() > MAX_MESSAGE_TEXT_LEN
        || text.chars().any(char::is_control)
        || text.trim() != text
    {
        return Err(LocaleCatalogDeltaError::InvalidMessageEntry {
            message_key: message_key.to_owned(),
            reason: format!(
                "{form} text must be trimmed, non-empty, <= {MAX_MESSAGE_TEXT_LEN} bytes, and contain no control characters"
            ),
        });
    }

    if let Some(max_width) = max_char_width {
        let actual_width = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
        if actual_width > max_width {
            return Err(LocaleCatalogDeltaError::CharWidthBudgetExceeded {
                message_key: message_key.to_owned(),
                form: form.to_owned(),
                actual_width,
                max_width,
            });
        }
    }

    let extracted = extract_named_placeholders(text).map_err(|err| {
        LocaleCatalogDeltaError::MalformedPlaceholder {
            message_key: message_key.to_owned(),
            form: form.to_owned(),
            reason: err.to_string(),
        }
    })?;

    for declared in declared_placeholders.keys() {
        if !extracted.contains(declared) {
            return Err(LocaleCatalogDeltaError::MissingPlaceholder {
                message_key: message_key.to_owned(),
                form: form.to_owned(),
                placeholder: declared.clone(),
            });
        }
    }
    for found in &extracted {
        if !declared_placeholders.contains_key(found) {
            return Err(LocaleCatalogDeltaError::UnexpectedPlaceholder {
                message_key: message_key.to_owned(),
                form: form.to_owned(),
                placeholder: found.clone(),
            });
        }
    }

    Ok(())
}

fn is_valid_placeholder_contract_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > PLACEHOLDER_NAME_MAX_LEN {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn validate_manifest_baseline(
    manifest: &LocaleCatalogManifest,
    label: &str,
) -> Result<(), LocaleCatalogDeltaError> {
    if manifest.schema_version != I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION {
        return Err(LocaleCatalogDeltaError::BaseManifestInvalid {
            reason: format!(
                "{label} manifest schema version {} != expected {}",
                manifest.schema_version, I18N_LOCALE_CATALOG_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.verify_self_digest() {
        return Err(LocaleCatalogDeltaError::BaseManifestInvalid {
            reason: format!("{label} manifest self-digest mismatch"),
        });
    }
    validate_manifest_semantics(manifest)
}

fn validate_manifest_semantics(
    manifest: &LocaleCatalogManifest,
) -> Result<(), LocaleCatalogDeltaError> {
    validate_locale_catalog_identifier("catalog_id", &manifest.catalog_id)?;
    validate_canonical_locale(&manifest.locale)?;
    validate_canonical_locale(&manifest.fallback_locale)?;

    if manifest.entries.len() > MAX_MESSAGES_PER_CATALOG {
        return Err(LocaleCatalogDeltaError::LimitExceeded {
            field: "entries",
            actual: manifest.entries.len(),
            max_allowed: MAX_MESSAGES_PER_CATALOG,
        });
    }
    for (key, entry) in &manifest.entries {
        validate_locale_message_key(key)?;
        entry.validate()?;
        if key != &entry.message_key {
            return Err(LocaleCatalogDeltaError::InvalidMessageEntry {
                message_key: key.clone(),
                reason: format!(
                    "map key `{key}` does not match entry.message_key `{}`",
                    entry.message_key
                ),
            });
        }
    }

    Ok(())
}

fn validate_message_delta_structure(
    delta: &LocaleMessageEntryDelta,
) -> Result<(), LocaleCatalogDeltaError> {
    match delta.op {
        LocaleCatalogDeltaOpKind::Add => {
            if delta.base_entry.is_some() || delta.target_entry.is_none() {
                return Err(LocaleCatalogDeltaError::InvalidDeltaEntry {
                    subject: delta.message_key.clone(),
                    reason: String::from(
                        "Add message delta must have base_entry=None and target_entry=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_entry {
                validate_message_entry_key(target, &delta.message_key)?;
            }
        }
        LocaleCatalogDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(LocaleCatalogDeltaError::InvalidDeltaEntry {
                    subject: delta.message_key.clone(),
                    reason: String::from(
                        "Modify message delta must include both base_entry and target_entry",
                    ),
                });
            };
            validate_message_entry_key(base, &delta.message_key)?;
            validate_message_entry_key(target, &delta.message_key)?;
            if base == target {
                return Err(LocaleCatalogDeltaError::InvalidDeltaEntry {
                    subject: delta.message_key.clone(),
                    reason: String::from(
                        "Modify message delta base_entry and target_entry must differ",
                    ),
                });
            }
        }
        LocaleCatalogDeltaOpKind::Remove => {
            if delta.base_entry.is_none() || delta.target_entry.is_some() {
                return Err(LocaleCatalogDeltaError::InvalidDeltaEntry {
                    subject: delta.message_key.clone(),
                    reason: String::from(
                        "Remove message delta must have base_entry=Some and target_entry=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_entry {
                validate_message_entry_key(base, &delta.message_key)?;
            }
        }
    }
    Ok(())
}

fn validate_message_entry_key(
    entry: &LocaleMessageEntry,
    expected_key: &str,
) -> Result<(), LocaleCatalogDeltaError> {
    if entry.message_key != expected_key {
        return Err(LocaleCatalogDeltaError::InvalidDeltaEntry {
            subject: expected_key.to_owned(),
            reason: format!(
                "message entry message_key `{}` mismatches delta key `{expected_key}`",
                entry.message_key
            ),
        });
    }
    entry.validate()
}

fn normalize_lf(raw: &str) -> String {
    if !raw.contains('\r') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

fn normalize_trimmed(raw: &str) -> String {
    normalize_lf(raw.trim())
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn check_payload_size(raw: &str) -> Result<(), LocaleCatalogDeltaError> {
    if raw.len() > MAX_I18N_LOCALE_CATALOG_DELTA_BYTES {
        return Err(LocaleCatalogDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_I18N_LOCALE_CATALOG_DELTA_BYTES,
        });
    }
    Ok(())
}

fn normalize_delta_locale(raw: &str) -> Result<String, LocaleCatalogDeltaError> {
    if raw.trim().len() > MAX_I18N_LOCALE_LEN {
        return Err(LocaleCatalogDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("locale tag exceeds max length {MAX_I18N_LOCALE_LEN}"),
        });
    }
    normalize_locale_tag(raw).map_err(|err| LocaleCatalogDeltaError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_canonical_locale(raw: &str) -> Result<(), LocaleCatalogDeltaError> {
    let normalized = normalize_delta_locale(raw)?;
    if normalized != raw {
        return Err(LocaleCatalogDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("expected canonical BCP-47 locale `{normalized}`"),
        });
    }
    Ok(())
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, value: usize) {
    encode_u64(out, value as u64);
}

fn encode_str(out: &mut Vec<u8>, value: &str) {
    encode_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn encode_message_entry(out: &mut Vec<u8>, entry: &LocaleMessageEntry) {
    encode_str(out, &entry.message_key);
    encode_str(out, &entry.default_text);
    encode_len(out, entry.plural_forms.len());
    for (cat, text) in &entry.plural_forms {
        out.push(cat.discriminant());
        encode_str(out, text);
    }
    encode_len(out, entry.placeholders.len());
    for (name, ty) in &entry.placeholders {
        encode_str(out, name);
        out.push(ty.discriminant());
    }
    match entry.max_char_width {
        Some(width) => {
            out.push(1);
            encode_u32(out, width);
        }
        None => out.push(0),
    }
    out.push(entry.status.discriminant());
    out.push(entry.protection_policy.discriminant());
    encode_str(out, &entry.notes);
}

fn encode_opt_message_entry(out: &mut Vec<u8>, entry: Option<&LocaleMessageEntry>) {
    match entry {
        Some(v) => {
            out.push(1);
            encode_message_entry(out, v);
        }
        None => out.push(0),
    }
}

fn encode_delta_stats(out: &mut Vec<u8>, stats: &LocaleCatalogDeltaStats) {
    encode_len(out, stats.messages_added);
    encode_len(out, stats.messages_modified);
    encode_len(out, stats.messages_removed);
    encode_len(out, stats.messages_unchanged);
    encode_len(out, stats.locked_messages_modified);
    encode_len(out, stats.locked_messages_removed);
    encode_len(out, stats.placeholder_type_drifts);
    out.push(u8::from(stats.catalog_id_changed));
    out.push(u8::from(stats.locale_changed));
    out.push(u8::from(stats.fallback_locale_changed));
    encode_u64(out, stats.base_total_plural_forms);
    encode_u64(out, stats.target_total_plural_forms);
    encode_i64(out, stats.net_plural_forms_delta);
}

fn encode_canonical_ron_into<T: Serialize>(value: &T, out: &mut String) -> Result<(), AssetError> {
    out.clear();
    let config = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n");
    let raw = ron::ser::to_string_pretty(value, config).map_err(|err| AssetError::Serialize {
        message: err.to_string(),
    })?;
    for chunk in raw.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn format_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    encode_lower_hex_into(bytes, &mut out);
    out
}

fn decode_lower_hex_32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "expected 64-character lowercase hex digest, got {} bytes",
            value.len()
        ));
    }
    let bytes = value.as_bytes();
    let mut out = [0_u8; 32];
    for idx in 0..32 {
        let hi = decode_lower_hex_nibble(bytes[idx * 2])?;
        let lo = decode_lower_hex_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(format!(
            "invalid lowercase hex character `{}`",
            byte as char
        )),
    }
}

struct JsonWriter<'a> {
    buf: &'a mut String,
    pretty: bool,
    depth: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(buf: &'a mut String, pretty: bool) -> Self {
        Self {
            buf,
            pretty,
            depth: 0,
        }
    }

    fn finish_lf(self) {
        self.buf.push('\n');
    }

    fn push_newline_indent(&mut self) {
        if self.pretty {
            self.buf.push('\n');
            for _ in 0..self.depth {
                self.buf.push_str("  ");
            }
        }
    }

    fn begin_object(&mut self) {
        self.buf.push('{');
        self.depth += 1;
    }

    fn end_object(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push('}');
    }

    fn begin_array(&mut self) {
        self.buf.push('[');
        self.depth += 1;
    }

    fn end_array(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push(']');
    }

    fn field(&mut self, key: &str, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
        self.write_str(key);
        self.buf.push(':');
        if self.pretty {
            self.buf.push(' ');
        }
    }

    fn array_item(&mut self, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
    }

    fn write_str(&mut self, text: &str) {
        self.buf.push('"');
        for ch in text.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\u{08}' => self.buf.push_str("\\b"),
                '\u{0C}' => self.buf.push_str("\\f"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
    }

    fn write_u32(&mut self, value: u32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_i64(&mut self, value: i64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        self.buf.push('"');
        encode_lower_hex_into(bytes, self.buf);
        self.buf.push('"');
    }
}

fn write_message_entry_json(writer: &mut JsonWriter<'_>, entry: &LocaleMessageEntry) {
    writer.begin_object();
    writer.field("message_key", true);
    writer.write_str(&entry.message_key);
    writer.field("default_text", false);
    writer.write_str(&entry.default_text);

    writer.field("plural_forms", false);
    writer.begin_object();
    for (idx, (cat, text)) in entry.plural_forms.iter().enumerate() {
        writer.field(cat.as_str(), idx == 0);
        writer.write_str(text);
    }
    writer.end_object(entry.plural_forms.is_empty());

    writer.field("placeholders", false);
    writer.begin_object();
    for (idx, (name, ty)) in entry.placeholders.iter().enumerate() {
        writer.field(name, idx == 0);
        writer.write_str(ty.as_str());
    }
    writer.end_object(entry.placeholders.is_empty());

    writer.field("max_char_width", false);
    match entry.max_char_width {
        Some(width) => writer.write_u32(width),
        None => writer.buf.push_str("null"),
    }

    writer.field("status", false);
    writer.write_str(entry.status.as_str());
    writer.field("protection_policy", false);
    writer.write_str(entry.protection_policy.as_str());
    writer.field("notes", false);
    writer.write_str(&entry.notes);
    writer.end_object(false);
}

fn write_manifest_json(writer: &mut JsonWriter<'_>, manifest: &LocaleCatalogManifest) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(manifest.schema_version);
    writer.field("catalog_id", false);
    writer.write_str(&manifest.catalog_id);
    writer.field("locale", false);
    writer.write_str(&manifest.locale);
    writer.field("fallback_locale", false);
    writer.write_str(&manifest.fallback_locale);

    writer.field("entries", false);
    writer.begin_object();
    for (idx, (key, entry)) in manifest.entries.iter().enumerate() {
        writer.field(key, idx == 0);
        write_message_entry_json(writer, entry);
    }
    writer.end_object(manifest.entries.is_empty());

    writer.field("manifest_digest_blake3", false);
    writer.write_hex32(&manifest.manifest_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &LocaleCatalogDeltaStats) {
    writer.begin_object();
    writer.field("messages_added", true);
    writer.write_usize(stats.messages_added);
    writer.field("messages_modified", false);
    writer.write_usize(stats.messages_modified);
    writer.field("messages_removed", false);
    writer.write_usize(stats.messages_removed);
    writer.field("messages_unchanged", false);
    writer.write_usize(stats.messages_unchanged);
    writer.field("locked_messages_modified", false);
    writer.write_usize(stats.locked_messages_modified);
    writer.field("locked_messages_removed", false);
    writer.write_usize(stats.locked_messages_removed);
    writer.field("placeholder_type_drifts", false);
    writer.write_usize(stats.placeholder_type_drifts);
    writer.field("catalog_id_changed", false);
    writer.write_bool(stats.catalog_id_changed);
    writer.field("locale_changed", false);
    writer.write_bool(stats.locale_changed);
    writer.field("fallback_locale_changed", false);
    writer.write_bool(stats.fallback_locale_changed);
    writer.field("base_total_plural_forms", false);
    writer.write_u64(stats.base_total_plural_forms);
    writer.field("target_total_plural_forms", false);
    writer.write_u64(stats.target_total_plural_forms);
    writer.field("net_plural_forms_delta", false);
    writer.write_i64(stats.net_plural_forms_delta);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &LocaleCatalogDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("base_catalog_id", false);
    writer.write_str(&patch.base_catalog_id);
    writer.field("target_catalog_id", false);
    writer.write_str(&patch.target_catalog_id);
    writer.field("base_locale", false);
    writer.write_str(&patch.base_locale);
    writer.field("target_locale", false);
    writer.write_str(&patch.target_locale);
    writer.field("base_fallback_locale", false);
    writer.write_str(&patch.base_fallback_locale);
    writer.field("target_fallback_locale", false);
    writer.write_str(&patch.target_fallback_locale);
    writer.field("base_manifest_digest_blake3", false);
    writer.write_hex32(&patch.base_manifest_digest_blake3);
    writer.field("target_manifest_digest_blake3", false);
    writer.write_hex32(&patch.target_manifest_digest_blake3);

    writer.field("message_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.message_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("message_key", true);
        writer.write_str(&delta.message_key);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_entry", false);
        match &delta.base_entry {
            Some(entry) => write_message_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_entry", false);
        match &delta.target_entry {
            Some(entry) => write_message_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.message_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &LocaleCatalogDeltaVerificationReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(report.logical_patch_version);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&report.patch_digest_blake3);
    writer.field("actual_base_digest_blake3", false);
    writer.write_hex32(&report.actual_base_digest_blake3);
    writer.field("simulated_target_digest_blake3", false);
    writer.write_hex32(&report.simulated_target_digest_blake3);
    writer.field("message_ops_verified", false);
    writer.write_usize(report.message_ops_verified);
    writer.field("approved_locked_mutations", false);
    writer.write_usize(report.approved_locked_mutations);
    writer.field("approved_placeholder_type_drifts", false);
    writer.write_usize(report.approved_placeholder_type_drifts);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &LocaleCatalogDeltaRollbackPlan) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(plan.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(plan.logical_patch_version);
    writer.field("forward_patch_digest_blake3", false);
    writer.write_hex32(&plan.forward_patch_digest_blake3);
    writer.field("pre_apply_manifest_digest_blake3", false);
    writer.write_hex32(&plan.pre_apply_manifest_digest_blake3);
    writer.field("post_apply_manifest_digest_blake3", false);
    writer.write_hex32(&plan.post_apply_manifest_digest_blake3);
    writer.field("inverse_patch", false);
    write_patch_json(writer, &plan.inverse_patch);
    writer.field("rollback_digest_blake3", false);
    writer.write_hex32(&plan.rollback_digest_blake3);
    writer.end_object(false);
}

fn write_diagnostic_report_json(
    writer: &mut JsonWriter<'_>,
    report: &LocaleCatalogDeltaDiagnosticReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(report.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(report.logical_patch_version);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&report.patch_digest_blake3);
    writer.field("observed_base_digest_blake3", false);
    writer.write_hex32(&report.observed_base_digest_blake3);

    writer.field("summary", false);
    writer.begin_object();
    writer.field("info_count", true);
    writer.write_usize(report.summary.info_count);
    writer.field("warning_count", false);
    writer.write_usize(report.summary.warning_count);
    writer.field("error_count", false);
    writer.write_usize(report.summary.error_count);
    writer.end_object(false);

    writer.field("diagnostics", false);
    writer.begin_array();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("severity", true);
        writer.write_str(diag.severity.as_str());
        writer.field("code", false);
        writer.write_str(diag.code.as_str());
        writer.field("subject", false);
        writer.write_str(&diag.subject);
        writer.field("detail", false);
        writer.write_str(&diag.detail);
        writer.end_object(false);
    }
    writer.end_array(report.diagnostics.is_empty());

    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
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

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(format!(
                "unexpected token `{}` at byte {}",
                ch as char, self.pos
            )),
            None => Err(String::from("unexpected end of JSON input")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth limit exceeded"));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` at byte {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON object key `{key}`"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    break;
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth limit exceeded"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    break;
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected string at byte {}", self.pos));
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
                        .ok_or_else(|| String::from("unterminated escape sequence"))?;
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
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| format!("invalid unicode escape \\u{code:04x}"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("invalid JSON escape `\\{}`", other as char));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!("unescaped control character at byte {}", self.pos));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(String::from("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| String::from("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16).map_err(|_| format!("invalid hex escape `{slice}`"))
    }

    fn parse_int(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid integer at byte {start}"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in integer"))?;
        let num = slice
            .parse::<i128>()
            .map_err(|_| format!("integer out of range `{slice}`"))?;
        Ok(JsonValue::Int(num))
    }
}

fn parse_json_str(raw: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON bytes at offset {}", parser.pos));
    }
    Ok(value)
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, String> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(format!("expected JSON object for {context}")),
    }
}

fn check_allowed_fields(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in {context}"));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("missing field `{key}` in {context}"))
}

fn expect_str<'a>(value: &'a JsonValue, field: &str) -> Result<&'a str, String> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("expected string for `{field}`")),
    }
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, String> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(format!("expected boolean for `{field}`")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, String> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| format!("invalid u32 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, String> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| format!("invalid u64 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_i64(value: &JsonValue, field: &str) -> Result<i64, String> {
    match value {
        JsonValue::Int(n) => i64::try_from(*n).map_err(|_| format!("invalid i64 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_usize(value: &JsonValue, field: &str) -> Result<usize, String> {
    match value {
        JsonValue::Int(n) => {
            usize::try_from(*n).map_err(|_| format!("invalid usize for `{field}`"))
        }
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_hash32(value: &JsonValue, field: &str) -> Result<[u8; 32], String> {
    decode_lower_hex_32(expect_str(value, field)?)
}

fn expect_array<'a>(value: &'a JsonValue, field: &str) -> Result<&'a [JsonValue], String> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(format!("expected array for `{field}`")),
    }
}

fn decode_plural_forms_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeMap<LocalePluralCategory, String>, String> {
    let obj = expect_object(value, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let cat = LocalePluralCategory::parse_str(k)?;
        if out.insert(cat, expect_str(v, field)?.to_owned()).is_some() {
            return Err(format!(
                "duplicate plural category `{}` in `{field}`",
                cat.as_str()
            ));
        }
    }
    Ok(out)
}

fn decode_placeholders_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeMap<String, LocalePlaceholderType>, String> {
    let obj = expect_object(value, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let ty = LocalePlaceholderType::parse_str(expect_str(v, field)?)?;
        out.insert(k.clone(), ty);
    }
    Ok(out)
}

fn decode_message_entry_json(value: &JsonValue) -> Result<LocaleMessageEntry, String> {
    let obj = expect_object(value, "LocaleMessageEntry")?;
    check_allowed_fields(
        obj,
        &[
            "message_key",
            "default_text",
            "plural_forms",
            "placeholders",
            "max_char_width",
            "status",
            "protection_policy",
            "notes",
        ],
        "LocaleMessageEntry",
    )?;
    let max_char_width = match req_field(obj, "max_char_width", "LocaleMessageEntry")? {
        JsonValue::Null => None,
        v => Some(expect_u32(v, "max_char_width")?),
    };
    Ok(LocaleMessageEntry {
        message_key: expect_str(
            req_field(obj, "message_key", "LocaleMessageEntry")?,
            "message_key",
        )?
        .to_owned(),
        default_text: expect_str(
            req_field(obj, "default_text", "LocaleMessageEntry")?,
            "default_text",
        )?
        .to_owned(),
        plural_forms: decode_plural_forms_json(
            req_field(obj, "plural_forms", "LocaleMessageEntry")?,
            "plural_forms",
        )?,
        placeholders: decode_placeholders_json(
            req_field(obj, "placeholders", "LocaleMessageEntry")?,
            "placeholders",
        )?,
        max_char_width,
        status: LocaleMessageStatus::parse_str(expect_str(
            req_field(obj, "status", "LocaleMessageEntry")?,
            "status",
        )?)?,
        protection_policy: LocaleMessageProtectionPolicy::parse_str(expect_str(
            req_field(obj, "protection_policy", "LocaleMessageEntry")?,
            "protection_policy",
        )?)?,
        notes: expect_str(req_field(obj, "notes", "LocaleMessageEntry")?, "notes")?.to_owned(),
    })
}

fn decode_manifest_json(value: &JsonValue) -> Result<LocaleCatalogManifest, String> {
    let obj = expect_object(value, "LocaleCatalogManifest")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "catalog_id",
            "locale",
            "fallback_locale",
            "entries",
            "manifest_digest_blake3",
        ],
        "LocaleCatalogManifest",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "LocaleCatalogManifest")?,
        "schema_version",
    )?;
    let catalog_id = expect_str(
        req_field(obj, "catalog_id", "LocaleCatalogManifest")?,
        "catalog_id",
    )?
    .to_owned();
    let locale =
        expect_str(req_field(obj, "locale", "LocaleCatalogManifest")?, "locale")?.to_owned();
    let fallback_locale = expect_str(
        req_field(obj, "fallback_locale", "LocaleCatalogManifest")?,
        "fallback_locale",
    )?
    .to_owned();

    let entries_obj = expect_object(
        req_field(obj, "entries", "LocaleCatalogManifest")?,
        "entries",
    )?;
    let mut entries = BTreeMap::new();
    for (k, v) in entries_obj {
        entries.insert(k.clone(), decode_message_entry_json(v)?);
    }

    let manifest_digest_blake3 = expect_hash32(
        req_field(obj, "manifest_digest_blake3", "LocaleCatalogManifest")?,
        "manifest_digest_blake3",
    )?;

    Ok(LocaleCatalogManifest {
        schema_version,
        catalog_id,
        locale,
        fallback_locale,
        entries,
        manifest_digest_blake3,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<LocaleCatalogDeltaStats, String> {
    let obj = expect_object(value, "LocaleCatalogDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "messages_added",
            "messages_modified",
            "messages_removed",
            "messages_unchanged",
            "locked_messages_modified",
            "locked_messages_removed",
            "placeholder_type_drifts",
            "catalog_id_changed",
            "locale_changed",
            "fallback_locale_changed",
            "base_total_plural_forms",
            "target_total_plural_forms",
            "net_plural_forms_delta",
        ],
        "LocaleCatalogDeltaStats",
    )?;
    Ok(LocaleCatalogDeltaStats {
        messages_added: expect_usize(
            req_field(obj, "messages_added", "LocaleCatalogDeltaStats")?,
            "messages_added",
        )?,
        messages_modified: expect_usize(
            req_field(obj, "messages_modified", "LocaleCatalogDeltaStats")?,
            "messages_modified",
        )?,
        messages_removed: expect_usize(
            req_field(obj, "messages_removed", "LocaleCatalogDeltaStats")?,
            "messages_removed",
        )?,
        messages_unchanged: expect_usize(
            req_field(obj, "messages_unchanged", "LocaleCatalogDeltaStats")?,
            "messages_unchanged",
        )?,
        locked_messages_modified: expect_usize(
            req_field(obj, "locked_messages_modified", "LocaleCatalogDeltaStats")?,
            "locked_messages_modified",
        )?,
        locked_messages_removed: expect_usize(
            req_field(obj, "locked_messages_removed", "LocaleCatalogDeltaStats")?,
            "locked_messages_removed",
        )?,
        placeholder_type_drifts: expect_usize(
            req_field(obj, "placeholder_type_drifts", "LocaleCatalogDeltaStats")?,
            "placeholder_type_drifts",
        )?,
        catalog_id_changed: expect_bool(
            req_field(obj, "catalog_id_changed", "LocaleCatalogDeltaStats")?,
            "catalog_id_changed",
        )?,
        locale_changed: expect_bool(
            req_field(obj, "locale_changed", "LocaleCatalogDeltaStats")?,
            "locale_changed",
        )?,
        fallback_locale_changed: expect_bool(
            req_field(obj, "fallback_locale_changed", "LocaleCatalogDeltaStats")?,
            "fallback_locale_changed",
        )?,
        base_total_plural_forms: expect_u64(
            req_field(obj, "base_total_plural_forms", "LocaleCatalogDeltaStats")?,
            "base_total_plural_forms",
        )?,
        target_total_plural_forms: expect_u64(
            req_field(obj, "target_total_plural_forms", "LocaleCatalogDeltaStats")?,
            "target_total_plural_forms",
        )?,
        net_plural_forms_delta: expect_i64(
            req_field(obj, "net_plural_forms_delta", "LocaleCatalogDeltaStats")?,
            "net_plural_forms_delta",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<LocaleCatalogDeltaPatch, String> {
    let obj = expect_object(value, "LocaleCatalogDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "base_catalog_id",
            "target_catalog_id",
            "base_locale",
            "target_locale",
            "base_fallback_locale",
            "target_fallback_locale",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "message_deltas",
            "stats",
            "patch_digest_blake3",
        ],
        "LocaleCatalogDeltaPatch",
    )?;

    let raw_deltas = expect_array(
        req_field(obj, "message_deltas", "LocaleCatalogDeltaPatch")?,
        "message_deltas",
    )?;
    let mut message_deltas = Vec::with_capacity(raw_deltas.len());
    for item in raw_deltas {
        let d_obj = expect_object(item, "LocaleMessageEntryDelta")?;
        check_allowed_fields(
            d_obj,
            &["message_key", "op", "base_entry", "target_entry"],
            "LocaleMessageEntryDelta",
        )?;
        let base_entry = match req_field(d_obj, "base_entry", "LocaleMessageEntryDelta")? {
            JsonValue::Null => None,
            v => Some(decode_message_entry_json(v)?),
        };
        let target_entry = match req_field(d_obj, "target_entry", "LocaleMessageEntryDelta")? {
            JsonValue::Null => None,
            v => Some(decode_message_entry_json(v)?),
        };
        message_deltas.push(LocaleMessageEntryDelta {
            message_key: expect_str(
                req_field(d_obj, "message_key", "LocaleMessageEntryDelta")?,
                "message_key",
            )?
            .to_owned(),
            op: LocaleCatalogDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "LocaleMessageEntryDelta")?,
                "op",
            )?)?,
            base_entry,
            target_entry,
        });
    }

    Ok(LocaleCatalogDeltaPatch {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "LocaleCatalogDeltaPatch")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", "LocaleCatalogDeltaPatch")?,
            "logical_patch_version",
        )?,
        base_catalog_id: expect_str(
            req_field(obj, "base_catalog_id", "LocaleCatalogDeltaPatch")?,
            "base_catalog_id",
        )?
        .to_owned(),
        target_catalog_id: expect_str(
            req_field(obj, "target_catalog_id", "LocaleCatalogDeltaPatch")?,
            "target_catalog_id",
        )?
        .to_owned(),
        base_locale: expect_str(
            req_field(obj, "base_locale", "LocaleCatalogDeltaPatch")?,
            "base_locale",
        )?
        .to_owned(),
        target_locale: expect_str(
            req_field(obj, "target_locale", "LocaleCatalogDeltaPatch")?,
            "target_locale",
        )?
        .to_owned(),
        base_fallback_locale: expect_str(
            req_field(obj, "base_fallback_locale", "LocaleCatalogDeltaPatch")?,
            "base_fallback_locale",
        )?
        .to_owned(),
        target_fallback_locale: expect_str(
            req_field(obj, "target_fallback_locale", "LocaleCatalogDeltaPatch")?,
            "target_fallback_locale",
        )?
        .to_owned(),
        base_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "base_manifest_digest_blake3",
                "LocaleCatalogDeltaPatch",
            )?,
            "base_manifest_digest_blake3",
        )?,
        target_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "target_manifest_digest_blake3",
                "LocaleCatalogDeltaPatch",
            )?,
            "target_manifest_digest_blake3",
        )?,
        message_deltas,
        stats: decode_stats_json(req_field(obj, "stats", "LocaleCatalogDeltaPatch")?)?,
        patch_digest_blake3: expect_hash32(
            req_field(obj, "patch_digest_blake3", "LocaleCatalogDeltaPatch")?,
            "patch_digest_blake3",
        )?,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<LocaleCatalogDeltaRollbackPlan, String> {
    let obj = expect_object(value, "LocaleCatalogDeltaRollbackPlan")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "forward_patch_digest_blake3",
            "pre_apply_manifest_digest_blake3",
            "post_apply_manifest_digest_blake3",
            "inverse_patch",
            "rollback_digest_blake3",
        ],
        "LocaleCatalogDeltaRollbackPlan",
    )?;
    Ok(LocaleCatalogDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "LocaleCatalogDeltaRollbackPlan")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "LocaleCatalogDeltaRollbackPlan",
            )?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "LocaleCatalogDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_manifest_digest_blake3",
                "LocaleCatalogDeltaRollbackPlan",
            )?,
            "pre_apply_manifest_digest_blake3",
        )?,
        post_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_manifest_digest_blake3",
                "LocaleCatalogDeltaRollbackPlan",
            )?,
            "post_apply_manifest_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "LocaleCatalogDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "LocaleCatalogDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(
        key: &str,
        default_text: &str,
        plurals: &[(LocalePluralCategory, &str)],
        placeholders: &[(&str, LocalePlaceholderType)],
        max_width: Option<u32>,
        status: LocaleMessageStatus,
        policy: LocaleMessageProtectionPolicy,
    ) -> LocaleMessageEntry {
        LocaleMessageEntry::new(
            key,
            default_text,
            plurals
                .iter()
                .map(|&(cat, text)| (cat, text.to_owned()))
                .collect(),
            placeholders
                .iter()
                .map(|&(name, ty)| (name.to_owned(), ty))
                .collect(),
            max_width,
            status,
            policy,
            "unit test message",
        )
        .expect("valid message entry")
    }

    #[test]
    fn unit_key_plural_other_placeholder_and_width_validation() {
        assert!(validate_locale_message_key("hud.kill_count_01").is_ok());
        assert!(validate_locale_message_key("x").is_err());
        assert!(validate_locale_message_key("BadUpper").is_err());
        assert!(validate_locale_message_key("hud.bad key").is_err());

        // 复数目录缺少必选 other 分支拦截
        assert!(matches!(
            LocaleMessageEntry::new(
                "hud.kills",
                "{count} kills",
                BTreeMap::from([(LocalePluralCategory::One, String::from("{count} kill"))]),
                BTreeMap::from([(String::from("count"), LocalePlaceholderType::Integer)]),
                Some(32),
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
                "missing other",
            ),
            Err(LocaleCatalogDeltaError::MissingPluralOtherBranch { .. })
        ));

        // 占位符缺失拦截
        assert!(matches!(
            LocaleMessageEntry::new(
                "hud.hp",
                "HP: {current}",
                BTreeMap::new(),
                BTreeMap::from([
                    (String::from("current"), LocalePlaceholderType::Integer),
                    (String::from("max"), LocalePlaceholderType::Integer),
                ]),
                Some(32),
                LocaleMessageStatus::Draft,
                LocaleMessageProtectionPolicy::Standard,
                "missing max",
            ),
            Err(LocaleCatalogDeltaError::MissingPlaceholder { placeholder, .. })
                if placeholder == "max"
        ));

        // 多余未声明占位符拦截
        assert!(matches!(
            LocaleMessageEntry::new(
                "hud.greet",
                "Hello {player} ({rank})",
                BTreeMap::new(),
                BTreeMap::from([(String::from("player"), LocalePlaceholderType::String)]),
                Some(64),
                LocaleMessageStatus::Draft,
                LocaleMessageProtectionPolicy::Standard,
                "extra rank",
            ),
            Err(LocaleCatalogDeltaError::UnexpectedPlaceholder { placeholder, .. })
                if placeholder == "rank"
        ));

        // 字符宽度预算超限拦截
        assert!(matches!(
            LocaleMessageEntry::new(
                "ui.btn_play",
                "Start Adventure Now",
                BTreeMap::new(),
                BTreeMap::new(),
                Some(8),
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
                "too wide",
            ),
            Err(LocaleCatalogDeltaError::CharWidthBudgetExceeded {
                actual_width: 19,
                max_width: 8,
                ..
            })
        ));
    }

    #[test]
    fn unit_locked_message_and_placeholder_drift_guard_with_rollback() {
        let base = LocaleCatalogManifest::builder()
            .with_catalog_id("ui-core-v1")
            .with_locale("en-us")
            .with_fallback_locale("en")
            .add_entry(sample_entry(
                "hud.kills",
                "{count} kills",
                &[
                    (LocalePluralCategory::One, "{count} kill"),
                    (LocalePluralCategory::Other, "{count} kills"),
                ],
                &[("count", LocalePlaceholderType::Integer)],
                Some(32),
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContent,
            ))
            .add_entry(sample_entry(
                "hud.cooldown",
                "Cooldown: {sec}s",
                &[],
                &[("sec", LocalePlaceholderType::FixedDecimal)],
                Some(32),
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .build()
            .expect("base");

        let target = LocaleCatalogManifest::builder()
            .with_catalog_id("ui-core-v2")
            .with_locale("en-US")
            .with_fallback_locale("en")
            .add_entry(sample_entry(
                "hud.kills",
                "{count} eliminations",
                &[
                    (LocalePluralCategory::One, "{count} elimination"),
                    (LocalePluralCategory::Other, "{count} eliminations"),
                ],
                &[("count", LocalePlaceholderType::Integer)],
                Some(32),
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContent,
            ))
            .add_entry(sample_entry(
                "hud.cooldown",
                "Cooldown: {sec}s",
                &[],
                &[("sec", LocalePlaceholderType::String)],
                Some(32),
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .build()
            .expect("target");

        let patch = plan_i18n_locale_catalog_delta(&base, &target, 1).expect("plan");
        assert_eq!(patch.stats.locked_messages_modified, 1);
        assert_eq!(patch.stats.placeholder_type_drifts, 1);

        // 未审批时按规范键序（hud.cooldown < hud.kills）优先拦截占位符类型漂移（零副作用）
        let mut working = base.clone();
        assert!(matches!(
            apply_i18n_locale_catalog_delta(&mut working, &patch),
            Err(LocaleCatalogDeltaError::PlaceholderTypeDrift { .. })
        ));
        assert_eq!(working, base);

        // 仅审批占位符类型漂移，仍拦截锁定文案修改（零副作用）
        let mut drift_only = LocaleCatalogDeltaPreflightOptions::default();
        drift_only
            .approved_placeholder_drift_keys
            .insert(String::from("hud.cooldown"));
        assert!(matches!(
            apply_i18n_locale_catalog_delta_with_options(&mut working, &patch, &drift_only),
            Err(LocaleCatalogDeltaError::LockedMessageMutationUnapproved { .. })
        ));
        assert_eq!(working, base);

        // 同时审批锁定文案与占位符类型漂移后：原子应用并支持单步逆向回滚
        let mut full_opts =
            LocaleCatalogDeltaPreflightOptions::with_approved_locked_messages(["hud.kills"]);
        full_opts
            .approved_placeholder_drift_keys
            .insert(String::from("hud.cooldown"));
        let outcome =
            apply_i18n_locale_catalog_delta_with_options(&mut working, &patch, &full_opts)
                .expect("apply");
        assert_eq!(working, target);
        assert_eq!(outcome.verification.approved_locked_mutations, 1);
        assert_eq!(outcome.verification.approved_placeholder_type_drifts, 1);
        assert!(outcome.rollback.verify_self_digest());

        let rb_report = apply_i18n_locale_catalog_delta_rollback(&mut working, &outcome.rollback)
            .expect("rollback");
        assert_eq!(working, base);
        assert!(rb_report.verify_self_digest());
    }
}
