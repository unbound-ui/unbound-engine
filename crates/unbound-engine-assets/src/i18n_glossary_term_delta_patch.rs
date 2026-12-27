//! 多语言术语表与翻译一致性规则增量补丁与安全合并校验引擎（Spec #297）。
//!
//! 本模块与持久化层的 `i18n_glossary_term_store` 配对，为多语言术语表与翻译一致性规则
//! 清单提供确定性、零墙钟、零新增依赖的增量补丁规划、离线预检、结构化诊断、原子应用与
//! 逆向回滚能力：
//! - **确定性增量补丁规划**：比较两版 [`GlossaryTermManifest`]，生成绑定基线/目标摘要、
//!   零墙钟逻辑版本号（`logical_patch_version >= 1`）与域分离 BLAKE3 自摘要的
//!   [`GlossaryTermDeltaPatch`]；
//! - **离线预检与结构化诊断**：严格拦截基线漂移、自摘要篡改、非规范 BCP-47 语言标签、
//!   锁定术语（`StrictLocked` / `DoNotTranslate`）无审批覆写或删除、译文命中禁用词、
//!   源/目标冲突及重复条目，并输出带域分离摘要的 [`GlossaryTermDeltaDiagnosticReport`]；
//! - **原子应用与逆向回滚**：非法补丁零副作用拒绝，合法补丁原子应用并生成可验证、可执行
//!   的 [`GlossaryTermDeltaRollbackPlan`]，支持精确恢复至应用前基线；
//! - **确定性与严格序列化**：全程 `BTreeMap`/`BTreeSet`、零墙钟，跨输入顺序与 CRLF/LF
//!   逐字节一致；支持规范 LF 结尾的严格 RON / JSON（`#[serde(deny_unknown_fields)]`）往返
//!   与 `*_into(&mut String)` 缓冲复用。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_i18n_overlay::{DEFAULT_FALLBACK_LOCALE, MAX_I18N_LOCALE_LEN, normalize_locale_tag};

/// 多语言术语表增量补丁引擎当前支持的模式版本号。
pub const I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION: u32 = 1;

/// 单个序列化载荷允许的最大字节数（16 MiB）。
pub const MAX_I18N_GLOSSARY_TERM_DELTA_BYTES: usize = 16 * 1024 * 1024;

/// 术语表清单 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-glossary-term-manifest:v1\0";

/// 增量补丁 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-glossary-term-delta-patch:v1\0";

/// 离线预检验证报告 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-glossary-term-delta-verification:v1\0";

/// 逆向回滚计划 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-glossary-term-delta-rollback:v1\0";

/// 结构化诊断报告 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:i18n-glossary-term-delta-diagnostic:v1\0";

const IDENTIFIER_MIN_LEN: usize = 2;
const IDENTIFIER_MAX_LEN: usize = 64;
const MAX_TERMS: usize = 4096;
const MAX_RULES: usize = 512;
const MAX_LOCALES_PER_TERM: usize = 64;
const MAX_SOURCE_TEXT_LEN: usize = 256;
const MAX_TRANSLATION_LEN: usize = 512;
const MAX_FORBIDDEN_PER_LOCALE: usize = 64;
const MAX_FORBIDDEN_TERM_LEN: usize = 128;
const MAX_AMBIGUOUS_TERMS: usize = 32;
const MAX_AMBIGUOUS_TERM_LEN: usize = 128;
const MAX_DOMAIN_TAGS_PER_ITEM: usize = 16;
const MAX_DOMAIN_TAG_LEN: usize = 64;
const MAX_NOTES_LEN: usize = 512;
const MAX_RULE_DESC_LEN: usize = 512;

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

/// 多语言术语表增量补丁与安全合并校验引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GlossaryTermDeltaError {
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
    /// 标识符格式非法（`glossary_id`、`term_id` 或 `rule_id`）。
    InvalidIdentifier {
        field: &'static str,
        value: String,
        reason: String,
    },
    /// BCP-47 语言标签非法或未规范化。
    InvalidLocale { locale: String, reason: String },
    /// 术语条目字段或策略约束非法。
    InvalidTermEntry { term_id: String, reason: String },
    /// 目标语言译文命中了该语言的禁用词。
    ForbiddenTermViolation {
        term_id: String,
        locale: String,
        forbidden_term: String,
    },
    /// 术语间或源/目标语言之间存在译文或锁定策略冲突。
    TermConflict {
        existing_term_id: String,
        conflicting_term_id: String,
        source_locale: String,
        source_text: String,
        reason: String,
    },
    /// 翻译一致性规则字段非法。
    InvalidConsistencyRule { rule_id: String, reason: String },
    /// 锁定术语未经审批尝试覆写或删除。
    LockedTermMutationUnapproved {
        term_id: String,
        lock_policy: GlossaryTermLockPolicy,
        op: GlossaryTermDeltaOpKind,
        reason: String,
    },
    /// 条目数超过安全上限。
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    /// 存在重复的增量键或清单条目。
    DuplicateDeltaKey { key: String },
    /// 基线清单自身校验失败。
    BaseManifestInvalid { reason: String },
    /// 基线 `glossary_id` 与补丁期望不符。
    BaseGlossaryIdMismatch { expected: String, actual: String },
    /// 基线 `base_locale` 与补丁期望不符。
    BaseLocaleMismatch { expected: String, actual: String },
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

impl fmt::Display for GlossaryTermDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported i18n glossary term delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "i18n glossary term delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { format, message } => write!(
                f,
                "failed to deserialize i18n glossary term delta {format}: {message}"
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
            Self::InvalidTermEntry { term_id, reason } => {
                write!(f, "invalid glossary term `{term_id}`: {reason}")
            }
            Self::ForbiddenTermViolation {
                term_id,
                locale,
                forbidden_term,
            } => write!(
                f,
                "glossary term `{term_id}` translation for `{locale}` contains forbidden term `{forbidden_term}`"
            ),
            Self::TermConflict {
                existing_term_id,
                conflicting_term_id,
                source_locale,
                source_text,
                reason,
            } => write!(
                f,
                "glossary term conflict between `{existing_term_id}` and `{conflicting_term_id}` for ({source_locale}, `{source_text}`): {reason}"
            ),
            Self::InvalidConsistencyRule { rule_id, reason } => {
                write!(f, "invalid consistency rule `{rule_id}`: {reason}")
            }
            Self::LockedTermMutationUnapproved {
                term_id,
                lock_policy,
                op,
                reason,
            } => write!(
                f,
                "unapproved {} of locked term `{term_id}` (policy `{}`): {reason}",
                op.as_str(),
                lock_policy.as_str()
            ),
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "limit exceeded for `{field}`: actual {actual}, max allowed {max_allowed}"
            ),
            Self::DuplicateDeltaKey { key } => {
                write!(f, "duplicate i18n glossary term delta key `{key}`")
            }
            Self::BaseManifestInvalid { reason } => {
                write!(f, "base glossary term manifest is invalid: {reason}")
            }
            Self::BaseGlossaryIdMismatch { expected, actual } => write!(
                f,
                "base glossary_id mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseLocaleMismatch { expected, actual } => write!(
                f,
                "base base_locale mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base glossary manifest digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target glossary manifest digest mismatch: expected {expected_hex}, computed {actual_hex}"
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
                write!(f, "non-canonical glossary term delta ordering: {message}")
            }
            Self::StatsMismatch { reason } => {
                write!(f, "glossary term delta stats mismatch: {reason}")
            }
        }
    }
}

impl std::error::Error for GlossaryTermDeltaError {}

/// 术语锁定策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GlossaryTermLockPolicy {
    /// 严格锁定：所有目标语言必须使用规范译文，未经审批禁止覆写或删除。
    StrictLocked,
    /// 优先推荐：建议使用规范译文，允许常规迭代修订。
    Preferred,
    /// 禁止翻译：品牌名或专有名词，所有目标译文必须与源文本完全一致，未经审批禁止覆写或删除。
    DoNotTranslate,
    /// 语境审阅：存在多义或歧义场景，需结合上下文确认。
    ContextualReview,
}

impl GlossaryTermLockPolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictLocked => "StrictLocked",
            Self::Preferred => "Preferred",
            Self::DoNotTranslate => "DoNotTranslate",
            Self::ContextualReview => "ContextualReview",
        }
    }

    /// 返回该锁定策略是否受锁定审批门禁保护。
    #[must_use]
    pub const fn is_locked(self) -> bool {
        matches!(self, Self::StrictLocked | Self::DoNotTranslate)
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "StrictLocked" => Ok(Self::StrictLocked),
            "Preferred" => Ok(Self::Preferred),
            "DoNotTranslate" => Ok(Self::DoNotTranslate),
            "ContextualReview" => Ok(Self::ContextualReview),
            other => Err(format!("unknown GlossaryTermLockPolicy `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::StrictLocked => 1,
            Self::Preferred => 2,
            Self::DoNotTranslate => 3,
            Self::ContextualReview => 4,
        }
    }
}

/// 翻译一致性检查规则类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GlossaryRuleKind {
    /// 目标译文必须与术语表规范译文精确一致。
    ExactMatch,
    /// 目标译文中禁止出现禁用词列表中的任何词条。
    ForbidTerms,
    /// 必须完整保留源文本中的具名占位符。
    PreservePlaceholders,
    /// 强制保持大小写风格一致。
    CaseSensitivity,
    /// 针对 `DoNotTranslate` 术语强制保持原文不译。
    DoNotTranslateMatch,
    /// 针对存在歧义词的术语强制执行语境消歧审阅。
    DisambiguateAmbiguous,
}

impl GlossaryRuleKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactMatch => "ExactMatch",
            Self::ForbidTerms => "ForbidTerms",
            Self::PreservePlaceholders => "PreservePlaceholders",
            Self::CaseSensitivity => "CaseSensitivity",
            Self::DoNotTranslateMatch => "DoNotTranslateMatch",
            Self::DisambiguateAmbiguous => "DisambiguateAmbiguous",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "ExactMatch" => Ok(Self::ExactMatch),
            "ForbidTerms" => Ok(Self::ForbidTerms),
            "PreservePlaceholders" => Ok(Self::PreservePlaceholders),
            "CaseSensitivity" => Ok(Self::CaseSensitivity),
            "DoNotTranslateMatch" => Ok(Self::DoNotTranslateMatch),
            "DisambiguateAmbiguous" => Ok(Self::DisambiguateAmbiguous),
            other => Err(format!("unknown GlossaryRuleKind `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::ExactMatch => 1,
            Self::ForbidTerms => 2,
            Self::PreservePlaceholders => 3,
            Self::CaseSensitivity => 4,
            Self::DoNotTranslateMatch => 5,
            Self::DisambiguateAmbiguous => 6,
        }
    }
}

/// 翻译一致性规则违规严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GlossaryRuleSeverity {
    /// 信息提示。
    Info,
    /// 非阻断告警。
    Warning,
    /// 需人工复核的错误级问题。
    Error,
    /// 阻断发布的严重违规。
    Blocking,
}

impl GlossaryRuleSeverity {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
            Self::Blocking => "Blocking",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            "Blocking" => Ok(Self::Blocking),
            other => Err(format!("unknown GlossaryRuleSeverity `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
            Self::Blocking => 4,
        }
    }
}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GlossaryTermDeltaOpKind {
    /// 新增条目。
    Add,
    /// 修改条目。
    Modify,
    /// 删除条目。
    Remove,
}

impl GlossaryTermDeltaOpKind {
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
            other => Err(format!("unknown GlossaryTermDeltaOpKind `{other}`")),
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
pub enum GlossaryTermDeltaDiagnosticSeverity {
    /// 信息提示。
    Info,
    /// 告警。
    Warning,
    /// 阻断错误。
    Error,
}

impl GlossaryTermDeltaDiagnosticSeverity {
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
pub enum GlossaryTermDeltaDiagnosticCode {
    UnsupportedSchemaVersion,
    InvalidPatchVersion,
    BaseManifestInvalid,
    BaseGlossaryIdMismatch,
    BaseLocaleMismatch,
    BaseDigestMismatch,
    TargetDigestMismatch,
    SelfDigestMismatch,
    InvalidIdentifier,
    InvalidLocale,
    InvalidTermEntry,
    ForbiddenTermViolation,
    TermConflict,
    InvalidConsistencyRule,
    LockedTermMutationUnapproved,
    LimitExceeded,
    DuplicateDeltaKey,
    NonCanonicalOrder,
    PreconditionDrift,
    StatsMismatch,
    InvalidDeltaEntry,
}

impl GlossaryTermDeltaDiagnosticCode {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::InvalidPatchVersion => "InvalidPatchVersion",
            Self::BaseManifestInvalid => "BaseManifestInvalid",
            Self::BaseGlossaryIdMismatch => "BaseGlossaryIdMismatch",
            Self::BaseLocaleMismatch => "BaseLocaleMismatch",
            Self::BaseDigestMismatch => "BaseDigestMismatch",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::SelfDigestMismatch => "SelfDigestMismatch",
            Self::InvalidIdentifier => "InvalidIdentifier",
            Self::InvalidLocale => "InvalidLocale",
            Self::InvalidTermEntry => "InvalidTermEntry",
            Self::ForbiddenTermViolation => "ForbiddenTermViolation",
            Self::TermConflict => "TermConflict",
            Self::InvalidConsistencyRule => "InvalidConsistencyRule",
            Self::LockedTermMutationUnapproved => "LockedTermMutationUnapproved",
            Self::LimitExceeded => "LimitExceeded",
            Self::DuplicateDeltaKey => "DuplicateDeltaKey",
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
            Self::BaseGlossaryIdMismatch => 4,
            Self::BaseLocaleMismatch => 5,
            Self::BaseDigestMismatch => 6,
            Self::TargetDigestMismatch => 7,
            Self::SelfDigestMismatch => 8,
            Self::InvalidIdentifier => 9,
            Self::InvalidLocale => 10,
            Self::InvalidTermEntry => 11,
            Self::ForbiddenTermViolation => 12,
            Self::TermConflict => 13,
            Self::InvalidConsistencyRule => 14,
            Self::LockedTermMutationUnapproved => 15,
            Self::LimitExceeded => 16,
            Self::DuplicateDeltaKey => 17,
            Self::NonCanonicalOrder => 18,
            Self::PreconditionDrift => 19,
            Self::StatsMismatch => 20,
            Self::InvalidDeltaEntry => 21,
        }
    }
}

/// 多语言术语表中的单条术语条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermEntry {
    /// 确定性术语唯一标识符（`[a-z0-9._-]`，长度 2..=64）。
    pub term_id: String,
    /// 规范化 BCP-47 源语言标签（如 `en-US`、`zh-Hans-CN`）。
    pub source_locale: String,
    /// 源语言术语原文（去除首尾空白、非空、无控制字符）。
    pub source_text: String,
    /// 按规范化 BCP-47 目标语言标签有序映射的标准译文表。
    pub target_translations: BTreeMap<String, String>,
    /// 术语锁定策略。
    pub lock_policy: GlossaryTermLockPolicy,
    /// 按规范化 BCP-47 语言标签有序映射的禁用词集合。
    pub forbidden_terms: BTreeMap<String, BTreeSet<String>>,
    /// 易混淆或存在歧义的候选词集合（确定性字典序）。
    pub ambiguous_terms: BTreeSet<String>,
    /// 术语所属领域标签集合（如 `combat`、`ui`、`lore`）。
    pub domain_tags: BTreeSet<String>,
    /// 可选人工注释与语境说明。
    pub notes: String,
}

impl GlossaryTermEntry {
    /// 构造并规范化校验一条多语言术语条目。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        term_id: impl Into<String>,
        source_locale: impl AsRef<str>,
        source_text: impl Into<String>,
        target_translations: BTreeMap<String, String>,
        lock_policy: GlossaryTermLockPolicy,
        forbidden_terms: BTreeMap<String, BTreeSet<String>>,
        ambiguous_terms: BTreeSet<String>,
        domain_tags: BTreeSet<String>,
        notes: impl Into<String>,
    ) -> Result<Self, GlossaryTermDeltaError> {
        let term_id = term_id.into();
        let source_locale = normalize_delta_locale(source_locale.as_ref())?;

        let mut normalized_translations = BTreeMap::new();
        for (locale, text) in target_translations {
            let norm_loc = normalize_delta_locale(&locale)?;
            let norm_text = normalize_trimmed(&text);
            if normalized_translations
                .insert(norm_loc, norm_text)
                .is_some()
            {
                return Err(GlossaryTermDeltaError::InvalidTermEntry {
                    term_id,
                    reason: format!("duplicate target locale after canonicalization: `{locale}`"),
                });
            }
        }

        let mut normalized_forbidden: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (locale, phrases) in forbidden_terms {
            let norm_loc = normalize_delta_locale(&locale)?;
            let set = normalized_forbidden.entry(norm_loc).or_default();
            for phrase in phrases {
                set.insert(normalize_trimmed(&phrase));
            }
        }

        let normalized_ambiguous: BTreeSet<String> = ambiguous_terms
            .into_iter()
            .map(|item| normalize_trimmed(&item))
            .collect();
        let normalized_domains: BTreeSet<String> = domain_tags
            .into_iter()
            .map(|tag| normalize_trimmed(&tag))
            .collect();

        let entry = Self {
            term_id,
            source_locale,
            source_text: normalize_trimmed(&source_text.into()),
            target_translations: normalized_translations,
            lock_policy,
            forbidden_terms: normalized_forbidden,
            ambiguous_terms: normalized_ambiguous,
            domain_tags: normalized_domains,
            notes: normalize_trimmed(&notes.into()),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验术语条目的字段合法性、规范 BCP-47 语言标签、锁定策略、禁用词与源/目标自洽性。
    pub fn validate(&self) -> Result<(), GlossaryTermDeltaError> {
        validate_glossary_term_identifier("term_id", &self.term_id)?;
        validate_canonical_locale(&self.source_locale)?;

        if self.source_text.is_empty()
            || self.source_text.len() > MAX_SOURCE_TEXT_LEN
            || self.source_text.chars().any(char::is_control)
            || self.source_text.trim() != self.source_text
        {
            return Err(GlossaryTermDeltaError::InvalidTermEntry {
                term_id: self.term_id.clone(),
                reason: format!(
                    "source_text must be trimmed, non-empty, <= {MAX_SOURCE_TEXT_LEN} bytes, and contain no control characters"
                ),
            });
        }

        if self.target_translations.len() > MAX_LOCALES_PER_TERM {
            return Err(GlossaryTermDeltaError::LimitExceeded {
                field: "target_translations",
                actual: self.target_translations.len(),
                max_allowed: MAX_LOCALES_PER_TERM,
            });
        }
        for (locale, translation) in &self.target_translations {
            validate_canonical_locale(locale)?;
            if translation.is_empty()
                || translation.len() > MAX_TRANSLATION_LEN
                || translation.chars().any(char::is_control)
                || translation.trim() != translation
            {
                return Err(GlossaryTermDeltaError::InvalidTermEntry {
                    term_id: self.term_id.clone(),
                    reason: format!(
                        "translation for `{locale}` must be trimmed, non-empty, <= {MAX_TRANSLATION_LEN} bytes, and contain no control characters"
                    ),
                });
            }
            if locale == &self.source_locale && translation != &self.source_text {
                return Err(GlossaryTermDeltaError::TermConflict {
                    existing_term_id: self.term_id.clone(),
                    conflicting_term_id: self.term_id.clone(),
                    source_locale: self.source_locale.clone(),
                    source_text: self.source_text.clone(),
                    reason: format!(
                        "target translation for source_locale `{locale}` (`{translation}`) conflicts with source_text `{}`",
                        self.source_text
                    ),
                });
            }
            if self.lock_policy == GlossaryTermLockPolicy::DoNotTranslate
                && translation != &self.source_text
            {
                return Err(GlossaryTermDeltaError::InvalidTermEntry {
                    term_id: self.term_id.clone(),
                    reason: format!(
                        "DoNotTranslate term requires translation for `{locale}` to equal source_text `{}` (found `{translation}`)",
                        self.source_text
                    ),
                });
            }
        }

        if self.forbidden_terms.len() > MAX_LOCALES_PER_TERM {
            return Err(GlossaryTermDeltaError::LimitExceeded {
                field: "forbidden_terms",
                actual: self.forbidden_terms.len(),
                max_allowed: MAX_LOCALES_PER_TERM,
            });
        }
        for (locale, phrases) in &self.forbidden_terms {
            validate_canonical_locale(locale)?;
            if phrases.len() > MAX_FORBIDDEN_PER_LOCALE {
                return Err(GlossaryTermDeltaError::LimitExceeded {
                    field: "forbidden_terms.locale_set",
                    actual: phrases.len(),
                    max_allowed: MAX_FORBIDDEN_PER_LOCALE,
                });
            }
            for phrase in phrases {
                if phrase.is_empty()
                    || phrase.len() > MAX_FORBIDDEN_TERM_LEN
                    || phrase.chars().any(char::is_control)
                    || phrase.trim() != phrase
                {
                    return Err(GlossaryTermDeltaError::InvalidTermEntry {
                        term_id: self.term_id.clone(),
                        reason: format!(
                            "forbidden term for `{locale}` must be trimmed, non-empty, <= {MAX_FORBIDDEN_TERM_LEN} bytes, and contain no control characters"
                        ),
                    });
                }
            }
            if let Some(translation) = self.target_translations.get(locale) {
                let translation_lower = translation.to_lowercase();
                for phrase in phrases {
                    if translation.contains(phrase.as_str())
                        || translation_lower.contains(&phrase.to_lowercase())
                    {
                        return Err(GlossaryTermDeltaError::ForbiddenTermViolation {
                            term_id: self.term_id.clone(),
                            locale: locale.clone(),
                            forbidden_term: phrase.clone(),
                        });
                    }
                }
            }
        }

        if self.ambiguous_terms.len() > MAX_AMBIGUOUS_TERMS {
            return Err(GlossaryTermDeltaError::LimitExceeded {
                field: "ambiguous_terms",
                actual: self.ambiguous_terms.len(),
                max_allowed: MAX_AMBIGUOUS_TERMS,
            });
        }
        for item in &self.ambiguous_terms {
            if item.is_empty()
                || item.len() > MAX_AMBIGUOUS_TERM_LEN
                || item.chars().any(char::is_control)
                || item.trim() != item
            {
                return Err(GlossaryTermDeltaError::InvalidTermEntry {
                    term_id: self.term_id.clone(),
                    reason: format!(
                        "ambiguous term must be trimmed, non-empty, <= {MAX_AMBIGUOUS_TERM_LEN} bytes, and contain no control characters"
                    ),
                });
            }
        }

        validate_domain_tags(&self.domain_tags, &self.term_id, true)?;

        if self.notes.len() > MAX_NOTES_LEN
            || self.notes.chars().any(char::is_control)
            || self.notes.trim() != self.notes
        {
            return Err(GlossaryTermDeltaError::InvalidTermEntry {
                term_id: self.term_id.clone(),
                reason: format!(
                    "notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters"
                ),
            });
        }
        Ok(())
    }
}

/// 翻译一致性检查规则定义。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryConsistencyRule {
    /// 规则唯一标识符（`[a-z0-9._-]`，长度 2..=64）。
    pub rule_id: String,
    /// 规则检查类别。
    pub kind: GlossaryRuleKind,
    /// 违规严重级别。
    pub severity: GlossaryRuleSeverity,
    /// 是否启用该规则。
    pub enabled: bool,
    /// 适用目标语言标签集合（为空表示覆盖所有语言）。
    pub target_locales: BTreeSet<String>,
    /// 适用领域标签集合（为空表示覆盖所有领域）。
    pub domain_tags: BTreeSet<String>,
    /// 人类可读的规则说明。
    pub description: String,
}

impl GlossaryConsistencyRule {
    /// 构造并规范化校验一条翻译一致性规则。
    pub fn new(
        rule_id: impl Into<String>,
        kind: GlossaryRuleKind,
        severity: GlossaryRuleSeverity,
        enabled: bool,
        target_locales: impl IntoIterator<Item = impl Into<String>>,
        domain_tags: impl IntoIterator<Item = impl Into<String>>,
        description: impl Into<String>,
    ) -> Result<Self, GlossaryTermDeltaError> {
        let mut norm_locales = BTreeSet::new();
        for loc in target_locales {
            norm_locales.insert(normalize_delta_locale(&loc.into())?);
        }
        let norm_domains: BTreeSet<String> = domain_tags
            .into_iter()
            .map(|tag| normalize_trimmed(&tag.into()))
            .collect();
        let rule = Self {
            rule_id: rule_id.into(),
            kind,
            severity,
            enabled,
            target_locales: norm_locales,
            domain_tags: norm_domains,
            description: normalize_trimmed(&description.into()),
        };
        rule.validate()?;
        Ok(rule)
    }

    /// 校验翻译一致性规则所有字段与边界约束。
    pub fn validate(&self) -> Result<(), GlossaryTermDeltaError> {
        validate_glossary_term_identifier("rule_id", &self.rule_id)?;
        if self.target_locales.len() > MAX_LOCALES_PER_TERM {
            return Err(GlossaryTermDeltaError::LimitExceeded {
                field: "rule.target_locales",
                actual: self.target_locales.len(),
                max_allowed: MAX_LOCALES_PER_TERM,
            });
        }
        for loc in &self.target_locales {
            validate_canonical_locale(loc)?;
        }
        validate_domain_tags(&self.domain_tags, &self.rule_id, false)?;
        if self.description.is_empty()
            || self.description.len() > MAX_RULE_DESC_LEN
            || self.description.chars().any(char::is_control)
            || self.description.trim() != self.description
        {
            return Err(GlossaryTermDeltaError::InvalidConsistencyRule {
                rule_id: self.rule_id.clone(),
                reason: format!(
                    "description must be trimmed, non-empty, <= {MAX_RULE_DESC_LEN} bytes, and contain no control characters"
                ),
            });
        }
        Ok(())
    }
}

/// 多语言术语表与翻译一致性规则清单（零墙钟、域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermManifest {
    /// 模式版本号（当前固定为 [`I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 术语表唯一标识符（`[a-z0-9._-]`，长度 2..=64）。
    pub glossary_id: String,
    /// 基准源语言标签（规范化 BCP-47）。
    pub base_locale: String,
    /// 按 `term_id` 确定性升序映射的术语条目表。
    pub terms: BTreeMap<String, GlossaryTermEntry>,
    /// 按 `rule_id` 确定性升序映射的翻译一致性规则表。
    pub rules: BTreeMap<String, GlossaryConsistencyRule>,
    /// 域分离 BLAKE3 清单自摘要。
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

/// [`GlossaryTermManifest`] 的确定性构建器（跨输入顺序逐字节一致）。
#[derive(Debug, Clone, Default)]
pub struct GlossaryTermManifestBuilder {
    glossary_id: Option<String>,
    base_locale: Option<String>,
    terms: Vec<GlossaryTermEntry>,
    rules: Vec<GlossaryConsistencyRule>,
}

impl GlossaryTermManifestBuilder {
    /// 创建空构建器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置术语表标识符。
    #[must_use]
    pub fn with_glossary_id(mut self, glossary_id: impl Into<String>) -> Self {
        self.glossary_id = Some(glossary_id.into());
        self
    }

    /// 设置基准源语言标签（支持自动规范化为 BCP-47）。
    #[must_use]
    pub fn with_base_locale(mut self, locale: impl Into<String>) -> Self {
        self.base_locale = Some(locale.into());
        self
    }

    /// 添加单条术语条目。
    #[must_use]
    pub fn add_term(mut self, term: GlossaryTermEntry) -> Self {
        self.terms.push(term);
        self
    }

    /// 批量添加术语条目。
    #[must_use]
    pub fn add_terms(mut self, terms: impl IntoIterator<Item = GlossaryTermEntry>) -> Self {
        self.terms.extend(terms);
        self
    }

    /// 添加单条翻译一致性规则。
    #[must_use]
    pub fn add_rule(mut self, rule: GlossaryConsistencyRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// 批量添加翻译一致性规则。
    #[must_use]
    pub fn add_rules(mut self, rules: impl IntoIterator<Item = GlossaryConsistencyRule>) -> Self {
        self.rules.extend(rules);
        self
    }

    /// 构建、校验并计算域分离 BLAKE3 自摘要的术语表清单。
    pub fn build(self) -> Result<GlossaryTermManifest, GlossaryTermDeltaError> {
        let glossary_id = self
            .glossary_id
            .unwrap_or_else(|| String::from("default-glossary"));
        validate_glossary_term_identifier("glossary_id", &glossary_id)?;
        let base_locale = normalize_delta_locale(
            self.base_locale
                .as_deref()
                .unwrap_or(DEFAULT_FALLBACK_LOCALE),
        )?;

        if self.terms.len() > MAX_TERMS {
            return Err(GlossaryTermDeltaError::LimitExceeded {
                field: "terms",
                actual: self.terms.len(),
                max_allowed: MAX_TERMS,
            });
        }
        let mut terms = BTreeMap::new();
        for term in self.terms {
            let tid = term.term_id.clone();
            if terms.insert(tid.clone(), term).is_some() {
                return Err(GlossaryTermDeltaError::DuplicateDeltaKey {
                    key: format!("term:{tid}"),
                });
            }
        }

        if self.rules.len() > MAX_RULES {
            return Err(GlossaryTermDeltaError::LimitExceeded {
                field: "rules",
                actual: self.rules.len(),
                max_allowed: MAX_RULES,
            });
        }
        let mut rules = BTreeMap::new();
        for rule in self.rules {
            let rid = rule.rule_id.clone();
            if rules.insert(rid.clone(), rule).is_some() {
                return Err(GlossaryTermDeltaError::DuplicateDeltaKey {
                    key: format!("rule:{rid}"),
                });
            }
        }

        let mut manifest = GlossaryTermManifest {
            schema_version: I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION,
            glossary_id,
            base_locale,
            terms,
            rules,
            manifest_digest_blake3: [0_u8; 32],
        };
        validate_manifest_semantics(&manifest)?;
        let mut scratch = Vec::with_capacity(512);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        Ok(manifest)
    }
}

impl GlossaryTermManifest {
    /// 创建清单构建器。
    #[must_use]
    pub fn builder() -> GlossaryTermManifestBuilder {
        GlossaryTermManifestBuilder::new()
    }

    /// 统计清单中所有术语的目标语言译文总数。
    #[must_use]
    pub fn total_translation_count(&self) -> u64 {
        self.terms
            .values()
            .map(|term| term.target_translations.len() as u64)
            .sum()
    }

    /// 将清单编码为确定性规范字节流（供域分离 BLAKE3 摘要计算）。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_GLOSSARY_TERM_MANIFEST_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, &self.glossary_id);
        encode_str(out, &self.base_locale);

        encode_len(out, self.terms.len());
        for (key, term) in &self.terms {
            encode_str(out, key);
            encode_term_entry(out, term);
        }

        encode_len(out, self.rules.len());
        for (key, rule) in &self.rules {
            encode_str(out, key);
            encode_consistency_rule(out, rule);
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

    /// 完整校验清单的 schema 版本、语义约束与自摘要。
    pub fn validate_integrity(&self) -> Result<(), GlossaryTermDeltaError> {
        if self.schema_version != I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION {
            return Err(GlossaryTermDeltaError::UnsupportedSchemaVersion {
                expected: I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_manifest_semantics(self)?;
        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            return Err(GlossaryTermDeltaError::SelfDigestMismatch {
                subject: "glossary term manifest",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, GlossaryTermDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| GlossaryTermDeltaError::Deserialize {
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
    pub fn from_json_str(raw: &str) -> Result<Self, GlossaryTermDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| GlossaryTermDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_manifest_json(&value).map_err(|message| {
            GlossaryTermDeltaError::Deserialize {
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
pub struct GlossaryTermDeltaPreflightOptions {
    /// 是否放行对锁定术语（`StrictLocked` / `DoNotTranslate`）的覆写或删除（默认 `false`，严格拦截）。
    pub allow_locked_term_mutation: bool,
    /// 已获审批允许覆写或删除的锁定术语 `term_id` 白名单。
    pub approved_locked_term_ids: BTreeSet<String>,
}

impl GlossaryTermDeltaPreflightOptions {
    /// 构造带指定锁定术语审批白名单的预检选项。
    #[must_use]
    pub fn with_approved_locked_terms(
        term_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            allow_locked_term_mutation: false,
            approved_locked_term_ids: term_ids.into_iter().map(Into::into).collect(),
        }
    }

    /// 构造用于逆向回滚的预检选项（允许将已审批修改的锁定术语还原至基线状态）。
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_locked_term_mutation: true,
            approved_locked_term_ids: BTreeSet::new(),
        }
    }

    fn is_locked_mutation_approved(&self, term_id: &str) -> bool {
        self.allow_locked_term_mutation || self.approved_locked_term_ids.contains(term_id)
    }
}

/// 单条离线诊断记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermDeltaDiagnostic {
    /// 严重级别。
    pub severity: GlossaryTermDeltaDiagnosticSeverity,
    /// 机器可读错误码。
    pub code: GlossaryTermDeltaDiagnosticCode,
    /// 问题主体标识（字段名、`term_id` 或 `rule_id`）。
    pub subject: String,
    /// 人类可读诊断详情。
    pub detail: String,
}

/// 离线诊断严重级别计数摘要。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermDeltaDiagnosticSummary {
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

/// 离线预检结构化诊断报告（带域分离 BLAKE3 自摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermDeltaDiagnosticReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub observed_base_digest_blake3: [u8; 32],
    pub summary: GlossaryTermDeltaDiagnosticSummary,
    pub diagnostics: Vec<GlossaryTermDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl GlossaryTermDeltaDiagnosticReport {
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
        out.extend_from_slice(I18N_GLOSSARY_TERM_DELTA_DIAGNOSTIC_DIGEST_DOMAIN);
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

/// 单条术语条目的增量变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermEntryDelta {
    pub term_id: String,
    pub op: GlossaryTermDeltaOpKind,
    pub base_entry: Option<GlossaryTermEntry>,
    pub target_entry: Option<GlossaryTermEntry>,
}

/// 单条翻译一致性规则的增量变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryConsistencyRuleDelta {
    pub rule_id: String,
    pub op: GlossaryTermDeltaOpKind,
    pub base_rule: Option<GlossaryConsistencyRule>,
    pub target_rule: Option<GlossaryConsistencyRule>,
}

/// 增量补丁统计计数摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermDeltaStats {
    pub terms_added: usize,
    pub terms_modified: usize,
    pub terms_removed: usize,
    pub terms_unchanged: usize,
    pub rules_added: usize,
    pub rules_modified: usize,
    pub rules_removed: usize,
    pub rules_unchanged: usize,
    pub locked_terms_modified: usize,
    pub locked_terms_removed: usize,
    pub glossary_id_changed: bool,
    pub base_locale_changed: bool,
    pub base_total_translations: u64,
    pub target_total_translations: u64,
    pub net_translation_delta: i64,
}

/// 多语言术语表与翻译一致性规则确定性增量补丁。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermDeltaPatch {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    pub base_glossary_id: String,
    pub target_glossary_id: String,
    pub base_locale: String,
    pub target_base_locale: String,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub term_deltas: Vec<GlossaryTermEntryDelta>,
    pub rule_deltas: Vec<GlossaryConsistencyRuleDelta>,
    pub stats: GlossaryTermDeltaStats,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl GlossaryTermDeltaPatch {
    /// 判断补丁是否为无变更空补丁。
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.base_glossary_id == self.target_glossary_id
            && self.base_locale == self.target_base_locale
            && self.term_deltas.is_empty()
            && self.rule_deltas.is_empty()
    }

    /// 将增量补丁编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_GLOSSARY_TERM_DELTA_PATCH_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        encode_str(out, &self.base_glossary_id);
        encode_str(out, &self.target_glossary_id);
        encode_str(out, &self.base_locale);
        encode_str(out, &self.target_base_locale);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);

        encode_len(out, self.term_deltas.len());
        for delta in &self.term_deltas {
            encode_str(out, &delta.term_id);
            out.push(delta.op.discriminant());
            encode_opt_term_entry(out, delta.base_entry.as_ref());
            encode_opt_term_entry(out, delta.target_entry.as_ref());
        }

        encode_len(out, self.rule_deltas.len());
        for delta in &self.rule_deltas {
            encode_str(out, &delta.rule_id);
            out.push(delta.op.discriminant());
            encode_opt_consistency_rule(out, delta.base_rule.as_ref());
            encode_opt_consistency_rule(out, delta.target_rule.as_ref());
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
    pub fn validate_integrity(&self) -> Result<(), GlossaryTermDeltaError> {
        if self.schema_version != I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION {
            return Err(GlossaryTermDeltaError::UnsupportedSchemaVersion {
                expected: I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(GlossaryTermDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        validate_glossary_term_identifier("base_glossary_id", &self.base_glossary_id)?;
        validate_glossary_term_identifier("target_glossary_id", &self.target_glossary_id)?;
        validate_canonical_locale(&self.base_locale)?;
        validate_canonical_locale(&self.target_base_locale)?;

        let mut prev_term: Option<&str> = None;
        let mut terms_added = 0_usize;
        let mut terms_modified = 0_usize;
        let mut terms_removed = 0_usize;
        let mut locked_terms_modified = 0_usize;
        let mut locked_terms_removed = 0_usize;
        for delta in &self.term_deltas {
            validate_glossary_term_identifier("term_id", &delta.term_id)?;
            if let Some(prev) = prev_term {
                if delta.term_id.as_str() == prev {
                    return Err(GlossaryTermDeltaError::DuplicateDeltaKey {
                        key: format!("term:{}", delta.term_id),
                    });
                }
                if delta.term_id.as_str() < prev {
                    return Err(GlossaryTermDeltaError::NonCanonicalOrder {
                        message: format!(
                            "term_deltas key `{}` must be strictly greater than `{prev}`",
                            delta.term_id
                        ),
                    });
                }
            }
            prev_term = Some(delta.term_id.as_str());
            validate_term_delta_structure(delta)?;
            match delta.op {
                GlossaryTermDeltaOpKind::Add => terms_added += 1,
                GlossaryTermDeltaOpKind::Modify => {
                    terms_modified += 1;
                    if let Some(base) = &delta.base_entry
                        && base.lock_policy.is_locked()
                    {
                        locked_terms_modified += 1;
                    }
                }
                GlossaryTermDeltaOpKind::Remove => {
                    terms_removed += 1;
                    if let Some(base) = &delta.base_entry
                        && base.lock_policy.is_locked()
                    {
                        locked_terms_removed += 1;
                    }
                }
            }
        }

        let mut prev_rule: Option<&str> = None;
        let mut rules_added = 0_usize;
        let mut rules_modified = 0_usize;
        let mut rules_removed = 0_usize;
        for delta in &self.rule_deltas {
            validate_glossary_term_identifier("rule_id", &delta.rule_id)?;
            if let Some(prev) = prev_rule {
                if delta.rule_id.as_str() == prev {
                    return Err(GlossaryTermDeltaError::DuplicateDeltaKey {
                        key: format!("rule:{}", delta.rule_id),
                    });
                }
                if delta.rule_id.as_str() < prev {
                    return Err(GlossaryTermDeltaError::NonCanonicalOrder {
                        message: format!(
                            "rule_deltas key `{}` must be strictly greater than `{prev}`",
                            delta.rule_id
                        ),
                    });
                }
            }
            prev_rule = Some(delta.rule_id.as_str());
            validate_rule_delta_structure(delta)?;
            match delta.op {
                GlossaryTermDeltaOpKind::Add => rules_added += 1,
                GlossaryTermDeltaOpKind::Modify => rules_modified += 1,
                GlossaryTermDeltaOpKind::Remove => rules_removed += 1,
            }
        }

        let expected_net = clamp_i128_to_i64(
            i128::from(self.stats.target_total_translations)
                - i128::from(self.stats.base_total_translations),
        );
        let expected_glossary_id_changed = self.base_glossary_id != self.target_glossary_id;
        let expected_base_locale_changed = self.base_locale != self.target_base_locale;

        if self.stats.terms_added != terms_added
            || self.stats.terms_modified != terms_modified
            || self.stats.terms_removed != terms_removed
            || self.stats.rules_added != rules_added
            || self.stats.rules_modified != rules_modified
            || self.stats.rules_removed != rules_removed
            || self.stats.locked_terms_modified != locked_terms_modified
            || self.stats.locked_terms_removed != locked_terms_removed
            || self.stats.glossary_id_changed != expected_glossary_id_changed
            || self.stats.base_locale_changed != expected_base_locale_changed
            || self.stats.net_translation_delta != expected_net
        {
            return Err(GlossaryTermDeltaError::StatsMismatch {
                reason: format!(
                    "stats mismatch: expected terms=+{terms_added}/~{terms_modified}/-{terms_removed}, rules=+{rules_added}/~{rules_modified}/-{rules_removed}, locked=~{locked_terms_modified}/-{locked_terms_removed}, net_translations={expected_net}"
                ),
            });
        }

        let mut scratch = Vec::with_capacity(512);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.patch_digest_blake3 {
            return Err(GlossaryTermDeltaError::SelfDigestMismatch {
                subject: "glossary term delta patch",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, GlossaryTermDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| GlossaryTermDeltaError::Deserialize {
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
    pub fn from_json_str(raw: &str) -> Result<Self, GlossaryTermDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| GlossaryTermDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed =
            decode_patch_json(&value).map_err(|message| GlossaryTermDeltaError::Deserialize {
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
pub struct GlossaryTermDeltaVerificationReport {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub term_ops_verified: usize,
    pub rule_ops_verified: usize,
    pub approved_locked_mutations: usize,
    pub stats: GlossaryTermDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl GlossaryTermDeltaVerificationReport {
    /// 将验证报告编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_GLOSSARY_TERM_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_u64(out, self.logical_patch_version);
        out.extend_from_slice(&self.patch_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.term_ops_verified);
        encode_len(out, self.rule_ops_verified);
        encode_len(out, self.approved_locked_mutations);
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

/// 原子应用后生成的可验证、可执行逆向回滚计划。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermDeltaRollbackPlan {
    pub schema_version: u32,
    pub logical_patch_version: u64,
    #[serde(with = "hex32_serde")]
    pub forward_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub pre_apply_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub post_apply_manifest_digest_blake3: [u8; 32],
    pub inverse_patch: GlossaryTermDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl GlossaryTermDeltaRollbackPlan {
    /// 将回滚计划编码为确定性规范字节流。
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_GLOSSARY_TERM_DELTA_ROLLBACK_DIGEST_DOMAIN);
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
    pub fn validate_integrity(&self) -> Result<(), GlossaryTermDeltaError> {
        if self.schema_version != I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION {
            return Err(GlossaryTermDeltaError::UnsupportedSchemaVersion {
                expected: I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(GlossaryTermDeltaError::InvalidPatchVersion {
                version: self.logical_patch_version,
            });
        }
        self.inverse_patch.validate_integrity()?;
        if self.inverse_patch.base_manifest_digest_blake3 != self.post_apply_manifest_digest_blake3
        {
            return Err(GlossaryTermDeltaError::BaseDigestMismatch {
                expected_hex: format_hex32(&self.post_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.base_manifest_digest_hex(),
            });
        }
        if self.inverse_patch.target_manifest_digest_blake3 != self.pre_apply_manifest_digest_blake3
        {
            return Err(GlossaryTermDeltaError::TargetDigestMismatch {
                expected_hex: format_hex32(&self.pre_apply_manifest_digest_blake3),
                actual_hex: self.inverse_patch.target_manifest_digest_hex(),
            });
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.rollback_digest_blake3 {
            return Err(GlossaryTermDeltaError::SelfDigestMismatch {
                subject: "glossary term delta rollback plan",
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
    pub fn from_ron_str(raw: &str) -> Result<Self, GlossaryTermDeltaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| GlossaryTermDeltaError::Deserialize {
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
    pub fn from_json_str(raw: &str) -> Result<Self, GlossaryTermDeltaError> {
        check_payload_size(raw)?;
        let value = parse_json_str(raw).map_err(|message| GlossaryTermDeltaError::Deserialize {
            format: "JSON",
            message,
        })?;
        let parsed = decode_rollback_plan_json(&value).map_err(|message| {
            GlossaryTermDeltaError::Deserialize {
                format: "JSON",
                message,
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

/// 原子应用增量补丁的完整返回结果（验证报告 + 可执行逆向回滚计划）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlossaryTermDeltaApplyOutcome {
    pub verification: GlossaryTermDeltaVerificationReport,
    pub rollback: GlossaryTermDeltaRollbackPlan,
}

/// 校验术语表相关标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_glossary_term_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), GlossaryTermDeltaError> {
    let bytes = value.as_bytes();
    if bytes.len() < IDENTIFIER_MIN_LEN || bytes.len() > IDENTIFIER_MAX_LEN {
        return Err(GlossaryTermDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!("length must be within {IDENTIFIER_MIN_LEN}..={IDENTIFIER_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(GlossaryTermDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(GlossaryTermDeltaError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 确定性规划两版多语言术语表与翻译一致性规则清单之间的增量补丁。
pub fn plan_i18n_glossary_term_delta(
    base: &GlossaryTermManifest,
    target: &GlossaryTermManifest,
    logical_patch_version: u64,
) -> Result<GlossaryTermDeltaPatch, GlossaryTermDeltaError> {
    if logical_patch_version == 0 {
        return Err(GlossaryTermDeltaError::InvalidPatchVersion {
            version: logical_patch_version,
        });
    }
    validate_manifest_baseline(base, "base")?;
    validate_manifest_baseline(target, "target")?;

    let mut all_term_ids = BTreeSet::new();
    for id in base.terms.keys() {
        all_term_ids.insert(id.as_str());
    }
    for id in target.terms.keys() {
        all_term_ids.insert(id.as_str());
    }

    let mut term_deltas = Vec::new();
    let mut terms_added = 0_usize;
    let mut terms_modified = 0_usize;
    let mut terms_removed = 0_usize;
    let mut terms_unchanged = 0_usize;
    let mut locked_terms_modified = 0_usize;
    let mut locked_terms_removed = 0_usize;

    for term_id in all_term_ids {
        match (base.terms.get(term_id), target.terms.get(term_id)) {
            (None, Some(t)) => {
                terms_added += 1;
                term_deltas.push(GlossaryTermEntryDelta {
                    term_id: term_id.to_owned(),
                    op: GlossaryTermDeltaOpKind::Add,
                    base_entry: None,
                    target_entry: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    terms_unchanged += 1;
                } else {
                    terms_modified += 1;
                    if b.lock_policy.is_locked() {
                        locked_terms_modified += 1;
                    }
                    term_deltas.push(GlossaryTermEntryDelta {
                        term_id: term_id.to_owned(),
                        op: GlossaryTermDeltaOpKind::Modify,
                        base_entry: Some(b.clone()),
                        target_entry: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                terms_removed += 1;
                if b.lock_policy.is_locked() {
                    locked_terms_removed += 1;
                }
                term_deltas.push(GlossaryTermEntryDelta {
                    term_id: term_id.to_owned(),
                    op: GlossaryTermDeltaOpKind::Remove,
                    base_entry: Some(b.clone()),
                    target_entry: None,
                });
            }
            (None, None) => {}
        }
    }

    let mut all_rule_ids = BTreeSet::new();
    for id in base.rules.keys() {
        all_rule_ids.insert(id.as_str());
    }
    for id in target.rules.keys() {
        all_rule_ids.insert(id.as_str());
    }

    let mut rule_deltas = Vec::new();
    let mut rules_added = 0_usize;
    let mut rules_modified = 0_usize;
    let mut rules_removed = 0_usize;
    let mut rules_unchanged = 0_usize;

    for rule_id in all_rule_ids {
        match (base.rules.get(rule_id), target.rules.get(rule_id)) {
            (None, Some(t)) => {
                rules_added += 1;
                rule_deltas.push(GlossaryConsistencyRuleDelta {
                    rule_id: rule_id.to_owned(),
                    op: GlossaryTermDeltaOpKind::Add,
                    base_rule: None,
                    target_rule: Some(t.clone()),
                });
            }
            (Some(b), Some(t)) => {
                if b == t {
                    rules_unchanged += 1;
                } else {
                    rules_modified += 1;
                    rule_deltas.push(GlossaryConsistencyRuleDelta {
                        rule_id: rule_id.to_owned(),
                        op: GlossaryTermDeltaOpKind::Modify,
                        base_rule: Some(b.clone()),
                        target_rule: Some(t.clone()),
                    });
                }
            }
            (Some(b), None) => {
                rules_removed += 1;
                rule_deltas.push(GlossaryConsistencyRuleDelta {
                    rule_id: rule_id.to_owned(),
                    op: GlossaryTermDeltaOpKind::Remove,
                    base_rule: Some(b.clone()),
                    target_rule: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_total_translations = base.total_translation_count();
    let target_total_translations = target.total_translation_count();

    let stats = GlossaryTermDeltaStats {
        terms_added,
        terms_modified,
        terms_removed,
        terms_unchanged,
        rules_added,
        rules_modified,
        rules_removed,
        rules_unchanged,
        locked_terms_modified,
        locked_terms_removed,
        glossary_id_changed: base.glossary_id != target.glossary_id,
        base_locale_changed: base.base_locale != target.base_locale,
        base_total_translations,
        target_total_translations,
        net_translation_delta: clamp_i128_to_i64(
            i128::from(target_total_translations) - i128::from(base_total_translations),
        ),
    };

    let mut patch = GlossaryTermDeltaPatch {
        schema_version: I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION,
        logical_patch_version,
        base_glossary_id: base.glossary_id.clone(),
        target_glossary_id: target.glossary_id.clone(),
        base_locale: base.base_locale.clone(),
        target_base_locale: target.base_locale.clone(),
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        term_deltas,
        rule_deltas,
        stats,
        patch_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    patch.patch_digest_blake3 = patch.compute_digest_blake3_into(&mut scratch);
    Ok(patch)
}

/// 使用默认严格门禁选项对增量补丁执行离线预检（不修改当前清单）。
pub fn verify_i18n_glossary_term_delta(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
) -> Result<GlossaryTermDeltaVerificationReport, GlossaryTermDeltaError> {
    verify_i18n_glossary_term_delta_with_options(
        current,
        patch,
        &GlossaryTermDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项对增量补丁执行离线预检（不修改当前清单）。
pub fn verify_i18n_glossary_term_delta_with_options(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
    options: &GlossaryTermDeltaPreflightOptions,
) -> Result<GlossaryTermDeltaVerificationReport, GlossaryTermDeltaError> {
    let (_, report) = simulate_and_verify_delta(current, patch, options)?;
    Ok(report)
}

/// 使用默认严格门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_i18n_glossary_term_delta(
    current: &mut GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
) -> Result<GlossaryTermDeltaApplyOutcome, GlossaryTermDeltaError> {
    apply_i18n_glossary_term_delta_with_options(
        current,
        patch,
        &GlossaryTermDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项原地原子应用增量补丁（失败时零副作用保持 `current` 不变）。
pub fn apply_i18n_glossary_term_delta_with_options(
    current: &mut GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
    options: &GlossaryTermDeltaPreflightOptions,
) -> Result<GlossaryTermDeltaApplyOutcome, GlossaryTermDeltaError> {
    let (next_manifest, outcome) =
        apply_i18n_glossary_term_delta_cloned_with_options(current, patch, options)?;
    *current = next_manifest;
    Ok(outcome)
}

/// 使用默认严格门禁选项在副本上原子应用增量补丁，返回新清单与应用结果。
pub fn apply_i18n_glossary_term_delta_cloned(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
) -> Result<(GlossaryTermManifest, GlossaryTermDeltaApplyOutcome), GlossaryTermDeltaError> {
    apply_i18n_glossary_term_delta_cloned_with_options(
        current,
        patch,
        &GlossaryTermDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项在副本上原子应用增量补丁，返回新清单与包含可执行逆向回滚计划的应用结果。
pub fn apply_i18n_glossary_term_delta_cloned_with_options(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
    options: &GlossaryTermDeltaPreflightOptions,
) -> Result<(GlossaryTermManifest, GlossaryTermDeltaApplyOutcome), GlossaryTermDeltaError> {
    let (next_manifest, verification) = simulate_and_verify_delta(current, patch, options)?;
    let inverse_patch =
        plan_i18n_glossary_term_delta(&next_manifest, current, patch.logical_patch_version)?;
    let mut rollback = GlossaryTermDeltaRollbackPlan {
        schema_version: I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION,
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
        GlossaryTermDeltaApplyOutcome {
            verification,
            rollback,
        },
    ))
}

/// 原地原子执行逆向回滚计划，精确恢复至应用前基线（失败时零副作用）。
pub fn apply_i18n_glossary_term_delta_rollback(
    current: &mut GlossaryTermManifest,
    rollback: &GlossaryTermDeltaRollbackPlan,
) -> Result<GlossaryTermDeltaVerificationReport, GlossaryTermDeltaError> {
    let (restored, report) = apply_i18n_glossary_term_delta_rollback_cloned(current, rollback)?;
    *current = restored;
    Ok(report)
}

/// 在副本上原子执行逆向回滚计划，返回恢复后的清单与验证报告。
pub fn apply_i18n_glossary_term_delta_rollback_cloned(
    current: &GlossaryTermManifest,
    rollback: &GlossaryTermDeltaRollbackPlan,
) -> Result<(GlossaryTermManifest, GlossaryTermDeltaVerificationReport), GlossaryTermDeltaError> {
    rollback.validate_integrity()?;
    if current.manifest_digest_blake3 != rollback.post_apply_manifest_digest_blake3 {
        return Err(GlossaryTermDeltaError::BaseDigestMismatch {
            expected_hex: format_hex32(&rollback.post_apply_manifest_digest_blake3),
            actual_hex: current.manifest_digest_hex(),
        });
    }
    simulate_and_verify_delta(
        current,
        &rollback.inverse_patch,
        &GlossaryTermDeltaPreflightOptions::for_rollback(),
    )
}

/// 使用默认严格门禁选项执行全量离线诊断，聚合所有问题并输出带自摘要的诊断报告。
#[must_use]
pub fn diagnose_i18n_glossary_term_delta(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
) -> GlossaryTermDeltaDiagnosticReport {
    diagnose_i18n_glossary_term_delta_with_options(
        current,
        patch,
        &GlossaryTermDeltaPreflightOptions::default(),
    )
}

/// 使用显式门禁选项执行全量离线诊断，聚合所有问题并输出带自摘要的诊断报告。
#[must_use]
pub fn diagnose_i18n_glossary_term_delta_with_options(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
    options: &GlossaryTermDeltaPreflightOptions,
) -> GlossaryTermDeltaDiagnosticReport {
    let mut diagnostics = Vec::new();

    if current.schema_version != I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION {
        diagnostics.push(GlossaryTermDeltaDiagnostic {
            severity: GlossaryTermDeltaDiagnosticSeverity::Error,
            code: GlossaryTermDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.schema_version"),
            detail: format!(
                "unsupported base manifest schema version {} (expected {})",
                current.schema_version, I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !current.verify_self_digest() {
        diagnostics.push(GlossaryTermDeltaDiagnostic {
            severity: GlossaryTermDeltaDiagnosticSeverity::Error,
            code: GlossaryTermDeltaDiagnosticCode::BaseManifestInvalid,
            subject: String::from("base.manifest_digest_blake3"),
            detail: String::from("base glossary manifest self-digest verification failed"),
        });
    }

    if patch.schema_version != I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION {
        diagnostics.push(GlossaryTermDeltaDiagnostic {
            severity: GlossaryTermDeltaDiagnosticSeverity::Error,
            code: GlossaryTermDeltaDiagnosticCode::UnsupportedSchemaVersion,
            subject: String::from("patch.schema_version"),
            detail: format!(
                "unsupported delta patch schema version {} (expected {})",
                patch.schema_version, I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if patch.logical_patch_version == 0 {
        diagnostics.push(GlossaryTermDeltaDiagnostic {
            severity: GlossaryTermDeltaDiagnosticSeverity::Error,
            code: GlossaryTermDeltaDiagnosticCode::InvalidPatchVersion,
            subject: String::from("patch.logical_patch_version"),
            detail: String::from("logical_patch_version must be >= 1"),
        });
    }

    if let Err(err) = validate_glossary_term_identifier("base_glossary_id", &patch.base_glossary_id)
    {
        push_error_diagnostic(&mut diagnostics, "patch.base_glossary_id", &err);
    }
    if let Err(err) =
        validate_glossary_term_identifier("target_glossary_id", &patch.target_glossary_id)
    {
        push_error_diagnostic(&mut diagnostics, "patch.target_glossary_id", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.base_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.base_locale", &err);
    }
    if let Err(err) = validate_canonical_locale(&patch.target_base_locale) {
        push_error_diagnostic(&mut diagnostics, "patch.target_base_locale", &err);
    }
    if current.glossary_id != patch.base_glossary_id {
        diagnostics.push(GlossaryTermDeltaDiagnostic {
            severity: GlossaryTermDeltaDiagnosticSeverity::Error,
            code: GlossaryTermDeltaDiagnosticCode::BaseGlossaryIdMismatch,
            subject: String::from("base.glossary_id"),
            detail: format!(
                "expected base glossary_id `{}`, observed `{}`",
                patch.base_glossary_id, current.glossary_id
            ),
        });
    }
    if current.base_locale != patch.base_locale {
        diagnostics.push(GlossaryTermDeltaDiagnostic {
            severity: GlossaryTermDeltaDiagnosticSeverity::Error,
            code: GlossaryTermDeltaDiagnosticCode::BaseLocaleMismatch,
            subject: String::from("base.base_locale"),
            detail: format!(
                "expected base base_locale `{}`, observed `{}`",
                patch.base_locale, current.base_locale
            ),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        diagnostics.push(GlossaryTermDeltaDiagnostic {
            severity: GlossaryTermDeltaDiagnosticSeverity::Error,
            code: GlossaryTermDeltaDiagnosticCode::BaseDigestMismatch,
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
        diagnostics.push(GlossaryTermDeltaDiagnostic {
            severity: GlossaryTermDeltaDiagnosticSeverity::Error,
            code: GlossaryTermDeltaDiagnosticCode::SelfDigestMismatch,
            subject: String::from("patch.patch_digest_blake3"),
            detail: format!(
                "expected patch digest {}, computed {}",
                patch.patch_digest_hex(),
                format_hex32(&computed_patch_digest)
            ),
        });
    }

    diagnose_term_deltas(current, patch, options, &mut diagnostics);
    diagnose_rule_deltas(current, patch, &mut diagnostics);

    if diagnostics.is_empty()
        && let Err(err) = simulate_and_verify_delta(current, patch, options)
    {
        push_error_diagnostic(&mut diagnostics, "patch.simulation", &err);
    }

    diagnostics.sort();
    diagnostics.dedup();

    let mut summary = GlossaryTermDeltaDiagnosticSummary::default();
    for diag in &diagnostics {
        match diag.severity {
            GlossaryTermDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            GlossaryTermDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            GlossaryTermDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }

    let mut report = GlossaryTermDeltaDiagnosticReport {
        schema_version: I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION,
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

fn diagnose_term_deltas(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
    options: &GlossaryTermDeltaPreflightOptions,
    diagnostics: &mut Vec<GlossaryTermDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.term_deltas {
        if let Err(err) = validate_glossary_term_identifier("term_id", &delta.term_id) {
            push_error_diagnostic(diagnostics, &delta.term_id, &err);
        }
        if let Some(p) = prev {
            if delta.term_id.as_str() == p {
                diagnostics.push(GlossaryTermDeltaDiagnostic {
                    severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                    code: GlossaryTermDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: delta.term_id.clone(),
                    detail: format!("duplicate term delta `{}`", delta.term_id),
                });
            } else if delta.term_id.as_str() < p {
                diagnostics.push(GlossaryTermDeltaDiagnostic {
                    severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                    code: GlossaryTermDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.term_id.clone(),
                    detail: format!(
                        "term delta `{}` must be strictly greater than `{p}`",
                        delta.term_id
                    ),
                });
            }
        }
        prev = Some(delta.term_id.as_str());
        if let Err(err) = validate_term_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.term_id, &err);
        }
        let existing = current.terms.get(&delta.term_id);
        check_precondition_diagnostic(
            diagnostics,
            &delta.term_id,
            "glossary term",
            delta.op,
            existing,
            delta.base_entry.as_ref(),
        );
        if matches!(
            delta.op,
            GlossaryTermDeltaOpKind::Modify | GlossaryTermDeltaOpKind::Remove
        ) && let Some(base_term) = existing.or(delta.base_entry.as_ref())
            && base_term.lock_policy.is_locked()
            && !options.is_locked_mutation_approved(&delta.term_id)
        {
            diagnostics.push(GlossaryTermDeltaDiagnostic {
                severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                code: GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved,
                subject: delta.term_id.clone(),
                detail: format!(
                    "locked term `{}` (policy `{}`) cannot be {} without explicit approval",
                    delta.term_id,
                    base_term.lock_policy.as_str(),
                    delta.op.as_str()
                ),
            });
        }
    }
}

fn diagnose_rule_deltas(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
    diagnostics: &mut Vec<GlossaryTermDeltaDiagnostic>,
) {
    let mut prev: Option<&str> = None;
    for delta in &patch.rule_deltas {
        if let Err(err) = validate_glossary_term_identifier("rule_id", &delta.rule_id) {
            push_error_diagnostic(diagnostics, &delta.rule_id, &err);
        }
        if let Some(p) = prev {
            if delta.rule_id.as_str() == p {
                diagnostics.push(GlossaryTermDeltaDiagnostic {
                    severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                    code: GlossaryTermDeltaDiagnosticCode::DuplicateDeltaKey,
                    subject: delta.rule_id.clone(),
                    detail: format!("duplicate rule delta `{}`", delta.rule_id),
                });
            } else if delta.rule_id.as_str() < p {
                diagnostics.push(GlossaryTermDeltaDiagnostic {
                    severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                    code: GlossaryTermDeltaDiagnosticCode::NonCanonicalOrder,
                    subject: delta.rule_id.clone(),
                    detail: format!(
                        "rule delta `{}` must be strictly greater than `{p}`",
                        delta.rule_id
                    ),
                });
            }
        }
        prev = Some(delta.rule_id.as_str());
        if let Err(err) = validate_rule_delta_structure(delta) {
            push_error_diagnostic(diagnostics, &delta.rule_id, &err);
        }
        let existing = current.rules.get(&delta.rule_id);
        check_precondition_diagnostic(
            diagnostics,
            &delta.rule_id,
            "consistency rule",
            delta.op,
            existing,
            delta.base_rule.as_ref(),
        );
    }
}

fn check_precondition_diagnostic<T: PartialEq>(
    diagnostics: &mut Vec<GlossaryTermDeltaDiagnostic>,
    subject: &str,
    kind_label: &str,
    op: GlossaryTermDeltaOpKind,
    current_val: Option<&T>,
    expected_base: Option<&T>,
) {
    match op {
        GlossaryTermDeltaOpKind::Add if current_val.is_some() => {
            diagnostics.push(GlossaryTermDeltaDiagnostic {
                severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                code: GlossaryTermDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: format!("{kind_label} already exists before Add operation"),
            });
        }
        GlossaryTermDeltaOpKind::Modify => match (current_val, expected_base) {
            (None, _) => diagnostics.push(GlossaryTermDeltaDiagnostic {
                severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                code: GlossaryTermDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: format!("{kind_label} missing before Modify operation"),
            }),
            (Some(actual), Some(expected)) if actual != expected => {
                diagnostics.push(GlossaryTermDeltaDiagnostic {
                    severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                    code: GlossaryTermDeltaDiagnosticCode::PreconditionDrift,
                    subject: subject.to_owned(),
                    detail: format!("{kind_label} drifted from expected base before Modify"),
                });
            }
            _ => {}
        },
        GlossaryTermDeltaOpKind::Remove => match (current_val, expected_base) {
            (None, _) => diagnostics.push(GlossaryTermDeltaDiagnostic {
                severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                code: GlossaryTermDeltaDiagnosticCode::PreconditionDrift,
                subject: subject.to_owned(),
                detail: format!("{kind_label} missing before Remove operation"),
            }),
            (Some(actual), Some(expected)) if actual != expected => {
                diagnostics.push(GlossaryTermDeltaDiagnostic {
                    severity: GlossaryTermDeltaDiagnosticSeverity::Error,
                    code: GlossaryTermDeltaDiagnosticCode::PreconditionDrift,
                    subject: subject.to_owned(),
                    detail: format!("{kind_label} drifted from expected base before Remove"),
                });
            }
            _ => {}
        },
        _ => {}
    }
}

fn apply_map_delta<K: Ord + Clone, V: PartialEq + Clone>(
    staged: &mut BTreeMap<K, V>,
    key: &K,
    subject: &str,
    kind_label: &str,
    op: GlossaryTermDeltaOpKind,
    base_val: Option<&V>,
    target_val: Option<&V>,
) -> Result<(), GlossaryTermDeltaError> {
    match op {
        GlossaryTermDeltaOpKind::Add => {
            if staged.contains_key(key) {
                return Err(GlossaryTermDeltaError::PreconditionDrift {
                    subject: subject.to_owned(),
                    reason: format!("{kind_label} already exists before Add operation"),
                });
            }
            let target =
                target_val
                    .cloned()
                    .ok_or_else(|| GlossaryTermDeltaError::InvalidDeltaEntry {
                        subject: subject.to_owned(),
                        reason: format!("Add {kind_label} delta missing target value"),
                    })?;
            staged.insert(key.clone(), target);
        }
        GlossaryTermDeltaOpKind::Modify => {
            let existing =
                staged
                    .get(key)
                    .ok_or_else(|| GlossaryTermDeltaError::PreconditionDrift {
                        subject: subject.to_owned(),
                        reason: format!("{kind_label} missing before Modify operation"),
                    })?;
            let expected = base_val.ok_or_else(|| GlossaryTermDeltaError::InvalidDeltaEntry {
                subject: subject.to_owned(),
                reason: format!("Modify {kind_label} delta missing base value"),
            })?;
            if existing != expected {
                return Err(GlossaryTermDeltaError::PreconditionDrift {
                    subject: subject.to_owned(),
                    reason: format!("{kind_label} drifted from expected base before Modify"),
                });
            }
            let target =
                target_val
                    .cloned()
                    .ok_or_else(|| GlossaryTermDeltaError::InvalidDeltaEntry {
                        subject: subject.to_owned(),
                        reason: format!("Modify {kind_label} delta missing target value"),
                    })?;
            staged.insert(key.clone(), target);
        }
        GlossaryTermDeltaOpKind::Remove => {
            let existing =
                staged
                    .get(key)
                    .ok_or_else(|| GlossaryTermDeltaError::PreconditionDrift {
                        subject: subject.to_owned(),
                        reason: format!("{kind_label} missing before Remove operation"),
                    })?;
            let expected = base_val.ok_or_else(|| GlossaryTermDeltaError::InvalidDeltaEntry {
                subject: subject.to_owned(),
                reason: format!("Remove {kind_label} delta missing base value"),
            })?;
            if existing != expected {
                return Err(GlossaryTermDeltaError::PreconditionDrift {
                    subject: subject.to_owned(),
                    reason: format!("{kind_label} drifted from expected base before Remove"),
                });
            }
            staged.remove(key);
        }
    }
    Ok(())
}

fn simulate_and_verify_delta(
    current: &GlossaryTermManifest,
    patch: &GlossaryTermDeltaPatch,
    options: &GlossaryTermDeltaPreflightOptions,
) -> Result<(GlossaryTermManifest, GlossaryTermDeltaVerificationReport), GlossaryTermDeltaError> {
    validate_manifest_baseline(current, "current")?;
    patch.validate_integrity()?;

    if current.glossary_id != patch.base_glossary_id {
        return Err(GlossaryTermDeltaError::BaseGlossaryIdMismatch {
            expected: patch.base_glossary_id.clone(),
            actual: current.glossary_id.clone(),
        });
    }
    if current.base_locale != patch.base_locale {
        return Err(GlossaryTermDeltaError::BaseLocaleMismatch {
            expected: patch.base_locale.clone(),
            actual: current.base_locale.clone(),
        });
    }
    if current.manifest_digest_blake3 != patch.base_manifest_digest_blake3 {
        return Err(GlossaryTermDeltaError::BaseDigestMismatch {
            expected_hex: patch.base_manifest_digest_hex(),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let mut staged_terms = current.terms.clone();
    let mut approved_locked_mutations = 0_usize;
    for delta in &patch.term_deltas {
        if matches!(
            delta.op,
            GlossaryTermDeltaOpKind::Modify | GlossaryTermDeltaOpKind::Remove
        ) && let Some(existing) = staged_terms.get(&delta.term_id)
            && existing.lock_policy.is_locked()
        {
            if !options.is_locked_mutation_approved(&delta.term_id) {
                return Err(GlossaryTermDeltaError::LockedTermMutationUnapproved {
                    term_id: delta.term_id.clone(),
                    lock_policy: existing.lock_policy,
                    op: delta.op,
                    reason: String::from(
                        "locked term cannot be modified or removed without explicit approval",
                    ),
                });
            }
            approved_locked_mutations += 1;
        }
        apply_map_delta(
            &mut staged_terms,
            &delta.term_id,
            &delta.term_id,
            "glossary term",
            delta.op,
            delta.base_entry.as_ref(),
            delta.target_entry.as_ref(),
        )?;
    }

    let mut staged_rules = current.rules.clone();
    for delta in &patch.rule_deltas {
        apply_map_delta(
            &mut staged_rules,
            &delta.rule_id,
            &delta.rule_id,
            "consistency rule",
            delta.op,
            delta.base_rule.as_ref(),
            delta.target_rule.as_ref(),
        )?;
    }

    let next_manifest = GlossaryTermManifest::builder()
        .with_glossary_id(patch.target_glossary_id.clone())
        .with_base_locale(patch.target_base_locale.clone())
        .add_terms(staged_terms.into_values())
        .add_rules(staged_rules.into_values())
        .build()?;

    if next_manifest.manifest_digest_blake3 != patch.target_manifest_digest_blake3 {
        return Err(GlossaryTermDeltaError::TargetDigestMismatch {
            expected_hex: patch.target_manifest_digest_hex(),
            actual_hex: next_manifest.manifest_digest_hex(),
        });
    }

    let mut report = GlossaryTermDeltaVerificationReport {
        schema_version: I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION,
        logical_patch_version: patch.logical_patch_version,
        patch_digest_blake3: patch.patch_digest_blake3,
        actual_base_digest_blake3: current.manifest_digest_blake3,
        simulated_target_digest_blake3: next_manifest.manifest_digest_blake3,
        term_ops_verified: patch.term_deltas.len(),
        rule_ops_verified: patch.rule_deltas.len(),
        approved_locked_mutations,
        stats: patch.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_manifest, report))
}

fn push_error_diagnostic(
    diagnostics: &mut Vec<GlossaryTermDeltaDiagnostic>,
    subject: &str,
    err: &GlossaryTermDeltaError,
) {
    let code = match err {
        GlossaryTermDeltaError::UnsupportedSchemaVersion { .. } => {
            GlossaryTermDeltaDiagnosticCode::UnsupportedSchemaVersion
        }
        GlossaryTermDeltaError::InvalidPatchVersion { .. } => {
            GlossaryTermDeltaDiagnosticCode::InvalidPatchVersion
        }
        GlossaryTermDeltaError::BaseManifestInvalid { .. } => {
            GlossaryTermDeltaDiagnosticCode::BaseManifestInvalid
        }
        GlossaryTermDeltaError::BaseGlossaryIdMismatch { .. } => {
            GlossaryTermDeltaDiagnosticCode::BaseGlossaryIdMismatch
        }
        GlossaryTermDeltaError::BaseLocaleMismatch { .. } => {
            GlossaryTermDeltaDiagnosticCode::BaseLocaleMismatch
        }
        GlossaryTermDeltaError::BaseDigestMismatch { .. } => {
            GlossaryTermDeltaDiagnosticCode::BaseDigestMismatch
        }
        GlossaryTermDeltaError::TargetDigestMismatch { .. } => {
            GlossaryTermDeltaDiagnosticCode::TargetDigestMismatch
        }
        GlossaryTermDeltaError::SelfDigestMismatch { .. } => {
            GlossaryTermDeltaDiagnosticCode::SelfDigestMismatch
        }
        GlossaryTermDeltaError::InvalidIdentifier { .. } => {
            GlossaryTermDeltaDiagnosticCode::InvalidIdentifier
        }
        GlossaryTermDeltaError::InvalidLocale { .. } => {
            GlossaryTermDeltaDiagnosticCode::InvalidLocale
        }
        GlossaryTermDeltaError::InvalidTermEntry { .. } => {
            GlossaryTermDeltaDiagnosticCode::InvalidTermEntry
        }
        GlossaryTermDeltaError::ForbiddenTermViolation { .. } => {
            GlossaryTermDeltaDiagnosticCode::ForbiddenTermViolation
        }
        GlossaryTermDeltaError::TermConflict { .. } => {
            GlossaryTermDeltaDiagnosticCode::TermConflict
        }
        GlossaryTermDeltaError::InvalidConsistencyRule { .. } => {
            GlossaryTermDeltaDiagnosticCode::InvalidConsistencyRule
        }
        GlossaryTermDeltaError::LockedTermMutationUnapproved { .. } => {
            GlossaryTermDeltaDiagnosticCode::LockedTermMutationUnapproved
        }
        GlossaryTermDeltaError::LimitExceeded { .. } => {
            GlossaryTermDeltaDiagnosticCode::LimitExceeded
        }
        GlossaryTermDeltaError::DuplicateDeltaKey { .. } => {
            GlossaryTermDeltaDiagnosticCode::DuplicateDeltaKey
        }
        GlossaryTermDeltaError::NonCanonicalOrder { .. } => {
            GlossaryTermDeltaDiagnosticCode::NonCanonicalOrder
        }
        GlossaryTermDeltaError::PreconditionDrift { .. } => {
            GlossaryTermDeltaDiagnosticCode::PreconditionDrift
        }
        GlossaryTermDeltaError::StatsMismatch { .. } => {
            GlossaryTermDeltaDiagnosticCode::StatsMismatch
        }
        GlossaryTermDeltaError::InvalidDeltaEntry { .. }
        | GlossaryTermDeltaError::SizeLimitExceeded { .. }
        | GlossaryTermDeltaError::Deserialize { .. } => {
            GlossaryTermDeltaDiagnosticCode::InvalidDeltaEntry
        }
    };
    diagnostics.push(GlossaryTermDeltaDiagnostic {
        severity: GlossaryTermDeltaDiagnosticSeverity::Error,
        code,
        subject: subject.to_owned(),
        detail: err.to_string(),
    });
}

fn validate_manifest_baseline(
    manifest: &GlossaryTermManifest,
    label: &str,
) -> Result<(), GlossaryTermDeltaError> {
    if manifest.schema_version != I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION {
        return Err(GlossaryTermDeltaError::BaseManifestInvalid {
            reason: format!(
                "{label} manifest schema version {} != expected {}",
                manifest.schema_version, I18N_GLOSSARY_TERM_DELTA_SCHEMA_VERSION
            ),
        });
    }
    if !manifest.verify_self_digest() {
        return Err(GlossaryTermDeltaError::BaseManifestInvalid {
            reason: format!("{label} manifest self-digest mismatch"),
        });
    }
    validate_manifest_semantics(manifest)
}

fn validate_manifest_semantics(
    manifest: &GlossaryTermManifest,
) -> Result<(), GlossaryTermDeltaError> {
    validate_glossary_term_identifier("glossary_id", &manifest.glossary_id)?;
    validate_canonical_locale(&manifest.base_locale)?;

    if manifest.terms.len() > MAX_TERMS {
        return Err(GlossaryTermDeltaError::LimitExceeded {
            field: "terms",
            actual: manifest.terms.len(),
            max_allowed: MAX_TERMS,
        });
    }
    for (key, term) in &manifest.terms {
        term.validate()?;
        if key != &term.term_id {
            return Err(GlossaryTermDeltaError::InvalidTermEntry {
                term_id: key.clone(),
                reason: format!(
                    "map key `{key}` does not match entry.term_id `{}`",
                    term.term_id
                ),
            });
        }
    }

    // 跨术语源/目标冲突校验：同 (source_locale, source_text) 且领域重叠时，锁定策略与共享语言译文不得冲突。
    let mut by_source: BTreeMap<(&str, &str), Vec<&GlossaryTermEntry>> = BTreeMap::new();
    for term in manifest.terms.values() {
        let group = by_source
            .entry((term.source_locale.as_str(), term.source_text.as_str()))
            .or_default();
        for existing in group.iter() {
            if domains_overlap(&existing.domain_tags, &term.domain_tags) {
                if existing.lock_policy != term.lock_policy {
                    return Err(GlossaryTermDeltaError::TermConflict {
                        existing_term_id: existing.term_id.clone(),
                        conflicting_term_id: term.term_id.clone(),
                        source_locale: term.source_locale.clone(),
                        source_text: term.source_text.clone(),
                        reason: format!(
                            "conflicting lock_policy: `{}` vs `{}` in overlapping domain scope",
                            existing.lock_policy.as_str(),
                            term.lock_policy.as_str()
                        ),
                    });
                }
                for (loc, existing_tr) in &existing.target_translations {
                    if let Some(other_tr) = term.target_translations.get(loc)
                        && existing_tr != other_tr
                    {
                        return Err(GlossaryTermDeltaError::TermConflict {
                            existing_term_id: existing.term_id.clone(),
                            conflicting_term_id: term.term_id.clone(),
                            source_locale: term.source_locale.clone(),
                            source_text: term.source_text.clone(),
                            reason: format!(
                                "conflicting `{loc}` translation: `{existing_tr}` vs `{other_tr}` in overlapping domain scope"
                            ),
                        });
                    }
                }
            }
        }
        group.push(term);
    }

    if manifest.rules.len() > MAX_RULES {
        return Err(GlossaryTermDeltaError::LimitExceeded {
            field: "rules",
            actual: manifest.rules.len(),
            max_allowed: MAX_RULES,
        });
    }
    for (key, rule) in &manifest.rules {
        rule.validate()?;
        if key != &rule.rule_id {
            return Err(GlossaryTermDeltaError::InvalidConsistencyRule {
                rule_id: key.clone(),
                reason: format!(
                    "map key `{key}` does not match rule.rule_id `{}`",
                    rule.rule_id
                ),
            });
        }
    }

    Ok(())
}

fn validate_term_delta_structure(
    delta: &GlossaryTermEntryDelta,
) -> Result<(), GlossaryTermDeltaError> {
    match delta.op {
        GlossaryTermDeltaOpKind::Add => {
            if delta.base_entry.is_some() || delta.target_entry.is_none() {
                return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
                    subject: delta.term_id.clone(),
                    reason: String::from(
                        "Add term delta must have base_entry=None and target_entry=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_entry {
                validate_term_entry_key(target, &delta.term_id)?;
            }
        }
        GlossaryTermDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_entry, &delta.target_entry) else {
                return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
                    subject: delta.term_id.clone(),
                    reason: String::from(
                        "Modify term delta must include both base_entry and target_entry",
                    ),
                });
            };
            validate_term_entry_key(base, &delta.term_id)?;
            validate_term_entry_key(target, &delta.term_id)?;
            if base == target {
                return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
                    subject: delta.term_id.clone(),
                    reason: String::from(
                        "Modify term delta base_entry and target_entry must differ",
                    ),
                });
            }
        }
        GlossaryTermDeltaOpKind::Remove => {
            if delta.base_entry.is_none() || delta.target_entry.is_some() {
                return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
                    subject: delta.term_id.clone(),
                    reason: String::from(
                        "Remove term delta must have base_entry=Some and target_entry=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_entry {
                validate_term_entry_key(base, &delta.term_id)?;
            }
        }
    }
    Ok(())
}

fn validate_term_entry_key(
    entry: &GlossaryTermEntry,
    expected_term_id: &str,
) -> Result<(), GlossaryTermDeltaError> {
    if entry.term_id != expected_term_id {
        return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
            subject: expected_term_id.to_owned(),
            reason: format!(
                "term entry term_id `{}` mismatches delta key `{expected_term_id}`",
                entry.term_id
            ),
        });
    }
    entry.validate()
}

fn validate_rule_delta_structure(
    delta: &GlossaryConsistencyRuleDelta,
) -> Result<(), GlossaryTermDeltaError> {
    match delta.op {
        GlossaryTermDeltaOpKind::Add => {
            if delta.base_rule.is_some() || delta.target_rule.is_none() {
                return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
                    subject: delta.rule_id.clone(),
                    reason: String::from(
                        "Add rule delta must have base_rule=None and target_rule=Some",
                    ),
                });
            }
            if let Some(target) = &delta.target_rule {
                validate_rule_key(target, &delta.rule_id)?;
            }
        }
        GlossaryTermDeltaOpKind::Modify => {
            let (Some(base), Some(target)) = (&delta.base_rule, &delta.target_rule) else {
                return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
                    subject: delta.rule_id.clone(),
                    reason: String::from(
                        "Modify rule delta must include both base_rule and target_rule",
                    ),
                });
            };
            validate_rule_key(base, &delta.rule_id)?;
            validate_rule_key(target, &delta.rule_id)?;
            if base == target {
                return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
                    subject: delta.rule_id.clone(),
                    reason: String::from("Modify rule delta base_rule and target_rule must differ"),
                });
            }
        }
        GlossaryTermDeltaOpKind::Remove => {
            if delta.base_rule.is_none() || delta.target_rule.is_some() {
                return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
                    subject: delta.rule_id.clone(),
                    reason: String::from(
                        "Remove rule delta must have base_rule=Some and target_rule=None",
                    ),
                });
            }
            if let Some(base) = &delta.base_rule {
                validate_rule_key(base, &delta.rule_id)?;
            }
        }
    }
    Ok(())
}

fn validate_rule_key(
    rule: &GlossaryConsistencyRule,
    expected_rule_id: &str,
) -> Result<(), GlossaryTermDeltaError> {
    if rule.rule_id != expected_rule_id {
        return Err(GlossaryTermDeltaError::InvalidDeltaEntry {
            subject: expected_rule_id.to_owned(),
            reason: format!(
                "rule rule_id `{}` mismatches delta key `{expected_rule_id}`",
                rule.rule_id
            ),
        });
    }
    rule.validate()
}

fn validate_domain_tags(
    tags: &BTreeSet<String>,
    owner_id: &str,
    is_term: bool,
) -> Result<(), GlossaryTermDeltaError> {
    if tags.len() > MAX_DOMAIN_TAGS_PER_ITEM {
        return Err(GlossaryTermDeltaError::LimitExceeded {
            field: if is_term {
                "term.domain_tags"
            } else {
                "rule.domain_tags"
            },
            actual: tags.len(),
            max_allowed: MAX_DOMAIN_TAGS_PER_ITEM,
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_DOMAIN_TAG_LEN
            || tag.chars().any(char::is_control)
            || tag.trim() != tag
        {
            let reason = format!(
                "domain tag must be trimmed, non-empty, <= {MAX_DOMAIN_TAG_LEN} bytes, and contain no control characters"
            );
            return if is_term {
                Err(GlossaryTermDeltaError::InvalidTermEntry {
                    term_id: owner_id.to_owned(),
                    reason,
                })
            } else {
                Err(GlossaryTermDeltaError::InvalidConsistencyRule {
                    rule_id: owner_id.to_owned(),
                    reason,
                })
            };
        }
    }
    Ok(())
}

fn domains_overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> bool {
    if a.is_empty() || b.is_empty() {
        return true;
    }
    a.iter().any(|tag| b.contains(tag))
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

fn check_payload_size(raw: &str) -> Result<(), GlossaryTermDeltaError> {
    if raw.len() > MAX_I18N_GLOSSARY_TERM_DELTA_BYTES {
        return Err(GlossaryTermDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_I18N_GLOSSARY_TERM_DELTA_BYTES,
        });
    }
    Ok(())
}

fn normalize_delta_locale(raw: &str) -> Result<String, GlossaryTermDeltaError> {
    if raw.trim().len() > MAX_I18N_LOCALE_LEN {
        return Err(GlossaryTermDeltaError::InvalidLocale {
            locale: raw.to_owned(),
            reason: format!("locale tag exceeds max length {MAX_I18N_LOCALE_LEN}"),
        });
    }
    normalize_locale_tag(raw).map_err(|err| GlossaryTermDeltaError::InvalidLocale {
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_canonical_locale(raw: &str) -> Result<(), GlossaryTermDeltaError> {
    let normalized = normalize_delta_locale(raw)?;
    if normalized != raw {
        return Err(GlossaryTermDeltaError::InvalidLocale {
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

fn encode_str_set(out: &mut Vec<u8>, items: &BTreeSet<String>) {
    encode_len(out, items.len());
    for item in items {
        encode_str(out, item);
    }
}

fn encode_term_entry(out: &mut Vec<u8>, entry: &GlossaryTermEntry) {
    encode_str(out, &entry.term_id);
    encode_str(out, &entry.source_locale);
    encode_str(out, &entry.source_text);
    encode_len(out, entry.target_translations.len());
    for (loc, text) in &entry.target_translations {
        encode_str(out, loc);
        encode_str(out, text);
    }
    out.push(entry.lock_policy.discriminant());
    encode_len(out, entry.forbidden_terms.len());
    for (loc, phrases) in &entry.forbidden_terms {
        encode_str(out, loc);
        encode_str_set(out, phrases);
    }
    encode_str_set(out, &entry.ambiguous_terms);
    encode_str_set(out, &entry.domain_tags);
    encode_str(out, &entry.notes);
}

fn encode_opt_term_entry(out: &mut Vec<u8>, entry: Option<&GlossaryTermEntry>) {
    match entry {
        Some(v) => {
            out.push(1);
            encode_term_entry(out, v);
        }
        None => out.push(0),
    }
}

fn encode_consistency_rule(out: &mut Vec<u8>, rule: &GlossaryConsistencyRule) {
    encode_str(out, &rule.rule_id);
    out.push(rule.kind.discriminant());
    out.push(rule.severity.discriminant());
    out.push(u8::from(rule.enabled));
    encode_str_set(out, &rule.target_locales);
    encode_str_set(out, &rule.domain_tags);
    encode_str(out, &rule.description);
}

fn encode_opt_consistency_rule(out: &mut Vec<u8>, rule: Option<&GlossaryConsistencyRule>) {
    match rule {
        Some(v) => {
            out.push(1);
            encode_consistency_rule(out, v);
        }
        None => out.push(0),
    }
}

fn encode_delta_stats(out: &mut Vec<u8>, stats: &GlossaryTermDeltaStats) {
    encode_len(out, stats.terms_added);
    encode_len(out, stats.terms_modified);
    encode_len(out, stats.terms_removed);
    encode_len(out, stats.terms_unchanged);
    encode_len(out, stats.rules_added);
    encode_len(out, stats.rules_modified);
    encode_len(out, stats.rules_removed);
    encode_len(out, stats.rules_unchanged);
    encode_len(out, stats.locked_terms_modified);
    encode_len(out, stats.locked_terms_removed);
    out.push(u8::from(stats.glossary_id_changed));
    out.push(u8::from(stats.base_locale_changed));
    encode_u64(out, stats.base_total_translations);
    encode_u64(out, stats.target_total_translations);
    encode_i64(out, stats.net_translation_delta);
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

fn write_str_set_json(writer: &mut JsonWriter<'_>, items: &BTreeSet<String>) {
    writer.begin_array();
    for (idx, item) in items.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.write_str(item);
    }
    writer.end_array(items.is_empty());
}

fn write_str_map_json(writer: &mut JsonWriter<'_>, map: &BTreeMap<String, String>) {
    writer.begin_object();
    for (idx, (k, v)) in map.iter().enumerate() {
        writer.field(k, idx == 0);
        writer.write_str(v);
    }
    writer.end_object(map.is_empty());
}

fn write_str_set_map_json(writer: &mut JsonWriter<'_>, map: &BTreeMap<String, BTreeSet<String>>) {
    writer.begin_object();
    for (idx, (k, v)) in map.iter().enumerate() {
        writer.field(k, idx == 0);
        write_str_set_json(writer, v);
    }
    writer.end_object(map.is_empty());
}

fn write_term_entry_json(writer: &mut JsonWriter<'_>, entry: &GlossaryTermEntry) {
    writer.begin_object();
    writer.field("term_id", true);
    writer.write_str(&entry.term_id);
    writer.field("source_locale", false);
    writer.write_str(&entry.source_locale);
    writer.field("source_text", false);
    writer.write_str(&entry.source_text);
    writer.field("target_translations", false);
    write_str_map_json(writer, &entry.target_translations);
    writer.field("lock_policy", false);
    writer.write_str(entry.lock_policy.as_str());
    writer.field("forbidden_terms", false);
    write_str_set_map_json(writer, &entry.forbidden_terms);
    writer.field("ambiguous_terms", false);
    write_str_set_json(writer, &entry.ambiguous_terms);
    writer.field("domain_tags", false);
    write_str_set_json(writer, &entry.domain_tags);
    writer.field("notes", false);
    writer.write_str(&entry.notes);
    writer.end_object(false);
}

fn write_consistency_rule_json(writer: &mut JsonWriter<'_>, rule: &GlossaryConsistencyRule) {
    writer.begin_object();
    writer.field("rule_id", true);
    writer.write_str(&rule.rule_id);
    writer.field("kind", false);
    writer.write_str(rule.kind.as_str());
    writer.field("severity", false);
    writer.write_str(rule.severity.as_str());
    writer.field("enabled", false);
    writer.write_bool(rule.enabled);
    writer.field("target_locales", false);
    write_str_set_json(writer, &rule.target_locales);
    writer.field("domain_tags", false);
    write_str_set_json(writer, &rule.domain_tags);
    writer.field("description", false);
    writer.write_str(&rule.description);
    writer.end_object(false);
}

fn write_manifest_json(writer: &mut JsonWriter<'_>, manifest: &GlossaryTermManifest) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(manifest.schema_version);
    writer.field("glossary_id", false);
    writer.write_str(&manifest.glossary_id);
    writer.field("base_locale", false);
    writer.write_str(&manifest.base_locale);

    writer.field("terms", false);
    writer.begin_object();
    for (idx, (key, entry)) in manifest.terms.iter().enumerate() {
        writer.field(key, idx == 0);
        write_term_entry_json(writer, entry);
    }
    writer.end_object(manifest.terms.is_empty());

    writer.field("rules", false);
    writer.begin_object();
    for (idx, (key, rule)) in manifest.rules.iter().enumerate() {
        writer.field(key, idx == 0);
        write_consistency_rule_json(writer, rule);
    }
    writer.end_object(manifest.rules.is_empty());

    writer.field("manifest_digest_blake3", false);
    writer.write_hex32(&manifest.manifest_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &GlossaryTermDeltaStats) {
    writer.begin_object();
    writer.field("terms_added", true);
    writer.write_usize(stats.terms_added);
    writer.field("terms_modified", false);
    writer.write_usize(stats.terms_modified);
    writer.field("terms_removed", false);
    writer.write_usize(stats.terms_removed);
    writer.field("terms_unchanged", false);
    writer.write_usize(stats.terms_unchanged);
    writer.field("rules_added", false);
    writer.write_usize(stats.rules_added);
    writer.field("rules_modified", false);
    writer.write_usize(stats.rules_modified);
    writer.field("rules_removed", false);
    writer.write_usize(stats.rules_removed);
    writer.field("rules_unchanged", false);
    writer.write_usize(stats.rules_unchanged);
    writer.field("locked_terms_modified", false);
    writer.write_usize(stats.locked_terms_modified);
    writer.field("locked_terms_removed", false);
    writer.write_usize(stats.locked_terms_removed);
    writer.field("glossary_id_changed", false);
    writer.write_bool(stats.glossary_id_changed);
    writer.field("base_locale_changed", false);
    writer.write_bool(stats.base_locale_changed);
    writer.field("base_total_translations", false);
    writer.write_u64(stats.base_total_translations);
    writer.field("target_total_translations", false);
    writer.write_u64(stats.target_total_translations);
    writer.field("net_translation_delta", false);
    writer.write_i64(stats.net_translation_delta);
    writer.end_object(false);
}

fn write_patch_json(writer: &mut JsonWriter<'_>, patch: &GlossaryTermDeltaPatch) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u32(patch.schema_version);
    writer.field("logical_patch_version", false);
    writer.write_u64(patch.logical_patch_version);
    writer.field("base_glossary_id", false);
    writer.write_str(&patch.base_glossary_id);
    writer.field("target_glossary_id", false);
    writer.write_str(&patch.target_glossary_id);
    writer.field("base_locale", false);
    writer.write_str(&patch.base_locale);
    writer.field("target_base_locale", false);
    writer.write_str(&patch.target_base_locale);
    writer.field("base_manifest_digest_blake3", false);
    writer.write_hex32(&patch.base_manifest_digest_blake3);
    writer.field("target_manifest_digest_blake3", false);
    writer.write_hex32(&patch.target_manifest_digest_blake3);

    writer.field("term_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.term_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("term_id", true);
        writer.write_str(&delta.term_id);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_entry", false);
        match &delta.base_entry {
            Some(entry) => write_term_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_entry", false);
        match &delta.target_entry {
            Some(entry) => write_term_entry_json(writer, entry),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.term_deltas.is_empty());

    writer.field("rule_deltas", false);
    writer.begin_array();
    for (idx, delta) in patch.rule_deltas.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("rule_id", true);
        writer.write_str(&delta.rule_id);
        writer.field("op", false);
        writer.write_str(delta.op.as_str());
        writer.field("base_rule", false);
        match &delta.base_rule {
            Some(rule) => write_consistency_rule_json(writer, rule),
            None => writer.buf.push_str("null"),
        }
        writer.field("target_rule", false);
        match &delta.target_rule {
            Some(rule) => write_consistency_rule_json(writer, rule),
            None => writer.buf.push_str("null"),
        }
        writer.end_object(false);
    }
    writer.end_array(patch.rule_deltas.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &patch.stats);
    writer.field("patch_digest_blake3", false);
    writer.write_hex32(&patch.patch_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &GlossaryTermDeltaVerificationReport,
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
    writer.field("term_ops_verified", false);
    writer.write_usize(report.term_ops_verified);
    writer.field("rule_ops_verified", false);
    writer.write_usize(report.rule_ops_verified);
    writer.field("approved_locked_mutations", false);
    writer.write_usize(report.approved_locked_mutations);
    writer.field("stats", false);
    write_stats_json(writer, &report.stats);
    writer.field("report_digest_blake3", false);
    writer.write_hex32(&report.report_digest_blake3);
    writer.end_object(false);
}

fn write_rollback_plan_json(writer: &mut JsonWriter<'_>, plan: &GlossaryTermDeltaRollbackPlan) {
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
    report: &GlossaryTermDeltaDiagnosticReport,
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
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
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
                    break;
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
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

fn decode_str_set_json(value: &JsonValue, field: &str) -> Result<BTreeSet<String>, String> {
    let arr = expect_array(value, field)?;
    let mut out = BTreeSet::new();
    for item in arr {
        out.insert(expect_str(item, field)?.to_owned());
    }
    Ok(out)
}

fn decode_str_map_json(value: &JsonValue, field: &str) -> Result<BTreeMap<String, String>, String> {
    let obj = expect_object(value, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), expect_str(v, field)?.to_owned());
    }
    Ok(out)
}

fn decode_str_set_map_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let obj = expect_object(value, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), decode_str_set_json(v, field)?);
    }
    Ok(out)
}

fn decode_term_entry_json(value: &JsonValue) -> Result<GlossaryTermEntry, String> {
    let obj = expect_object(value, "GlossaryTermEntry")?;
    check_allowed_fields(
        obj,
        &[
            "term_id",
            "source_locale",
            "source_text",
            "target_translations",
            "lock_policy",
            "forbidden_terms",
            "ambiguous_terms",
            "domain_tags",
            "notes",
        ],
        "GlossaryTermEntry",
    )?;
    Ok(GlossaryTermEntry {
        term_id: expect_str(req_field(obj, "term_id", "GlossaryTermEntry")?, "term_id")?.to_owned(),
        source_locale: expect_str(
            req_field(obj, "source_locale", "GlossaryTermEntry")?,
            "source_locale",
        )?
        .to_owned(),
        source_text: expect_str(
            req_field(obj, "source_text", "GlossaryTermEntry")?,
            "source_text",
        )?
        .to_owned(),
        target_translations: decode_str_map_json(
            req_field(obj, "target_translations", "GlossaryTermEntry")?,
            "target_translations",
        )?,
        lock_policy: GlossaryTermLockPolicy::parse_str(expect_str(
            req_field(obj, "lock_policy", "GlossaryTermEntry")?,
            "lock_policy",
        )?)?,
        forbidden_terms: decode_str_set_map_json(
            req_field(obj, "forbidden_terms", "GlossaryTermEntry")?,
            "forbidden_terms",
        )?,
        ambiguous_terms: decode_str_set_json(
            req_field(obj, "ambiguous_terms", "GlossaryTermEntry")?,
            "ambiguous_terms",
        )?,
        domain_tags: decode_str_set_json(
            req_field(obj, "domain_tags", "GlossaryTermEntry")?,
            "domain_tags",
        )?,
        notes: expect_str(req_field(obj, "notes", "GlossaryTermEntry")?, "notes")?.to_owned(),
    })
}

fn decode_consistency_rule_json(value: &JsonValue) -> Result<GlossaryConsistencyRule, String> {
    let obj = expect_object(value, "GlossaryConsistencyRule")?;
    check_allowed_fields(
        obj,
        &[
            "rule_id",
            "kind",
            "severity",
            "enabled",
            "target_locales",
            "domain_tags",
            "description",
        ],
        "GlossaryConsistencyRule",
    )?;
    Ok(GlossaryConsistencyRule {
        rule_id: expect_str(
            req_field(obj, "rule_id", "GlossaryConsistencyRule")?,
            "rule_id",
        )?
        .to_owned(),
        kind: GlossaryRuleKind::parse_str(expect_str(
            req_field(obj, "kind", "GlossaryConsistencyRule")?,
            "kind",
        )?)?,
        severity: GlossaryRuleSeverity::parse_str(expect_str(
            req_field(obj, "severity", "GlossaryConsistencyRule")?,
            "severity",
        )?)?,
        enabled: expect_bool(
            req_field(obj, "enabled", "GlossaryConsistencyRule")?,
            "enabled",
        )?,
        target_locales: decode_str_set_json(
            req_field(obj, "target_locales", "GlossaryConsistencyRule")?,
            "target_locales",
        )?,
        domain_tags: decode_str_set_json(
            req_field(obj, "domain_tags", "GlossaryConsistencyRule")?,
            "domain_tags",
        )?,
        description: expect_str(
            req_field(obj, "description", "GlossaryConsistencyRule")?,
            "description",
        )?
        .to_owned(),
    })
}

fn decode_manifest_json(value: &JsonValue) -> Result<GlossaryTermManifest, String> {
    let obj = expect_object(value, "GlossaryTermManifest")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "glossary_id",
            "base_locale",
            "terms",
            "rules",
            "manifest_digest_blake3",
        ],
        "GlossaryTermManifest",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "GlossaryTermManifest")?,
        "schema_version",
    )?;
    let glossary_id = expect_str(
        req_field(obj, "glossary_id", "GlossaryTermManifest")?,
        "glossary_id",
    )?
    .to_owned();
    let base_locale = expect_str(
        req_field(obj, "base_locale", "GlossaryTermManifest")?,
        "base_locale",
    )?
    .to_owned();

    let terms_obj = expect_object(req_field(obj, "terms", "GlossaryTermManifest")?, "terms")?;
    let mut terms = BTreeMap::new();
    for (k, v) in terms_obj {
        terms.insert(k.clone(), decode_term_entry_json(v)?);
    }

    let rules_obj = expect_object(req_field(obj, "rules", "GlossaryTermManifest")?, "rules")?;
    let mut rules = BTreeMap::new();
    for (k, v) in rules_obj {
        rules.insert(k.clone(), decode_consistency_rule_json(v)?);
    }

    let manifest_digest_blake3 = expect_hash32(
        req_field(obj, "manifest_digest_blake3", "GlossaryTermManifest")?,
        "manifest_digest_blake3",
    )?;

    Ok(GlossaryTermManifest {
        schema_version,
        glossary_id,
        base_locale,
        terms,
        rules,
        manifest_digest_blake3,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<GlossaryTermDeltaStats, String> {
    let obj = expect_object(value, "GlossaryTermDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "terms_added",
            "terms_modified",
            "terms_removed",
            "terms_unchanged",
            "rules_added",
            "rules_modified",
            "rules_removed",
            "rules_unchanged",
            "locked_terms_modified",
            "locked_terms_removed",
            "glossary_id_changed",
            "base_locale_changed",
            "base_total_translations",
            "target_total_translations",
            "net_translation_delta",
        ],
        "GlossaryTermDeltaStats",
    )?;
    Ok(GlossaryTermDeltaStats {
        terms_added: expect_usize(
            req_field(obj, "terms_added", "GlossaryTermDeltaStats")?,
            "terms_added",
        )?,
        terms_modified: expect_usize(
            req_field(obj, "terms_modified", "GlossaryTermDeltaStats")?,
            "terms_modified",
        )?,
        terms_removed: expect_usize(
            req_field(obj, "terms_removed", "GlossaryTermDeltaStats")?,
            "terms_removed",
        )?,
        terms_unchanged: expect_usize(
            req_field(obj, "terms_unchanged", "GlossaryTermDeltaStats")?,
            "terms_unchanged",
        )?,
        rules_added: expect_usize(
            req_field(obj, "rules_added", "GlossaryTermDeltaStats")?,
            "rules_added",
        )?,
        rules_modified: expect_usize(
            req_field(obj, "rules_modified", "GlossaryTermDeltaStats")?,
            "rules_modified",
        )?,
        rules_removed: expect_usize(
            req_field(obj, "rules_removed", "GlossaryTermDeltaStats")?,
            "rules_removed",
        )?,
        rules_unchanged: expect_usize(
            req_field(obj, "rules_unchanged", "GlossaryTermDeltaStats")?,
            "rules_unchanged",
        )?,
        locked_terms_modified: expect_usize(
            req_field(obj, "locked_terms_modified", "GlossaryTermDeltaStats")?,
            "locked_terms_modified",
        )?,
        locked_terms_removed: expect_usize(
            req_field(obj, "locked_terms_removed", "GlossaryTermDeltaStats")?,
            "locked_terms_removed",
        )?,
        glossary_id_changed: expect_bool(
            req_field(obj, "glossary_id_changed", "GlossaryTermDeltaStats")?,
            "glossary_id_changed",
        )?,
        base_locale_changed: expect_bool(
            req_field(obj, "base_locale_changed", "GlossaryTermDeltaStats")?,
            "base_locale_changed",
        )?,
        base_total_translations: expect_u64(
            req_field(obj, "base_total_translations", "GlossaryTermDeltaStats")?,
            "base_total_translations",
        )?,
        target_total_translations: expect_u64(
            req_field(obj, "target_total_translations", "GlossaryTermDeltaStats")?,
            "target_total_translations",
        )?,
        net_translation_delta: expect_i64(
            req_field(obj, "net_translation_delta", "GlossaryTermDeltaStats")?,
            "net_translation_delta",
        )?,
    })
}

fn decode_patch_json(value: &JsonValue) -> Result<GlossaryTermDeltaPatch, String> {
    let obj = expect_object(value, "GlossaryTermDeltaPatch")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "logical_patch_version",
            "base_glossary_id",
            "target_glossary_id",
            "base_locale",
            "target_base_locale",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "term_deltas",
            "rule_deltas",
            "stats",
            "patch_digest_blake3",
        ],
        "GlossaryTermDeltaPatch",
    )?;

    let raw_terms = expect_array(
        req_field(obj, "term_deltas", "GlossaryTermDeltaPatch")?,
        "term_deltas",
    )?;
    let mut term_deltas = Vec::with_capacity(raw_terms.len());
    for item in raw_terms {
        let d_obj = expect_object(item, "GlossaryTermEntryDelta")?;
        check_allowed_fields(
            d_obj,
            &["term_id", "op", "base_entry", "target_entry"],
            "GlossaryTermEntryDelta",
        )?;
        let base_entry = match req_field(d_obj, "base_entry", "GlossaryTermEntryDelta")? {
            JsonValue::Null => None,
            v => Some(decode_term_entry_json(v)?),
        };
        let target_entry = match req_field(d_obj, "target_entry", "GlossaryTermEntryDelta")? {
            JsonValue::Null => None,
            v => Some(decode_term_entry_json(v)?),
        };
        term_deltas.push(GlossaryTermEntryDelta {
            term_id: expect_str(
                req_field(d_obj, "term_id", "GlossaryTermEntryDelta")?,
                "term_id",
            )?
            .to_owned(),
            op: GlossaryTermDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "GlossaryTermEntryDelta")?,
                "op",
            )?)?,
            base_entry,
            target_entry,
        });
    }

    let raw_rules = expect_array(
        req_field(obj, "rule_deltas", "GlossaryTermDeltaPatch")?,
        "rule_deltas",
    )?;
    let mut rule_deltas = Vec::with_capacity(raw_rules.len());
    for item in raw_rules {
        let d_obj = expect_object(item, "GlossaryConsistencyRuleDelta")?;
        check_allowed_fields(
            d_obj,
            &["rule_id", "op", "base_rule", "target_rule"],
            "GlossaryConsistencyRuleDelta",
        )?;
        let base_rule = match req_field(d_obj, "base_rule", "GlossaryConsistencyRuleDelta")? {
            JsonValue::Null => None,
            v => Some(decode_consistency_rule_json(v)?),
        };
        let target_rule = match req_field(d_obj, "target_rule", "GlossaryConsistencyRuleDelta")? {
            JsonValue::Null => None,
            v => Some(decode_consistency_rule_json(v)?),
        };
        rule_deltas.push(GlossaryConsistencyRuleDelta {
            rule_id: expect_str(
                req_field(d_obj, "rule_id", "GlossaryConsistencyRuleDelta")?,
                "rule_id",
            )?
            .to_owned(),
            op: GlossaryTermDeltaOpKind::parse_str(expect_str(
                req_field(d_obj, "op", "GlossaryConsistencyRuleDelta")?,
                "op",
            )?)?,
            base_rule,
            target_rule,
        });
    }

    Ok(GlossaryTermDeltaPatch {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "GlossaryTermDeltaPatch")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", "GlossaryTermDeltaPatch")?,
            "logical_patch_version",
        )?,
        base_glossary_id: expect_str(
            req_field(obj, "base_glossary_id", "GlossaryTermDeltaPatch")?,
            "base_glossary_id",
        )?
        .to_owned(),
        target_glossary_id: expect_str(
            req_field(obj, "target_glossary_id", "GlossaryTermDeltaPatch")?,
            "target_glossary_id",
        )?
        .to_owned(),
        base_locale: expect_str(
            req_field(obj, "base_locale", "GlossaryTermDeltaPatch")?,
            "base_locale",
        )?
        .to_owned(),
        target_base_locale: expect_str(
            req_field(obj, "target_base_locale", "GlossaryTermDeltaPatch")?,
            "target_base_locale",
        )?
        .to_owned(),
        base_manifest_digest_blake3: expect_hash32(
            req_field(obj, "base_manifest_digest_blake3", "GlossaryTermDeltaPatch")?,
            "base_manifest_digest_blake3",
        )?,
        target_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "target_manifest_digest_blake3",
                "GlossaryTermDeltaPatch",
            )?,
            "target_manifest_digest_blake3",
        )?,
        term_deltas,
        rule_deltas,
        stats: decode_stats_json(req_field(obj, "stats", "GlossaryTermDeltaPatch")?)?,
        patch_digest_blake3: expect_hash32(
            req_field(obj, "patch_digest_blake3", "GlossaryTermDeltaPatch")?,
            "patch_digest_blake3",
        )?,
    })
}

fn decode_rollback_plan_json(value: &JsonValue) -> Result<GlossaryTermDeltaRollbackPlan, String> {
    let obj = expect_object(value, "GlossaryTermDeltaRollbackPlan")?;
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
        "GlossaryTermDeltaRollbackPlan",
    )?;
    Ok(GlossaryTermDeltaRollbackPlan {
        schema_version: expect_u32(
            req_field(obj, "schema_version", "GlossaryTermDeltaRollbackPlan")?,
            "schema_version",
        )?,
        logical_patch_version: expect_u64(
            req_field(
                obj,
                "logical_patch_version",
                "GlossaryTermDeltaRollbackPlan",
            )?,
            "logical_patch_version",
        )?,
        forward_patch_digest_blake3: expect_hash32(
            req_field(
                obj,
                "forward_patch_digest_blake3",
                "GlossaryTermDeltaRollbackPlan",
            )?,
            "forward_patch_digest_blake3",
        )?,
        pre_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "pre_apply_manifest_digest_blake3",
                "GlossaryTermDeltaRollbackPlan",
            )?,
            "pre_apply_manifest_digest_blake3",
        )?,
        post_apply_manifest_digest_blake3: expect_hash32(
            req_field(
                obj,
                "post_apply_manifest_digest_blake3",
                "GlossaryTermDeltaRollbackPlan",
            )?,
            "post_apply_manifest_digest_blake3",
        )?,
        inverse_patch: decode_patch_json(req_field(
            obj,
            "inverse_patch",
            "GlossaryTermDeltaRollbackPlan",
        )?)?,
        rollback_digest_blake3: expect_hash32(
            req_field(
                obj,
                "rollback_digest_blake3",
                "GlossaryTermDeltaRollbackPlan",
            )?,
            "rollback_digest_blake3",
        )?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_term(
        term_id: &str,
        source_text: &str,
        zh_text: &str,
        lock_policy: GlossaryTermLockPolicy,
        domains: &[&str],
    ) -> GlossaryTermEntry {
        let mut translations = BTreeMap::new();
        translations.insert(String::from("zh-Hans-CN"), zh_text.to_owned());
        GlossaryTermEntry::new(
            term_id,
            "en-US",
            source_text,
            translations,
            lock_policy,
            BTreeMap::new(),
            BTreeSet::new(),
            domains.iter().map(|d| (*d).to_owned()).collect(),
            "unit test term",
        )
        .expect("valid term")
    }

    #[test]
    fn unit_identifier_locale_forbidden_and_conflict_validation() {
        assert!(validate_glossary_term_identifier("term_id", "combat.crit_01").is_ok());
        assert!(validate_glossary_term_identifier("term_id", "x").is_err());
        assert!(validate_glossary_term_identifier("term_id", "BadUpper").is_err());

        // 译文命中禁用词拦截
        let mut tr = BTreeMap::new();
        tr.insert(String::from("zh-Hans-CN"), String::from("暴击伤害加成"));
        let mut forbidden = BTreeMap::new();
        forbidden.insert(
            String::from("zh-Hans-CN"),
            BTreeSet::from([String::from("暴击伤害")]),
        );
        assert!(matches!(
            GlossaryTermEntry::new(
                "combat.crit",
                "en-US",
                "Critical Strike",
                tr,
                GlossaryTermLockPolicy::StrictLocked,
                forbidden,
                BTreeSet::new(),
                BTreeSet::from([String::from("combat")]),
                "use 致命一击",
            ),
            Err(GlossaryTermDeltaError::ForbiddenTermViolation { .. })
        ));

        // 源/目标自冲突（目标语言为源语言但译文与源文本不同）拦截
        let mut self_conflict = BTreeMap::new();
        self_conflict.insert(String::from("en-US"), String::from("Different Source"));
        assert!(matches!(
            GlossaryTermEntry::new(
                "ui.play",
                "en-US",
                "Play",
                self_conflict,
                GlossaryTermLockPolicy::Preferred,
                BTreeMap::new(),
                BTreeSet::new(),
                BTreeSet::from([String::from("ui")]),
                "conflict",
            ),
            Err(GlossaryTermDeltaError::TermConflict { .. })
        ));

        // 跨术语重叠领域冲突拦截
        let t1 = sample_term(
            "combat.stamina",
            "Stamina",
            "耐力",
            GlossaryTermLockPolicy::StrictLocked,
            &["combat"],
        );
        let t2 = sample_term(
            "combat.stamina_alt",
            "Stamina",
            "体力",
            GlossaryTermLockPolicy::StrictLocked,
            &["combat"],
        );
        assert!(matches!(
            GlossaryTermManifest::builder()
                .with_glossary_id("g-conflict")
                .with_base_locale("en-US")
                .add_term(t1)
                .add_term(t2)
                .build(),
            Err(GlossaryTermDeltaError::TermConflict { .. })
        ));
    }

    #[test]
    fn unit_locked_term_guard_and_rollback_lifecycle() {
        let locked = sample_term(
            "combat.stamina",
            "Stamina",
            "耐力",
            GlossaryTermLockPolicy::StrictLocked,
            &["combat"],
        );
        let preferred = sample_term(
            "ui.settings",
            "Settings",
            "设置",
            GlossaryTermLockPolicy::Preferred,
            &["ui"],
        );
        let base = GlossaryTermManifest::builder()
            .with_glossary_id("glossary-v1")
            .with_base_locale("en-us")
            .add_term(locked)
            .add_term(preferred)
            .build()
            .expect("base");

        let locked_v2 = sample_term(
            "combat.stamina",
            "Stamina",
            "精力",
            GlossaryTermLockPolicy::StrictLocked,
            &["combat"],
        );
        let target = GlossaryTermManifest::builder()
            .with_glossary_id("glossary-v2")
            .with_base_locale("en-US")
            .add_term(locked_v2)
            .build()
            .expect("target");

        let patch = plan_i18n_glossary_term_delta(&base, &target, 1).expect("plan");
        assert_eq!(patch.stats.locked_terms_modified, 1);
        assert_eq!(patch.stats.terms_removed, 1);

        // 未审批修改锁定术语：零副作用拒绝
        let mut working = base.clone();
        assert!(matches!(
            apply_i18n_glossary_term_delta(&mut working, &patch),
            Err(GlossaryTermDeltaError::LockedTermMutationUnapproved { .. })
        ));
        assert_eq!(working, base);

        // 带显式审批白名单：原子应用成功并可逆向回滚
        let opts =
            GlossaryTermDeltaPreflightOptions::with_approved_locked_terms(["combat.stamina"]);
        let outcome = apply_i18n_glossary_term_delta_with_options(&mut working, &patch, &opts)
            .expect("apply");
        assert_eq!(working, target);
        assert_eq!(outcome.verification.approved_locked_mutations, 1);
        assert!(outcome.rollback.verify_self_digest());

        let rb_report =
            apply_i18n_glossary_term_delta_rollback(&mut working, &outcome.rollback).expect("rb");
        assert_eq!(working, base);
        assert!(rb_report.verify_self_digest());
    }
}
