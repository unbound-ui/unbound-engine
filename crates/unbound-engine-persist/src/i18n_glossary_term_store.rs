//! 多语言术语表与翻译一致性规则原子存储引擎（Spec #297）。
//!
//! 本模块为多语言本地化管线的术语词典（`term_id`、源语言/目标语言译文、锁定策略、禁用词/
//! 歧义词列表与领域标签）、翻译一致性规则、合规审阅裁决、版本快照与结构化差异审计提供
//! 确定性、零墙钟、零浮点、抗崩溃的原子持久化能力：
//! - 严格强类型数据模型（[`I18nGlossaryTermSnapshot`]、[`I18nGlossaryTermEntry`]、
//!   [`I18nGlossaryConsistencyRule`]、[`I18nGlossaryComplianceReview`]），全部采用
//!   `BTreeMap`/`BTreeSet` 保证确定性排序，强制 `#[serde(deny_unknown_fields)]`、显式
//!   `schema_version` 与单调逻辑序号 `snapshot_seq`；
//! - 内置术语冲突检测（同源语言与同源文案在重叠领域内锁定策略或译文冲突）、禁用词命中拦截、
//!   `DoNotTranslate` 译文一致性校验以及审阅计数与裁决的硬策略约束；
//! - 双层域隔离 BLAKE3 防篡改校验：业务载荷摘要（`payload_blake3_hex`）与存储信封完整性摘要
//!   （`content_blake3_hex`）；
//! - 原子落盘与有界历史版本环（[`I18nGlossaryTermStore`]）：临时文件写入 + `sync_all` + `.bak`
//!   备份 + 原子重命名替换 + 回读校验，支持故障注入回滚与超限历史按最旧逻辑序号确定性裁剪；
//! - 损坏/篡改/不兼容 Schema 文件自动按原始字节哈希隔离至 `quarantine/`，并按
//!   `.bak` -> 最近有效历史快照 -> 安全空状态降级自愈；
//! - 支持按逻辑序号或 `glossary_id` 检视与确定性回滚、任意两版快照的结构化差异比较
//!   （[`diff_i18n_glossary_term_snapshots`]），以及规范 LF RON / 手写确定性 JSON 往返与
//!   `*_into(&mut String)` 复用缓冲逐字节一致导出接口。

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

/// 多语言术语表与一致性规则快照当前支持的模式版本号。
pub const I18N_GLOSSARY_TERM_SCHEMA_VERSION: u32 = 1;

/// 默认多语言术语表存储子目录名。
pub const I18N_GLOSSARY_TERM_STORE_DIR_NAME: &str = "i18n_glossary_terms";

/// 当前生效激活快照文件名。
pub const I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME: &str = "active_glossary_term_snapshot.ron";

/// 有界历史快照子目录名。
pub const I18N_GLOSSARY_TERM_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const I18N_GLOSSARY_TERM_FILE_EXTENSION: &str = ".glossary_terms.ron";

/// 原子替换备份文件后缀。
pub const I18N_GLOSSARY_TERM_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const I18N_GLOSSARY_TERM_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const I18N_GLOSSARY_TERM_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 业务载荷 BLAKE3 域分离前缀（覆盖术语条目、一致性规则与合规审阅裁决）。
pub const I18N_GLOSSARY_TERM_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-glossary-term-payload:v1\0";

/// 存储信封整体完整性 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-glossary-term-envelope:v1\0";

/// 两版术语表快照差异审计报告 BLAKE3 域分离前缀。
pub const I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-glossary-term-diff:v1\0";

/// 单份快照允许的最大术语条目数。
pub const I18N_GLOSSARY_TERM_MAX_TERMS: usize = 4096;

/// 单份快照允许的最大翻译一致性规则数。
pub const I18N_GLOSSARY_TERM_MAX_RULES: usize = 512;

/// 单条术语允许的最大目标语言译文数。
pub const I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM: usize = 64;

/// 默认有界历史版本保留上限。
pub const I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const I18N_GLOSSARY_TERM_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const I18N_GLOSSARY_TERM_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

const IDENTIFIER_MIN_LEN: usize = 2;
const IDENTIFIER_MAX_LEN: usize = 64;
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
const MAX_REVIEWER_ID_LEN: usize = 128;
const MAX_FINDINGS_COUNT: usize = 128;
const MAX_FINDING_LEN: usize = 512;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 多语言术语表与一致性规则原子存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nGlossaryTermStoreError {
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
    /// 标识符格式非法（`glossary_id`、`term_id` 或 `rule_id`）。
    InvalidIdentifier {
        /// 字段名称。
        field: &'static str,
        /// 原始非法标识符。
        value: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 历史环中已存在相同 `glossary_id`。
    DuplicateGlossaryId {
        /// 重复的术语表快照标识。
        glossary_id: String,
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
    /// 术语条目字段或策略约束非法。
    InvalidTermEntry {
        /// 对应术语 ID。
        term_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 目标语言译文命中了该语言的禁用词列表。
    ForbiddenTermViolation {
        /// 对应术语 ID。
        term_id: String,
        /// 命中语言标签。
        locale: String,
        /// 命中的禁用词。
        forbidden_term: String,
    },
    /// 两条术语在重叠领域下对同一源文本产生了锁定策略或译文冲突。
    TermConflict {
        /// 已有术语 ID。
        existing_term_id: String,
        /// 冲突术语 ID。
        conflicting_term_id: String,
        /// 源语言标签。
        source_locale: String,
        /// 冲突的源文本。
        source_text: String,
        /// 冲突详情。
        reason: String,
    },
    /// 翻译一致性规则字段非法或键不匹配。
    InvalidConsistencyRule {
        /// 对应规则 ID。
        rule_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 合规审阅裁决字段或计数策略不一致。
    InvalidComplianceReview {
        /// 校验失败原因。
        reason: String,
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
    /// 目标 `glossary_id` 对应的快照不存在。
    GlossaryIdNotFound {
        /// 目标术语表快照标识。
        glossary_id: String,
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

impl I18nGlossaryTermStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => "I18N_GLOSSARY_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "I18N_GLOSSARY_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "I18N_GLOSSARY_NON_MONOTONIC_SEQUENCE",
            Self::InvalidIdentifier { .. } => "I18N_GLOSSARY_INVALID_IDENTIFIER",
            Self::DuplicateGlossaryId { .. } => "I18N_GLOSSARY_DUPLICATE_GLOSSARY_ID",
            Self::InvalidLocale { .. } => "I18N_GLOSSARY_INVALID_LOCALE",
            Self::InvalidTermEntry { .. } => "I18N_GLOSSARY_INVALID_TERM_ENTRY",
            Self::ForbiddenTermViolation { .. } => "I18N_GLOSSARY_FORBIDDEN_TERM_VIOLATION",
            Self::TermConflict { .. } => "I18N_GLOSSARY_TERM_CONFLICT",
            Self::InvalidConsistencyRule { .. } => "I18N_GLOSSARY_INVALID_CONSISTENCY_RULE",
            Self::InvalidComplianceReview { .. } => "I18N_GLOSSARY_INVALID_COMPLIANCE_REVIEW",
            Self::InvalidDigestHex { .. } => "I18N_GLOSSARY_INVALID_DIGEST_HEX",
            Self::LimitExceeded { .. } => "I18N_GLOSSARY_LIMIT_EXCEEDED",
            Self::InvalidMetadataField { .. } => "I18N_GLOSSARY_INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "I18N_GLOSSARY_INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "I18N_GLOSSARY_SNAPSHOT_NOT_FOUND",
            Self::GlossaryIdNotFound { .. } => "I18N_GLOSSARY_ID_NOT_FOUND",
            Self::InvalidStoreConfig { .. } => "I18N_GLOSSARY_INVALID_STORE_CONFIG",
            Self::InvalidUtf8 { .. } => "I18N_GLOSSARY_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "I18N_GLOSSARY_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "I18N_GLOSSARY_RON_CODEC",
            Self::JsonCodec { .. } => "I18N_GLOSSARY_JSON_CODEC",
            Self::RolledBack { .. } => "I18N_GLOSSARY_ROLLED_BACK",
            Self::CrashSimulated { .. } => "I18N_GLOSSARY_CRASH_SIMULATED",
            Self::Io { .. } => "I18N_GLOSSARY_IO",
        }
    }
}

impl fmt::Display for I18nGlossaryTermStoreError {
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
            Self::InvalidIdentifier {
                field,
                value,
                reason,
            } => write!(f, "invalid identifier `{value}` in `{field}`: {reason}"),
            Self::DuplicateGlossaryId { glossary_id } => {
                write!(f, "duplicate glossary_id `{glossary_id}` in history ring")
            }
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => write!(f, "invalid locale `{locale}` in `{field}`: {reason}"),
            Self::InvalidTermEntry { term_id, reason } => {
                write!(f, "invalid glossary term entry `{term_id}`: {reason}")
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
            Self::InvalidComplianceReview { reason } => {
                write!(f, "invalid compliance review record: {reason}")
            }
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
                "i18n glossary term snapshot sequence {sequence} not found"
            ),
            Self::GlossaryIdNotFound { glossary_id } => write!(
                f,
                "i18n glossary term snapshot with glossary_id `{glossary_id}` not found"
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

impl std::error::Error for I18nGlossaryTermStoreError {}

/// 术语锁定策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryLockPolicy {
    /// 严格锁定：所有目标语言必须使用规范译文，禁止偏离。
    StrictLocked,
    /// 优先推荐：建议使用规范译文，允许在特定语境下带告警偏离。
    Preferred,
    /// 禁止翻译（品牌名、专有名词或代码标识符）：目标语言译文必须与源文本完全一致。
    DoNotTranslate,
    /// 语境审阅：存在多义或歧义场景，需结合上下文人工确认。
    ContextualReview,
}

impl I18nGlossaryLockPolicy {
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

    const fn digest_tag(self) -> u8 {
        match self {
            Self::StrictLocked => 1,
            Self::Preferred => 2,
            Self::DoNotTranslate => 3,
            Self::ContextualReview => 4,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nGlossaryTermStoreError> {
        match raw {
            "StrictLocked" => Ok(Self::StrictLocked),
            "Preferred" => Ok(Self::Preferred),
            "DoNotTranslate" => Ok(Self::DoNotTranslate),
            "ContextualReview" => Ok(Self::ContextualReview),
            other => Err(json_err(
                context,
                format!("unknown I18nGlossaryLockPolicy `{other}`"),
            )),
        }
    }
}

/// 翻译一致性检查规则类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryRuleKind {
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

impl I18nGlossaryRuleKind {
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

    const fn digest_tag(self) -> u8 {
        match self {
            Self::ExactMatch => 1,
            Self::ForbidTerms => 2,
            Self::PreservePlaceholders => 3,
            Self::CaseSensitivity => 4,
            Self::DoNotTranslateMatch => 5,
            Self::DisambiguateAmbiguous => 6,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nGlossaryTermStoreError> {
        match raw {
            "ExactMatch" => Ok(Self::ExactMatch),
            "ForbidTerms" => Ok(Self::ForbidTerms),
            "PreservePlaceholders" => Ok(Self::PreservePlaceholders),
            "CaseSensitivity" => Ok(Self::CaseSensitivity),
            "DoNotTranslateMatch" => Ok(Self::DoNotTranslateMatch),
            "DisambiguateAmbiguous" => Ok(Self::DisambiguateAmbiguous),
            other => Err(json_err(
                context,
                format!("unknown I18nGlossaryRuleKind `{other}`"),
            )),
        }
    }
}

/// 翻译一致性规则违规严重级别（按严重度递增排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryRuleSeverity {
    /// 信息提示。
    Info,
    /// 非阻断告警。
    Warning,
    /// 需人工复核的错误级问题。
    Error,
    /// 阻断发布的严重违规。
    Blocking,
}

impl I18nGlossaryRuleSeverity {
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

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
            Self::Blocking => 4,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nGlossaryTermStoreError> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            "Blocking" => Ok(Self::Blocking),
            other => Err(json_err(
                context,
                format!("unknown I18nGlossaryRuleSeverity `{other}`"),
            )),
        }
    }
}

/// 多语言术语表合规审阅综合裁决结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryComplianceVerdict {
    /// 完全合规，可直接发布。
    Compliant,
    /// 存在低级别告警，允许带告警发布。
    CompliantWithWarnings,
    /// 存在错误级或歧义待审项，需人工复核后放行。
    RequireReview,
    /// 命中阻断级违规，拒绝发布。
    Rejected,
}

impl I18nGlossaryComplianceVerdict {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compliant => "Compliant",
            Self::CompliantWithWarnings => "CompliantWithWarnings",
            Self::RequireReview => "RequireReview",
            Self::Rejected => "Rejected",
        }
    }

    /// 返回当前裁决是否允许自动发布。
    #[must_use]
    pub const fn is_publishable(self) -> bool {
        matches!(self, Self::Compliant | Self::CompliantWithWarnings)
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Compliant => 1,
            Self::CompliantWithWarnings => 2,
            Self::RequireReview => 3,
            Self::Rejected => 4,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nGlossaryTermStoreError> {
        match raw {
            "Compliant" => Ok(Self::Compliant),
            "CompliantWithWarnings" => Ok(Self::CompliantWithWarnings),
            "RequireReview" => Ok(Self::RequireReview),
            "Rejected" => Ok(Self::Rejected),
            other => Err(json_err(
                context,
                format!("unknown I18nGlossaryComplianceVerdict `{other}`"),
            )),
        }
    }
}

/// 多语言术语表中的单条术语条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermEntry {
    /// 确定性术语唯一标识符（`[a-z0-9._-]`，长度 2..=64）。
    pub term_id: String,
    /// 规范化 BCP-47 源语言标签（如 `en-US`、`zh-Hans-CN`）。
    pub source_locale: String,
    /// 源语言术语原文（去除首尾空白、非空、无控制字符）。
    pub source_text: String,
    /// 按规范化 BCP-47 目标语言标签有序映射的标准译文表。
    pub target_translations: BTreeMap<String, String>,
    /// 术语锁定策略。
    pub lock_policy: I18nGlossaryLockPolicy,
    /// 按规范化 BCP-47 语言标签有序映射的禁用词集合。
    pub forbidden_terms: BTreeMap<String, BTreeSet<String>>,
    /// 易混淆或存在歧义的候选词集合（确定性字典序）。
    pub ambiguous_terms: BTreeSet<String>,
    /// 术语所属领域标签集合（如 `combat`、`ui`、`lore`）。
    pub domain_tags: BTreeSet<String>,
    /// 可选人工注释与语境说明。
    pub notes: String,
}

impl I18nGlossaryTermEntry {
    /// 构造并规范化校验一条多语言术语条目。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        term_id: impl Into<String>,
        source_locale: impl AsRef<str>,
        source_text: impl Into<String>,
        target_translations: BTreeMap<String, String>,
        lock_policy: I18nGlossaryLockPolicy,
        forbidden_terms: BTreeMap<String, BTreeSet<String>>,
        ambiguous_terms: BTreeSet<String>,
        domain_tags: BTreeSet<String>,
        notes: impl Into<String>,
    ) -> Result<Self, I18nGlossaryTermStoreError> {
        let term_id = term_id.into();
        let source_locale = validate_glossary_locale("source_locale", source_locale.as_ref())?;

        let mut normalized_translations = BTreeMap::new();
        for (locale, text) in target_translations {
            let norm_loc = validate_glossary_locale("target_translations.locale", &locale)?;
            let norm_text = normalize_trimmed(&text);
            if normalized_translations
                .insert(norm_loc, norm_text)
                .is_some()
            {
                return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
                    term_id,
                    reason: format!("duplicate target locale after canonicalization: `{locale}`"),
                });
            }
        }

        let mut normalized_forbidden: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (locale, phrases) in forbidden_terms {
            let norm_loc = validate_glossary_locale("forbidden_terms.locale", &locale)?;
            let entry = normalized_forbidden.entry(norm_loc).or_default();
            for phrase in phrases {
                entry.insert(normalize_trimmed(&phrase));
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

    /// 校验术语条目的字段合法性、锁定策略与禁用词冲突约束。
    pub fn validate(&self) -> Result<(), I18nGlossaryTermStoreError> {
        validate_glossary_identifier("term_id", &self.term_id)?;
        let norm_source = validate_glossary_locale("source_locale", &self.source_locale)?;
        if norm_source != self.source_locale {
            return Err(I18nGlossaryTermStoreError::InvalidLocale {
                field: "source_locale",
                locale: self.source_locale.clone(),
                reason: format!("expected canonical locale `{norm_source}`"),
            });
        }

        if self.source_text.is_empty()
            || self.source_text.len() > MAX_SOURCE_TEXT_LEN
            || self.source_text.chars().any(char::is_control)
            || self.source_text.trim() != self.source_text
        {
            return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
                term_id: self.term_id.clone(),
                reason: format!(
                    "source_text must be trimmed, non-empty, <= {MAX_SOURCE_TEXT_LEN} bytes, and contain no control characters"
                ),
            });
        }

        if self.target_translations.len() > I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
                field: "target_translations",
                actual: self.target_translations.len(),
                max_allowed: I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM,
            });
        }
        for (locale, translation) in &self.target_translations {
            let norm_loc = validate_glossary_locale("target_translations.locale", locale)?;
            if norm_loc != *locale {
                return Err(I18nGlossaryTermStoreError::InvalidLocale {
                    field: "target_translations.locale",
                    locale: locale.clone(),
                    reason: format!("expected canonical locale `{norm_loc}`"),
                });
            }
            if translation.is_empty()
                || translation.len() > MAX_TRANSLATION_LEN
                || translation.chars().any(char::is_control)
                || translation.trim() != translation
            {
                return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
                    term_id: self.term_id.clone(),
                    reason: format!(
                        "translation for `{locale}` must be trimmed, non-empty, <= {MAX_TRANSLATION_LEN} bytes, and contain no control characters"
                    ),
                });
            }
            if self.lock_policy == I18nGlossaryLockPolicy::DoNotTranslate
                && translation != &self.source_text
            {
                return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
                    term_id: self.term_id.clone(),
                    reason: format!(
                        "DoNotTranslate term requires translation for `{locale}` to equal source_text `{}` (found `{translation}`)",
                        self.source_text
                    ),
                });
            }
        }

        if self.forbidden_terms.len() > I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
                field: "forbidden_terms",
                actual: self.forbidden_terms.len(),
                max_allowed: I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM,
            });
        }
        for (locale, phrases) in &self.forbidden_terms {
            let norm_loc = validate_glossary_locale("forbidden_terms.locale", locale)?;
            if norm_loc != *locale {
                return Err(I18nGlossaryTermStoreError::InvalidLocale {
                    field: "forbidden_terms.locale",
                    locale: locale.clone(),
                    reason: format!("expected canonical locale `{norm_loc}`"),
                });
            }
            if phrases.len() > MAX_FORBIDDEN_PER_LOCALE {
                return Err(I18nGlossaryTermStoreError::LimitExceeded {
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
                    return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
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
                        return Err(I18nGlossaryTermStoreError::ForbiddenTermViolation {
                            term_id: self.term_id.clone(),
                            locale: locale.clone(),
                            forbidden_term: phrase.clone(),
                        });
                    }
                }
            }
        }

        if self.ambiguous_terms.len() > MAX_AMBIGUOUS_TERMS {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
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
                return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
                    term_id: self.term_id.clone(),
                    reason: format!(
                        "ambiguous term must be trimmed, non-empty, <= {MAX_AMBIGUOUS_TERM_LEN} bytes, and contain no control characters"
                    ),
                });
            }
        }

        validate_domain_tags(&self.domain_tags, "term.domain_tags")?;

        if self.notes.len() > MAX_NOTES_LEN
            || self.notes.chars().any(char::is_control)
            || self.notes.trim() != self.notes
        {
            return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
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
pub struct I18nGlossaryConsistencyRule {
    /// 规则唯一标识符（`[a-z0-9._-]`，长度 2..=64）。
    pub rule_id: String,
    /// 规则检查类别。
    pub kind: I18nGlossaryRuleKind,
    /// 违规严重级别。
    pub severity: I18nGlossaryRuleSeverity,
    /// 是否启用该规则。
    pub enabled: bool,
    /// 适用目标语言标签集合（为空表示覆盖所有语言）。
    pub target_locales: BTreeSet<String>,
    /// 适用领域标签集合（为空表示覆盖所有领域）。
    pub domain_tags: BTreeSet<String>,
    /// 人类可读的规则说明。
    pub description: String,
}

impl I18nGlossaryConsistencyRule {
    /// 构造并规范化校验一条翻译一致性规则。
    pub fn new(
        rule_id: impl Into<String>,
        kind: I18nGlossaryRuleKind,
        severity: I18nGlossaryRuleSeverity,
        enabled: bool,
        target_locales: BTreeSet<String>,
        domain_tags: BTreeSet<String>,
        description: impl Into<String>,
    ) -> Result<Self, I18nGlossaryTermStoreError> {
        let mut norm_locales = BTreeSet::new();
        for loc in target_locales {
            norm_locales.insert(validate_glossary_locale("rule.target_locales", &loc)?);
        }
        let norm_domains: BTreeSet<String> = domain_tags
            .into_iter()
            .map(|tag| normalize_trimmed(&tag))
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
    pub fn validate(&self) -> Result<(), I18nGlossaryTermStoreError> {
        validate_glossary_identifier("rule_id", &self.rule_id)?;
        if self.target_locales.len() > I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
                field: "rule.target_locales",
                actual: self.target_locales.len(),
                max_allowed: I18N_GLOSSARY_TERM_MAX_LOCALES_PER_TERM,
            });
        }
        for loc in &self.target_locales {
            let norm = validate_glossary_locale("rule.target_locales", loc)?;
            if norm != *loc {
                return Err(I18nGlossaryTermStoreError::InvalidLocale {
                    field: "rule.target_locales",
                    locale: loc.clone(),
                    reason: format!("expected canonical locale `{norm}`"),
                });
            }
        }
        validate_domain_tags(&self.domain_tags, "rule.domain_tags")?;
        if self.description.is_empty()
            || self.description.len() > MAX_RULE_DESC_LEN
            || self.description.chars().any(char::is_control)
            || self.description.trim() != self.description
        {
            return Err(I18nGlossaryTermStoreError::InvalidConsistencyRule {
                rule_id: self.rule_id.clone(),
                reason: format!(
                    "description must be trimmed, non-empty, <= {MAX_RULE_DESC_LEN} bytes, and contain no control characters"
                ),
            });
        }
        Ok(())
    }
}

/// 多语言术语表与翻译一致性合规审阅裁决记录（零墙钟）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryComplianceReview {
    /// 审阅者或自动体检引擎标识符。
    pub reviewer_id: String,
    /// 逻辑审阅纪元（零墙钟）。
    pub review_epoch: u64,
    /// 合规审阅综合裁决。
    pub verdict: I18nGlossaryComplianceVerdict,
    /// 信息级发现计数。
    pub info_count: u32,
    /// 告警级发现计数。
    pub warning_count: u32,
    /// 错误级发现计数。
    pub error_count: u32,
    /// 阻断级发现计数。
    pub blocking_count: u32,
    /// 结构化审阅发现与整改建议列表。
    pub findings: Vec<String>,
}

impl I18nGlossaryComplianceReview {
    /// 构造并校验一条合规审阅裁决记录。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        reviewer_id: impl Into<String>,
        review_epoch: u64,
        verdict: I18nGlossaryComplianceVerdict,
        info_count: u32,
        warning_count: u32,
        error_count: u32,
        blocking_count: u32,
        findings: Vec<String>,
    ) -> Result<Self, I18nGlossaryTermStoreError> {
        let normalized_findings: Vec<String> = findings
            .into_iter()
            .map(|item| normalize_trimmed(&item))
            .collect();
        let review = Self {
            reviewer_id: normalize_trimmed(&reviewer_id.into()),
            review_epoch,
            verdict,
            info_count,
            warning_count,
            error_count,
            blocking_count,
            findings: normalized_findings,
        };
        review.validate()?;
        Ok(review)
    }

    /// 校验审阅字段及严重级别计数与综合裁决之间的硬策略约束。
    pub fn validate(&self) -> Result<(), I18nGlossaryTermStoreError> {
        if self.reviewer_id.is_empty()
            || self.reviewer_id.len() > MAX_REVIEWER_ID_LEN
            || self.reviewer_id.chars().any(char::is_control)
            || self.reviewer_id.trim() != self.reviewer_id
        {
            return Err(I18nGlossaryTermStoreError::InvalidComplianceReview {
                reason: format!(
                    "reviewer_id must be trimmed, non-empty, <= {MAX_REVIEWER_ID_LEN} bytes, and contain no control characters"
                ),
            });
        }
        if self.findings.len() > MAX_FINDINGS_COUNT {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
                field: "compliance_review.findings",
                actual: self.findings.len(),
                max_allowed: MAX_FINDINGS_COUNT,
            });
        }
        for finding in &self.findings {
            if finding.is_empty()
                || finding.len() > MAX_FINDING_LEN
                || finding.chars().any(char::is_control)
                || finding.trim() != finding
            {
                return Err(I18nGlossaryTermStoreError::InvalidComplianceReview {
                    reason: format!(
                        "finding must be trimmed, non-empty, <= {MAX_FINDING_LEN} bytes, and contain no control characters"
                    ),
                });
            }
        }

        // 硬合规门禁约束：
        // - 存在阻断级违规时，裁决必须为 Rejected；
        // - 存在错误级问题时，禁止 Compliant 或 CompliantWithWarnings；
        // - 存在告警级问题时，禁止直接 Compliant。
        if self.blocking_count > 0 && self.verdict != I18nGlossaryComplianceVerdict::Rejected {
            return Err(I18nGlossaryTermStoreError::InvalidComplianceReview {
                reason: format!(
                    "blocking_count ({}) > 0 requires verdict `Rejected`, found `{}`",
                    self.blocking_count,
                    self.verdict.as_str()
                ),
            });
        }
        if self.error_count > 0
            && matches!(
                self.verdict,
                I18nGlossaryComplianceVerdict::Compliant
                    | I18nGlossaryComplianceVerdict::CompliantWithWarnings
            )
        {
            return Err(I18nGlossaryTermStoreError::InvalidComplianceReview {
                reason: format!(
                    "error_count ({}) > 0 forbids `{}` verdict",
                    self.error_count,
                    self.verdict.as_str()
                ),
            });
        }
        if self.warning_count > 0 && self.verdict == I18nGlossaryComplianceVerdict::Compliant {
            return Err(I18nGlossaryTermStoreError::InvalidComplianceReview {
                reason: format!(
                    "warning_count ({}) > 0 forbids `Compliant` verdict",
                    self.warning_count
                ),
            });
        }
        Ok(())
    }
}

/// 多语言术语表与翻译一致性规则持久化快照文档（零墙钟、双层域隔离 BLAKE3 防篡改）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermSnapshot {
    /// 模式版本号（当前固定为 [`I18N_GLOSSARY_TERM_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（>= 1，零墙钟）。
    pub snapshot_seq: u64,
    /// 确定性术语表快照唯一标识符（`[a-z0-9._-]`，长度 2..=64）。
    pub glossary_id: String,
    /// 基准源语言标签（规范化 BCP-47）。
    pub base_locale: String,
    /// 按 `term_id` 确定性升序映射的术语条目表。
    pub terms: BTreeMap<String, I18nGlossaryTermEntry>,
    /// 按 `rule_id` 确定性升序映射的翻译一致性规则表。
    pub rules: BTreeMap<String, I18nGlossaryConsistencyRule>,
    /// 本版快照的合规审阅裁决记录。
    pub compliance_review: I18nGlossaryComplianceReview,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 第一层域分离 BLAKE3 摘要：覆盖业务载荷（`glossary_id` + `base_locale` + `terms` + `rules` + `compliance_review`）。
    pub payload_blake3_hex: String,
    /// 第二层域分离 BLAKE3 摘要：覆盖整份存储信封（`schema_version` + `snapshot_seq` + `glossary_id` + `payload_blake3_hex` + `tags` + `metadata`）。
    pub content_blake3_hex: String,
}

impl I18nGlossaryTermSnapshot {
    /// 构造一份规范化排序并带双层域隔离 BLAKE3 摘要的术语表快照。
    pub fn new(
        snapshot_seq: u64,
        glossary_id: impl Into<String>,
        base_locale: impl AsRef<str>,
        terms: Vec<I18nGlossaryTermEntry>,
        rules: Vec<I18nGlossaryConsistencyRule>,
        compliance_review: I18nGlossaryComplianceReview,
    ) -> Result<Self, I18nGlossaryTermStoreError> {
        Self::with_metadata(
            snapshot_seq,
            glossary_id,
            base_locale,
            terms,
            rules,
            compliance_review,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带标签与扩展元数据的规范化术语表快照（跨输入顺序确定性）。
    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        snapshot_seq: u64,
        glossary_id: impl Into<String>,
        base_locale: impl AsRef<str>,
        terms: Vec<I18nGlossaryTermEntry>,
        rules: Vec<I18nGlossaryConsistencyRule>,
        compliance_review: I18nGlossaryComplianceReview,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, I18nGlossaryTermStoreError> {
        if snapshot_seq == 0 {
            return Err(I18nGlossaryTermStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let base_locale = validate_glossary_locale("base_locale", base_locale.as_ref())?;

        if terms.len() > I18N_GLOSSARY_TERM_MAX_TERMS {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
                field: "terms",
                actual: terms.len(),
                max_allowed: I18N_GLOSSARY_TERM_MAX_TERMS,
            });
        }
        let mut terms_map = BTreeMap::new();
        for term in terms {
            term.validate()?;
            let tid = term.term_id.clone();
            if terms_map.insert(tid.clone(), term).is_some() {
                return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
                    term_id: tid,
                    reason: String::from("duplicate term_id in snapshot"),
                });
            }
        }

        if rules.len() > I18N_GLOSSARY_TERM_MAX_RULES {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
                field: "rules",
                actual: rules.len(),
                max_allowed: I18N_GLOSSARY_TERM_MAX_RULES,
            });
        }
        let mut rules_map = BTreeMap::new();
        for rule in rules {
            rule.validate()?;
            let rid = rule.rule_id.clone();
            if rules_map.insert(rid.clone(), rule).is_some() {
                return Err(I18nGlossaryTermStoreError::InvalidConsistencyRule {
                    rule_id: rid,
                    reason: String::from("duplicate rule_id in snapshot"),
                });
            }
        }

        let mut snapshot = Self {
            schema_version: I18N_GLOSSARY_TERM_SCHEMA_VERSION,
            snapshot_seq,
            glossary_id: glossary_id.into(),
            base_locale,
            terms: terms_map,
            rules: rules_map,
            compliance_review,
            tags,
            metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        Ok(snapshot)
    }

    /// 计算第一层域分离 BLAKE3 载荷摘要（32 字节）。
    #[must_use]
    pub fn compute_payload_digest(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(I18N_GLOSSARY_TERM_PAYLOAD_DIGEST_DOMAIN);
        encode_str(&mut scratch, &self.glossary_id);
        encode_str(&mut scratch, &self.base_locale);

        encode_len(&mut scratch, self.terms.len());
        for (key, term) in &self.terms {
            encode_str(&mut scratch, key);
            encode_term_entry(&mut scratch, term);
        }

        encode_len(&mut scratch, self.rules.len());
        for (key, rule) in &self.rules {
            encode_str(&mut scratch, key);
            encode_consistency_rule(&mut scratch, rule);
        }

        encode_compliance_review(&mut scratch, &self.compliance_review);
        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算第一层域分离 BLAKE3 载荷摘要（64 位小写十六进制）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        encode_hex(&self.compute_payload_digest())
    }

    /// 计算第二层域分离 BLAKE3 存储信封完整性摘要（32 字节）。
    #[must_use]
    pub fn compute_content_digest(&self) -> [u8; 32] {
        let payload_hex = self.compute_payload_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(I18N_GLOSSARY_TERM_ENVELOPE_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &self.glossary_id);
        encode_str(&mut scratch, &payload_hex);

        encode_len(&mut scratch, self.tags.len());
        for tag in &self.tags {
            encode_str(&mut scratch, tag);
        }

        encode_len(&mut scratch, self.metadata.len());
        for (k, v) in &self.metadata {
            encode_str(&mut scratch, k);
            encode_str(&mut scratch, v);
        }

        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算第二层域分离 BLAKE3 存储信封完整性摘要（64 位小写十六进制）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        encode_hex(&self.compute_content_digest())
    }

    /// 完整校验快照的 schema 版本、术语冲突、禁用词、一致性规则、合规审阅及双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), I18nGlossaryTermStoreError> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(I18nGlossaryTermStoreError::IntegrityMismatch {
                context: format!(
                    "snapshot seq {} (`{}`) payload_blake3_hex",
                    self.snapshot_seq, self.glossary_id
                ),
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(I18nGlossaryTermStoreError::IntegrityMismatch {
                context: format!(
                    "snapshot seq {} (`{}`) content_blake3_hex",
                    self.snapshot_seq, self.glossary_id
                ),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), I18nGlossaryTermStoreError> {
        if self.schema_version != I18N_GLOSSARY_TERM_SCHEMA_VERSION {
            return Err(I18nGlossaryTermStoreError::UnsupportedSchemaVersion {
                kind: "i18n_glossary_term_snapshot",
                found: self.schema_version,
                expected: I18N_GLOSSARY_TERM_SCHEMA_VERSION,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(I18nGlossaryTermStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        validate_glossary_identifier("glossary_id", &self.glossary_id)?;

        let norm_base = validate_glossary_locale("base_locale", &self.base_locale)?;
        if norm_base != self.base_locale {
            return Err(I18nGlossaryTermStoreError::InvalidLocale {
                field: "base_locale",
                locale: self.base_locale.clone(),
                reason: format!("expected canonical locale `{norm_base}`"),
            });
        }

        if self.terms.len() > I18N_GLOSSARY_TERM_MAX_TERMS {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
                field: "terms",
                actual: self.terms.len(),
                max_allowed: I18N_GLOSSARY_TERM_MAX_TERMS,
            });
        }
        for (key, term) in &self.terms {
            term.validate()?;
            if key != &term.term_id {
                return Err(I18nGlossaryTermStoreError::InvalidTermEntry {
                    term_id: key.clone(),
                    reason: format!(
                        "map key `{key}` does not match entry.term_id `{}`",
                        term.term_id
                    ),
                });
            }
        }

        // 跨术语冲突校验：同 (source_locale, source_text) 且领域重叠时，锁定策略与共享语言译文不得冲突。
        let mut by_source: BTreeMap<(&str, &str), Vec<&I18nGlossaryTermEntry>> = BTreeMap::new();
        for term in self.terms.values() {
            let group = by_source
                .entry((term.source_locale.as_str(), term.source_text.as_str()))
                .or_default();
            for existing in group.iter() {
                if domains_overlap(&existing.domain_tags, &term.domain_tags) {
                    if existing.lock_policy != term.lock_policy {
                        return Err(I18nGlossaryTermStoreError::TermConflict {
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
                            return Err(I18nGlossaryTermStoreError::TermConflict {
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

        if self.rules.len() > I18N_GLOSSARY_TERM_MAX_RULES {
            return Err(I18nGlossaryTermStoreError::LimitExceeded {
                field: "rules",
                actual: self.rules.len(),
                max_allowed: I18N_GLOSSARY_TERM_MAX_RULES,
            });
        }
        for (key, rule) in &self.rules {
            rule.validate()?;
            if key != &rule.rule_id {
                return Err(I18nGlossaryTermStoreError::InvalidConsistencyRule {
                    rule_id: key.clone(),
                    reason: format!(
                        "map key `{key}` does not match rule.rule_id `{}`",
                        rule.rule_id
                    ),
                });
            }
        }

        self.compliance_review.validate()?;
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    /// 统计当前快照中启用的翻译一致性规则数。
    #[must_use]
    pub fn enabled_rule_count(&self) -> usize {
        self.rules.values().filter(|rule| rule.enabled).count()
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, I18nGlossaryTermStoreError> {
        to_canonical_i18n_glossary_term_snapshot_ron(self)
    }

    /// 将规范 LF 结尾 RON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nGlossaryTermStoreError> {
        to_canonical_i18n_glossary_term_snapshot_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, I18nGlossaryTermStoreError> {
        to_canonical_i18n_glossary_term_snapshot_json(self)
    }

    /// 将规范 LF 结尾 JSON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nGlossaryTermStoreError> {
        to_canonical_i18n_glossary_term_snapshot_json_into(self, out)
    }
}

/// 术语条目或一致性规则的差异类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nGlossaryDiffKind {
    /// 新增条目。
    Added,
    /// 移除条目。
    Removed,
    /// 修改条目。
    Modified,
}

impl I18nGlossaryDiffKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 单条术语条目的结构化差异记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermDiff {
    /// 术语唯一标识符。
    pub term_id: String,
    /// 差异类别。
    pub kind: I18nGlossaryDiffKind,
    /// 变更前术语（`Added` 时为 `None`）。
    pub before: Option<I18nGlossaryTermEntry>,
    /// 变更后术语（`Removed` 时为 `None`）。
    pub after: Option<I18nGlossaryTermEntry>,
    /// 相对变更前新增译文的语言标签集合（升序）。
    pub added_locales: BTreeSet<String>,
    /// 相对变更前移除译文的语言标签集合（升序）。
    pub removed_locales: BTreeSet<String>,
    /// 相对变更前译文内容发生变化的语言标签集合（升序）。
    pub modified_locales: BTreeSet<String>,
}

/// 单条翻译一致性规则的结构化差异记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryRuleDiff {
    /// 规则唯一标识符。
    pub rule_id: String,
    /// 差异类别。
    pub kind: I18nGlossaryDiffKind,
    /// 变更前规则（`Added` 时为 `None`）。
    pub before: Option<I18nGlossaryConsistencyRule>,
    /// 变更后规则（`Removed` 时为 `None`）。
    pub after: Option<I18nGlossaryConsistencyRule>,
}

/// 两版多语言术语表快照的结构化差异审计报告（确定性摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermSnapshotDiff {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准术语表标识。
    pub from_glossary_id: String,
    /// 目标术语表标识。
    pub to_glossary_id: String,
    /// 基准载荷 BLAKE3 摘要。
    pub from_payload_blake3_hex: String,
    /// 目标载荷 BLAKE3 摘要。
    pub to_payload_blake3_hex: String,
    /// 基准合规审阅裁决。
    pub from_verdict: I18nGlossaryComplianceVerdict,
    /// 目标合规审阅裁决。
    pub to_verdict: I18nGlossaryComplianceVerdict,
    /// 新增术语条目数。
    pub added_term_count: usize,
    /// 移除术语条目数。
    pub removed_term_count: usize,
    /// 修改术语条目数。
    pub modified_term_count: usize,
    /// 保持不变术语条目数。
    pub unchanged_term_count: usize,
    /// 新增一致性规则数。
    pub added_rule_count: usize,
    /// 移除一致性规则数。
    pub removed_rule_count: usize,
    /// 修改一致性规则数。
    pub modified_rule_count: usize,
    /// 保持不变一致性规则数。
    pub unchanged_rule_count: usize,
    /// 按 `term_id` 严格升序排列的术语差异明细。
    pub term_diffs: Vec<I18nGlossaryTermDiff>,
    /// 按 `rule_id` 严格升序排列的一致性规则差异明细。
    pub rule_diffs: Vec<I18nGlossaryRuleDiff>,
    /// 覆盖整个差异报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl I18nGlossaryTermSnapshotDiff {
    /// 判断两版快照的术语、规则与合规裁决是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.term_diffs.is_empty()
            && self.rule_diffs.is_empty()
            && self.from_verdict == self.to_verdict
    }
}

/// 对比任意两版多语言术语表快照的术语、一致性规则与审阅裁决差异，输出确定性差异报告。
pub fn diff_i18n_glossary_term_snapshots(
    before: &I18nGlossaryTermSnapshot,
    after: &I18nGlossaryTermSnapshot,
) -> Result<I18nGlossaryTermSnapshotDiff, I18nGlossaryTermStoreError> {
    before.validate()?;
    after.validate()?;

    let mut all_term_ids: BTreeSet<&str> = BTreeSet::new();
    all_term_ids.extend(before.terms.keys().map(String::as_str));
    all_term_ids.extend(after.terms.keys().map(String::as_str));

    let mut term_diffs = Vec::new();
    let mut added_term_count = 0usize;
    let mut removed_term_count = 0usize;
    let mut modified_term_count = 0usize;
    let mut unchanged_term_count = 0usize;

    for term_id in all_term_ids {
        match (before.terms.get(term_id), after.terms.get(term_id)) {
            (None, Some(after_term)) => {
                added_term_count += 1;
                let added_locales = after_term.target_translations.keys().cloned().collect();
                term_diffs.push(I18nGlossaryTermDiff {
                    term_id: after_term.term_id.clone(),
                    kind: I18nGlossaryDiffKind::Added,
                    before: None,
                    after: Some(after_term.clone()),
                    added_locales,
                    removed_locales: BTreeSet::new(),
                    modified_locales: BTreeSet::new(),
                });
            }
            (Some(before_term), None) => {
                removed_term_count += 1;
                let removed_locales = before_term.target_translations.keys().cloned().collect();
                term_diffs.push(I18nGlossaryTermDiff {
                    term_id: before_term.term_id.clone(),
                    kind: I18nGlossaryDiffKind::Removed,
                    before: Some(before_term.clone()),
                    after: None,
                    added_locales: BTreeSet::new(),
                    removed_locales,
                    modified_locales: BTreeSet::new(),
                });
            }
            (Some(before_term), Some(after_term)) => {
                if before_term == after_term {
                    unchanged_term_count += 1;
                } else {
                    modified_term_count += 1;
                    let mut all_locales: BTreeSet<&str> = BTreeSet::new();
                    all_locales.extend(before_term.target_translations.keys().map(String::as_str));
                    all_locales.extend(after_term.target_translations.keys().map(String::as_str));

                    let mut added_locales = BTreeSet::new();
                    let mut removed_locales = BTreeSet::new();
                    let mut modified_locales = BTreeSet::new();
                    for loc in all_locales {
                        match (
                            before_term.target_translations.get(loc),
                            after_term.target_translations.get(loc),
                        ) {
                            (None, Some(_)) => {
                                added_locales.insert(loc.to_owned());
                            }
                            (Some(_), None) => {
                                removed_locales.insert(loc.to_owned());
                            }
                            (Some(b_tr), Some(a_tr)) if b_tr != a_tr => {
                                modified_locales.insert(loc.to_owned());
                            }
                            _ => {}
                        }
                    }

                    term_diffs.push(I18nGlossaryTermDiff {
                        term_id: before_term.term_id.clone(),
                        kind: I18nGlossaryDiffKind::Modified,
                        before: Some(before_term.clone()),
                        after: Some(after_term.clone()),
                        added_locales,
                        removed_locales,
                        modified_locales,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut all_rule_ids: BTreeSet<&str> = BTreeSet::new();
    all_rule_ids.extend(before.rules.keys().map(String::as_str));
    all_rule_ids.extend(after.rules.keys().map(String::as_str));

    let mut rule_diffs = Vec::new();
    let mut added_rule_count = 0usize;
    let mut removed_rule_count = 0usize;
    let mut modified_rule_count = 0usize;
    let mut unchanged_rule_count = 0usize;

    for rule_id in all_rule_ids {
        match (before.rules.get(rule_id), after.rules.get(rule_id)) {
            (None, Some(after_rule)) => {
                added_rule_count += 1;
                rule_diffs.push(I18nGlossaryRuleDiff {
                    rule_id: after_rule.rule_id.clone(),
                    kind: I18nGlossaryDiffKind::Added,
                    before: None,
                    after: Some(after_rule.clone()),
                });
            }
            (Some(before_rule), None) => {
                removed_rule_count += 1;
                rule_diffs.push(I18nGlossaryRuleDiff {
                    rule_id: before_rule.rule_id.clone(),
                    kind: I18nGlossaryDiffKind::Removed,
                    before: Some(before_rule.clone()),
                    after: None,
                });
            }
            (Some(before_rule), Some(after_rule)) => {
                if before_rule == after_rule {
                    unchanged_rule_count += 1;
                } else {
                    modified_rule_count += 1;
                    rule_diffs.push(I18nGlossaryRuleDiff {
                        rule_id: before_rule.rule_id.clone(),
                        kind: I18nGlossaryDiffKind::Modified,
                        before: Some(before_rule.clone()),
                        after: Some(after_rule.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = I18nGlossaryTermSnapshotDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_glossary_id: before.glossary_id.clone(),
        to_glossary_id: after.glossary_id.clone(),
        from_payload_blake3_hex: before.payload_blake3_hex.clone(),
        to_payload_blake3_hex: after.payload_blake3_hex.clone(),
        from_verdict: before.compliance_review.verdict,
        to_verdict: after.compliance_review.verdict,
        added_term_count,
        removed_term_count,
        modified_term_count,
        unchanged_term_count,
        added_rule_count,
        removed_rule_count,
        modified_rule_count,
        unchanged_rule_count,
        term_diffs,
        rule_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

/// 原子存储配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlossaryTermStoreConfig {
    /// 有界历史版本保留上限（`1..=I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
    /// 隔离区坏文件保留上限（`1..=I18N_GLOSSARY_TERM_MAX_QUARANTINE_LIMIT`）。
    pub max_quarantine_files: usize,
}

impl Default for I18nGlossaryTermStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_GLOSSARY_TERM_DEFAULT_MAX_HISTORY,
            max_quarantine_files: I18N_GLOSSARY_TERM_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl I18nGlossaryTermStoreConfig {
    /// 校验存储配置范围。
    pub const fn validate(&self) -> Result<(), I18nGlossaryTermStoreError> {
        if self.max_history == 0 || self.max_history > I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT {
            return Err(I18nGlossaryTermStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: I18N_GLOSSARY_TERM_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > I18N_GLOSSARY_TERM_MAX_QUARANTINE_LIMIT
        {
            return Err(I18nGlossaryTermStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: I18N_GLOSSARY_TERM_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 确定性原子持久化故障注入选项（用于集成测试与崩溃恢复验证）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum I18nGlossaryTermFaultInjection {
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
pub struct I18nGlossaryTermSnapshotSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 术语表快照标识。
    pub glossary_id: String,
    /// 基准源语言标签。
    pub base_locale: String,
    /// 术语条目总数。
    pub term_count: usize,
    /// 一致性规则总数。
    pub rule_count: usize,
    /// 启用的一致性规则数。
    pub enabled_rule_count: usize,
    /// 合规审阅综合裁决。
    pub verdict: I18nGlossaryComplianceVerdict,
    /// 载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封整体 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl I18nGlossaryTermSnapshotSummary {
    fn from_snapshot(snapshot: &I18nGlossaryTermSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            glossary_id: snapshot.glossary_id.clone(),
            base_locale: snapshot.base_locale.clone(),
            term_count: snapshot.terms.len(),
            rule_count: snapshot.rules.len(),
            enabled_rule_count: snapshot.enabled_rule_count(),
            verdict: snapshot.compliance_review.verdict,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

/// 原子保存快照后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermSaveReport {
    /// 新保存并生效的逻辑快照序号。
    pub saved_seq: u64,
    /// 新保存的术语表标识。
    pub glossary_id: String,
    /// 保存前处于激活状态的逻辑序号（首次保存为 `None`）。
    pub previous_active_seq: Option<u64>,
    /// 载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封整体 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 本次因超出 `max_history` 被确定性淘汰的最旧历史序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
    /// 保存后磁盘保留的历史版本总数。
    pub retained_history_count: usize,
}

/// 回滚至历史版本后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermRollbackReport {
    /// 回滚前的激活逻辑序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后生效的历史逻辑序号。
    pub restored_seq: u64,
    /// 回滚后生效的术语表标识。
    pub restored_glossary_id: String,
    /// 回滚后生效快照的载荷摘要。
    pub payload_blake3_hex: String,
    /// 回滚后生效快照的信封摘要。
    pub content_blake3_hex: String,
}

/// 损坏/篡改文件的隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermQuarantineRecord {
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
pub enum I18nGlossaryTermRecoverySource {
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
pub struct I18nGlossaryTermRecoveryReport {
    /// 激活快照恢复结果来源。
    pub active_recovery_source: I18nGlossaryTermRecoverySource,
    /// 恢复后生效的逻辑序号（空库或降级为空时为 `None`）。
    pub active_seq: Option<u64>,
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表（升序）。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏/篡改文件记录。
    pub quarantined_files: Vec<I18nGlossaryTermQuarantineRecord>,
    /// 因超出 `max_quarantine_files` 被淘汰的旧隔离文件名列表（升序）。
    pub pruned_quarantine_files: Vec<String>,
}

impl I18nGlossaryTermRecoveryReport {
    /// 返回本次恢复是否执行了任何清理、恢复或隔离动作。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                I18nGlossaryTermRecoverySource::BackupFile
                    | I18nGlossaryTermRecoverySource::LatestValidHistory
                    | I18nGlossaryTermRecoverySource::DegradedToEmpty
            )
    }
}

/// 安全加载激活快照的返回结果（含自动损坏隔离与降级恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nGlossaryTermSafeLoadOutcome {
    /// 最终可用的激活快照（空库或全部损坏降级时为 `None`）。
    pub snapshot: Option<I18nGlossaryTermSnapshot>,
    /// 若触发自动恢复/隔离则包含详细恢复报告。
    pub recovery_report: Option<I18nGlossaryTermRecoveryReport>,
}

/// 多语言术语表与翻译一致性规则原子存储引擎。
#[derive(Debug, Clone)]
pub struct I18nGlossaryTermStore {
    root: PathBuf,
    config: I18nGlossaryTermStoreConfig,
}

impl I18nGlossaryTermStore {
    /// 使用默认配置在指定根目录创建存储实例。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: I18nGlossaryTermStoreConfig::default(),
        }
    }

    /// 使用显式配置在指定根目录创建存储实例。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: I18nGlossaryTermStoreConfig,
    ) -> Result<Self, I18nGlossaryTermStoreError> {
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
    pub const fn config(&self) -> I18nGlossaryTermStoreConfig {
        self.config
    }

    /// 返回当前生效激活快照文件路径。
    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(I18N_GLOSSARY_TERM_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回有界历史版本目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(I18N_GLOSSARY_TERM_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join(I18N_GLOSSARY_TERM_QUARANTINE_DIR_NAME)
    }

    /// 返回指定逻辑序号对应的历史快照文件路径。
    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{I18N_GLOSSARY_TERM_FILE_EXTENSION}"
        ))
    }

    /// 原子保存并激活新的多语言术语表快照，校验逻辑序号严格递增与 `glossary_id` 唯一性。
    pub fn save_snapshot(
        &self,
        snapshot: &I18nGlossaryTermSnapshot,
    ) -> Result<I18nGlossaryTermSaveReport, I18nGlossaryTermStoreError> {
        self.save_snapshot_with_fault(snapshot, I18nGlossaryTermFaultInjection::None)
    }

    /// 带确定性故障注入的原子保存接口（用于崩溃与回滚测试）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &I18nGlossaryTermSnapshot,
        fault: I18nGlossaryTermFaultInjection,
    ) -> Result<I18nGlossaryTermSaveReport, I18nGlossaryTermStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(I18nGlossaryTermStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                if snapshot.glossary_id == current.glossary_id {
                    return Err(I18nGlossaryTermStoreError::DuplicateGlossaryId {
                        glossary_id: snapshot.glossary_id.clone(),
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        for summary in self.list_history()? {
            if summary.glossary_id == snapshot.glossary_id {
                return Err(I18nGlossaryTermStoreError::DuplicateGlossaryId {
                    glossary_id: snapshot.glossary_id.clone(),
                });
            }
        }

        let canonical_ron = snapshot.to_canonical_ron()?;
        let new_bytes = canonical_ron.as_bytes();

        // 1. 原子落盘历史快照并回读校验
        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_new_file(&history_path, new_bytes)?;
        read_and_validate_snapshot(&history_path, Some(snapshot.snapshot_seq))?;

        // 2. 原子替换当前激活快照（含 .bak 备份、故障注入与回读校验）
        let active_path = self.active_snapshot_path();
        let expected_seq = snapshot.snapshot_seq;
        let expected_glossary_id = snapshot.glossary_id.clone();
        let expected_payload = snapshot.payload_blake3_hex.clone();
        let expected_content = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_i18n_glossary_term_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_i18n_glossary_term_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.glossary_id != expected_glossary_id
                    || parsed.payload_blake3_hex != expected_payload
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(I18nGlossaryTermStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={expected_seq}, glossary_id={expected_glossary_id}, payload={expected_payload}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, glossary_id={}, payload={}, content={}",
                            parsed.snapshot_seq,
                            parsed.glossary_id,
                            parsed.payload_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            if matches!(err, I18nGlossaryTermStoreError::RolledBack { .. }) && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        // 3. 按最旧逻辑序号确定性裁剪超限历史版本（绝不裁剪刚激活的版本）
        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(I18nGlossaryTermSaveReport {
            saved_seq: snapshot.snapshot_seq,
            glossary_id: snapshot.glossary_id.clone(),
            previous_active_seq,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pruned_sequences,
            retained_history_count,
        })
    }

    /// 严格加载当前生效的激活快照（若文件损坏或被篡改直接返回错误，不修改磁盘）。
    pub fn load_active(
        &self,
    ) -> Result<Option<I18nGlossaryTermSnapshot>, I18nGlossaryTermStoreError> {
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
    ) -> Result<I18nGlossaryTermSafeLoadOutcome, I18nGlossaryTermStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(I18nGlossaryTermSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(I18nGlossaryTermSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(I18nGlossaryTermSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(I18nGlossaryTermSafeLoadOutcome {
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
    ) -> Result<I18nGlossaryTermSnapshot, I18nGlossaryTermStoreError> {
        if sequence == 0 {
            return Err(I18nGlossaryTermStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(I18nGlossaryTermStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    /// 按术语表快照标识（`glossary_id`）在有界历史版本环中检视对应的完整快照。
    pub fn load_history_by_glossary_id(
        &self,
        glossary_id: &str,
    ) -> Result<I18nGlossaryTermSnapshot, I18nGlossaryTermStoreError> {
        validate_glossary_identifier("glossary_id", glossary_id)?;
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Err(I18nGlossaryTermStoreError::GlossaryIdNotFound {
                glossary_id: glossary_id.to_owned(),
            });
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            if snapshot.glossary_id == glossary_id {
                return Ok(snapshot);
            }
        }
        Err(I18nGlossaryTermStoreError::GlossaryIdNotFound {
            glossary_id: glossary_id.to_owned(),
        })
    }

    /// 列出有界历史版本环中当前保留的所有有效快照摘要（按逻辑序号严格升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<I18nGlossaryTermSnapshotSummary>, I18nGlossaryTermStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(I18nGlossaryTermSnapshotSummary::from_snapshot(&snapshot));
        }
        Ok(summaries)
    }

    /// 按逻辑快照序号原子回滚当前生效术语表至指定历史版本。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<I18nGlossaryTermRollbackReport, I18nGlossaryTermStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, I18nGlossaryTermFaultInjection::None)
    }

    /// 带确定性故障注入的按序号原子回滚接口。
    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: I18nGlossaryTermFaultInjection,
    ) -> Result<I18nGlossaryTermRollbackReport, I18nGlossaryTermStoreError> {
        if target_seq == 0 {
            return Err(I18nGlossaryTermStoreError::InvalidSequence {
                sequence: target_seq,
            });
        }
        let target_snapshot = self.load_history_sequence(target_seq)?;
        self.apply_rollback_snapshot(target_snapshot, fault)
    }

    /// 按 `glossary_id` 原子回滚当前生效术语表至指定历史版本。
    pub fn rollback_to_glossary_id(
        &self,
        glossary_id: &str,
    ) -> Result<I18nGlossaryTermRollbackReport, I18nGlossaryTermStoreError> {
        self.rollback_to_glossary_id_with_fault(glossary_id, I18nGlossaryTermFaultInjection::None)
    }

    /// 带确定性故障注入的按 `glossary_id` 原子回滚接口。
    pub fn rollback_to_glossary_id_with_fault(
        &self,
        glossary_id: &str,
        fault: I18nGlossaryTermFaultInjection,
    ) -> Result<I18nGlossaryTermRollbackReport, I18nGlossaryTermStoreError> {
        let target_snapshot = self.load_history_by_glossary_id(glossary_id)?;
        self.apply_rollback_snapshot(target_snapshot, fault)
    }

    fn apply_rollback_snapshot(
        &self,
        target_snapshot: I18nGlossaryTermSnapshot,
        fault: I18nGlossaryTermFaultInjection,
    ) -> Result<I18nGlossaryTermRollbackReport, I18nGlossaryTermStoreError> {
        let previous_active_seq = self
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);

        let canonical_ron = target_snapshot.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        let target_seq = target_snapshot.snapshot_seq;
        let expected_glossary_id = target_snapshot.glossary_id.clone();
        let expected_payload = target_snapshot.payload_blake3_hex.clone();
        let expected_content = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_i18n_glossary_term_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_i18n_glossary_term_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != target_seq
                    || parsed.glossary_id != expected_glossary_id
                    || parsed.payload_blake3_hex != expected_payload
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(I18nGlossaryTermStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={target_seq}, glossary_id={expected_glossary_id}, payload={expected_payload}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, glossary_id={}, payload={}, content={}",
                            parsed.snapshot_seq,
                            parsed.glossary_id,
                            parsed.payload_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(I18nGlossaryTermRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            restored_glossary_id: target_snapshot.glossary_id,
            payload_blake3_hex: target_snapshot.payload_blake3_hex,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    /// 直接对比历史环中任意两个逻辑序号快照的术语与一致性规则差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<I18nGlossaryTermSnapshotDiff, I18nGlossaryTermStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_i18n_glossary_term_snapshots(&before, &after)
    }

    /// 列出隔离区中当前留存的损坏文件名（按字典序升序）。
    pub fn list_quarantined_files(&self) -> Result<Vec<String>, I18nGlossaryTermStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir)
            .map_err(|err| I18nGlossaryTermStoreError::io("read_quarantine_dir", &q_dir, &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                I18nGlossaryTermStoreError::io("read_quarantine_entry", &q_dir, &err)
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
    /// 3. 校验当前激活快照，若损坏/篡改则按原始字节哈希隔离至 `quarantine/` 并按
    ///    `.bak` -> 最新有效历史 -> 安全空状态降级恢复。
    pub fn recover(&self) -> Result<I18nGlossaryTermRecoveryReport, I18nGlossaryTermStoreError> {
        let mut report = I18nGlossaryTermRecoveryReport {
            active_recovery_source: I18nGlossaryTermRecoverySource::Empty,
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

        cleanup_temp_files_in_dir(&self.root, &mut report.removed_temp_files)?;
        let history_dir = self.history_dir();
        if history_dir.exists() {
            cleanup_temp_files_in_dir(&history_dir, &mut report.removed_temp_files)?;
        }
        report.removed_temp_files.sort();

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
                                I18nGlossaryTermStoreError::io(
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
                                        I18nGlossaryTermStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        I18nGlossaryTermStoreError::io(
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
                                        I18nGlossaryTermStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        I18nGlossaryTermStoreError::io(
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
                        I18nGlossaryTermStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = I18nGlossaryTermRecoverySource::PrimaryIntact;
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
                    report.active_recovery_source = I18nGlossaryTermRecoverySource::Empty;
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
        report: &mut I18nGlossaryTermRecoveryReport,
    ) -> Result<(), I18nGlossaryTermStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        I18nGlossaryTermStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        I18nGlossaryTermStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source = I18nGlossaryTermRecoverySource::BackupFile;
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
                        I18nGlossaryTermStoreError::io("read_fallback_history", &hist_path, &err)
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        I18nGlossaryTermRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = I18nGlossaryTermRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &I18nGlossaryTermStoreError,
    ) -> Result<I18nGlossaryTermQuarantineRecord, I18nGlossaryTermStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            I18nGlossaryTermStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            I18nGlossaryTermStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name =
            format!("{base_name}.corrupt.{short_hash}{I18N_GLOSSARY_TERM_QUARANTINE_SUFFIX}");
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            I18nGlossaryTermStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(I18nGlossaryTermQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), I18nGlossaryTermStoreError> {
        fs::create_dir_all(&self.root)
            .map_err(|err| I18nGlossaryTermStoreError::io("create_store_root", &self.root, &err))?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            I18nGlossaryTermStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, I18nGlossaryTermStoreError> {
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
                    I18nGlossaryTermStoreError::io("prune_old_history_snapshot", &path, &err)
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

    fn prune_quarantine(&self) -> Result<Vec<String>, I18nGlossaryTermStoreError> {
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
                    I18nGlossaryTermStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

/// 校验术语表相关标识符格式（长度 2..=64，首字符为小写 ASCII 字母或数字，其余允许 `[a-z0-9._-]`）。
pub fn validate_glossary_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), I18nGlossaryTermStoreError> {
    let bytes = value.as_bytes();
    if bytes.len() < IDENTIFIER_MIN_LEN || bytes.len() > IDENTIFIER_MAX_LEN {
        return Err(I18nGlossaryTermStoreError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: format!("length must be within {IDENTIFIER_MIN_LEN}..={IDENTIFIER_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(I18nGlossaryTermStoreError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(I18nGlossaryTermStoreError::InvalidIdentifier {
            field,
            value: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 将多语言术语表快照序列化为规范 LF 结尾 RON 字符串。
pub fn to_canonical_i18n_glossary_term_snapshot_ron(
    snapshot: &I18nGlossaryTermSnapshot,
) -> Result<String, I18nGlossaryTermStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_i18n_glossary_term_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将多语言术语表快照序列化为规范 LF 结尾 RON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_i18n_glossary_term_snapshot_ron_into(
    snapshot: &I18nGlossaryTermSnapshot,
    out: &mut String,
) -> Result<(), I18nGlossaryTermStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        I18nGlossaryTermStoreError::RonCodec {
            context: format!(
                "serialize i18n glossary snapshot seq {}",
                snapshot.snapshot_seq
            ),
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

/// 从 RON 字符串严格解析并校验多语言术语表快照（兼容 CRLF 与 LF 输入）。
pub fn parse_i18n_glossary_term_snapshot_ron_str(
    input: &str,
) -> Result<I18nGlossaryTermSnapshot, I18nGlossaryTermStoreError> {
    if input.len() > I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES {
        return Err(I18nGlossaryTermStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "i18n_glossary_term_snapshot")?;
    let snapshot: I18nGlossaryTermSnapshot =
        ron::from_str(input).map_err(|err| I18nGlossaryTermStoreError::RonCodec {
            context: String::from("i18n_glossary_term_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 RON 字节流严格解析并校验多语言术语表快照。
pub fn parse_i18n_glossary_term_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nGlossaryTermSnapshot, I18nGlossaryTermStoreError> {
    if bytes.len() > I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES {
        return Err(I18nGlossaryTermStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| I18nGlossaryTermStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_i18n_glossary_term_snapshot_ron_str(text)
}

/// 将多语言术语表快照序列化为规范 LF 结尾 JSON 字符串。
pub fn to_canonical_i18n_glossary_term_snapshot_json(
    snapshot: &I18nGlossaryTermSnapshot,
) -> Result<String, I18nGlossaryTermStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_i18n_glossary_term_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将多语言术语表快照序列化为规范 LF 结尾 JSON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_i18n_glossary_term_snapshot_json_into(
    snapshot: &I18nGlossaryTermSnapshot,
    out: &mut String,
) -> Result<(), I18nGlossaryTermStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);
    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);
    write_indent(out, 2);
    out.push_str("\"glossary_id\": ");
    write_json_string(out, &snapshot.glossary_id);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"base_locale\": ");
    write_json_string(out, &snapshot.base_locale);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"terms\": ");
    write_terms_json(out, &snapshot.terms, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"rules\": ");
    write_rules_json(out, &snapshot.rules, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"compliance_review\": ");
    write_compliance_review_json(out, &snapshot.compliance_review, 2);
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
    out.push_str("\"payload_blake3_hex\": ");
    write_json_string(out, &snapshot.payload_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push('\n');
    out.push_str("}\n");
    Ok(())
}

/// 从 JSON 字符串严格解析并校验多语言术语表快照（兼容 CRLF 与 LF 输入）。
pub fn parse_i18n_glossary_term_snapshot_json_str(
    input: &str,
) -> Result<I18nGlossaryTermSnapshot, I18nGlossaryTermStoreError> {
    if input.len() > I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES {
        return Err(I18nGlossaryTermStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES,
        });
    }
    let context = "i18n_glossary_term_snapshot";
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 JSON 字节流严格解析并校验多语言术语表快照。
pub fn parse_i18n_glossary_term_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nGlossaryTermSnapshot, I18nGlossaryTermStoreError> {
    if bytes.len() > I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES {
        return Err(I18nGlossaryTermStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_GLOSSARY_TERM_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| I18nGlossaryTermStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_i18n_glossary_term_snapshot_json_str(text)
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

fn validate_glossary_locale(
    field: &'static str,
    raw: &str,
) -> Result<String, I18nGlossaryTermStoreError> {
    validate_bcp47_locale(raw, field).map_err(|err| I18nGlossaryTermStoreError::InvalidLocale {
        field,
        locale: raw.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_domain_tags(
    tags: &BTreeSet<String>,
    field: &'static str,
) -> Result<(), I18nGlossaryTermStoreError> {
    if tags.len() > MAX_DOMAIN_TAGS_PER_ITEM {
        return Err(I18nGlossaryTermStoreError::LimitExceeded {
            field,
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
            return Err(I18nGlossaryTermStoreError::InvalidMetadataField {
                field,
                reason: format!(
                    "domain tag must be trimmed, non-empty, <= {MAX_DOMAIN_TAG_LEN} bytes, and contain no control characters"
                ),
            });
        }
    }
    Ok(())
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), I18nGlossaryTermStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(I18nGlossaryTermStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), I18nGlossaryTermStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(I18nGlossaryTermStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(I18nGlossaryTermStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("tag length must be in 1..={MAX_TAG_LEN}"),
            });
        }
        if tag.chars().any(char::is_control) {
            return Err(I18nGlossaryTermStoreError::InvalidMetadataField {
                field: "tags",
                reason: String::from("tag must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), I18nGlossaryTermStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(I18nGlossaryTermStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(I18nGlossaryTermStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("key length must be in 1..={MAX_METADATA_KEY_LEN}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(I18nGlossaryTermStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("value length must be <= {MAX_METADATA_VALUE_LEN}"),
            });
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(I18nGlossaryTermStoreError::InvalidMetadataField {
                field: "metadata",
                reason: String::from("metadata key/value must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    encode_len(out, set.len());
    for item in set {
        encode_str(out, item);
    }
}

fn encode_term_entry(out: &mut Vec<u8>, term: &I18nGlossaryTermEntry) {
    encode_str(out, &term.term_id);
    encode_str(out, &term.source_locale);
    encode_str(out, &term.source_text);
    encode_len(out, term.target_translations.len());
    for (loc, text) in &term.target_translations {
        encode_str(out, loc);
        encode_str(out, text);
    }
    out.push(term.lock_policy.digest_tag());
    encode_len(out, term.forbidden_terms.len());
    for (loc, phrases) in &term.forbidden_terms {
        encode_str(out, loc);
        encode_str_set(out, phrases);
    }
    encode_str_set(out, &term.ambiguous_terms);
    encode_str_set(out, &term.domain_tags);
    encode_str(out, &term.notes);
}

fn encode_consistency_rule(out: &mut Vec<u8>, rule: &I18nGlossaryConsistencyRule) {
    encode_str(out, &rule.rule_id);
    out.push(rule.kind.digest_tag());
    out.push(rule.severity.digest_tag());
    out.push(u8::from(rule.enabled));
    encode_str_set(out, &rule.target_locales);
    encode_str_set(out, &rule.domain_tags);
    encode_str(out, &rule.description);
}

fn encode_compliance_review(out: &mut Vec<u8>, review: &I18nGlossaryComplianceReview) {
    encode_str(out, &review.reviewer_id);
    encode_u64(out, review.review_epoch);
    out.push(review.verdict.digest_tag());
    encode_u32(out, review.info_count);
    encode_u32(out, review.warning_count);
    encode_u32(out, review.error_count);
    encode_u32(out, review.blocking_count);
    encode_len(out, review.findings.len());
    for finding in &review.findings {
        encode_str(out, finding);
    }
}

fn compute_diff_blake3_hex(diff: &I18nGlossaryTermSnapshotDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(I18N_GLOSSARY_TERM_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_glossary_id);
    encode_str(&mut scratch, &diff.to_glossary_id);
    encode_str(&mut scratch, &diff.from_payload_blake3_hex);
    encode_str(&mut scratch, &diff.to_payload_blake3_hex);
    scratch.push(diff.from_verdict.digest_tag());
    scratch.push(diff.to_verdict.digest_tag());
    encode_len(&mut scratch, diff.added_term_count);
    encode_len(&mut scratch, diff.removed_term_count);
    encode_len(&mut scratch, diff.modified_term_count);
    encode_len(&mut scratch, diff.unchanged_term_count);
    encode_len(&mut scratch, diff.added_rule_count);
    encode_len(&mut scratch, diff.removed_rule_count);
    encode_len(&mut scratch, diff.modified_rule_count);
    encode_len(&mut scratch, diff.unchanged_rule_count);

    encode_len(&mut scratch, diff.term_diffs.len());
    for item in &diff.term_diffs {
        encode_str(&mut scratch, &item.term_id);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(term) => {
                scratch.push(1);
                encode_term_entry(&mut scratch, term);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(term) => {
                scratch.push(1);
                encode_term_entry(&mut scratch, term);
            }
            None => scratch.push(0),
        }
        encode_str_set(&mut scratch, &item.added_locales);
        encode_str_set(&mut scratch, &item.removed_locales);
        encode_str_set(&mut scratch, &item.modified_locales);
    }

    encode_len(&mut scratch, diff.rule_diffs.len());
    for item in &diff.rule_diffs {
        encode_str(&mut scratch, &item.rule_id);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(rule) => {
                scratch.push(1);
                encode_consistency_rule(&mut scratch, rule);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(rule) => {
                scratch.push(1);
                encode_consistency_rule(&mut scratch, rule);
            }
            None => scratch.push(0),
        }
    }

    encode_hex(blake3::hash(&scratch).as_bytes())
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<I18nGlossaryTermSnapshot, I18nGlossaryTermStoreError> {
    let bytes = fs::read(path)
        .map_err(|err| I18nGlossaryTermStoreError::io("read_snapshot", path, &err))?;
    let ctx = path.display().to_string();
    let snapshot = parse_i18n_glossary_term_snapshot_ron_bytes(&bytes, &ctx)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(I18nGlossaryTermStoreError::IntegrityMismatch {
            context: ctx,
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_GLOSSARY_TERM_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), I18nGlossaryTermStoreError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nGlossaryTermStoreError::io("read_dir_for_tmp_cleanup", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| I18nGlossaryTermStoreError::io("read_tmp_cleanup_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(I18N_GLOSSARY_TERM_TEMP_SUFFIX)
        {
            fs::remove_file(&path)
                .map_err(|err| I18nGlossaryTermStoreError::io("remove_stale_tmp", &path, &err))?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, I18nGlossaryTermStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nGlossaryTermStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| I18nGlossaryTermStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(I18N_GLOSSARY_TERM_FILE_EXTENSION))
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
) -> Result<BTreeSet<u64>, I18nGlossaryTermStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext = format!("{I18N_GLOSSARY_TERM_FILE_EXTENSION}{I18N_GLOSSARY_TERM_BACKUP_SUFFIX}");
    let entries = fs::read_dir(dir)
        .map_err(|err| I18nGlossaryTermStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| I18nGlossaryTermStoreError::io("scan_history_entry", dir, &err))?;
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
            .and_then(|s| s.strip_suffix(I18N_GLOSSARY_TERM_FILE_EXTENSION))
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
) -> Result<NamedTempFile, I18nGlossaryTermStoreError> {
    let mut temp = Builder::new()
        .prefix(".i18n-glossary-term-")
        .suffix(I18N_GLOSSARY_TERM_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| I18nGlossaryTermStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| I18nGlossaryTermStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| I18nGlossaryTermStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), I18nGlossaryTermStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    I18nGlossaryTermStoreError::io("sync_target_file", target, &err)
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
                return Err(I18nGlossaryTermStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(I18nGlossaryTermStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(target: &Path, bytes: &[u8]) -> Result<(), I18nGlossaryTermStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| I18nGlossaryTermStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| I18nGlossaryTermStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: I18nGlossaryTermFaultInjection,
    verify_readback: F,
) -> Result<(), I18nGlossaryTermStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), I18nGlossaryTermStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| I18nGlossaryTermStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| I18nGlossaryTermStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == I18nGlossaryTermFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(I18nGlossaryTermStoreError::RolledBack {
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
            return Err(I18nGlossaryTermStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == I18nGlossaryTermFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            I18nGlossaryTermStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            I18nGlossaryTermStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(I18nGlossaryTermStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == I18nGlossaryTermFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nGlossaryTermStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nGlossaryTermStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| I18nGlossaryTermStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(I18nGlossaryTermStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            I18nGlossaryTermStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), I18nGlossaryTermStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            I18nGlossaryTermStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            I18nGlossaryTermStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), I18nGlossaryTermStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            I18nGlossaryTermStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => I18nGlossaryTermStoreError::RonCodec {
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

fn write_string_set_map_json(
    out: &mut String,
    map: &BTreeMap<String, BTreeSet<String>>,
    indent: usize,
) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = map.len();
    for (idx, (key, set)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": ");
        write_string_set_json(out, set, indent + 2);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_terms_json(
    out: &mut String,
    terms: &BTreeMap<String, I18nGlossaryTermEntry>,
    indent: usize,
) {
    if terms.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = terms.len();
    for (idx, (key, term)) in terms.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");

        write_indent(out, indent + 4);
        out.push_str("\"term_id\": ");
        write_json_string(out, &term.term_id);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"source_locale\": ");
        write_json_string(out, &term.source_locale);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"source_text\": ");
        write_json_string(out, &term.source_text);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"target_translations\": ");
        write_string_map_json(out, &term.target_translations, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"lock_policy\": ");
        write_json_string(out, term.lock_policy.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"forbidden_terms\": ");
        write_string_set_map_json(out, &term.forbidden_terms, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"ambiguous_terms\": ");
        write_string_set_json(out, &term.ambiguous_terms, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"domain_tags\": ");
        write_string_set_json(out, &term.domain_tags, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"notes\": ");
        write_json_string(out, &term.notes);
        out.push('\n');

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

fn write_rules_json(
    out: &mut String,
    rules: &BTreeMap<String, I18nGlossaryConsistencyRule>,
    indent: usize,
) {
    if rules.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = rules.len();
    for (idx, (key, rule)) in rules.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");

        write_indent(out, indent + 4);
        out.push_str("\"rule_id\": ");
        write_json_string(out, &rule.rule_id);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, rule.kind.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"severity\": ");
        write_json_string(out, rule.severity.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"enabled\": {},", rule.enabled);

        write_indent(out, indent + 4);
        out.push_str("\"target_locales\": ");
        write_string_set_json(out, &rule.target_locales, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"domain_tags\": ");
        write_string_set_json(out, &rule.domain_tags, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"description\": ");
        write_json_string(out, &rule.description);
        out.push('\n');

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

fn write_compliance_review_json(
    out: &mut String,
    review: &I18nGlossaryComplianceReview,
    indent: usize,
) {
    out.push_str("{\n");

    write_indent(out, indent + 2);
    out.push_str("\"reviewer_id\": ");
    write_json_string(out, &review.reviewer_id);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"review_epoch\": {},", review.review_epoch);

    write_indent(out, indent + 2);
    out.push_str("\"verdict\": ");
    write_json_string(out, review.verdict.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"info_count\": {},", review.info_count);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"warning_count\": {},", review.warning_count);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"error_count\": {},", review.error_count);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocking_count\": {},", review.blocking_count);

    write_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    write_string_slice_json(out, &review.findings, indent + 2);
    out.push('\n');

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

    fn err(&self, message: impl Into<String>) -> I18nGlossaryTermStoreError {
        I18nGlossaryTermStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, I18nGlossaryTermStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err(format!("trailing JSON bytes at offset {}", self.pos)));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, I18nGlossaryTermStoreError> {
        if depth > self.max_depth {
            return Err(I18nGlossaryTermStoreError::NestingDepthExceeded {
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

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), I18nGlossaryTermStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err(format!("invalid JSON literal at byte {}", self.pos)))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, I18nGlossaryTermStoreError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, I18nGlossaryTermStoreError> {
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

    fn parse_string(&mut self) -> Result<String, I18nGlossaryTermStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, I18nGlossaryTermStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| self.err(format!("invalid hex escape `{slice}`")))
    }

    fn parse_int(&mut self) -> Result<JsonValue, I18nGlossaryTermStoreError> {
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

fn json_err(context: &str, message: impl Into<String>) -> I18nGlossaryTermStoreError {
    I18nGlossaryTermStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, I18nGlossaryTermStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), I18nGlossaryTermStoreError> {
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
) -> Result<&'a JsonValue, I18nGlossaryTermStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a str, I18nGlossaryTermStoreError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(field, "expected string")),
    }
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, I18nGlossaryTermStoreError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(field, "expected boolean")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, I18nGlossaryTermStoreError> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(field, "invalid u32")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, I18nGlossaryTermStoreError> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(field, "invalid u64")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_array<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a [JsonValue], I18nGlossaryTermStoreError> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(field, "expected array")),
    }
}

fn decode_str_set_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeSet<String>, I18nGlossaryTermStoreError> {
    let items = expect_array(value, field)?;
    let mut out = BTreeSet::new();
    for item in items {
        out.insert(expect_str(item, field)?.to_owned());
    }
    Ok(out)
}

fn decode_str_vec_json(
    value: &JsonValue,
    field: &str,
) -> Result<Vec<String>, I18nGlossaryTermStoreError> {
    let items = expect_array(value, field)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(expect_str(item, field)?.to_owned());
    }
    Ok(out)
}

fn decode_str_map_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeMap<String, String>, I18nGlossaryTermStoreError> {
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
) -> Result<BTreeMap<String, BTreeSet<String>>, I18nGlossaryTermStoreError> {
    let obj = expect_object(value, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), decode_str_set_json(v, field)?);
    }
    Ok(out)
}

fn decode_term_entry_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nGlossaryTermEntry, I18nGlossaryTermStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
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
        context,
    )?;
    Ok(I18nGlossaryTermEntry {
        term_id: expect_str(req_field(obj, "term_id", context)?, "term.term_id")?.to_owned(),
        source_locale: expect_str(
            req_field(obj, "source_locale", context)?,
            "term.source_locale",
        )?
        .to_owned(),
        source_text: expect_str(req_field(obj, "source_text", context)?, "term.source_text")?
            .to_owned(),
        target_translations: decode_str_map_json(
            req_field(obj, "target_translations", context)?,
            "term.target_translations",
        )?,
        lock_policy: I18nGlossaryLockPolicy::from_json_str(
            expect_str(req_field(obj, "lock_policy", context)?, "term.lock_policy")?,
            context,
        )?,
        forbidden_terms: decode_str_set_map_json(
            req_field(obj, "forbidden_terms", context)?,
            "term.forbidden_terms",
        )?,
        ambiguous_terms: decode_str_set_json(
            req_field(obj, "ambiguous_terms", context)?,
            "term.ambiguous_terms",
        )?,
        domain_tags: decode_str_set_json(
            req_field(obj, "domain_tags", context)?,
            "term.domain_tags",
        )?,
        notes: expect_str(req_field(obj, "notes", context)?, "term.notes")?.to_owned(),
    })
}

fn decode_rule_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nGlossaryConsistencyRule, I18nGlossaryTermStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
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
        context,
    )?;
    Ok(I18nGlossaryConsistencyRule {
        rule_id: expect_str(req_field(obj, "rule_id", context)?, "rule.rule_id")?.to_owned(),
        kind: I18nGlossaryRuleKind::from_json_str(
            expect_str(req_field(obj, "kind", context)?, "rule.kind")?,
            context,
        )?,
        severity: I18nGlossaryRuleSeverity::from_json_str(
            expect_str(req_field(obj, "severity", context)?, "rule.severity")?,
            context,
        )?,
        enabled: expect_bool(req_field(obj, "enabled", context)?, "rule.enabled")?,
        target_locales: decode_str_set_json(
            req_field(obj, "target_locales", context)?,
            "rule.target_locales",
        )?,
        domain_tags: decode_str_set_json(
            req_field(obj, "domain_tags", context)?,
            "rule.domain_tags",
        )?,
        description: expect_str(req_field(obj, "description", context)?, "rule.description")?
            .to_owned(),
    })
}

fn decode_compliance_review_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nGlossaryComplianceReview, I18nGlossaryTermStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "reviewer_id",
            "review_epoch",
            "verdict",
            "info_count",
            "warning_count",
            "error_count",
            "blocking_count",
            "findings",
        ],
        context,
    )?;
    Ok(I18nGlossaryComplianceReview {
        reviewer_id: expect_str(
            req_field(obj, "reviewer_id", context)?,
            "compliance_review.reviewer_id",
        )?
        .to_owned(),
        review_epoch: expect_u64(
            req_field(obj, "review_epoch", context)?,
            "compliance_review.review_epoch",
        )?,
        verdict: I18nGlossaryComplianceVerdict::from_json_str(
            expect_str(
                req_field(obj, "verdict", context)?,
                "compliance_review.verdict",
            )?,
            context,
        )?,
        info_count: expect_u32(
            req_field(obj, "info_count", context)?,
            "compliance_review.info_count",
        )?,
        warning_count: expect_u32(
            req_field(obj, "warning_count", context)?,
            "compliance_review.warning_count",
        )?,
        error_count: expect_u32(
            req_field(obj, "error_count", context)?,
            "compliance_review.error_count",
        )?,
        blocking_count: expect_u32(
            req_field(obj, "blocking_count", context)?,
            "compliance_review.blocking_count",
        )?,
        findings: decode_str_vec_json(
            req_field(obj, "findings", context)?,
            "compliance_review.findings",
        )?,
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
    context: &str,
) -> Result<I18nGlossaryTermSnapshot, I18nGlossaryTermStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "glossary_id",
            "base_locale",
            "terms",
            "rules",
            "compliance_review",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let schema_version = expect_u32(req_field(obj, "schema_version", context)?, "schema_version")?;
    let snapshot_seq = expect_u64(req_field(obj, "snapshot_seq", context)?, "snapshot_seq")?;
    let glossary_id =
        expect_str(req_field(obj, "glossary_id", context)?, "glossary_id")?.to_owned();
    let base_locale =
        expect_str(req_field(obj, "base_locale", context)?, "base_locale")?.to_owned();

    let terms_obj = expect_object(req_field(obj, "terms", context)?, "terms")?;
    let mut terms = BTreeMap::new();
    for (k, v) in terms_obj {
        terms.insert(k.clone(), decode_term_entry_json(v, "terms{}")?);
    }

    let rules_obj = expect_object(req_field(obj, "rules", context)?, "rules")?;
    let mut rules = BTreeMap::new();
    for (k, v) in rules_obj {
        rules.insert(k.clone(), decode_rule_json(v, "rules{}")?);
    }

    let compliance_review = decode_compliance_review_json(
        req_field(obj, "compliance_review", context)?,
        "compliance_review",
    )?;
    let tags = decode_str_set_json(req_field(obj, "tags", context)?, "tags")?;
    let metadata = decode_str_map_json(req_field(obj, "metadata", context)?, "metadata")?;

    let payload_blake3_hex = expect_str(
        req_field(obj, "payload_blake3_hex", context)?,
        "payload_blake3_hex",
    )?
    .to_owned();
    let content_blake3_hex = expect_str(
        req_field(obj, "content_blake3_hex", context)?,
        "content_blake3_hex",
    )?
    .to_owned();

    Ok(I18nGlossaryTermSnapshot {
        schema_version,
        snapshot_seq,
        glossary_id,
        base_locale,
        terms,
        rules,
        compliance_review,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_term(
        term_id: &str,
        source_text: &str,
        zh_text: &str,
        lock_policy: I18nGlossaryLockPolicy,
        domains: &[&str],
    ) -> I18nGlossaryTermEntry {
        let mut translations = BTreeMap::new();
        translations.insert(String::from("zh-Hans-CN"), zh_text.to_owned());
        I18nGlossaryTermEntry::new(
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
    fn identifier_and_forbidden_term_validation_reject_invalid_inputs() {
        assert!(validate_glossary_identifier("term_id", "term.combat_01").is_ok());
        assert!(validate_glossary_identifier("term_id", "x").is_err());
        assert!(validate_glossary_identifier("term_id", "BadCase").is_err());
        assert!(validate_glossary_identifier("term_id", "-bad").is_err());

        // DoNotTranslate 要求译文与源文本一致
        let mut bad_dnt = BTreeMap::new();
        bad_dnt.insert(String::from("zh-Hans-CN"), String::from("无界引擎"));
        assert!(matches!(
            I18nGlossaryTermEntry::new(
                "brand.engine",
                "en-US",
                "UnboundEngine",
                bad_dnt,
                I18nGlossaryLockPolicy::DoNotTranslate,
                BTreeMap::new(),
                BTreeSet::new(),
                BTreeSet::from([String::from("brand")]),
                "brand name",
            ),
            Err(I18nGlossaryTermStoreError::InvalidTermEntry { .. })
        ));

        // 译文命中禁用词被拦截
        let mut tr = BTreeMap::new();
        tr.insert(String::from("zh-Hans-CN"), String::from("暴击伤害加成"));
        let mut forbidden = BTreeMap::new();
        forbidden.insert(
            String::from("zh-Hans-CN"),
            BTreeSet::from([String::from("暴击伤害")]),
        );
        assert!(matches!(
            I18nGlossaryTermEntry::new(
                "combat.crit",
                "en-US",
                "Critical Strike",
                tr,
                I18nGlossaryLockPolicy::StrictLocked,
                forbidden,
                BTreeSet::new(),
                BTreeSet::from([String::from("combat")]),
                "use 致命一击",
            ),
            Err(I18nGlossaryTermStoreError::ForbiddenTermViolation { .. })
        ));
    }

    #[test]
    fn compliance_review_enforces_hard_verdict_invariants() {
        assert!(matches!(
            I18nGlossaryComplianceReview::new(
                "lqa.bot",
                10,
                I18nGlossaryComplianceVerdict::RequireReview,
                0,
                0,
                0,
                1,
                vec![String::from("blocking forbidden term found")],
            ),
            Err(I18nGlossaryTermStoreError::InvalidComplianceReview { .. })
        ));
        assert!(matches!(
            I18nGlossaryComplianceReview::new(
                "lqa.bot",
                10,
                I18nGlossaryComplianceVerdict::Compliant,
                0,
                1,
                0,
                0,
                vec![String::from("minor warning")],
            ),
            Err(I18nGlossaryTermStoreError::InvalidComplianceReview { .. })
        ));

        let ok_review = I18nGlossaryComplianceReview::new(
            "lqa.bot",
            10,
            I18nGlossaryComplianceVerdict::CompliantWithWarnings,
            1,
            1,
            0,
            0,
            vec![String::from("ambiguous term needs context note")],
        )
        .expect("valid warning review");
        assert!(ok_review.verdict.is_publishable());
    }

    #[test]
    fn snapshot_cross_order_determinism_conflict_and_tamper_detection() {
        let t1 = sample_term(
            "combat.stamina",
            "Stamina",
            "耐力",
            I18nGlossaryLockPolicy::StrictLocked,
            &["combat"],
        );
        let t2 = sample_term(
            "ui.settings",
            "Settings",
            "设置",
            I18nGlossaryLockPolicy::Preferred,
            &["ui"],
        );
        let r1 = I18nGlossaryConsistencyRule::new(
            "rule.forbid",
            I18nGlossaryRuleKind::ForbidTerms,
            I18nGlossaryRuleSeverity::Blocking,
            true,
            BTreeSet::from([String::from("zh-Hans-CN")]),
            BTreeSet::from([String::from("combat")]),
            "reject forbidden combat terms",
        )
        .expect("r1");
        let review = I18nGlossaryComplianceReview::new(
            "lqa.guard",
            1,
            I18nGlossaryComplianceVerdict::Compliant,
            0,
            0,
            0,
            0,
            Vec::new(),
        )
        .expect("review");

        let s1 = I18nGlossaryTermSnapshot::new(
            1,
            "glossary-v1",
            "en-us",
            vec![t2.clone(), t1.clone()],
            vec![r1.clone()],
            review.clone(),
        )
        .expect("s1");
        let s2 = I18nGlossaryTermSnapshot::new(
            1,
            "glossary-v1",
            "EN-US",
            vec![t1.clone(), t2],
            vec![r1.clone()],
            review.clone(),
        )
        .expect("s2");

        assert_eq!(s1, s2);
        assert_eq!(s1.payload_blake3_hex, s2.payload_blake3_hex);
        assert_eq!(s1.content_blake3_hex, s2.content_blake3_hex);

        // 重叠领域同源词译文冲突应被拒绝
        let conflicting = sample_term(
            "combat.stamina_alt",
            "Stamina",
            "体力",
            I18nGlossaryLockPolicy::StrictLocked,
            &["combat"],
        );
        assert!(matches!(
            I18nGlossaryTermSnapshot::new(
                2,
                "glossary-conflict",
                "en-US",
                vec![t1, conflicting],
                vec![r1],
                review,
            ),
            Err(I18nGlossaryTermStoreError::TermConflict { .. })
        ));

        // 篡改载荷与信封均被双层摘要拦截
        let mut tampered_payload = s1.clone();
        tampered_payload.base_locale = String::from("fr-FR");
        assert!(matches!(
            tampered_payload.validate(),
            Err(I18nGlossaryTermStoreError::IntegrityMismatch { .. })
        ));

        let mut tampered_envelope = s1;
        tampered_envelope.tags.insert(String::from("injected"));
        assert!(matches!(
            tampered_envelope.validate(),
            Err(I18nGlossaryTermStoreError::IntegrityMismatch { .. })
        ));
    }
}
