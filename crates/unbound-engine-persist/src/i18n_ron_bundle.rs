//! `.loc.ron` 确定性本地化包解析、规范序列化、差分合并与事务热重载适配器。
//!
//! 本模块为 Spec #297（本地化与叙事管线）提供持久化层基础设施：
//! - 强类型 `.loc.ron` 数据模型（[`LocRonBundle`]、[`LocRonMetadata`]、[`LocRonEntry`]），
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version` 与 BCP-47 语言标签校验；
//! - 规范化确定性 RON 序列化（[`to_canonical_ron`]、[`to_canonical_ron_into`]）与域隔离
//!   BLAKE3 内容摘要（[`compute_digest`]、[`compute_digest_hex`]），统一 LF 换行并保证跨插入顺序
//!   与缓冲复用逐比特一致；
//! - 确定性差分对比（[`diff_loc_bundles`]）与 Overlay 合并（[`merge_loc_overlay`]），输出完整变更
//!   与冲突审计报告；
//! - 原子落盘（[`atomic_write_loc_ron_file`]）与事务性热重载容器（[`LocRonStore`]），任何解析、
//!   校验或半写故障均零半写、原样保留旧快照并记录诊断。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, compute_content_digest, encode_hex};
use crate::error::PersistError;
use crate::hot_reload::DEFAULT_HOT_RELOAD_MAX_FILE_BYTES;
use crate::storage::TEMP_FILE_SUFFIX;

/// `.loc.ron` 本地化包当前支持的模式版本号。
pub const LOC_RON_SCHEMA_VERSION: u32 = 1;

/// `.loc.ron` 本地化包标准文件后缀。
pub const LOC_RON_FILE_EXTENSION: &str = ".loc.ron";

/// `.loc.ron` 内容摘要域隔离前缀，防止与其它持久化载荷哈希发生跨域碰撞。
pub const LOC_RON_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:loc-ron-bundle:v1\0";

const MAX_LOCALE_TAG_LEN: usize = 64;
const MAX_KEY_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 5;

const VALID_CLDR_PLURAL_FORMS: [&str; 6] = ["zero", "one", "two", "few", "many", "other"];

/// `.loc.ron` 解析、校验、合并与事务热重载的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocRonError {
    /// 模式版本号与当前支持版本不匹配。
    UnsupportedSchemaVersion {
        /// 输入文件中声明的版本号。
        found: u32,
        /// 当前持久化层支持的版本号。
        expected: u32,
    },
    /// BCP-47 语言标签不合法。
    InvalidLocale {
        /// 出错字段名称（如 `locale` 或 `metadata.fallback_locale`）。
        field: String,
        /// 原始非法语言标签值。
        value: String,
        /// 具体校验失败原因。
        reason: String,
    },
    /// 回退语言标签与主语言标签相同，形成自环。
    SelfFallbackLocale {
        /// 规范化后的语言标签。
        locale: String,
    },
    /// 本地化条目键名不合法。
    InvalidEntryKey {
        /// 非法键名。
        key: String,
        /// 失败原因。
        reason: String,
    },
    /// 复数分类键名不在标准 CLDR 分类集合内。
    InvalidPluralForm {
        /// 所属条目键名。
        key: String,
        /// 非法复数分类名。
        form: String,
        /// 失败原因。
        reason: String,
    },
    /// 变体键名不合法。
    InvalidVariantKey {
        /// 所属条目键名。
        key: String,
        /// 非法变体键名。
        variant: String,
        /// 失败原因。
        reason: String,
    },
    /// 输入字节流不是合法 UTF-8。
    InvalidUtf8 {
        /// 文档上下文或文件路径。
        context: String,
        /// 合法 UTF-8 前缀字节长度。
        valid_up_to: usize,
        /// 底层 UTF-8 错误信息。
        message: String,
    },
    /// RON 嵌套深度超过安全上限。
    NestingDepthExceeded {
        /// 实际探测到的嵌套深度。
        depth: usize,
        /// 允许的最大嵌套深度。
        max_depth: usize,
    },
    /// RON 语法或反序列化失败（含未知字段拒绝）。
    RonDecode {
        /// 文档上下文或文件路径。
        context: String,
        /// 错误详情。
        message: String,
        /// 1-based 错误行号（若可用）。
        line: Option<usize>,
        /// 1-based 错误列号（若可用）。
        col: Option<usize>,
    },
    /// 规范化 RON 序列化失败。
    RonEncode {
        /// 错误详情。
        message: String,
    },
    /// 合并 Overlay 时主语言标签不匹配。
    LocaleMismatch {
        /// 基础包规范化语言标签。
        base_locale: String,
        /// 覆盖包规范化语言标签。
        overlay_locale: String,
    },
    /// 合并 Overlay 时模式版本号不匹配。
    SchemaVersionMismatch {
        /// 基础包版本号。
        base_version: u32,
        /// 覆盖包版本号。
        overlay_version: u32,
    },
    /// 目标文件体积超过热重载安全上限。
    FileTooLarge {
        /// 文件路径描述。
        path: String,
        /// 实际字节数。
        actual: usize,
        /// 允许的最大字节数。
        max_allowed: usize,
    },
    /// 检测到疑似半写、空文件或撕裂读取。
    SuspectedPartialWrite {
        /// 文档上下文或文件路径。
        context: String,
        /// 判定原因。
        reason: String,
    },
    /// 临时文件回读校验摘要不一致。
    DigestMismatch {
        /// 期望十六进制摘要。
        expected: String,
        /// 实际回读十六进制摘要。
        actual: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// 执行的 I/O 操作名称。
        operation: String,
        /// 涉及的路径描述。
        path: String,
        /// 底层错误消息。
        message: String,
    },
}

impl LocRonError {
    /// 返回稳定的机器可读诊断错误码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "LOC_RON_UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidLocale { .. } => "LOC_RON_INVALID_LOCALE",
            Self::SelfFallbackLocale { .. } => "LOC_RON_SELF_FALLBACK_LOCALE",
            Self::InvalidEntryKey { .. } => "LOC_RON_INVALID_ENTRY_KEY",
            Self::InvalidPluralForm { .. } => "LOC_RON_INVALID_PLURAL_FORM",
            Self::InvalidVariantKey { .. } => "LOC_RON_INVALID_VARIANT_KEY",
            Self::InvalidUtf8 { .. } => "LOC_RON_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "LOC_RON_NESTING_DEPTH_EXCEEDED",
            Self::RonDecode { .. } => "LOC_RON_DECODE_FAILED",
            Self::RonEncode { .. } => "LOC_RON_ENCODE_FAILED",
            Self::LocaleMismatch { .. } => "LOC_RON_LOCALE_MISMATCH",
            Self::SchemaVersionMismatch { .. } => "LOC_RON_SCHEMA_VERSION_MISMATCH",
            Self::FileTooLarge { .. } => "LOC_RON_FILE_TOO_LARGE",
            Self::SuspectedPartialWrite { .. } => "LOC_RON_SUSPECTED_PARTIAL_WRITE",
            Self::DigestMismatch { .. } => "LOC_RON_DIGEST_MISMATCH",
            Self::Io { .. } => "LOC_RON_IO_ERROR",
        }
    }

    /// 判断当前错误是否高度疑似半写或未完成写入。
    #[must_use]
    pub const fn is_suspected_partial_write(&self) -> bool {
        matches!(self, Self::SuspectedPartialWrite { .. })
    }

    fn io(operation: &str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation: operation.to_owned(),
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for LocRonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported .loc.ron schema_version {found} (expected {expected})"
                )
            }
            Self::InvalidLocale {
                field,
                value,
                reason,
            } => {
                write!(f, "invalid BCP-47 locale in {field} ({value:?}): {reason}")
            }
            Self::SelfFallbackLocale { locale } => {
                write!(f, "fallback_locale must not equal locale ({locale:?})")
            }
            Self::InvalidEntryKey { key, reason } => {
                write!(f, "invalid localization entry key {key:?}: {reason}")
            }
            Self::InvalidPluralForm { key, form, reason } => {
                write!(f, "invalid plural form {form:?} for key {key:?}: {reason}")
            }
            Self::InvalidVariantKey {
                key,
                variant,
                reason,
            } => {
                write!(
                    f,
                    "invalid variant key {variant:?} for key {key:?}: {reason}"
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
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(
                    f,
                    ".loc.ron nesting depth {depth} exceeds maximum allowed {max_depth}"
                )
            }
            Self::RonDecode {
                context,
                message,
                line,
                col,
            } => match (line, col) {
                (Some(l), Some(c)) => {
                    write!(
                        f,
                        "failed to decode .loc.ron ({context}:{l}:{c}): {message}"
                    )
                }
                _ => write!(f, "failed to decode .loc.ron ({context}): {message}"),
            },
            Self::RonEncode { message } => {
                write!(f, "failed to encode canonical .loc.ron: {message}")
            }
            Self::LocaleMismatch {
                base_locale,
                overlay_locale,
            } => {
                write!(
                    f,
                    "cannot merge .loc.ron overlay with locale {overlay_locale:?} into base locale {base_locale:?}"
                )
            }
            Self::SchemaVersionMismatch {
                base_version,
                overlay_version,
            } => {
                write!(
                    f,
                    "cannot merge .loc.ron overlay schema_version {overlay_version} into base schema_version {base_version}"
                )
            }
            Self::FileTooLarge {
                path,
                actual,
                max_allowed,
            } => {
                write!(
                    f,
                    ".loc.ron file {path} is {actual} bytes, exceeding limit {max_allowed} bytes"
                )
            }
            Self::SuspectedPartialWrite { context, reason } => {
                write!(f, "suspected partial write in {context}: {reason}")
            }
            Self::DigestMismatch { expected, actual } => {
                write!(
                    f,
                    ".loc.ron atomic write verification mismatch: expected {expected}, got {actual}"
                )
            }
            Self::Io {
                operation,
                path,
                message,
            } => {
                write!(f, "io {operation} failed for {path}: {message}")
            }
        }
    }
}

impl std::error::Error for LocRonError {}

/// `.loc.ron` 本地化包元信息。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocRonMetadata {
    /// 可选业务域标识（例如 `ui`、`narrative`、`dlc_frost`）。
    #[serde(default)]
    pub domain: Option<String>,
    /// 可选作者或翻译团队署名。
    #[serde(default)]
    pub author: Option<String>,
    /// 可选回退语言标签（须符合 BCP-47 且不能与主语言相同）。
    #[serde(default)]
    pub fallback_locale: Option<String>,
    /// 逻辑修订号（单调递增，供差分审计与覆盖溯源使用）。
    #[serde(default)]
    pub revision: u64,
    /// 确定性排序的分类标签集合。
    #[serde(default)]
    pub tags: BTreeSet<String>,
}

/// 单条本地化文案条目，支持主文案、CLDR 复数映射、上下文变体映射与译者备注。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocRonEntry {
    /// 默认主文案模板。
    pub text: String,
    /// 可选复数形式映射（键须为 `zero`/`one`/`two`/`few`/`many`/`other`）。
    #[serde(default)]
    pub plurals: BTreeMap<String, String>,
    /// 可选上下文变体映射（例如性别、敬语或平台按键提示变体）。
    #[serde(default)]
    pub variants: BTreeMap<String, String>,
    /// 可选译者上下文备注。
    #[serde(default)]
    pub context: Option<String>,
}

impl LocRonEntry {
    /// 构造仅包含主文案的本地化条目。
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            plurals: BTreeMap::new(),
            variants: BTreeMap::new(),
            context: None,
        }
    }

    /// 链式附加一条 CLDR 复数形式文案。
    #[must_use]
    pub fn with_plural(mut self, form: impl Into<String>, text: impl Into<String>) -> Self {
        self.plurals.insert(form.into(), text.into());
        self
    }

    /// 链式附加一条命名变体文案。
    #[must_use]
    pub fn with_variant(mut self, variant: impl Into<String>, text: impl Into<String>) -> Self {
        self.variants.insert(variant.into(), text.into());
        self
    }

    /// 链式设置译者上下文备注。
    #[must_use]
    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }
}

/// 强类型 `.loc.ron` 本地化包文档模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocRonBundle {
    /// 显式模式版本号（当前固定为 [`LOC_RON_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// BCP-47 语言标签（例如 `en-US`、`zh-Hans-CN`、`ja-JP`）。
    pub locale: String,
    /// 本地化包元信息。
    #[serde(default)]
    pub metadata: LocRonMetadata,
    /// 确定性有序的本地化键到条目映射。
    pub entries: BTreeMap<String, LocRonEntry>,
}

impl LocRonBundle {
    /// 构造指定语言标签的空本地化包（默认使用当前 [`LOC_RON_SCHEMA_VERSION`]）。
    #[must_use]
    pub fn new(locale: impl Into<String>) -> Self {
        Self {
            schema_version: LOC_RON_SCHEMA_VERSION,
            locale: locale.into(),
            metadata: LocRonMetadata::default(),
            entries: BTreeMap::new(),
        }
    }

    /// 插入或替换指定键的本地化条目。
    pub fn insert_entry(
        &mut self,
        key: impl Into<String>,
        entry: LocRonEntry,
    ) -> Option<LocRonEntry> {
        self.entries.insert(key.into(), entry)
    }

    /// 执行完整的模式版本、BCP-47 语言标签、条目键、复数分类与变体键校验。
    ///
    /// # Errors
    ///
    /// 任一字段不满足契约时返回结构化 [`LocRonError`]。
    pub fn validate(&self) -> Result<(), LocRonError> {
        if self.schema_version != LOC_RON_SCHEMA_VERSION {
            return Err(LocRonError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: LOC_RON_SCHEMA_VERSION,
            });
        }

        let normalized_locale = validate_bcp47_locale(&self.locale, "locale")?;
        if let Some(fallback) = &self.metadata.fallback_locale {
            let normalized_fallback = validate_bcp47_locale(fallback, "metadata.fallback_locale")?;
            if normalized_fallback == normalized_locale {
                return Err(LocRonError::SelfFallbackLocale {
                    locale: normalized_locale,
                });
            }
        }

        for (key, entry) in &self.entries {
            validate_entry_key(key)?;
            for form in entry.plurals.keys() {
                validate_plural_form(key, form)?;
            }
            for variant in entry.variants.keys() {
                validate_variant_key(key, variant)?;
            }
        }

        Ok(())
    }

    /// 序列化为统一 LF 换行的规范化确定性 RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败或底层 RON 编码失败时返回 [`LocRonError`]。
    pub fn to_canonical_ron(&self) -> Result<String, LocRonError> {
        to_canonical_ron(self)
    }

    /// 复用调用方缓冲区写入规范化确定性 RON 文本，输出与新分配缓冲区逐比特一致。
    ///
    /// # Errors
    ///
    /// 当校验失败或底层 RON 编码失败时返回 [`LocRonError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocRonError> {
        to_canonical_ron_into(self, out)
    }

    /// 计算域隔离的 32 字节 BLAKE3 内容摘要。
    ///
    /// # Errors
    ///
    /// 当校验或规范化编码失败时返回 [`LocRonError`]。
    pub fn compute_digest(&self) -> Result<[u8; 32], LocRonError> {
        compute_digest(self)
    }

    /// 计算域隔离的 64 字符小写十六进制 BLAKE3 内容摘要。
    ///
    /// # Errors
    ///
    /// 当校验或规范化编码失败时返回 [`LocRonError`]。
    pub fn compute_digest_hex(&self) -> Result<String, LocRonError> {
        compute_digest_hex(self)
    }
}

/// 校验并返回规范化大小写的 BCP-47 语言标签（如 `zh-hans-cn` -> `zh-Hans-CN`）。
///
/// # Errors
///
/// 当语言标签为空、超长、包含非法字符或子标签结构不符合 BCP-47 规范时返回 [`LocRonError::InvalidLocale`]。
pub fn validate_bcp47_locale(tag: &str, field: &str) -> Result<String, LocRonError> {
    if tag.is_empty() {
        return Err(LocRonError::InvalidLocale {
            field: field.to_owned(),
            value: tag.to_owned(),
            reason: String::from("locale tag must not be empty"),
        });
    }
    if tag.len() > MAX_LOCALE_TAG_LEN {
        return Err(LocRonError::InvalidLocale {
            field: field.to_owned(),
            value: tag.to_owned(),
            reason: format!("locale tag exceeds maximum length of {MAX_LOCALE_TAG_LEN} bytes"),
        });
    }
    if !tag.is_ascii() {
        return Err(LocRonError::InvalidLocale {
            field: field.to_owned(),
            value: tag.to_owned(),
            reason: String::from("locale tag must contain only ASCII characters"),
        });
    }

    let subtags: Vec<&str> = tag.split('-').collect();
    if subtags.iter().any(|s| s.is_empty()) {
        return Err(LocRonError::InvalidLocale {
            field: field.to_owned(),
            value: tag.to_owned(),
            reason: String::from(
                "locale tag must not contain empty subtags or leading/trailing '-'",
            ),
        });
    }

    let primary = subtags[0];
    let primary_valid = ((2..=3).contains(&primary.len()) || (5..=8).contains(&primary.len()))
        && primary.bytes().all(|b| b.is_ascii_alphabetic());
    if !primary_valid {
        return Err(LocRonError::InvalidLocale {
            field: field.to_owned(),
            value: tag.to_owned(),
            reason: format!("primary language subtag {primary:?} must be 2-3 or 5-8 ASCII letters"),
        });
    }

    let mut normalized = Vec::with_capacity(subtags.len());
    normalized.push(primary.to_ascii_lowercase());

    let mut idx = 1_usize;

    if idx < subtags.len()
        && subtags[idx].len() == 4
        && subtags[idx].bytes().all(|b| b.is_ascii_alphabetic())
    {
        let script = subtags[idx];
        let mut formatted = String::with_capacity(4);
        let mut chars = script.chars();
        if let Some(first) = chars.next() {
            formatted.push(first.to_ascii_uppercase());
            for ch in chars {
                formatted.push(ch.to_ascii_lowercase());
            }
        }
        normalized.push(formatted);
        idx += 1;
    }

    if idx < subtags.len() {
        let candidate = subtags[idx];
        let is_alpha_region =
            candidate.len() == 2 && candidate.bytes().all(|b| b.is_ascii_alphabetic());
        let is_numeric_region =
            candidate.len() == 3 && candidate.bytes().all(|b| b.is_ascii_digit());
        if is_alpha_region {
            normalized.push(candidate.to_ascii_uppercase());
            idx += 1;
        } else if is_numeric_region {
            normalized.push(candidate.to_owned());
            idx += 1;
        }
    }

    while idx < subtags.len() {
        let sub = subtags[idx];
        if is_valid_bcp47_variant(sub) {
            normalized.push(sub.to_ascii_lowercase());
            idx += 1;
        } else {
            break;
        }
    }

    let mut seen_extensions = BTreeSet::new();
    while idx < subtags.len() {
        let singleton = subtags[idx];
        if singleton.len() != 1 || !singleton.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(LocRonError::InvalidLocale {
                field: field.to_owned(),
                value: tag.to_owned(),
                reason: format!("invalid BCP-47 subtag {singleton:?} at position {idx}"),
            });
        }
        let singleton_lower = singleton.to_ascii_lowercase();
        if singleton_lower == "x" {
            normalized.push(singleton_lower);
            idx += 1;
            if idx >= subtags.len() {
                return Err(LocRonError::InvalidLocale {
                    field: field.to_owned(),
                    value: tag.to_owned(),
                    reason: String::from(
                        "private-use '-x' subtag requires at least one following subtag",
                    ),
                });
            }
            while idx < subtags.len() {
                let priv_sub = subtags[idx];
                if !(1..=8).contains(&priv_sub.len())
                    || !priv_sub.bytes().all(|b| b.is_ascii_alphanumeric())
                {
                    return Err(LocRonError::InvalidLocale {
                        field: field.to_owned(),
                        value: tag.to_owned(),
                        reason: format!("invalid private-use subtag {priv_sub:?}"),
                    });
                }
                normalized.push(priv_sub.to_ascii_lowercase());
                idx += 1;
            }
            break;
        }

        if !seen_extensions.insert(singleton_lower.clone()) {
            return Err(LocRonError::InvalidLocale {
                field: field.to_owned(),
                value: tag.to_owned(),
                reason: format!("duplicate BCP-47 extension singleton {singleton_lower:?}"),
            });
        }
        normalized.push(singleton_lower);
        idx += 1;

        let mut ext_count = 0_usize;
        while idx < subtags.len() {
            let ext_sub = subtags[idx];
            if ext_sub.len() == 1 {
                break;
            }
            if !(2..=8).contains(&ext_sub.len())
                || !ext_sub.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(LocRonError::InvalidLocale {
                    field: field.to_owned(),
                    value: tag.to_owned(),
                    reason: format!("invalid BCP-47 extension subtag {ext_sub:?}"),
                });
            }
            normalized.push(ext_sub.to_ascii_lowercase());
            ext_count += 1;
            idx += 1;
        }
        if ext_count == 0 {
            return Err(LocRonError::InvalidLocale {
                field: field.to_owned(),
                value: tag.to_owned(),
                reason: format!("extension singleton {singleton:?} requires at least one subtag"),
            });
        }
    }

    Ok(normalized.join("-"))
}

/// 快速判断字符串是否为合法 BCP-47 语言标签。
#[must_use]
pub fn is_valid_bcp47_locale(tag: &str) -> bool {
    validate_bcp47_locale(tag, "locale").is_ok()
}

fn is_valid_bcp47_variant(sub: &str) -> bool {
    let bytes = sub.as_bytes();
    if (5..=8).contains(&bytes.len()) {
        return bytes.iter().all(u8::is_ascii_alphanumeric);
    }
    if bytes.len() == 4 {
        return bytes[0].is_ascii_digit() && bytes[1..].iter().all(u8::is_ascii_alphanumeric);
    }
    false
}

fn validate_entry_key(key: &str) -> Result<(), LocRonError> {
    if key.is_empty() {
        return Err(LocRonError::InvalidEntryKey {
            key: key.to_owned(),
            reason: String::from("entry key must not be empty"),
        });
    }
    if key.len() > MAX_KEY_LEN {
        return Err(LocRonError::InvalidEntryKey {
            key: key.to_owned(),
            reason: format!("entry key exceeds maximum length of {MAX_KEY_LEN} bytes"),
        });
    }
    if key.trim() != key {
        return Err(LocRonError::InvalidEntryKey {
            key: key.to_owned(),
            reason: String::from("entry key must not have leading or trailing whitespace"),
        });
    }
    let valid_chars = key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'));
    if !valid_chars {
        return Err(LocRonError::InvalidEntryKey {
            key: key.to_owned(),
            reason: String::from(
                "entry key must contain only ASCII alphanumeric characters or '.', '_', '-', '/', ':'",
            ),
        });
    }
    Ok(())
}

fn validate_plural_form(key: &str, form: &str) -> Result<(), LocRonError> {
    if VALID_CLDR_PLURAL_FORMS.contains(&form) {
        return Ok(());
    }
    Err(LocRonError::InvalidPluralForm {
        key: key.to_owned(),
        form: form.to_owned(),
        reason: String::from("plural form must be one of: zero, one, two, few, many, other"),
    })
}

fn validate_variant_key(key: &str, variant: &str) -> Result<(), LocRonError> {
    if variant.is_empty() {
        return Err(LocRonError::InvalidVariantKey {
            key: key.to_owned(),
            variant: variant.to_owned(),
            reason: String::from("variant key must not be empty"),
        });
    }
    if variant.len() > MAX_KEY_LEN {
        return Err(LocRonError::InvalidVariantKey {
            key: key.to_owned(),
            variant: variant.to_owned(),
            reason: format!("variant key exceeds maximum length of {MAX_KEY_LEN} bytes"),
        });
    }
    if !variant
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(LocRonError::InvalidVariantKey {
            key: key.to_owned(),
            variant: variant.to_owned(),
            reason: String::from(
                "variant key must contain only ASCII alphanumeric characters or '_', '-', '.'",
            ),
        });
    }
    Ok(())
}

/// 严格解析 `.loc.ron` 文本并执行完整语义校验（Fail-Fast，拒绝未知字段与超深嵌套）。
///
/// # Errors
///
/// 当输入为空/未闭合、超过嵌套深度、语法错误、存在未知字段或语义校验失败时返回 [`LocRonError`]。
pub fn parse_loc_ron_str(input: &str, context: &str) -> Result<LocRonBundle, LocRonError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(
        |err| match err {
            PersistError::NestingDepthExceeded { depth, max_depth } => {
                LocRonError::NestingDepthExceeded { depth, max_depth }
            }
            PersistError::InvalidUtf8 {
                context: ctx,
                valid_up_to,
                message,
            } => LocRonError::InvalidUtf8 {
                context: ctx,
                valid_up_to,
                message,
            },
            other => LocRonError::RonDecode {
                context: context.to_owned(),
                message: other.to_string(),
                line: None,
                col: None,
            },
        },
    )?;

    let bundle: LocRonBundle =
        ron::Options::default()
            .from_str(input)
            .map_err(|err| LocRonError::RonDecode {
                context: context.to_owned(),
                message: err.code.to_string(),
                line: Some(err.span.start.line),
                col: Some(err.span.start.col),
            })?;
    bundle.validate()?;
    Ok(bundle)
}

/// 严格解析 `.loc.ron` UTF-8 字节流并执行完整语义校验。
///
/// # Errors
///
/// 当输入包含非法 UTF-8 或无法通过严格解析与校验时返回 [`LocRonError`]。
pub fn parse_loc_ron_bytes(bytes: &[u8], context: &str) -> Result<LocRonBundle, LocRonError> {
    let text = std::str::from_utf8(bytes).map_err(|err| LocRonError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_loc_ron_str(text, context)
}

/// 将 [`LocRonBundle`] 序列化为规范化确定性 RON 文本（统一 LF 换行并带末尾换行符）。
///
/// # Errors
///
/// 当本地化包校验失败或底层 RON 序列化失败时返回 [`LocRonError`]。
pub fn to_canonical_ron(bundle: &LocRonBundle) -> Result<String, LocRonError> {
    let mut out = String::new();
    to_canonical_ron_into(bundle, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocRonBundle`] 序列化为规范化确定性 RON 文本。
///
/// 函数会先清空 `out` 再写入，确保跨插入顺序与缓冲复用输出逐比特一致。
///
/// # Errors
///
/// 当本地化包校验失败或底层 RON 序列化失败时返回 [`LocRonError`]。
pub fn to_canonical_ron_into(bundle: &LocRonBundle, out: &mut String) -> Result<(), LocRonError> {
    bundle.validate()?;
    let encoded = ron::ser::to_string_pretty(bundle, canonical_pretty_config()).map_err(|err| {
        LocRonError::RonEncode {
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

/// 计算 `.loc.ron` 本地化包的域隔离 32 字节 BLAKE3 摘要。
///
/// 摘要基于规范化 RON 字节流与 [`LOC_RON_DIGEST_DOMAIN`] 域前缀计算，
/// 跨平台、跨插入顺序完全确定。
///
/// # Errors
///
/// 当本地化包校验或规范化编码失败时返回 [`LocRonError`]。
pub fn compute_digest(bundle: &LocRonBundle) -> Result<[u8; 32], LocRonError> {
    let canonical = to_canonical_ron(bundle)?;
    Ok(compute_canonical_bytes_digest(canonical.as_bytes()))
}

/// 计算 `.loc.ron` 本地化包的域隔离 64 字符小写十六进制 BLAKE3 摘要。
///
/// # Errors
///
/// 当本地化包校验或规范化编码失败时返回 [`LocRonError`]。
pub fn compute_digest_hex(bundle: &LocRonBundle) -> Result<String, LocRonError> {
    let digest = compute_digest(bundle)?;
    Ok(encode_hex(&digest))
}

fn compute_canonical_bytes_digest(canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LOC_RON_DIGEST_DOMAIN);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

/// 单条本地化条目在差分报告中的变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LocEntryDiffKind {
    /// 目标包中新增的条目。
    Added,
    /// 目标包中移除的条目。
    Removed,
    /// 两侧均存在但文案、复数、变体或备注发生变化的条目。
    Modified,
}

/// 单条本地化条目的结构化差分明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocEntryDiff {
    /// 条目键名。
    pub key: String,
    /// 变更类型。
    pub kind: LocEntryDiffKind,
    /// 变更前条目快照（新增时为 `None`）。
    pub before: Option<LocRonEntry>,
    /// 变更后条目快照（删除时为 `None`）。
    pub after: Option<LocRonEntry>,
    /// 主文案是否发生变化。
    pub text_changed: bool,
    /// 上下文备注是否发生变化。
    pub context_changed: bool,
    /// 新增的复数分类键集合。
    pub added_plurals: BTreeSet<String>,
    /// 移除的复数分类键集合。
    pub removed_plurals: BTreeSet<String>,
    /// 值发生变化的复数分类键集合。
    pub modified_plurals: BTreeSet<String>,
    /// 新增的变体键集合。
    pub added_variants: BTreeSet<String>,
    /// 移除的变体键集合。
    pub removed_variants: BTreeSet<String>,
    /// 值发生变化的变体键集合。
    pub modified_variants: BTreeSet<String>,
}

/// 两份 `.loc.ron` 本地化包之间的确定性差分报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocBundleDiffReport {
    /// 基础包语言标签。
    pub base_locale: String,
    /// 目标包语言标签。
    pub target_locale: String,
    /// 基础包域隔离 BLAKE3 十六进制摘要。
    pub base_digest_hex: String,
    /// 目标包域隔离 BLAKE3 十六进制摘要。
    pub target_digest_hex: String,
    /// 元信息是否发生变化。
    pub metadata_changed: bool,
    /// 新增条目数量。
    pub added_count: usize,
    /// 删除条目数量。
    pub removed_count: usize,
    /// 修改条目数量。
    pub modified_count: usize,
    /// 未变化条目数量。
    pub unchanged_count: usize,
    /// 按键名字典序稳定排列的变更明细列表。
    pub changes: Vec<LocEntryDiff>,
}

impl LocBundleDiffReport {
    /// 判断两份本地化包是否没有任何元信息或条目差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.metadata_changed && self.changes.is_empty()
    }
}

/// 对两份 `.loc.ron` 本地化包执行确定性差分对比。
///
/// # Errors
///
/// 当基础包或目标包未通过校验时返回 [`LocRonError`]。
pub fn diff_loc_bundles(
    base: &LocRonBundle,
    target: &LocRonBundle,
) -> Result<LocBundleDiffReport, LocRonError> {
    let base_digest_hex = compute_digest_hex(base)?;
    let target_digest_hex = compute_digest_hex(target)?;

    let mut all_keys = BTreeSet::new();
    for key in base.entries.keys() {
        all_keys.insert(key.as_str());
    }
    for key in target.entries.keys() {
        all_keys.insert(key.as_str());
    }

    let mut added_count = 0_usize;
    let mut removed_count = 0_usize;
    let mut modified_count = 0_usize;
    let mut unchanged_count = 0_usize;
    let mut changes = Vec::new();

    for key in all_keys {
        match (base.entries.get(key), target.entries.get(key)) {
            (None, Some(after)) => {
                added_count += 1;
                changes.push(LocEntryDiff {
                    key: key.to_owned(),
                    kind: LocEntryDiffKind::Added,
                    before: None,
                    after: Some(after.clone()),
                    text_changed: true,
                    context_changed: after.context.is_some(),
                    added_plurals: after.plurals.keys().cloned().collect(),
                    removed_plurals: BTreeSet::new(),
                    modified_plurals: BTreeSet::new(),
                    added_variants: after.variants.keys().cloned().collect(),
                    removed_variants: BTreeSet::new(),
                    modified_variants: BTreeSet::new(),
                });
            }
            (Some(before), None) => {
                removed_count += 1;
                changes.push(LocEntryDiff {
                    key: key.to_owned(),
                    kind: LocEntryDiffKind::Removed,
                    before: Some(before.clone()),
                    after: None,
                    text_changed: true,
                    context_changed: before.context.is_some(),
                    added_plurals: BTreeSet::new(),
                    removed_plurals: before.plurals.keys().cloned().collect(),
                    modified_plurals: BTreeSet::new(),
                    added_variants: BTreeSet::new(),
                    removed_variants: before.variants.keys().cloned().collect(),
                    modified_variants: BTreeSet::new(),
                });
            }
            (Some(before), Some(after)) => {
                if before == after {
                    unchanged_count += 1;
                    continue;
                }
                modified_count += 1;
                let (added_plurals, removed_plurals, modified_plurals) =
                    diff_string_maps(&before.plurals, &after.plurals);
                let (added_variants, removed_variants, modified_variants) =
                    diff_string_maps(&before.variants, &after.variants);
                changes.push(LocEntryDiff {
                    key: key.to_owned(),
                    kind: LocEntryDiffKind::Modified,
                    before: Some(before.clone()),
                    after: Some(after.clone()),
                    text_changed: before.text != after.text,
                    context_changed: before.context != after.context,
                    added_plurals,
                    removed_plurals,
                    modified_plurals,
                    added_variants,
                    removed_variants,
                    modified_variants,
                });
            }
            (None, None) => {}
        }
    }

    Ok(LocBundleDiffReport {
        base_locale: base.locale.clone(),
        target_locale: target.locale.clone(),
        base_digest_hex,
        target_digest_hex,
        metadata_changed: base.metadata != target.metadata,
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        changes,
    })
}

fn diff_string_maps(
    before: &BTreeMap<String, String>,
    after: &BTreeMap<String, String>,
) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let mut added = BTreeSet::new();
    let mut removed = BTreeSet::new();
    let mut modified = BTreeSet::new();

    for (k, v) in after {
        match before.get(k) {
            None => {
                added.insert(k.clone());
            }
            Some(old) if old != v => {
                modified.insert(k.clone());
            }
            Some(_) => {}
        }
    }
    for k in before.keys() {
        if !after.contains_key(k) {
            removed.insert(k.clone());
        }
    }

    (added, removed, modified)
}

/// Overlay 合并冲突时的仲裁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocMergePolicy {
    /// 覆盖包优先：冲突字段采用 Overlay 的值，并写入冲突审计记录。
    OverlayWins,
    /// 基础包优先：冲突字段保留 Base 的值，仅吸收 Overlay 的新增条目/复数/变体，并写入冲突审计记录。
    BaseWins,
}

/// Overlay 合并中单条冲突的类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LocOverlayConflictKind {
    /// 主文案冲突。
    Text,
    /// 上下文备注冲突。
    Context,
    /// 复数形式文案冲突。
    Plural,
    /// 变体文案冲突。
    Variant,
}

/// 冲突最终采用的裁决结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LocConflictResolution {
    /// 保留基础包原值。
    KeptBase,
    /// 采用覆盖包新值。
    AppliedOverlay,
}

/// Overlay 合并过程中记录的单条冲突审计条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocOverlayConflict {
    /// 冲突条目键名。
    pub key: String,
    /// 冲突字段类别。
    pub kind: LocOverlayConflictKind,
    /// 复数分类或变体子键名（主文案与备注冲突时为 `None`）。
    pub subkey: Option<String>,
    /// 基础包原值。
    pub base_value: String,
    /// 覆盖包值。
    pub overlay_value: String,
    /// 最终裁决策略结果。
    pub resolution: LocConflictResolution,
}

/// Overlay 合并审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocMergeAuditReport {
    /// 合并使用的冲突策略。
    pub policy: LocMergePolicy,
    /// 规范化语言标签。
    pub locale: String,
    /// 基础包摘要。
    pub base_digest_hex: String,
    /// 覆盖包摘要。
    pub overlay_digest_hex: String,
    /// 合并结果摘要。
    pub merged_digest_hex: String,
    /// 由 Overlay 新增的条目数。
    pub added_entries: usize,
    /// 被 Overlay 增量更新或覆盖的条目数。
    pub updated_entries: usize,
    /// 未受 Overlay 影响的条目数。
    pub unchanged_entries: usize,
    /// 检测到的字段级冲突总数。
    pub conflict_count: usize,
    /// 确定性有序的冲突审计明细列表。
    pub conflicts: Vec<LocOverlayConflict>,
}

/// Overlay 合并执行结果：包含合并后的本地化包与完整审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocOverlayMergeOutcome {
    /// 合并后的确定性本地化包。
    pub merged: LocRonBundle,
    /// 变更统计与冲突审计报告。
    pub report: LocMergeAuditReport,
}

/// 将 Overlay 本地化包确定性合并到基础包中，并返回合并结果与冲突审计报告。
///
/// # Errors
///
/// 当基础包或覆盖包校验失败、模式版本号不一致或规范化语言标签不一致时返回 [`LocRonError`]。
pub fn merge_loc_overlay(
    base: &LocRonBundle,
    overlay: &LocRonBundle,
    policy: LocMergePolicy,
) -> Result<LocOverlayMergeOutcome, LocRonError> {
    let base_digest_hex = compute_digest_hex(base)?;
    let overlay_digest_hex = compute_digest_hex(overlay)?;

    if base.schema_version != overlay.schema_version {
        return Err(LocRonError::SchemaVersionMismatch {
            base_version: base.schema_version,
            overlay_version: overlay.schema_version,
        });
    }

    let base_norm_locale = validate_bcp47_locale(&base.locale, "locale")?;
    let overlay_norm_locale = validate_bcp47_locale(&overlay.locale, "locale")?;
    if base_norm_locale != overlay_norm_locale {
        return Err(LocRonError::LocaleMismatch {
            base_locale: base_norm_locale,
            overlay_locale: overlay_norm_locale,
        });
    }

    let mut merged = base.clone();
    merged.metadata.revision = base.metadata.revision.max(overlay.metadata.revision);
    for tag in &overlay.metadata.tags {
        merged.metadata.tags.insert(tag.clone());
    }
    if merged.metadata.domain.is_none() {
        merged.metadata.domain.clone_from(&overlay.metadata.domain);
    }
    if merged.metadata.author.is_none() {
        merged.metadata.author.clone_from(&overlay.metadata.author);
    }
    if merged.metadata.fallback_locale.is_none() {
        merged
            .metadata
            .fallback_locale
            .clone_from(&overlay.metadata.fallback_locale);
    }

    let mut added_entries = 0_usize;
    let mut updated_entries = 0_usize;
    let mut conflicts = Vec::new();
    let resolution = match policy {
        LocMergePolicy::OverlayWins => LocConflictResolution::AppliedOverlay,
        LocMergePolicy::BaseWins => LocConflictResolution::KeptBase,
    };

    for (key, overlay_entry) in &overlay.entries {
        match merged.entries.get_mut(key) {
            None => {
                merged.entries.insert(key.clone(), overlay_entry.clone());
                added_entries += 1;
            }
            Some(base_entry) => {
                let mut changed = false;

                if base_entry.text != overlay_entry.text {
                    conflicts.push(LocOverlayConflict {
                        key: key.clone(),
                        kind: LocOverlayConflictKind::Text,
                        subkey: None,
                        base_value: base_entry.text.clone(),
                        overlay_value: overlay_entry.text.clone(),
                        resolution,
                    });
                    if policy == LocMergePolicy::OverlayWins {
                        base_entry.text.clone_from(&overlay_entry.text);
                        changed = true;
                    }
                }

                match (&base_entry.context, &overlay_entry.context) {
                    (None, Some(overlay_ctx)) => {
                        base_entry.context = Some(overlay_ctx.clone());
                        changed = true;
                    }
                    (Some(base_ctx), Some(overlay_ctx)) if base_ctx != overlay_ctx => {
                        conflicts.push(LocOverlayConflict {
                            key: key.clone(),
                            kind: LocOverlayConflictKind::Context,
                            subkey: None,
                            base_value: base_ctx.clone(),
                            overlay_value: overlay_ctx.clone(),
                            resolution,
                        });
                        if policy == LocMergePolicy::OverlayWins {
                            base_entry.context = Some(overlay_ctx.clone());
                            changed = true;
                        }
                    }
                    _ => {}
                }

                for (form, overlay_val) in &overlay_entry.plurals {
                    match base_entry.plurals.get(form) {
                        None => {
                            base_entry.plurals.insert(form.clone(), overlay_val.clone());
                            changed = true;
                        }
                        Some(base_val) if base_val != overlay_val => {
                            conflicts.push(LocOverlayConflict {
                                key: key.clone(),
                                kind: LocOverlayConflictKind::Plural,
                                subkey: Some(form.clone()),
                                base_value: base_val.clone(),
                                overlay_value: overlay_val.clone(),
                                resolution,
                            });
                            if policy == LocMergePolicy::OverlayWins {
                                base_entry.plurals.insert(form.clone(), overlay_val.clone());
                                changed = true;
                            }
                        }
                        Some(_) => {}
                    }
                }

                for (variant, overlay_val) in &overlay_entry.variants {
                    match base_entry.variants.get(variant) {
                        None => {
                            base_entry
                                .variants
                                .insert(variant.clone(), overlay_val.clone());
                            changed = true;
                        }
                        Some(base_val) if base_val != overlay_val => {
                            conflicts.push(LocOverlayConflict {
                                key: key.clone(),
                                kind: LocOverlayConflictKind::Variant,
                                subkey: Some(variant.clone()),
                                base_value: base_val.clone(),
                                overlay_value: overlay_val.clone(),
                                resolution,
                            });
                            if policy == LocMergePolicy::OverlayWins {
                                base_entry
                                    .variants
                                    .insert(variant.clone(), overlay_val.clone());
                                changed = true;
                            }
                        }
                        Some(_) => {}
                    }
                }

                if changed {
                    updated_entries += 1;
                }
            }
        }
    }

    let unchanged_entries = merged
        .entries
        .len()
        .saturating_sub(added_entries)
        .saturating_sub(updated_entries);
    let merged_digest_hex = compute_digest_hex(&merged)?;
    let conflict_count = conflicts.len();

    Ok(LocOverlayMergeOutcome {
        merged,
        report: LocMergeAuditReport {
            policy,
            locale: base_norm_locale,
            base_digest_hex,
            overlay_digest_hex,
            merged_digest_hex,
            added_entries,
            updated_entries,
            unchanged_entries,
            conflict_count,
            conflicts,
        },
    })
}

/// 将 [`LocRonBundle`] 编码为规范化 RON，借助同目录临时文件 + `sync_all` + 回读摘要校验原子写入磁盘。
///
/// # Errors
///
/// 当校验编码失败、目录创建失败、临时文件写入/回读校验失败或原子替换失败时返回 [`LocRonError`]。
pub fn atomic_write_loc_ron_file(
    path: &Path,
    bundle: &LocRonBundle,
) -> Result<[u8; 32], LocRonError> {
    let canonical = to_canonical_ron(bundle)?;
    let bytes = canonical.as_bytes();
    let domain_digest = compute_canonical_bytes_digest(bytes);
    let raw_digest = compute_content_digest(bytes);

    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| LocRonError::io("create_dir_all", parent, &err))?;

    let mut temp = Builder::new()
        .prefix(".loc-ron-")
        .suffix(TEMP_FILE_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| LocRonError::io("create_temp_loc_ron", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| LocRonError::io("write_temp_loc_ron", path, &err))?;
    temp.flush()
        .map_err(|err| LocRonError::io("flush_temp_loc_ron", path, &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| LocRonError::io("fsync_temp_loc_ron", path, &err))?;

    let mut verify_buf = Vec::with_capacity(bytes.len());
    temp.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|err| LocRonError::io("seek_temp_loc_ron", path, &err))?;
    temp.as_file_mut()
        .read_to_end(&mut verify_buf)
        .map_err(|err| LocRonError::io("verify_read_temp_loc_ron", path, &err))?;

    let actual_raw_digest = compute_content_digest(&verify_buf);
    if actual_raw_digest != raw_digest {
        return Err(LocRonError::DigestMismatch {
            expected: encode_hex(&raw_digest),
            actual: encode_hex(&actual_raw_digest),
        });
    }

    persist_temp_with_retry(temp, path)?;
    sync_dir_best_effort(parent);
    Ok(domain_digest)
}

fn persist_temp_with_retry(mut temp: NamedTempFile, target: &Path) -> Result<(), LocRonError> {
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
                return Err(LocRonError::io("persist_loc_ron", target, &err.error));
            }
        }
    }
    Err(LocRonError::Io {
        operation: String::from("persist_loc_ron"),
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn sync_dir_best_effort(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

/// 热重载失败时记录的结构化诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocRonReloadDiagnostic {
    /// 稳定机器可读错误码。
    pub code: String,
    /// 出错文档或文件路径上下文。
    pub context: String,
    /// 人类可读错误详情。
    pub message: String,
    /// 是否高度疑似半写、空文件或未闭合结构。
    pub suspected_partial_write: bool,
}

impl LocRonReloadDiagnostic {
    fn from_error(context: &str, error: &LocRonError) -> Self {
        Self {
            code: error.error_code().to_owned(),
            context: context.to_owned(),
            message: error.to_string(),
            suspected_partial_write: error.is_suspected_partial_write(),
        }
    }
}

/// [`LocRonStore`] 单次事务热重载的执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocRonReloadOutcome {
    /// 输入内容与当前已加载快照的规范摘要一致，无需切换。
    Unchanged {
        /// 当前快照的域隔离 BLAKE3 摘要。
        digest: [u8; 32],
    },
    /// 新快照通过全部解析与校验并已原子切换，附带旧到新的确定性差分报告。
    Reloaded {
        /// 新快照的域隔离 BLAKE3 摘要。
        digest: [u8; 32],
        /// 旧快照到新快照的确定性差分报告。
        diff: LocBundleDiffReport,
        /// 本次读取的输入字节数。
        bytes_read: usize,
    },
    /// 读取、解析或校验失败；旧快照保持原样未受污染，并记录结构化诊断。
    Rejected {
        /// 结构化失败错误。
        error: LocRonError,
        /// 已写入存储容器诊断记录的摘要条目。
        diagnostic: LocRonReloadDiagnostic,
    },
}

/// 面向 `.loc.ron` 本地化包的原子落盘与事务热重载容器。
///
/// 保证在任何坏文件、半写文件、非法 UTF-8、未知字段或 BCP-47 校验失败场景下，
/// 内存中当前有效快照保持 100% 不变并记录完整诊断。
#[derive(Debug, Clone)]
pub struct LocRonStore {
    current: LocRonBundle,
    current_digest: [u8; 32],
    max_file_bytes: usize,
    reload_count: u64,
    rejected_count: u64,
    last_diagnostic: Option<LocRonReloadDiagnostic>,
    diagnostics: Vec<LocRonReloadDiagnostic>,
}

impl LocRonStore {
    /// 以已校验的初始 [`LocRonBundle`] 构造事务热重载容器。
    ///
    /// # Errors
    ///
    /// 当初始本地化包未通过校验时返回 [`LocRonError`]。
    pub fn new(initial: LocRonBundle) -> Result<Self, LocRonError> {
        let current_digest = compute_digest(&initial)?;
        Ok(Self {
            current: initial,
            current_digest,
            max_file_bytes: DEFAULT_HOT_RELOAD_MAX_FILE_BYTES,
            reload_count: 0,
            rejected_count: 0,
            last_diagnostic: None,
            diagnostics: Vec::new(),
        })
    }

    /// 从内存 `.loc.ron` 文本冷启动构造容器。
    ///
    /// # Errors
    ///
    /// 当解析或校验失败时返回 [`LocRonError`]。
    pub fn from_str(input: &str, context: &str) -> Result<Self, LocRonError> {
        check_partial_loc_ron(input, context)?;
        let bundle = parse_loc_ron_str(input, context)?;
        Self::new(bundle)
    }

    /// 从磁盘 `.loc.ron` 文件冷启动构造容器（含大小上限守卫与双读稳定性防半写检查）。
    ///
    /// # Errors
    ///
    /// 当文件读取、防半写校验、解析或语义校验失败时返回 [`LocRonError`]。
    pub fn from_path(path: &Path) -> Result<Self, LocRonError> {
        let text = read_stable_loc_ron_file(path, DEFAULT_HOT_RELOAD_MAX_FILE_BYTES)?;
        let context = path.display().to_string();
        Self::from_str(&text, &context)
    }

    /// 配置允许热重载读取的单文件最大字节数。
    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// 返回当前内存中保证有效的本地化包快照。
    #[must_use]
    pub const fn current(&self) -> &LocRonBundle {
        &self.current
    }

    /// 返回当前快照的域隔离 32 字节 BLAKE3 摘要。
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.current_digest
    }

    /// 返回当前快照的 64 字符小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        encode_hex(&self.current_digest)
    }

    /// 返回累计成功热重载次数。
    #[must_use]
    pub const fn reload_count(&self) -> u64 {
        self.reload_count
    }

    /// 返回累计拦截并回滚的失败重载次数。
    #[must_use]
    pub const fn rejected_count(&self) -> u64 {
        self.rejected_count
    }

    /// 返回最近一次失败重载的诊断记录（成功重载或确认无变更后清空）。
    #[must_use]
    pub const fn last_diagnostic(&self) -> Option<&LocRonReloadDiagnostic> {
        self.last_diagnostic.as_ref()
    }

    /// 返回历史所有被拒绝重载的诊断记录切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[LocRonReloadDiagnostic] {
        &self.diagnostics
    }

    /// 将当前有效快照以规范化确定性 RON 原子落盘至指定路径。
    ///
    /// # Errors
    ///
    /// 当磁盘写入、校验或原子替换失败时返回 [`LocRonError`]。
    pub fn save_atomic(&self, path: &Path) -> Result<[u8; 32], LocRonError> {
        atomic_write_loc_ron_file(path, &self.current)
    }

    /// 从内存 `.loc.ron` 文本执行事务性热重载。
    ///
    /// 任何半写、语法或校验错误均原样保留旧快照并追加诊断记录。
    pub fn reload_from_str(&mut self, input: &str, context: &str) -> LocRonReloadOutcome {
        if let Err(err) = check_partial_loc_ron(input, context) {
            return self.record_rejection(context, err);
        }

        let next = match parse_loc_ron_str(input, context) {
            Ok(bundle) => bundle,
            Err(err) => return self.record_rejection(context, err),
        };

        let next_digest = match compute_digest(&next) {
            Ok(digest) => digest,
            Err(err) => return self.record_rejection(context, err),
        };

        if next_digest == self.current_digest {
            self.last_diagnostic = None;
            return LocRonReloadOutcome::Unchanged {
                digest: self.current_digest,
            };
        }

        let diff = match diff_loc_bundles(&self.current, &next) {
            Ok(report) => report,
            Err(err) => return self.record_rejection(context, err),
        };

        self.current = next;
        self.current_digest = next_digest;
        self.last_diagnostic = None;
        self.reload_count = self.reload_count.saturating_add(1);

        LocRonReloadOutcome::Reloaded {
            digest: next_digest,
            diff,
            bytes_read: input.len(),
        }
    }

    /// 从磁盘 `.loc.ron` 路径执行事务性热重载（含大小上限守卫与双读稳定性防半写检查）。
    ///
    /// 任何 I/O、半写、UTF-8、语法或校验错误均原样保留旧快照并追加诊断记录。
    pub fn reload_from_path(&mut self, path: &Path) -> LocRonReloadOutcome {
        let context = path.display().to_string();
        let text = match read_stable_loc_ron_file(path, self.max_file_bytes) {
            Ok(content) => content,
            Err(err) => return self.record_rejection(&context, err),
        };
        self.reload_from_str(&text, &context)
    }

    fn record_rejection(&mut self, context: &str, error: LocRonError) -> LocRonReloadOutcome {
        let diagnostic = LocRonReloadDiagnostic::from_error(context, &error);
        self.last_diagnostic = Some(diagnostic.clone());
        self.diagnostics.push(diagnostic.clone());
        self.rejected_count = self.rejected_count.saturating_add(1);
        LocRonReloadOutcome::Rejected { error, diagnostic }
    }
}

fn read_stable_loc_ron_file(path: &Path, max_file_bytes: usize) -> Result<String, LocRonError> {
    let context = path.display().to_string();
    let meta = fs::metadata(path).map_err(|err| LocRonError::io("metadata", path, &err))?;
    let declared_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
    if declared_len > max_file_bytes {
        return Err(LocRonError::FileTooLarge {
            path: context,
            actual: declared_len,
            max_allowed: max_file_bytes,
        });
    }

    let first_bytes = fs::read(path).map_err(|err| LocRonError::io("read", path, &err))?;
    if first_bytes.len() > max_file_bytes {
        return Err(LocRonError::FileTooLarge {
            path: context,
            actual: first_bytes.len(),
            max_allowed: max_file_bytes,
        });
    }

    let first_digest = compute_content_digest(&first_bytes);
    let second_bytes = fs::read(path).map_err(|err| LocRonError::io("read_verify", path, &err))?;
    let second_digest = compute_content_digest(&second_bytes);
    if first_digest != second_digest {
        return Err(LocRonError::SuspectedPartialWrite {
            context,
            reason: String::from(
                "file content changed between consecutive reads (suspected concurrent non-atomic write)",
            ),
        });
    }

    let text = std::str::from_utf8(&first_bytes).map_err(|err| LocRonError::InvalidUtf8 {
        context,
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    Ok(text.to_owned())
}

fn check_partial_loc_ron(input: &str, context: &str) -> Result<(), LocRonError> {
    if input.trim().is_empty() {
        return Err(LocRonError::SuspectedPartialWrite {
            context: context.to_owned(),
            reason: String::from("input is empty or whitespace-only"),
        });
    }

    let bytes = input.as_bytes();
    let mut i = 0_usize;
    let mut parens = 0_i32;
    let mut brackets = 0_i32;
    let mut braces = 0_i32;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1_usize;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                return Err(LocRonError::SuspectedPartialWrite {
                    context: context.to_owned(),
                    reason: String::from("unterminated block comment"),
                });
            }
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    i += 1;
                }
            }
            if !closed {
                return Err(LocRonError::SuspectedPartialWrite {
                    context: context.to_owned(),
                    reason: String::from("unterminated string literal"),
                });
            }
            continue;
        }
        if b == b'r' {
            let mut j = i + 1;
            let mut hashes = 0_usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                i = j + 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        let mut matched = 0_usize;
                        while matched < hashes
                            && i + 1 + matched < bytes.len()
                            && bytes[i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            i += 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    i += 1;
                }
                if !closed {
                    return Err(LocRonError::SuspectedPartialWrite {
                        context: context.to_owned(),
                        reason: String::from("unterminated raw string literal"),
                    });
                }
                continue;
            }
        }
        match b {
            b'(' => parens += 1,
            b')' => parens -= 1,
            b'[' => brackets += 1,
            b']' => brackets -= 1,
            b'{' => braces += 1,
            b'}' => braces -= 1,
            _ => {}
        }
        i += 1;
    }

    if parens > 0 || brackets > 0 || braces > 0 {
        return Err(LocRonError::SuspectedPartialWrite {
            context: context.to_owned(),
            reason: format!(
                "unclosed delimiters detected (parens={parens}, brackets={brackets}, braces={braces})"
            ),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        LOC_RON_SCHEMA_VERSION, LocConflictResolution, LocEntryDiffKind, LocMergePolicy,
        LocOverlayConflictKind, LocRonBundle, LocRonEntry, LocRonError, LocRonMetadata,
        LocRonReloadOutcome, LocRonStore, compute_digest, compute_digest_hex, diff_loc_bundles,
        is_valid_bcp47_locale, merge_loc_overlay, parse_loc_ron_bytes, parse_loc_ron_str,
        to_canonical_ron, to_canonical_ron_into, validate_bcp47_locale,
    };

    fn sample_bundle() -> LocRonBundle {
        let mut bundle = LocRonBundle::new("en-US");
        bundle.metadata = LocRonMetadata {
            domain: Some(String::from("ui")),
            author: Some(String::from("loc-team")),
            fallback_locale: Some(String::from("en")),
            revision: 3,
            tags: ["core", "menu"].into_iter().map(String::from).collect(),
        };
        bundle.insert_entry(
            "ui.menu.play",
            LocRonEntry::new("Play Game").with_context("Main menu primary button"),
        );
        bundle.insert_entry(
            "ui.bag.items",
            LocRonEntry::new("{count} items")
                .with_plural("zero", "No items")
                .with_plural("one", "1 item")
                .with_plural("other", "{count} items")
                .with_variant("gamepad", "Press A to open bag"),
        );
        bundle
    }

    #[test]
    fn bcp47_validation_accepts_valid_and_rejects_malformed_tags() {
        let Ok(norm) = validate_bcp47_locale("zh-hans-cn", "locale") else {
            panic!("zh-hans-cn must be valid");
        };
        assert_eq!(norm, "zh-Hans-CN");
        assert!(is_valid_bcp47_locale("en"));
        assert!(is_valid_bcp47_locale("es-419"));
        assert!(is_valid_bcp47_locale("de-CH-1996"));
        assert!(is_valid_bcp47_locale("en-US-u-ca-gregory-x-debug"));

        for bad in [
            "",
            "en_US",
            "-en",
            "en-",
            "en--US",
            "12-US",
            "a",
            "en-US-x",
            "en-US-u",
            "zh-中文",
        ] {
            assert!(
                !is_valid_bcp47_locale(bad),
                "expected invalid BCP-47 tag: {bad:?}"
            );
        }
    }

    #[test]
    fn canonical_ron_roundtrip_and_buffer_reuse_are_bit_identical() {
        let mut bundle_a = LocRonBundle::new("zh-Hans-CN");
        bundle_a.insert_entry(
            "z.last",
            LocRonEntry::new("末项")
                .with_plural("other", "{n} 项")
                .with_plural("one", "1 项")
                .with_variant("short", "末")
                .with_variant("long", "最后一项"),
        );
        bundle_a.insert_entry("a.first", LocRonEntry::new("首项"));

        let mut bundle_b = LocRonBundle::new("zh-Hans-CN");
        bundle_b.insert_entry("a.first", LocRonEntry::new("首项"));
        bundle_b.insert_entry(
            "z.last",
            LocRonEntry::new("末项")
                .with_variant("long", "最后一项")
                .with_variant("short", "末")
                .with_plural("one", "1 项")
                .with_plural("other", "{n} 项"),
        );

        let Ok(text_a) = to_canonical_ron(&bundle_a) else {
            panic!("encode bundle_a failed");
        };
        let Ok(text_b) = to_canonical_ron(&bundle_b) else {
            panic!("encode bundle_b failed");
        };
        assert_eq!(text_a, text_b);
        assert!(!text_a.contains("\r\n"));
        assert!(text_a.ends_with('\n'));

        let mut reusable = String::from("stale-buffer-content-that-must-be-cleared");
        assert!(to_canonical_ron_into(&bundle_b, &mut reusable).is_ok());
        assert_eq!(reusable, text_a);

        let Ok(digest_a) = compute_digest(&bundle_a) else {
            panic!("digest A failed");
        };
        let Ok(digest_b) = compute_digest(&bundle_b) else {
            panic!("digest B failed");
        };
        assert_eq!(digest_a, digest_b);

        let Ok(parsed) = parse_loc_ron_bytes(text_a.as_bytes(), "zh.loc.ron") else {
            panic!("roundtrip parse failed");
        };
        assert_eq!(parsed, bundle_a);
        let Ok(hex_a) = compute_digest_hex(&bundle_a) else {
            panic!("digest hex A failed");
        };
        let Ok(hex_parsed) = compute_digest_hex(&parsed) else {
            panic!("digest hex parsed failed");
        };
        assert_eq!(hex_a, hex_parsed);
        assert_eq!(hex_a.len(), 64);
    }

    #[test]
    fn fail_fast_parse_rejects_unknown_fields_and_semantic_errors() {
        let unknown_field = r#"(
            schema_version: 1,
            locale: "en-US",
            unexpected_extra: 123,
            entries: {},
        )"#;
        assert!(matches!(
            parse_loc_ron_str(unknown_field, "unknown.loc.ron"),
            Err(LocRonError::RonDecode { .. })
        ));

        let bad_version = format!(
            "(schema_version: {}, locale: \"en-US\", entries: {{}})",
            LOC_RON_SCHEMA_VERSION + 1
        );
        assert!(matches!(
            parse_loc_ron_str(&bad_version, "v2.loc.ron"),
            Err(LocRonError::UnsupportedSchemaVersion { .. })
        ));

        let self_fallback = r#"(
            schema_version: 1,
            locale: "en-us",
            metadata: (fallback_locale: Some("EN-US")),
            entries: {},
        )"#;
        assert!(matches!(
            parse_loc_ron_str(self_fallback, "self_fallback.loc.ron"),
            Err(LocRonError::SelfFallbackLocale { .. })
        ));

        let bad_plural = r#"(
            schema_version: 1,
            locale: "en-US",
            entries: {
                "ui.item": (
                    text: "item",
                    plurals: { "invalid_form": "bad" },
                ),
            },
        )"#;
        assert!(matches!(
            parse_loc_ron_str(bad_plural, "bad_plural.loc.ron"),
            Err(LocRonError::InvalidPluralForm { .. })
        ));
    }

    #[test]
    fn diff_and_overlay_merge_produce_deterministic_audit_reports() {
        let base = sample_bundle();
        let mut overlay = LocRonBundle::new("en-us");
        overlay.metadata.revision = 5;
        overlay.metadata.tags.insert(String::from("dlc"));
        overlay.insert_entry(
            "ui.menu.play",
            LocRonEntry::new("Start Adventure").with_context("DLC title override"),
        );
        overlay.insert_entry(
            "ui.bag.items",
            LocRonEntry::new("{count} items")
                .with_plural("one", "A single item")
                .with_plural("few", "{count} rare items")
                .with_variant("keyboard", "Press I to open bag"),
        );
        overlay.insert_entry("ui.dlc.banner", LocRonEntry::new("Frost Expansion"));

        let Ok(overlay_wins) = merge_loc_overlay(&base, &overlay, LocMergePolicy::OverlayWins)
        else {
            panic!("overlay wins merge failed");
        };
        assert_eq!(overlay_wins.report.added_entries, 1);
        assert_eq!(overlay_wins.report.updated_entries, 2);
        assert_eq!(overlay_wins.report.conflict_count, 3);
        assert_eq!(
            overlay_wins.merged.entries["ui.menu.play"].text,
            "Start Adventure"
        );
        assert_eq!(
            overlay_wins.merged.entries["ui.bag.items"].plurals["one"],
            "A single item"
        );
        assert_eq!(
            overlay_wins.merged.entries["ui.bag.items"].plurals["few"],
            "{count} rare items"
        );
        assert!(
            overlay_wins
                .report
                .conflicts
                .iter()
                .all(|c| c.resolution == LocConflictResolution::AppliedOverlay)
        );
        assert!(overlay_wins.report.conflicts.iter().any(|c| c.kind
            == LocOverlayConflictKind::Plural
            && c.subkey.as_deref() == Some("one")));

        let Ok(base_wins) = merge_loc_overlay(&base, &overlay, LocMergePolicy::BaseWins) else {
            panic!("base wins merge failed");
        };
        assert_eq!(base_wins.merged.entries["ui.menu.play"].text, "Play Game");
        assert_eq!(
            base_wins.merged.entries["ui.bag.items"].plurals["one"],
            "1 item"
        );
        assert_eq!(
            base_wins.merged.entries["ui.bag.items"].plurals["few"],
            "{count} rare items"
        );
        assert!(
            base_wins
                .report
                .conflicts
                .iter()
                .all(|c| c.resolution == LocConflictResolution::KeptBase)
        );

        let Ok(diff) = diff_loc_bundles(&base, &overlay_wins.merged) else {
            panic!("diff failed");
        };
        assert_eq!(diff.added_count, 1);
        assert_eq!(diff.removed_count, 0);
        assert_eq!(diff.modified_count, 2);
        assert!(diff.metadata_changed);
        assert!(
            diff.changes
                .iter()
                .any(|c| c.key == "ui.dlc.banner" && c.kind == LocEntryDiffKind::Added)
        );
    }

    #[test]
    fn store_hot_reload_preserves_snapshot_on_failure_and_recovers_on_valid_input() {
        let initial = sample_bundle();
        let Ok(mut store) = LocRonStore::new(initial.clone()) else {
            panic!("store creation failed");
        };
        let initial_digest = store.digest();

        let partial =
            store.reload_from_str("(schema_version: 1, locale: \"en-US\"", "partial.loc.ron");
        assert!(matches!(
            partial,
            LocRonReloadOutcome::Rejected {
                error: LocRonError::SuspectedPartialWrite { .. },
                ..
            }
        ));
        assert_eq!(store.current(), &initial);
        assert_eq!(store.digest(), initial_digest);
        assert_eq!(store.rejected_count(), 1);
        assert!(
            store
                .last_diagnostic()
                .is_some_and(|d| d.suspected_partial_write)
        );

        let mut updated = initial;
        updated.insert_entry("ui.menu.quit", LocRonEntry::new("Quit"));
        let Ok(updated_ron) = to_canonical_ron(&updated) else {
            panic!("encode updated failed");
        };
        let reloaded = store.reload_from_str(&updated_ron, "updated.loc.ron");
        assert!(matches!(reloaded, LocRonReloadOutcome::Reloaded { .. }));
        assert_eq!(store.current(), &updated);
        assert_eq!(store.reload_count(), 1);
        assert!(store.last_diagnostic().is_none());

        let unchanged = store.reload_from_str(&updated_ron, "updated.loc.ron");
        assert!(matches!(unchanged, LocRonReloadOutcome::Unchanged { .. }));
        assert_eq!(store.reload_count(), 1);
    }
}
