//! `.loc.ron` 本地化语言包增量差分补丁与原子回滚日志引擎。
//!
//! 本模块为 Spec #297（本地化与叙事管线）提供持久化层增量更新基础设施：
//! - 最小词条级差分补丁（[`LocDeltaPatch`]、[`LocDeltaOp`]、[`LocEntryModification`]、
//!   [`LocMetadataDelta`]），附带基线与目标域隔离 BLAKE3 指纹；
//! - 严格前置校验（[`validate_loc_delta_patch_against_base`]）：基线指纹不匹配、非法空键、
//!   重复或冲突操作均立即拒绝应用；
//! - 磁盘原子应用与故障注入自动回滚日志（[`LocRollbackJournal`]、
//!   [`apply_loc_delta_patch_atomic`]、[`apply_loc_delta_patch_atomic_with_fault`]、
//!   [`recover_loc_bundle_from_journal`]），故障时自动从回滚日志无损恢复原包；
//! - 规范 LF RON / JSON 往返序列化与复用缓冲导出接口，保证跨输入顺序与缓冲复用逐字节一致。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, compute_content_digest, encode_hex};
use crate::error::PersistError;
use crate::i18n_ron_bundle::{
    LocRonBundle, LocRonEntry, LocRonError, LocRonMetadata, atomic_write_loc_ron_file,
    compute_digest_hex as compute_loc_ron_digest_hex, parse_loc_ron_bytes, parse_loc_ron_str,
    to_canonical_ron as to_canonical_loc_ron, validate_bcp47_locale,
};
use crate::storage::TEMP_FILE_SUFFIX;

/// `.loc.patch.ron` 增量差分补丁当前支持的模式版本号。
pub const LOC_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// `.loc.patch.ron` 增量差分补丁标准文件后缀。
pub const LOC_DELTA_PATCH_FILE_EXTENSION: &str = ".loc.patch.ron";

/// `.loc.patch.ron` 增量补丁内容摘要域隔离前缀。
pub const LOC_DELTA_PATCH_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:loc-delta-patch:v1\0";

/// `.loc.rollback.ron` 原子回滚日志当前支持的模式版本号。
pub const LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION: u32 = 1;

/// `.loc.rollback.ron` 原子回滚日志标准文件后缀。
pub const LOC_ROLLBACK_JOURNAL_EXTENSION: &str = ".loc.rollback.ron";

/// `.loc.rollback.ron` 回滚日志内容摘要域隔离前缀。
pub const LOC_ROLLBACK_JOURNAL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:loc-rollback-journal:v1\0";

const MAX_KEY_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 5;
const VALID_CLDR_PLURAL_FORMS: [&str; 6] = ["zero", "one", "two", "few", "many", "other"];

/// `.loc.ron` 增量差分补丁与原子回滚引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocDeltaPatchError {
    /// 补丁或回滚日志模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型（如 `delta_patch` 或 `rollback_journal`）。
        kind: String,
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 底层 `.loc.ron` 语言包校验或编码失败。
    BundleError {
        /// 底层错误详情。
        source: LocRonError,
    },
    /// 语言标签不匹配。
    LocaleMismatch {
        /// 基线或目标文件语言标签。
        expected: String,
        /// 补丁声明语言标签。
        actual: String,
    },
    /// 十六进制 BLAKE3 指纹格式非法。
    InvalidDigestHex {
        /// 出错字段名。
        field: String,
        /// 原始非法值。
        value: String,
    },
    /// 基线语言包 BLAKE3 指纹与补丁期望不一致。
    BaseDigestMismatch {
        /// 补丁期望的基线指纹。
        expected: String,
        /// 实际基线语言包指纹。
        actual: String,
    },
    /// 应用补丁后生成的目标语言包指纹与补丁声明的目标指纹不一致。
    TargetDigestMismatch {
        /// 补丁声明的目标指纹。
        expected: String,
        /// 应用后实际得到的目标指纹。
        actual: String,
    },
    /// 条目键名非法（例如空键、首尾空白或非法字符）。
    InvalidEntryKey {
        /// 非法键名。
        key: String,
        /// 失败原因。
        reason: String,
    },
    /// 复数分类键名不在标准 CLDR 集合内。
    InvalidPluralForm {
        /// 所属条目键名。
        key: String,
        /// 非法复数分类名。
        form: String,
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
    /// 检测到重复键、非法状态转换或相互矛盾的补丁操作。
    ConflictingOperation {
        /// 冲突涉及的键名或字段名。
        key: String,
        /// 冲突说明。
        reason: String,
    },
    /// 输入字节流不是合法 UTF-8。
    InvalidUtf8 {
        /// 文档上下文或文件路径。
        context: String,
        /// 合法 UTF-8 前缀字节数。
        valid_up_to: usize,
        /// 底层 UTF-8 错误信息。
        message: String,
    },
    /// 嵌套深度超过安全上限。
    NestingDepthExceeded {
        /// 实际嵌套深度。
        depth: usize,
        /// 最大允许深度。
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
    /// 磁盘原子应用期间发生故障并已通过回滚日志自动恢复原包。
    RolledBack {
        /// 触发回滚的故障原因。
        reason: String,
        /// 目标语言包路径。
        target_path: String,
        /// 回滚日志路径。
        journal_path: String,
        /// 恢复后验证一致的基线 BLAKE3 指纹。
        restored_digest_hex: String,
    },
    /// 回滚日志内容损坏或摘要校验失败，无法恢复。
    RollbackFailed {
        /// 失败原因。
        reason: String,
        /// 回滚日志路径。
        journal_path: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// 执行的操作名。
        operation: String,
        /// 涉及的文件路径。
        path: String,
        /// 底层错误消息。
        message: String,
    },
}

impl LocDeltaPatchError {
    /// 返回稳定的机器可读错误码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "LOC_DELTA_UNSUPPORTED_SCHEMA_VERSION",
            Self::BundleError { .. } => "LOC_DELTA_BUNDLE_ERROR",
            Self::LocaleMismatch { .. } => "LOC_DELTA_LOCALE_MISMATCH",
            Self::InvalidDigestHex { .. } => "LOC_DELTA_INVALID_DIGEST_HEX",
            Self::BaseDigestMismatch { .. } => "LOC_DELTA_BASE_DIGEST_MISMATCH",
            Self::TargetDigestMismatch { .. } => "LOC_DELTA_TARGET_DIGEST_MISMATCH",
            Self::InvalidEntryKey { .. } => "LOC_DELTA_INVALID_ENTRY_KEY",
            Self::InvalidPluralForm { .. } => "LOC_DELTA_INVALID_PLURAL_FORM",
            Self::InvalidVariantKey { .. } => "LOC_DELTA_INVALID_VARIANT_KEY",
            Self::ConflictingOperation { .. } => "LOC_DELTA_CONFLICTING_OPERATION",
            Self::InvalidUtf8 { .. } => "LOC_DELTA_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "LOC_DELTA_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "LOC_DELTA_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "LOC_DELTA_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "LOC_DELTA_ROLLED_BACK",
            Self::RollbackFailed { .. } => "LOC_DELTA_ROLLBACK_FAILED",
            Self::Io { .. } => "LOC_DELTA_IO_ERROR",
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

impl From<LocRonError> for LocDeltaPatchError {
    fn from(source: LocRonError) -> Self {
        Self::BundleError { source }
    }
}

impl fmt::Display for LocDeltaPatchError {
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
            Self::BundleError { source } => write!(f, "localization bundle error: {source}"),
            Self::LocaleMismatch { expected, actual } => {
                write!(f, "locale mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid 64-char lowercase BLAKE3 hex digest in {field} ({value:?})"
            ),
            Self::BaseDigestMismatch { expected, actual } => write!(
                f,
                "base bundle digest mismatch: patch expects {expected}, actual is {actual}"
            ),
            Self::TargetDigestMismatch { expected, actual } => write!(
                f,
                "target bundle digest mismatch after apply: patch expects {expected}, actual is {actual}"
            ),
            Self::InvalidEntryKey { key, reason } => {
                write!(f, "invalid delta entry key {key:?}: {reason}")
            }
            Self::InvalidPluralForm { key, form } => {
                write!(f, "invalid CLDR plural form {form:?} for key {key:?}")
            }
            Self::InvalidVariantKey {
                key,
                variant,
                reason,
            } => write!(
                f,
                "invalid variant key {variant:?} for key {key:?}: {reason}"
            ),
            Self::ConflictingOperation { key, reason } => {
                write!(f, "conflicting delta operation on {key:?}: {reason}")
            }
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
                "atomic patch rolled back for {target_path} (journal {journal_path}, restored digest {restored_digest_hex}): {reason}"
            ),
            Self::RollbackFailed {
                reason,
                journal_path,
            } => write!(f, "rollback failed for journal {journal_path}: {reason}"),
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "io {operation} failed for {path}: {message}"),
        }
    }
}

impl std::error::Error for LocDeltaPatchError {}

/// 可选字符串字段的最小增量变更。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocOptionalFieldDelta {
    /// 设置为指定新值。
    Set(String),
    /// 清空为 `None`。
    Clear,
}

/// `.loc.ron` 元信息的最小增量变更。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocMetadataDelta {
    /// 可选业务域变更。
    #[serde(default)]
    pub domain: Option<LocOptionalFieldDelta>,
    /// 可选作者署名变更。
    #[serde(default)]
    pub author: Option<LocOptionalFieldDelta>,
    /// 可选回退语言标签变更。
    #[serde(default)]
    pub fallback_locale: Option<LocOptionalFieldDelta>,
    /// 可选逻辑修订号变更。
    #[serde(default)]
    pub revision: Option<u64>,
    /// 新增的分类标签集合。
    #[serde(default)]
    pub added_tags: BTreeSet<String>,
    /// 移除的分类标签集合。
    #[serde(default)]
    pub removed_tags: BTreeSet<String>,
}

impl LocMetadataDelta {
    /// 判断元信息增量是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.domain.is_none()
            && self.author.is_none()
            && self.fallback_locale.is_none()
            && self.revision.is_none()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
    }
}

/// 单条已存在词条的最小字段级增量变更。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocEntryModification {
    /// 主文案变更（无变化时为 `None`）。
    #[serde(default)]
    pub text: Option<String>,
    /// 译者备注变更（无变化时为 `None`）。
    #[serde(default)]
    pub context: Option<LocOptionalFieldDelta>,
    /// 新增或修改的 CLDR 复数形式映射。
    #[serde(default)]
    pub upsert_plurals: BTreeMap<String, String>,
    /// 移除的 CLDR 复数形式键集合。
    #[serde(default)]
    pub remove_plurals: BTreeSet<String>,
    /// 新增或修改的命名变体映射。
    #[serde(default)]
    pub upsert_variants: BTreeMap<String, String>,
    /// 移除的命名变体键集合。
    #[serde(default)]
    pub remove_variants: BTreeSet<String>,
}

impl LocEntryModification {
    /// 判断词条修改内容是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_none()
            && self.context.is_none()
            && self.upsert_plurals.is_empty()
            && self.remove_plurals.is_empty()
            && self.upsert_variants.is_empty()
            && self.remove_variants.is_empty()
    }
}

/// 单个词条级的差分补丁操作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LocDeltaOp {
    /// 新增词条。
    Add {
        /// 词条键名。
        key: String,
        /// 新增的完整词条。
        entry: LocRonEntry,
    },
    /// 修改已有词条的最小字段集合。
    Modify {
        /// 词条键名。
        key: String,
        /// 最小字段级变更。
        changes: LocEntryModification,
    },
    /// 删除已有词条。
    Remove {
        /// 词条键名。
        key: String,
    },
}

impl LocDeltaOp {
    /// 返回当前操作关联的词条键名。
    #[must_use]
    pub fn key(&self) -> &str {
        match self {
            Self::Add { key, .. } | Self::Modify { key, .. } | Self::Remove { key } => key,
        }
    }
}

/// 两个 `.loc.ron` 语言包版本间的最小词条级增量差分补丁。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocDeltaPatch {
    /// 补丁模式版本号（固定为 [`LOC_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// BCP-47 语言标签。
    pub locale: String,
    /// 基线语言包域隔离 64 字符小写十六进制 BLAKE3 指纹。
    pub base_digest_hex: String,
    /// 目标语言包域隔离 64 字符小写十六进制 BLAKE3 指纹。
    pub target_digest_hex: String,
    /// 元信息增量变更。
    #[serde(default)]
    pub metadata: LocMetadataDelta,
    /// 词条级差分操作列表（规范化序列化时按键名字典序稳定排列）。
    pub operations: Vec<LocDeltaOp>,
}

impl LocDeltaPatch {
    /// 执行补丁结构完整性与静态冲突校验。
    ///
    /// # Errors
    ///
    /// 当模式版本不匹配、语言标签非法、指纹格式非法、存在空键/非法键或存在重复/冲突操作时返回 [`LocDeltaPatchError`]。
    pub fn validate(&self) -> Result<(), LocDeltaPatchError> {
        if self.schema_version != LOC_DELTA_PATCH_SCHEMA_VERSION {
            return Err(LocDeltaPatchError::UnsupportedSchemaVersion {
                kind: String::from("delta_patch"),
                found: self.schema_version,
                expected: LOC_DELTA_PATCH_SCHEMA_VERSION,
            });
        }

        let normalized_locale = validate_bcp47_locale(&self.locale, "locale")?;
        validate_digest_hex("base_digest_hex", &self.base_digest_hex)?;
        validate_digest_hex("target_digest_hex", &self.target_digest_hex)?;

        if let Some(LocOptionalFieldDelta::Set(fallback)) = &self.metadata.fallback_locale {
            let normalized_fallback = validate_bcp47_locale(fallback, "metadata.fallback_locale")?;
            if normalized_fallback == normalized_locale {
                return Err(LocDeltaPatchError::ConflictingOperation {
                    key: String::from("metadata.fallback_locale"),
                    reason: format!(
                        "fallback_locale must not equal locale ({normalized_locale:?})"
                    ),
                });
            }
        }

        for tag in &self.metadata.added_tags {
            if self.metadata.removed_tags.contains(tag) {
                return Err(LocDeltaPatchError::ConflictingOperation {
                    key: format!("metadata.tags:{tag}"),
                    reason: String::from("tag appears in both added_tags and removed_tags"),
                });
            }
        }

        let mut seen_keys = BTreeSet::new();
        for op in &self.operations {
            let key = op.key();
            validate_entry_key(key)?;
            if !seen_keys.insert(key) {
                return Err(LocDeltaPatchError::ConflictingOperation {
                    key: key.to_owned(),
                    reason: String::from("duplicate delta operation for the same entry key"),
                });
            }

            match op {
                LocDeltaOp::Add { key, entry } => {
                    for form in entry.plurals.keys() {
                        validate_plural_form(key, form)?;
                    }
                    for variant in entry.variants.keys() {
                        validate_variant_key(key, variant)?;
                    }
                }
                LocDeltaOp::Modify { key, changes } => {
                    if changes.is_empty() {
                        return Err(LocDeltaPatchError::ConflictingOperation {
                            key: key.clone(),
                            reason: String::from(
                                "modify operation must contain at least one field change",
                            ),
                        });
                    }
                    for form in changes.upsert_plurals.keys() {
                        validate_plural_form(key, form)?;
                        if changes.remove_plurals.contains(form) {
                            return Err(LocDeltaPatchError::ConflictingOperation {
                                key: key.clone(),
                                reason: format!(
                                    "plural form {form:?} appears in both upsert_plurals and remove_plurals"
                                ),
                            });
                        }
                    }
                    for form in &changes.remove_plurals {
                        validate_plural_form(key, form)?;
                    }
                    for variant in changes.upsert_variants.keys() {
                        validate_variant_key(key, variant)?;
                        if changes.remove_variants.contains(variant) {
                            return Err(LocDeltaPatchError::ConflictingOperation {
                                key: key.clone(),
                                reason: format!(
                                    "variant {variant:?} appears in both upsert_variants and remove_variants"
                                ),
                            });
                        }
                    }
                    for variant in &changes.remove_variants {
                        validate_variant_key(key, variant)?;
                    }
                }
                LocDeltaOp::Remove { .. } => {}
            }
        }

        Ok(())
    }

    /// 判断补丁是否不包含任何元信息或词条变更。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.metadata.is_empty() && self.operations.is_empty()
    }

    /// 返回补丁中新增词条操作的数量。
    #[must_use]
    pub fn added_count(&self) -> usize {
        self.operations
            .iter()
            .filter(|op| matches!(op, LocDeltaOp::Add { .. }))
            .count()
    }

    /// 返回补丁中修改词条操作的数量。
    #[must_use]
    pub fn modified_count(&self) -> usize {
        self.operations
            .iter()
            .filter(|op| matches!(op, LocDeltaOp::Modify { .. }))
            .count()
    }

    /// 返回补丁中删除词条操作的数量。
    #[must_use]
    pub fn removed_count(&self) -> usize {
        self.operations
            .iter()
            .filter(|op| matches!(op, LocDeltaOp::Remove { .. }))
            .count()
    }

    /// 序列化为统一 LF 换行的规范化 RON 文本。
    ///
    /// # Errors
    ///
    /// 当补丁校验或 RON 编码失败时返回 [`LocDeltaPatchError`]。
    pub fn to_canonical_ron(&self) -> Result<String, LocDeltaPatchError> {
        to_canonical_loc_delta_patch_ron(self)
    }

    /// 复用调用方缓冲区写入规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当补丁校验或 RON 编码失败时返回 [`LocDeltaPatchError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocDeltaPatchError> {
        to_canonical_loc_delta_patch_ron_into(self, out)
    }

    /// 序列化为统一 LF 换行的规范化 JSON 文本。
    ///
    /// # Errors
    ///
    /// 当补丁校验失败时返回 [`LocDeltaPatchError`]。
    pub fn to_canonical_json(&self) -> Result<String, LocDeltaPatchError> {
        to_canonical_loc_delta_patch_json(self)
    }

    /// 复用调用方缓冲区写入规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当补丁校验失败时返回 [`LocDeltaPatchError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), LocDeltaPatchError> {
        to_canonical_loc_delta_patch_json_into(self, out)
    }

    /// 计算域隔离的 32 字节 BLAKE3 补丁摘要。
    ///
    /// # Errors
    ///
    /// 当补丁校验或规范化编码失败时返回 [`LocDeltaPatchError`]。
    pub fn compute_digest(&self) -> Result<[u8; 32], LocDeltaPatchError> {
        compute_loc_delta_patch_digest(self)
    }

    /// 计算域隔离的 64 字符小写十六进制 BLAKE3 补丁摘要。
    ///
    /// # Errors
    ///
    /// 当补丁校验或规范化编码失败时返回 [`LocDeltaPatchError`]。
    pub fn compute_digest_hex(&self) -> Result<String, LocDeltaPatchError> {
        compute_loc_delta_patch_digest_hex(self)
    }

    fn canonical_clone(&self) -> Self {
        let mut cloned = self.clone();
        cloned
            .operations
            .sort_by(|left, right| left.key().cmp(right.key()));
        cloned
    }
}

/// 计算两个 `.loc.ron` 语言包版本间的最小词条级差分补丁，附带基线与目标 BLAKE3 指纹。
///
/// # Errors
///
/// 当基础包或目标包未通过校验、模式版本不一致或语言标签不一致时返回 [`LocDeltaPatchError`]。
pub fn compute_loc_delta_patch(
    base: &LocRonBundle,
    target: &LocRonBundle,
) -> Result<LocDeltaPatch, LocDeltaPatchError> {
    base.validate()?;
    target.validate()?;

    if base.schema_version != target.schema_version {
        return Err(LocDeltaPatchError::UnsupportedSchemaVersion {
            kind: String::from("loc_ron_bundle"),
            found: target.schema_version,
            expected: base.schema_version,
        });
    }
    if base.locale != target.locale {
        return Err(LocDeltaPatchError::LocaleMismatch {
            expected: base.locale.clone(),
            actual: target.locale.clone(),
        });
    }

    let base_digest_hex = compute_loc_ron_digest_hex(base)?;
    let target_digest_hex = compute_loc_ron_digest_hex(target)?;
    let metadata = diff_metadata(&base.metadata, &target.metadata);

    let mut all_keys = BTreeSet::new();
    for key in base.entries.keys() {
        all_keys.insert(key.as_str());
    }
    for key in target.entries.keys() {
        all_keys.insert(key.as_str());
    }

    let mut operations = Vec::new();
    for key in all_keys {
        match (base.entries.get(key), target.entries.get(key)) {
            (None, Some(after)) => {
                operations.push(LocDeltaOp::Add {
                    key: key.to_owned(),
                    entry: after.clone(),
                });
            }
            (Some(_), None) => {
                operations.push(LocDeltaOp::Remove {
                    key: key.to_owned(),
                });
            }
            (Some(before), Some(after)) => {
                if before == after {
                    continue;
                }
                let changes = diff_entry(before, after);
                operations.push(LocDeltaOp::Modify {
                    key: key.to_owned(),
                    changes,
                });
            }
            (None, None) => {}
        }
    }

    let patch = LocDeltaPatch {
        schema_version: LOC_DELTA_PATCH_SCHEMA_VERSION,
        locale: base.locale.clone(),
        base_digest_hex,
        target_digest_hex,
        metadata,
        operations,
    };
    patch.validate()?;
    Ok(patch)
}

/// 对基线语言包执行补丁前置校验（基线指纹、语言标签、空键与冲突操作拦截）。
///
/// # Errors
///
/// 当基线包非法、补丁非法、基线指纹漂移或任意操作与基线状态冲突时返回 [`LocDeltaPatchError`]。
pub fn validate_loc_delta_patch_against_base(
    base: &LocRonBundle,
    patch: &LocDeltaPatch,
) -> Result<(), LocDeltaPatchError> {
    base.validate()?;
    patch.validate()?;

    if base.locale != patch.locale {
        return Err(LocDeltaPatchError::LocaleMismatch {
            expected: base.locale.clone(),
            actual: patch.locale.clone(),
        });
    }

    let actual_base_digest = compute_loc_ron_digest_hex(base)?;
    if actual_base_digest != patch.base_digest_hex {
        return Err(LocDeltaPatchError::BaseDigestMismatch {
            expected: patch.base_digest_hex.clone(),
            actual: actual_base_digest,
        });
    }

    for tag in &patch.metadata.removed_tags {
        if !base.metadata.tags.contains(tag) {
            return Err(LocDeltaPatchError::ConflictingOperation {
                key: format!("metadata.tags:{tag}"),
                reason: String::from("cannot remove metadata tag that does not exist in base"),
            });
        }
    }

    for op in &patch.operations {
        match op {
            LocDeltaOp::Add { key, .. } => {
                if base.entries.contains_key(key) {
                    return Err(LocDeltaPatchError::ConflictingOperation {
                        key: key.clone(),
                        reason: String::from("cannot add entry key that already exists in base"),
                    });
                }
            }
            LocDeltaOp::Modify { key, changes } => {
                let Some(existing) = base.entries.get(key) else {
                    return Err(LocDeltaPatchError::ConflictingOperation {
                        key: key.clone(),
                        reason: String::from("cannot modify missing entry key in base"),
                    });
                };
                for form in &changes.remove_plurals {
                    if !existing.plurals.contains_key(form) {
                        return Err(LocDeltaPatchError::ConflictingOperation {
                            key: key.clone(),
                            reason: format!(
                                "cannot remove missing plural form {form:?} from base entry"
                            ),
                        });
                    }
                }
                for variant in &changes.remove_variants {
                    if !existing.variants.contains_key(variant) {
                        return Err(LocDeltaPatchError::ConflictingOperation {
                            key: key.clone(),
                            reason: format!(
                                "cannot remove missing variant {variant:?} from base entry"
                            ),
                        });
                    }
                }
            }
            LocDeltaOp::Remove { key } => {
                if !base.entries.contains_key(key) {
                    return Err(LocDeltaPatchError::ConflictingOperation {
                        key: key.clone(),
                        reason: String::from("cannot remove missing entry key from base"),
                    });
                }
            }
        }
    }

    Ok(())
}

/// 在内存中严格校验并无损应用增量差分补丁，返回校验通过的目标语言包。
///
/// 若基线指纹不匹配、操作冲突或应用后目标指纹不匹配，均返回错误且不污染输入基线。
///
/// # Errors
///
/// 当任意前置校验、语义校验或目标指纹核验失败时返回 [`LocDeltaPatchError`]。
pub fn apply_loc_delta_patch(
    base: &LocRonBundle,
    patch: &LocDeltaPatch,
) -> Result<LocRonBundle, LocDeltaPatchError> {
    validate_loc_delta_patch_against_base(base, patch)?;

    let mut next = base.clone();
    apply_metadata_delta(&mut next.metadata, &patch.metadata);

    for op in &patch.operations {
        match op {
            LocDeltaOp::Add { key, entry } => {
                next.entries.insert(key.clone(), entry.clone());
            }
            LocDeltaOp::Modify { key, changes } => {
                let Some(entry) = next.entries.get_mut(key) else {
                    return Err(LocDeltaPatchError::ConflictingOperation {
                        key: key.clone(),
                        reason: String::from("missing entry key during patch apply"),
                    });
                };
                if let Some(new_text) = &changes.text {
                    entry.text.clone_from(new_text);
                }
                if let Some(ctx_delta) = &changes.context {
                    apply_optional_field_delta(&mut entry.context, ctx_delta);
                }
                for form in &changes.remove_plurals {
                    entry.plurals.remove(form);
                }
                for (form, val) in &changes.upsert_plurals {
                    entry.plurals.insert(form.clone(), val.clone());
                }
                for variant in &changes.remove_variants {
                    entry.variants.remove(variant);
                }
                for (variant, val) in &changes.upsert_variants {
                    entry.variants.insert(variant.clone(), val.clone());
                }
            }
            LocDeltaOp::Remove { key } => {
                next.entries.remove(key);
            }
        }
    }

    next.validate()?;
    let actual_target_digest = compute_loc_ron_digest_hex(&next)?;
    if actual_target_digest != patch.target_digest_hex {
        return Err(LocDeltaPatchError::TargetDigestMismatch {
            expected: patch.target_digest_hex.clone(),
            actual: actual_target_digest,
        });
    }

    Ok(next)
}

/// 计算 [`LocDeltaPatch`] 的域隔离 32 字节 BLAKE3 内容摘要。
///
/// # Errors
///
/// 当补丁校验或规范化编码失败时返回 [`LocDeltaPatchError`]。
pub fn compute_loc_delta_patch_digest(
    patch: &LocDeltaPatch,
) -> Result<[u8; 32], LocDeltaPatchError> {
    let canonical = to_canonical_loc_delta_patch_ron(patch)?;
    Ok(compute_domain_digest(
        LOC_DELTA_PATCH_DIGEST_DOMAIN,
        canonical.as_bytes(),
    ))
}

/// 计算 [`LocDeltaPatch`] 的域隔离 64 字符小写十六进制 BLAKE3 内容摘要。
///
/// # Errors
///
/// 当补丁校验或规范化编码失败时返回 [`LocDeltaPatchError`]。
pub fn compute_loc_delta_patch_digest_hex(
    patch: &LocDeltaPatch,
) -> Result<String, LocDeltaPatchError> {
    let digest = compute_loc_delta_patch_digest(patch)?;
    Ok(encode_hex(&digest))
}

/// 将 [`LocDeltaPatch`] 序列化为规范化 LF RON 文本（带末尾换行符）。
///
/// # Errors
///
/// 当补丁校验或 RON 编码失败时返回 [`LocDeltaPatchError`]。
pub fn to_canonical_loc_delta_patch_ron(
    patch: &LocDeltaPatch,
) -> Result<String, LocDeltaPatchError> {
    let mut out = String::new();
    to_canonical_loc_delta_patch_ron_into(patch, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocDeltaPatch`] 序列化为规范化 LF RON 文本。
///
/// 函数先清空 `out` 并对操作列表按键名规范排序，保证跨输入顺序与缓冲复用逐字节一致。
///
/// # Errors
///
/// 当补丁校验或 RON 编码失败时返回 [`LocDeltaPatchError`]。
pub fn to_canonical_loc_delta_patch_ron_into(
    patch: &LocDeltaPatch,
    out: &mut String,
) -> Result<(), LocDeltaPatchError> {
    patch.validate()?;
    let canonical = patch.canonical_clone();
    let encoded =
        ron::ser::to_string_pretty(&canonical, canonical_pretty_config()).map_err(|err| {
            LocDeltaPatchError::RonCodec {
                context: String::from("LocDeltaPatch::to_canonical_ron"),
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

/// 严格解析规范或手工编写的 `.loc.patch.ron` 文本并执行完整性校验。
///
/// # Errors
///
/// 当输入超深嵌套、语法错误、存在未知字段或语义校验失败时返回 [`LocDeltaPatchError`]。
pub fn parse_loc_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<LocDeltaPatch, LocDeltaPatchError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(
        |err| match err {
            PersistError::NestingDepthExceeded { depth, max_depth } => {
                LocDeltaPatchError::NestingDepthExceeded { depth, max_depth }
            }
            PersistError::InvalidUtf8 {
                context: ctx,
                valid_up_to,
                message,
            } => LocDeltaPatchError::InvalidUtf8 {
                context: ctx,
                valid_up_to,
                message,
            },
            other => LocDeltaPatchError::RonCodec {
                context: context.to_owned(),
                message: other.to_string(),
            },
        },
    )?;

    let patch: LocDeltaPatch =
        ron::Options::default()
            .from_str(input)
            .map_err(|err| LocDeltaPatchError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    patch.validate()?;
    Ok(patch)
}

/// 严格解析 `.loc.patch.ron` UTF-8 字节流并执行完整性校验。
///
/// # Errors
///
/// 当输入包含非法 UTF-8 或解析校验失败时返回 [`LocDeltaPatchError`]。
pub fn parse_loc_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<LocDeltaPatch, LocDeltaPatchError> {
    let text = std::str::from_utf8(bytes).map_err(|err| LocDeltaPatchError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_loc_delta_patch_ron_str(text, context)
}

/// 将 [`LocDeltaPatch`] 序列化为规范化 LF JSON 文本（带末尾换行符）。
///
/// # Errors
///
/// 当补丁校验失败时返回 [`LocDeltaPatchError`]。
pub fn to_canonical_loc_delta_patch_json(
    patch: &LocDeltaPatch,
) -> Result<String, LocDeltaPatchError> {
    let mut out = String::new();
    to_canonical_loc_delta_patch_json_into(patch, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocDeltaPatch`] 序列化为规范化 LF JSON 文本。
///
/// 函数先清空 `out` 并对操作列表按键名规范排序，保证跨输入顺序与缓冲复用逐字节一致。
///
/// # Errors
///
/// 当补丁校验失败时返回 [`LocDeltaPatchError`]。
pub fn to_canonical_loc_delta_patch_json_into(
    patch: &LocDeltaPatch,
    out: &mut String,
) -> Result<(), LocDeltaPatchError> {
    patch.validate()?;
    let mut ops: Vec<&LocDeltaOp> = patch.operations.iter().collect();
    ops.sort_by(|left, right| left.key().cmp(right.key()));

    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", patch.schema_version);
    out.push_str("  \"locale\": ");
    write_json_string(out, &patch.locale);
    out.push_str(",\n");
    out.push_str("  \"base_digest_hex\": ");
    write_json_string(out, &patch.base_digest_hex);
    out.push_str(",\n");
    out.push_str("  \"target_digest_hex\": ");
    write_json_string(out, &patch.target_digest_hex);
    out.push_str(",\n");
    out.push_str("  \"metadata\": ");
    write_metadata_delta_json(out, &patch.metadata, 2);
    out.push_str(",\n");
    out.push_str("  \"operations\": ");
    if ops.is_empty() {
        out.push_str("[]\n");
    } else {
        out.push_str("[\n");
        for (idx, op) in ops.iter().enumerate() {
            write_indent(out, 4);
            write_delta_op_json(out, op, 4);
            if idx + 1 < ops.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n");
    }
    out.push_str("}\n");
    Ok(())
}

/// 严格解析规范化 JSON 格式的增量差分补丁并执行完整性校验。
///
/// # Errors
///
/// 当 JSON 语法错误、存在重复或未知字段、超深嵌套或语义校验失败时返回 [`LocDeltaPatchError`]。
pub fn parse_loc_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<LocDeltaPatch, LocDeltaPatchError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let patch = decode_patch_from_json(&value, context)?;
    patch.validate()?;
    Ok(patch)
}

/// 严格解析 UTF-8 JSON 字节流格式的增量差分补丁并执行完整性校验。
///
/// # Errors
///
/// 当输入包含非法 UTF-8 或 JSON 解析校验失败时返回 [`LocDeltaPatchError`]。
pub fn parse_loc_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<LocDeltaPatch, LocDeltaPatchError> {
    let text = std::str::from_utf8(bytes).map_err(|err| LocDeltaPatchError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_loc_delta_patch_json_str(text, context)
}

/// 磁盘原子应用补丁时的确定性故障注入点（供原子回滚验证与压测使用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LocPatchFaultInjection {
    /// 无故障注入（正常完成原子提交）。
    #[default]
    None,
    /// 在回滚日志落盘后、目标文件写入前注入故障。
    BeforeTargetWrite,
    /// 在目标文件被损坏半写覆盖后、提交前注入故障，触发自动回滚恢复原包。
    AfterTargetWriteBeforeCommit,
    /// 在目标文件写入完成后模拟回读校验失败，触发自动回滚恢复原包。
    PostWriteVerificationFailure,
}

/// 原子回滚日志的事务状态机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum LocRollbackJournalState {
    /// 已持久化基线备份快照，准备写入目标文件。
    Prepared,
    /// 目标文件已原子落盘并通过目标指纹校验。
    Committed,
    /// 写入或校验期间发生故障，已依据备份快照恢复原始基线文件。
    RolledBack,
}

impl LocRollbackJournalState {
    const fn as_json_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }
}

/// `.loc.ron` 磁盘原子补丁事务的持久化回滚日志。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocRollbackJournal {
    /// 回滚日志模式版本号（固定为 [`LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 当前事务状态。
    pub state: LocRollbackJournalState,
    /// BCP-47 语言标签。
    pub locale: String,
    /// 目标 `.loc.ron` 文件路径字符串。
    pub target_path: String,
    /// 基线语言包域隔离 BLAKE3 十六进制指纹。
    pub base_digest_hex: String,
    /// 目标语言包域隔离 BLAKE3 十六进制指纹。
    pub target_digest_hex: String,
    /// 本次应用补丁的域隔离 BLAKE3 十六进制指纹。
    pub patch_digest_hex: String,
    /// 事务开始前目标文件的完整 UTF-8 原始快照（用于无损回滚）。
    pub backup_content: String,
    /// 故障或回滚原因说明（正常提交时为 `None`）。
    #[serde(default)]
    pub failure_reason: Option<String>,
}

impl LocRollbackJournal {
    /// 校验回滚日志模式版本、语言标签、指纹格式以及备份内容与基线指纹的一致性。
    ///
    /// # Errors
    ///
    /// 当任意字段非法或备份内容摘要与 `base_digest_hex` 不一致时返回 [`LocDeltaPatchError`]。
    pub fn validate(&self) -> Result<(), LocDeltaPatchError> {
        if self.schema_version != LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION {
            return Err(LocDeltaPatchError::UnsupportedSchemaVersion {
                kind: String::from("rollback_journal"),
                found: self.schema_version,
                expected: LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION,
            });
        }
        let _ = validate_bcp47_locale(&self.locale, "locale")?;
        validate_digest_hex("base_digest_hex", &self.base_digest_hex)?;
        validate_digest_hex("target_digest_hex", &self.target_digest_hex)?;
        validate_digest_hex("patch_digest_hex", &self.patch_digest_hex)?;
        if self.target_path.is_empty() {
            return Err(LocDeltaPatchError::RollbackFailed {
                reason: String::from("journal target_path must not be empty"),
                journal_path: String::from("<in-memory>"),
            });
        }
        let backup_bundle = parse_loc_ron_str(&self.backup_content, "rollback_journal.backup")?;
        let actual_backup_digest = compute_loc_ron_digest_hex(&backup_bundle)?;
        if actual_backup_digest != self.base_digest_hex {
            return Err(LocDeltaPatchError::BaseDigestMismatch {
                expected: self.base_digest_hex.clone(),
                actual: actual_backup_digest,
            });
        }
        Ok(())
    }

    /// 序列化为统一 LF 换行的规范化 RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocDeltaPatchError`]。
    pub fn to_canonical_ron(&self) -> Result<String, LocDeltaPatchError> {
        to_canonical_loc_rollback_journal_ron(self)
    }

    /// 复用调用方缓冲区写入规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocDeltaPatchError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), LocDeltaPatchError> {
        to_canonical_loc_rollback_journal_ron_into(self, out)
    }

    /// 序列化为统一 LF 换行的规范化 JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`LocDeltaPatchError`]。
    pub fn to_canonical_json(&self) -> Result<String, LocDeltaPatchError> {
        to_canonical_loc_rollback_journal_json(self)
    }

    /// 复用调用方缓冲区写入规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`LocDeltaPatchError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), LocDeltaPatchError> {
        to_canonical_loc_rollback_journal_json_into(self, out)
    }

    /// 计算域隔离的 32 字节 BLAKE3 回滚日志摘要。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocDeltaPatchError`]。
    pub fn compute_digest(&self) -> Result<[u8; 32], LocDeltaPatchError> {
        let canonical = self.to_canonical_ron()?;
        Ok(compute_domain_digest(
            LOC_ROLLBACK_JOURNAL_DIGEST_DOMAIN,
            canonical.as_bytes(),
        ))
    }

    /// 计算域隔离的 64 字符小写十六进制 BLAKE3 回滚日志摘要。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`LocDeltaPatchError`]。
    pub fn compute_digest_hex(&self) -> Result<String, LocDeltaPatchError> {
        let digest = self.compute_digest()?;
        Ok(encode_hex(&digest))
    }
}

/// 磁盘原子应用补丁成功后的结构化提交报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocAtomicPatchReport {
    /// 目标语言包路径。
    pub target_path: PathBuf,
    /// 回滚日志路径。
    pub journal_path: PathBuf,
    /// 应用前基线 BLAKE3 十六进制指纹。
    pub base_digest_hex: String,
    /// 应用后目标 BLAKE3 十六进制指纹。
    pub target_digest_hex: String,
    /// 补丁自身的 BLAKE3 十六进制指纹。
    pub patch_digest_hex: String,
    /// 本次应用的词条级操作数量。
    pub applied_operations: usize,
}

/// 从回滚日志执行崩溃恢复后的状态结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocRollbackRecoveryOutcome {
    /// 日志已处于 `Committed` 状态，无需恢复。
    AlreadyCommitted,
    /// 已依据日志中的基线快照将目标文件无损恢复并核验摘要一致。
    Restored,
}

/// 从回滚日志执行崩溃恢复后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocRollbackRecoveryReport {
    /// 恢复结果分类。
    pub outcome: LocRollbackRecoveryOutcome,
    /// 目标语言包路径。
    pub target_path: PathBuf,
    /// 回滚日志路径。
    pub journal_path: PathBuf,
    /// 目标文件当前验证一致的 BLAKE3 十六进制指纹。
    pub verified_digest_hex: String,
}

/// 根据目标 `.loc.ron` 文件路径推导同目录默认回滚日志路径。
#[must_use]
pub fn rollback_journal_path_for(target_path: &Path) -> PathBuf {
    let mut os = target_path.as_os_str().to_os_string();
    os.push(LOC_ROLLBACK_JOURNAL_EXTENSION);
    PathBuf::from(os)
}

/// 将 [`LocRollbackJournal`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当校验或 RON 编码失败时返回 [`LocDeltaPatchError`]。
pub fn to_canonical_loc_rollback_journal_ron(
    journal: &LocRollbackJournal,
) -> Result<String, LocDeltaPatchError> {
    let mut out = String::new();
    to_canonical_loc_rollback_journal_ron_into(journal, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocRollbackJournal`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当校验或 RON 编码失败时返回 [`LocDeltaPatchError`]。
pub fn to_canonical_loc_rollback_journal_ron_into(
    journal: &LocRollbackJournal,
    out: &mut String,
) -> Result<(), LocDeltaPatchError> {
    journal.validate()?;
    let encoded =
        ron::ser::to_string_pretty(journal, canonical_pretty_config()).map_err(|err| {
            LocDeltaPatchError::RonCodec {
                context: String::from("LocRollbackJournal::to_canonical_ron"),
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

/// 严格解析 `.loc.rollback.ron` 回滚日志文本并验证备份完整性。
///
/// # Errors
///
/// 当解析失败或备份内容与基线摘要不匹配时返回 [`LocDeltaPatchError`]。
pub fn parse_loc_rollback_journal_ron_str(
    input: &str,
    context: &str,
) -> Result<LocRollbackJournal, LocDeltaPatchError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(
        |err| match err {
            PersistError::NestingDepthExceeded { depth, max_depth } => {
                LocDeltaPatchError::NestingDepthExceeded { depth, max_depth }
            }
            PersistError::InvalidUtf8 {
                context: ctx,
                valid_up_to,
                message,
            } => LocDeltaPatchError::InvalidUtf8 {
                context: ctx,
                valid_up_to,
                message,
            },
            other => LocDeltaPatchError::RonCodec {
                context: context.to_owned(),
                message: other.to_string(),
            },
        },
    )?;

    let journal: LocRollbackJournal =
        ron::Options::default()
            .from_str(input)
            .map_err(|err| LocDeltaPatchError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    journal.validate()?;
    Ok(journal)
}

/// 将 [`LocRollbackJournal`] 序列化为规范化 LF JSON 文本。
///
/// # Errors
///
/// 当校验失败时返回 [`LocDeltaPatchError`]。
pub fn to_canonical_loc_rollback_journal_json(
    journal: &LocRollbackJournal,
) -> Result<String, LocDeltaPatchError> {
    let mut out = String::new();
    to_canonical_loc_rollback_journal_json_into(journal, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`LocRollbackJournal`] 序列化为规范化 LF JSON 文本。
///
/// # Errors
///
/// 当校验失败时返回 [`LocDeltaPatchError`]。
pub fn to_canonical_loc_rollback_journal_json_into(
    journal: &LocRollbackJournal,
    out: &mut String,
) -> Result<(), LocDeltaPatchError> {
    journal.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", journal.schema_version);
    out.push_str("  \"state\": ");
    write_json_string(out, journal.state.as_json_str());
    out.push_str(",\n");
    out.push_str("  \"locale\": ");
    write_json_string(out, &journal.locale);
    out.push_str(",\n");
    out.push_str("  \"target_path\": ");
    write_json_string(out, &journal.target_path);
    out.push_str(",\n");
    out.push_str("  \"base_digest_hex\": ");
    write_json_string(out, &journal.base_digest_hex);
    out.push_str(",\n");
    out.push_str("  \"target_digest_hex\": ");
    write_json_string(out, &journal.target_digest_hex);
    out.push_str(",\n");
    out.push_str("  \"patch_digest_hex\": ");
    write_json_string(out, &journal.patch_digest_hex);
    out.push_str(",\n");
    out.push_str("  \"backup_content\": ");
    write_json_string(out, &journal.backup_content);
    out.push_str(",\n");
    out.push_str("  \"failure_reason\": ");
    match &journal.failure_reason {
        Some(reason) => write_json_string(out, reason),
        None => out.push_str("null"),
    }
    out.push_str("\n}\n");
    Ok(())
}

/// 以默认同目录回滚日志原子地将增量差分补丁应用到磁盘 `.loc.ron` 文件。
///
/// # Errors
///
/// 当读取、前置校验、写入失败或触发自动回滚时返回 [`LocDeltaPatchError`]。
pub fn apply_loc_delta_patch_atomic(
    target_path: &Path,
    patch: &LocDeltaPatch,
) -> Result<LocAtomicPatchReport, LocDeltaPatchError> {
    let journal_path = rollback_journal_path_for(target_path);
    apply_loc_delta_patch_atomic_with_fault(
        target_path,
        patch,
        &journal_path,
        LocPatchFaultInjection::None,
    )
}

/// 带显式回滚日志路径与故障注入点的磁盘原子增量补丁事务执行器。
///
/// 执行流程：
/// 1. 读取并严格解析目标文件，完成全量前置校验与内存目标包计算（失败直接退出、零落盘）；
/// 2. 原子持久化 `Prepared` 状态的 [`LocRollbackJournal`]（含原文件完整快照）；
/// 3. 原子写入目标包并回读校验目标 BLAKE3 指纹；
/// 4. 若写入或校验期间发生任何故障（含故障注入），自动从回滚日志无损恢复原包并更新日志为 `RolledBack`。
///
/// # Errors
///
/// 当读取、前置校验失败时直接返回错误；若进入写盘阶段后发生故障并成功自动回滚，
/// 返回 [`LocDeltaPatchError::RolledBack`]。
pub fn apply_loc_delta_patch_atomic_with_fault(
    target_path: &Path,
    patch: &LocDeltaPatch,
    journal_path: &Path,
    fault: LocPatchFaultInjection,
) -> Result<LocAtomicPatchReport, LocDeltaPatchError> {
    let original_bytes = fs::read(target_path)
        .map_err(|err| LocDeltaPatchError::io("read_target_loc_ron", target_path, &err))?;
    let target_ctx = target_path.display().to_string();
    let original_text =
        std::str::from_utf8(&original_bytes).map_err(|err| LocDeltaPatchError::InvalidUtf8 {
            context: target_ctx.clone(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    let base_bundle = parse_loc_ron_bytes(&original_bytes, &target_ctx)?;
    let next_bundle = apply_loc_delta_patch(&base_bundle, patch)?;
    let patch_digest_hex = compute_loc_delta_patch_digest_hex(patch)?;

    let mut journal = LocRollbackJournal {
        schema_version: LOC_ROLLBACK_JOURNAL_SCHEMA_VERSION,
        state: LocRollbackJournalState::Prepared,
        locale: base_bundle.locale.clone(),
        target_path: target_ctx.clone(),
        base_digest_hex: patch.base_digest_hex.clone(),
        target_digest_hex: patch.target_digest_hex.clone(),
        patch_digest_hex: patch_digest_hex.clone(),
        backup_content: original_text.to_owned(),
        failure_reason: None,
    };
    write_rollback_journal_atomic(journal_path, &journal)?;

    if fault == LocPatchFaultInjection::BeforeTargetWrite {
        let reason = String::from("fault injected before target file write");
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    if fault == LocPatchFaultInjection::AfterTargetWriteBeforeCommit {
        // 模拟写入中途发生半写/截断损坏，随后立即触发回滚日志恢复原包。
        let partial_corrupt = b"(schema_version: 1, locale: \"corrupted\", entries: {";
        if let Err(err) = fs::write(target_path, partial_corrupt) {
            let reason = format!("fault injection write error: {err}");
            return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
        }
        let reason = String::from("fault injected after partial target write before commit");
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    if let Err(err) = atomic_write_loc_ron_file(target_path, &next_bundle) {
        let reason = format!("atomic write failed: {err}");
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    if fault == LocPatchFaultInjection::PostWriteVerificationFailure {
        let reason = String::from("fault injected during post-write target digest verification");
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    let verification = verify_disk_bundle_digest(target_path, &patch.target_digest_hex);
    if let Err(reason) = verification {
        return execute_automatic_rollback(target_path, journal_path, &mut journal, reason);
    }

    journal.state = LocRollbackJournalState::Committed;
    journal.failure_reason = None;
    write_rollback_journal_atomic(journal_path, &journal)?;

    Ok(LocAtomicPatchReport {
        target_path: target_path.to_path_buf(),
        journal_path: journal_path.to_path_buf(),
        base_digest_hex: patch.base_digest_hex.clone(),
        target_digest_hex: patch.target_digest_hex.clone(),
        patch_digest_hex,
        applied_operations: patch.operations.len(),
    })
}

/// 从磁盘回滚日志执行显式崩溃恢复（幂等）。
///
/// 若日志处于 `Prepared` 或 `RolledBack` 状态，依据备份快照原子恢复目标 `.loc.ron` 文件并核验摘要；
/// 若日志已处于 `Committed` 状态，直接核验目标文件并返回 [`LocRollbackRecoveryOutcome::AlreadyCommitted`]。
///
/// # Errors
///
/// 当日志缺失、损坏、备份摘要不匹配或目标恢复失败时返回 [`LocDeltaPatchError`]。
pub fn recover_loc_bundle_from_journal(
    journal_path: &Path,
) -> Result<LocRollbackRecoveryReport, LocDeltaPatchError> {
    let raw = fs::read(journal_path)
        .map_err(|err| LocDeltaPatchError::io("read_rollback_journal", journal_path, &err))?;
    let journal_ctx = journal_path.display().to_string();
    let text = std::str::from_utf8(&raw).map_err(|err| LocDeltaPatchError::InvalidUtf8 {
        context: journal_ctx.clone(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    let mut journal = parse_loc_rollback_journal_ron_str(text, &journal_ctx)?;
    let target_path = PathBuf::from(&journal.target_path);

    if journal.state == LocRollbackJournalState::Committed {
        verify_disk_bundle_digest(&target_path, &journal.target_digest_hex).map_err(|reason| {
            LocDeltaPatchError::RollbackFailed {
                reason,
                journal_path: journal_ctx,
            }
        })?;
        return Ok(LocRollbackRecoveryReport {
            outcome: LocRollbackRecoveryOutcome::AlreadyCommitted,
            target_path,
            journal_path: journal_path.to_path_buf(),
            verified_digest_hex: journal.target_digest_hex,
        });
    }

    restore_backup_bytes_atomic(&target_path, journal.backup_content.as_bytes()).map_err(
        |err| LocDeltaPatchError::RollbackFailed {
            reason: err.to_string(),
            journal_path: journal_ctx.clone(),
        },
    )?;
    verify_disk_bundle_digest(&target_path, &journal.base_digest_hex).map_err(|reason| {
        LocDeltaPatchError::RollbackFailed {
            reason,
            journal_path: journal_ctx,
        }
    })?;

    journal.state = LocRollbackJournalState::RolledBack;
    if journal.failure_reason.is_none() {
        journal.failure_reason = Some(String::from("recovered from prepared rollback journal"));
    }
    write_rollback_journal_atomic(journal_path, &journal)?;

    Ok(LocRollbackRecoveryReport {
        outcome: LocRollbackRecoveryOutcome::Restored,
        target_path,
        journal_path: journal_path.to_path_buf(),
        verified_digest_hex: journal.base_digest_hex,
    })
}

fn execute_automatic_rollback(
    target_path: &Path,
    journal_path: &Path,
    journal: &mut LocRollbackJournal,
    reason: String,
) -> Result<LocAtomicPatchReport, LocDeltaPatchError> {
    let journal_ctx = journal_path.display().to_string();
    restore_backup_bytes_atomic(target_path, journal.backup_content.as_bytes()).map_err(|err| {
        LocDeltaPatchError::RollbackFailed {
            reason: format!("failed to restore backup after ({reason}): {err}"),
            journal_path: journal_ctx.clone(),
        }
    })?;

    verify_disk_bundle_digest(target_path, &journal.base_digest_hex).map_err(|verify_err| {
        LocDeltaPatchError::RollbackFailed {
            reason: format!("restored file digest verification failed: {verify_err}"),
            journal_path: journal_ctx.clone(),
        }
    })?;

    journal.state = LocRollbackJournalState::RolledBack;
    journal.failure_reason = Some(reason.clone());
    write_rollback_journal_atomic(journal_path, journal)?;

    Err(LocDeltaPatchError::RolledBack {
        reason,
        target_path: target_path.display().to_string(),
        journal_path: journal_ctx,
        restored_digest_hex: journal.base_digest_hex.clone(),
    })
}

fn verify_disk_bundle_digest(path: &Path, expected_digest_hex: &str) -> Result<(), String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let ctx = path.display().to_string();
    let parsed = parse_loc_ron_bytes(&bytes, &ctx)
        .map_err(|err| format!("failed to parse {}: {err}", path.display()))?;
    let actual = compute_loc_ron_digest_hex(&parsed)
        .map_err(|err| format!("failed to hash {}: {err}", path.display()))?;
    if actual != expected_digest_hex {
        return Err(format!(
            "disk digest mismatch for {}: expected {expected_digest_hex}, got {actual}",
            path.display()
        ));
    }
    Ok(())
}

fn write_rollback_journal_atomic(
    journal_path: &Path,
    journal: &LocRollbackJournal,
) -> Result<(), LocDeltaPatchError> {
    let canonical = to_canonical_loc_rollback_journal_ron(journal)?;
    atomic_write_verified_bytes(journal_path, ".loc-rollback-", canonical.as_bytes())
}

fn restore_backup_bytes_atomic(
    target_path: &Path,
    backup_bytes: &[u8],
) -> Result<(), LocDeltaPatchError> {
    let parsed = parse_loc_ron_bytes(backup_bytes, "rollback_backup_verify")?;
    let _ = to_canonical_loc_ron(&parsed)?;
    atomic_write_verified_bytes(target_path, ".loc-restore-", backup_bytes)
}

fn atomic_write_verified_bytes(
    path: &Path,
    prefix: &str,
    bytes: &[u8],
) -> Result<(), LocDeltaPatchError> {
    let expected_raw_digest = compute_content_digest(bytes);
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)
        .map_err(|err| LocDeltaPatchError::io("create_dir_all", parent, &err))?;

    let mut temp = Builder::new()
        .prefix(prefix)
        .suffix(TEMP_FILE_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| LocDeltaPatchError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| LocDeltaPatchError::io("write_temp_file", path, &err))?;
    temp.flush()
        .map_err(|err| LocDeltaPatchError::io("flush_temp_file", path, &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| LocDeltaPatchError::io("fsync_temp_file", path, &err))?;

    let mut verify_buf = Vec::with_capacity(bytes.len());
    temp.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(|err| LocDeltaPatchError::io("seek_temp_file", path, &err))?;
    temp.as_file_mut()
        .read_to_end(&mut verify_buf)
        .map_err(|err| LocDeltaPatchError::io("verify_read_temp_file", path, &err))?;

    let actual_raw_digest = compute_content_digest(&verify_buf);
    if actual_raw_digest != expected_raw_digest {
        return Err(LocDeltaPatchError::TargetDigestMismatch {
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

fn persist_temp_with_retry(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), LocDeltaPatchError> {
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
                return Err(LocDeltaPatchError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(LocDeltaPatchError::Io {
        operation: String::from("persist_temp_file"),
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn diff_metadata(base: &LocRonMetadata, target: &LocRonMetadata) -> LocMetadataDelta {
    let mut added_tags = BTreeSet::new();
    for tag in &target.tags {
        if !base.tags.contains(tag) {
            added_tags.insert(tag.clone());
        }
    }
    let mut removed_tags = BTreeSet::new();
    for tag in &base.tags {
        if !target.tags.contains(tag) {
            removed_tags.insert(tag.clone());
        }
    }

    LocMetadataDelta {
        domain: diff_optional_string(&base.domain, &target.domain),
        author: diff_optional_string(&base.author, &target.author),
        fallback_locale: diff_optional_string(&base.fallback_locale, &target.fallback_locale),
        revision: (base.revision != target.revision).then_some(target.revision),
        added_tags,
        removed_tags,
    }
}

fn diff_optional_string(
    base: &Option<String>,
    target: &Option<String>,
) -> Option<LocOptionalFieldDelta> {
    if base == target {
        return None;
    }
    match target {
        Some(value) => Some(LocOptionalFieldDelta::Set(value.clone())),
        None => Some(LocOptionalFieldDelta::Clear),
    }
}

fn diff_entry(base: &LocRonEntry, target: &LocRonEntry) -> LocEntryModification {
    let mut upsert_plurals = BTreeMap::new();
    let mut remove_plurals = BTreeSet::new();
    for (form, val) in &target.plurals {
        if base.plurals.get(form) != Some(val) {
            upsert_plurals.insert(form.clone(), val.clone());
        }
    }
    for form in base.plurals.keys() {
        if !target.plurals.contains_key(form) {
            remove_plurals.insert(form.clone());
        }
    }

    let mut upsert_variants = BTreeMap::new();
    let mut remove_variants = BTreeSet::new();
    for (variant, val) in &target.variants {
        if base.variants.get(variant) != Some(val) {
            upsert_variants.insert(variant.clone(), val.clone());
        }
    }
    for variant in base.variants.keys() {
        if !target.variants.contains_key(variant) {
            remove_variants.insert(variant.clone());
        }
    }

    LocEntryModification {
        text: (base.text != target.text).then(|| target.text.clone()),
        context: diff_optional_string(&base.context, &target.context),
        upsert_plurals,
        remove_plurals,
        upsert_variants,
        remove_variants,
    }
}

fn apply_metadata_delta(metadata: &mut LocRonMetadata, delta: &LocMetadataDelta) {
    if let Some(domain) = &delta.domain {
        apply_optional_field_delta(&mut metadata.domain, domain);
    }
    if let Some(author) = &delta.author {
        apply_optional_field_delta(&mut metadata.author, author);
    }
    if let Some(fallback) = &delta.fallback_locale {
        apply_optional_field_delta(&mut metadata.fallback_locale, fallback);
    }
    if let Some(revision) = delta.revision {
        metadata.revision = revision;
    }
    for tag in &delta.removed_tags {
        metadata.tags.remove(tag);
    }
    for tag in &delta.added_tags {
        metadata.tags.insert(tag.clone());
    }
}

fn apply_optional_field_delta(slot: &mut Option<String>, delta: &LocOptionalFieldDelta) {
    match delta {
        LocOptionalFieldDelta::Set(value) => *slot = Some(value.clone()),
        LocOptionalFieldDelta::Clear => *slot = None,
    }
}

fn compute_domain_digest(domain: &[u8], canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), LocDeltaPatchError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(LocDeltaPatchError::InvalidDigestHex {
            field: field.to_owned(),
            value: value.to_owned(),
        })
    }
}

fn validate_entry_key(key: &str) -> Result<(), LocDeltaPatchError> {
    if key.is_empty() {
        return Err(LocDeltaPatchError::InvalidEntryKey {
            key: key.to_owned(),
            reason: String::from("entry key must not be empty"),
        });
    }
    if key.len() > MAX_KEY_LEN {
        return Err(LocDeltaPatchError::InvalidEntryKey {
            key: key.to_owned(),
            reason: format!("entry key exceeds maximum length of {MAX_KEY_LEN} bytes"),
        });
    }
    if key.trim() != key {
        return Err(LocDeltaPatchError::InvalidEntryKey {
            key: key.to_owned(),
            reason: String::from("entry key must not have leading or trailing whitespace"),
        });
    }
    let valid_chars = key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'));
    if !valid_chars {
        return Err(LocDeltaPatchError::InvalidEntryKey {
            key: key.to_owned(),
            reason: String::from(
                "entry key must contain only ASCII alphanumeric characters or '.', '_', '-', '/', ':'",
            ),
        });
    }
    Ok(())
}

fn validate_plural_form(key: &str, form: &str) -> Result<(), LocDeltaPatchError> {
    if VALID_CLDR_PLURAL_FORMS.contains(&form) {
        Ok(())
    } else {
        Err(LocDeltaPatchError::InvalidPluralForm {
            key: key.to_owned(),
            form: form.to_owned(),
        })
    }
}

fn validate_variant_key(key: &str, variant: &str) -> Result<(), LocDeltaPatchError> {
    if variant.is_empty() {
        return Err(LocDeltaPatchError::InvalidVariantKey {
            key: key.to_owned(),
            variant: variant.to_owned(),
            reason: String::from("variant key must not be empty"),
        });
    }
    if variant.len() > MAX_KEY_LEN {
        return Err(LocDeltaPatchError::InvalidVariantKey {
            key: key.to_owned(),
            variant: variant.to_owned(),
            reason: format!("variant key exceeds maximum length of {MAX_KEY_LEN} bytes"),
        });
    }
    if !variant
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(LocDeltaPatchError::InvalidVariantKey {
            key: key.to_owned(),
            variant: variant.to_owned(),
            reason: String::from(
                "variant key must contain only ASCII alphanumeric characters or '_', '-', '.'",
            ),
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

fn write_optional_field_delta_json(out: &mut String, delta: Option<&LocOptionalFieldDelta>) {
    match delta {
        None => out.push_str("null"),
        Some(LocOptionalFieldDelta::Set(value)) => {
            out.push_str("{\"set\": ");
            write_json_string(out, value);
            out.push('}');
        }
        Some(LocOptionalFieldDelta::Clear) => {
            out.push_str("{\"clear\": true}");
        }
    }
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

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = map.len();
    for (idx, (k, v)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": ");
        write_json_string(out, v);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_metadata_delta_json(out: &mut String, metadata: &LocMetadataDelta, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"domain\": ");
    write_optional_field_delta_json(out, metadata.domain.as_ref());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"author\": ");
    write_optional_field_delta_json(out, metadata.author.as_ref());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"fallback_locale\": ");
    write_optional_field_delta_json(out, metadata.fallback_locale.as_ref());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    match metadata.revision {
        Some(rev) => {
            let _ = writeln!(out, "\"revision\": {rev},");
        }
        None => out.push_str("\"revision\": null,\n"),
    }

    write_indent(out, indent + 2);
    out.push_str("\"added_tags\": ");
    write_string_set_json(out, &metadata.added_tags, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"removed_tags\": ");
    write_string_set_json(out, &metadata.removed_tags, indent + 2);
    out.push('\n');

    write_indent(out, indent);
    out.push('}');
}

fn write_entry_json(out: &mut String, entry: &LocRonEntry, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"text\": ");
    write_json_string(out, &entry.text);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"plurals\": ");
    write_string_map_json(out, &entry.plurals, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"variants\": ");
    write_string_map_json(out, &entry.variants, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"context\": ");
    match &entry.context {
        Some(ctx) => write_json_string(out, ctx),
        None => out.push_str("null"),
    }
    out.push('\n');

    write_indent(out, indent);
    out.push('}');
}

fn write_modification_json(out: &mut String, changes: &LocEntryModification, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"text\": ");
    match &changes.text {
        Some(text) => write_json_string(out, text),
        None => out.push_str("null"),
    }
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"context\": ");
    write_optional_field_delta_json(out, changes.context.as_ref());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"upsert_plurals\": ");
    write_string_map_json(out, &changes.upsert_plurals, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"remove_plurals\": ");
    write_string_set_json(out, &changes.remove_plurals, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"upsert_variants\": ");
    write_string_map_json(out, &changes.upsert_variants, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"remove_variants\": ");
    write_string_set_json(out, &changes.remove_variants, indent + 2);
    out.push('\n');

    write_indent(out, indent);
    out.push('}');
}

fn write_delta_op_json(out: &mut String, op: &LocDeltaOp, indent: usize) {
    out.push_str("{\n");
    match op {
        LocDeltaOp::Add { key, entry } => {
            write_indent(out, indent + 2);
            out.push_str("\"kind\": \"add\",\n");
            write_indent(out, indent + 2);
            out.push_str("\"key\": ");
            write_json_string(out, key);
            out.push_str(",\n");
            write_indent(out, indent + 2);
            out.push_str("\"entry\": ");
            write_entry_json(out, entry, indent + 2);
            out.push('\n');
        }
        LocDeltaOp::Modify { key, changes } => {
            write_indent(out, indent + 2);
            out.push_str("\"kind\": \"modify\",\n");
            write_indent(out, indent + 2);
            out.push_str("\"key\": ");
            write_json_string(out, key);
            out.push_str(",\n");
            write_indent(out, indent + 2);
            out.push_str("\"changes\": ");
            write_modification_json(out, changes, indent + 2);
            out.push('\n');
        }
        LocDeltaOp::Remove { key } => {
            write_indent(out, indent + 2);
            out.push_str("\"kind\": \"remove\",\n");
            write_indent(out, indent + 2);
            out.push_str("\"key\": ");
            write_json_string(out, key);
            out.push('\n');
        }
    }
    write_indent(out, indent);
    out.push('}');
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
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

    fn err(&self, message: impl Into<String>) -> LocDeltaPatchError {
        LocDeltaPatchError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, LocDeltaPatchError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, LocDeltaPatchError> {
        if depth > self.max_depth {
            return Err(LocDeltaPatchError::NestingDepthExceeded {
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
            b'0'..=b'9' => self.parse_u64().map(JsonValue::U64),
            _ => Err(self.err(format!("unexpected JSON token byte 0x{b:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, LocDeltaPatchError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, LocDeltaPatchError> {
        let start = self.pos;
        if self.bytes[self.pos] == b'0' {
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
        slice
            .parse::<u64>()
            .map_err(|err| self.err(format!("invalid u64 JSON number: {err}")))
    }

    fn parse_string(&mut self) -> Result<String, LocDeltaPatchError> {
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

    fn parse_hex4(&mut self) -> Result<u16, LocDeltaPatchError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, LocDeltaPatchError> {
        if depth > self.max_depth {
            return Err(LocDeltaPatchError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1; // '['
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

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, LocDeltaPatchError> {
        if depth > self.max_depth {
            return Err(LocDeltaPatchError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1; // '{'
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

fn json_err(context: &str, message: impl Into<String>) -> LocDeltaPatchError {
    LocDeltaPatchError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_json_object<'a>(
    value: &'a JsonValue,
    context: &str,
    allowed_fields: &[&str],
) -> Result<&'a BTreeMap<String, JsonValue>, LocDeltaPatchError> {
    let JsonValue::Object(map) = value else {
        return Err(json_err(context, "expected JSON object"));
    };
    for key in map.keys() {
        if !allowed_fields.contains(&key.as_str()) {
            return Err(json_err(context, format!("unknown JSON field {key:?}")));
        }
    }
    Ok(map)
}

fn get_required_string(
    map: &BTreeMap<String, JsonValue>,
    field: &str,
    context: &str,
) -> Result<String, LocDeltaPatchError> {
    match map.get(field) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        _ => Err(json_err(
            context,
            format!("missing or non-string field {field:?}"),
        )),
    }
}

fn get_optional_string(
    map: &BTreeMap<String, JsonValue>,
    field: &str,
    context: &str,
) -> Result<Option<String>, LocDeltaPatchError> {
    match map.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        _ => Err(json_err(
            context,
            format!("field {field:?} must be string or null"),
        )),
    }
}

fn get_optional_u64(
    map: &BTreeMap<String, JsonValue>,
    field: &str,
    context: &str,
) -> Result<Option<u64>, LocDeltaPatchError> {
    match map.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::U64(n)) => Ok(Some(*n)),
        _ => Err(json_err(
            context,
            format!("field {field:?} must be u64 or null"),
        )),
    }
}

fn get_string_set(
    map: &BTreeMap<String, JsonValue>,
    field: &str,
    context: &str,
) -> Result<BTreeSet<String>, LocDeltaPatchError> {
    let Some(val) = map.get(field) else {
        return Ok(BTreeSet::new());
    };
    let JsonValue::Array(items) = val else {
        return Err(json_err(
            context,
            format!("field {field:?} must be string array"),
        ));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let JsonValue::String(s) = item else {
            return Err(json_err(
                context,
                format!("non-string element in {field:?}"),
            ));
        };
        set.insert(s.clone());
    }
    Ok(set)
}

fn get_string_map(
    map: &BTreeMap<String, JsonValue>,
    field: &str,
    context: &str,
) -> Result<BTreeMap<String, String>, LocDeltaPatchError> {
    let Some(val) = map.get(field) else {
        return Ok(BTreeMap::new());
    };
    let JsonValue::Object(obj) = val else {
        return Err(json_err(
            context,
            format!("field {field:?} must be string map object"),
        ));
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let JsonValue::String(s) = v else {
            return Err(json_err(
                context,
                format!("non-string map value for {field}.{k}"),
            ));
        };
        out.insert(k.clone(), s.clone());
    }
    Ok(out)
}

fn decode_optional_field_delta_json(
    map: &BTreeMap<String, JsonValue>,
    field: &str,
    context: &str,
) -> Result<Option<LocOptionalFieldDelta>, LocDeltaPatchError> {
    let Some(val) = map.get(field) else {
        return Ok(None);
    };
    if matches!(val, JsonValue::Null) {
        return Ok(None);
    }
    let obj = expect_json_object(val, context, &["set", "clear"])?;
    match (obj.get("set"), obj.get("clear")) {
        (Some(JsonValue::String(s)), None) => Ok(Some(LocOptionalFieldDelta::Set(s.clone()))),
        (None, Some(JsonValue::Bool(true))) => Ok(Some(LocOptionalFieldDelta::Clear)),
        _ => Err(json_err(
            context,
            format!("field {field:?} must be null, {{\"set\": string}}, or {{\"clear\": true}}"),
        )),
    }
}

fn decode_patch_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<LocDeltaPatch, LocDeltaPatchError> {
    let root = expect_json_object(
        value,
        context,
        &[
            "schema_version",
            "locale",
            "base_digest_hex",
            "target_digest_hex",
            "metadata",
            "operations",
        ],
    )?;

    let schema_version = match root.get("schema_version") {
        Some(JsonValue::U64(n)) => {
            u32::try_from(*n).map_err(|_| json_err(context, "schema_version out of u32 range"))?
        }
        _ => return Err(json_err(context, "missing or invalid schema_version")),
    };
    let locale = get_required_string(root, "locale", context)?;
    let base_digest_hex = get_required_string(root, "base_digest_hex", context)?;
    let target_digest_hex = get_required_string(root, "target_digest_hex", context)?;

    let metadata = if let Some(meta_val) = root.get("metadata") {
        let meta_obj = expect_json_object(
            meta_val,
            context,
            &[
                "domain",
                "author",
                "fallback_locale",
                "revision",
                "added_tags",
                "removed_tags",
            ],
        )?;
        LocMetadataDelta {
            domain: decode_optional_field_delta_json(meta_obj, "domain", context)?,
            author: decode_optional_field_delta_json(meta_obj, "author", context)?,
            fallback_locale: decode_optional_field_delta_json(
                meta_obj,
                "fallback_locale",
                context,
            )?,
            revision: get_optional_u64(meta_obj, "revision", context)?,
            added_tags: get_string_set(meta_obj, "added_tags", context)?,
            removed_tags: get_string_set(meta_obj, "removed_tags", context)?,
        }
    } else {
        LocMetadataDelta::default()
    };

    let Some(JsonValue::Array(ops_arr)) = root.get("operations") else {
        return Err(json_err(context, "missing or non-array operations field"));
    };
    let mut operations = Vec::with_capacity(ops_arr.len());
    for op_val in ops_arr {
        let op_obj = expect_json_object(op_val, context, &["kind", "key", "entry", "changes"])?;
        let kind = get_required_string(op_obj, "kind", context)?;
        let key = get_required_string(op_obj, "key", context)?;
        match kind.as_str() {
            "add" => {
                if op_obj.contains_key("changes") {
                    return Err(json_err(context, "add operation must not contain changes"));
                }
                let Some(entry_val) = op_obj.get("entry") else {
                    return Err(json_err(context, "add operation requires entry object"));
                };
                let entry_obj = expect_json_object(
                    entry_val,
                    context,
                    &["text", "plurals", "variants", "context"],
                )?;
                let entry = LocRonEntry {
                    text: get_required_string(entry_obj, "text", context)?,
                    plurals: get_string_map(entry_obj, "plurals", context)?,
                    variants: get_string_map(entry_obj, "variants", context)?,
                    context: get_optional_string(entry_obj, "context", context)?,
                };
                operations.push(LocDeltaOp::Add { key, entry });
            }
            "modify" => {
                if op_obj.contains_key("entry") {
                    return Err(json_err(context, "modify operation must not contain entry"));
                }
                let Some(changes_val) = op_obj.get("changes") else {
                    return Err(json_err(
                        context,
                        "modify operation requires changes object",
                    ));
                };
                let changes_obj = expect_json_object(
                    changes_val,
                    context,
                    &[
                        "text",
                        "context",
                        "upsert_plurals",
                        "remove_plurals",
                        "upsert_variants",
                        "remove_variants",
                    ],
                )?;
                let changes = LocEntryModification {
                    text: get_optional_string(changes_obj, "text", context)?,
                    context: decode_optional_field_delta_json(changes_obj, "context", context)?,
                    upsert_plurals: get_string_map(changes_obj, "upsert_plurals", context)?,
                    remove_plurals: get_string_set(changes_obj, "remove_plurals", context)?,
                    upsert_variants: get_string_map(changes_obj, "upsert_variants", context)?,
                    remove_variants: get_string_set(changes_obj, "remove_variants", context)?,
                };
                operations.push(LocDeltaOp::Modify { key, changes });
            }
            "remove" => {
                if op_obj.contains_key("entry") || op_obj.contains_key("changes") {
                    return Err(json_err(
                        context,
                        "remove operation must not contain entry or changes",
                    ));
                }
                operations.push(LocDeltaOp::Remove { key });
            }
            other => {
                return Err(json_err(
                    context,
                    format!("unknown delta operation kind {other:?}"),
                ));
            }
        }
    }

    Ok(LocDeltaPatch {
        schema_version,
        locale,
        base_digest_hex,
        target_digest_hex,
        metadata,
        operations,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::{
        LOC_DELTA_PATCH_SCHEMA_VERSION, LocDeltaOp, LocDeltaPatchError, LocEntryModification,
        LocOptionalFieldDelta, LocPatchFaultInjection, LocRollbackJournalState,
        LocRollbackRecoveryOutcome, apply_loc_delta_patch, apply_loc_delta_patch_atomic,
        apply_loc_delta_patch_atomic_with_fault, compute_loc_delta_patch,
        parse_loc_delta_patch_json_str, parse_loc_delta_patch_ron_str,
        parse_loc_rollback_journal_ron_str, recover_loc_bundle_from_journal,
        rollback_journal_path_for, to_canonical_loc_delta_patch_json,
        to_canonical_loc_delta_patch_json_into, to_canonical_loc_delta_patch_ron,
        to_canonical_loc_delta_patch_ron_into,
    };
    use crate::i18n_ron_bundle::{
        LocRonBundle, LocRonEntry, LocRonMetadata, atomic_write_loc_ron_file,
        compute_digest_hex as compute_loc_ron_digest_hex,
    };

    fn sample_base_bundle() -> LocRonBundle {
        let mut bundle = LocRonBundle::new("zh-Hans-CN");
        bundle.metadata = LocRonMetadata {
            domain: Some(String::from("ui")),
            author: Some(String::from("loc-team")),
            fallback_locale: Some(String::from("zh")),
            revision: 1,
            tags: ["core", "hud"].into_iter().map(String::from).collect(),
        };
        bundle.insert_entry(
            "hud.hp",
            LocRonEntry::new("生命值 {value}")
                .with_plural("one", "1 点生命值")
                .with_plural("other", "{value} 点生命值")
                .with_variant("short", "HP {value}")
                .with_context("HUD 血条"),
        );
        bundle.insert_entry("menu.quit", LocRonEntry::new("退出游戏"));
        bundle
    }

    fn sample_target_bundle() -> LocRonBundle {
        let mut bundle = LocRonBundle::new("zh-Hans-CN");
        bundle.metadata = LocRonMetadata {
            domain: Some(String::from("ui")),
            author: Some(String::from("loc-team-v2")),
            fallback_locale: Some(String::from("zh")),
            revision: 2,
            tags: ["core", "release"].into_iter().map(String::from).collect(),
        };
        bundle.insert_entry(
            "hud.hp",
            LocRonEntry::new("当前生命值 {value}")
                .with_plural("other", "{value} 点生命")
                .with_plural("zero", "已阵亡")
                .with_variant("short", "HP {value}")
                .with_variant("gamepad", "生命 {value}"),
        );
        bundle.insert_entry(
            "menu.resume",
            LocRonEntry::new("继续游戏").with_context("暂停菜单"),
        );
        bundle
    }

    #[test]
    fn compute_and_apply_delta_patch_is_lossless_across_ron_and_json() {
        let base = sample_base_bundle();
        let target = sample_target_bundle();

        let Ok(patch) = compute_loc_delta_patch(&base, &target) else {
            panic!("compute_loc_delta_patch failed");
        };
        assert_eq!(patch.schema_version, LOC_DELTA_PATCH_SCHEMA_VERSION);
        assert_eq!(patch.added_count(), 1);
        assert_eq!(patch.modified_count(), 1);
        assert_eq!(patch.removed_count(), 1);

        let Ok(applied) = apply_loc_delta_patch(&base, &patch) else {
            panic!("apply_loc_delta_patch failed");
        };
        assert_eq!(applied, target);

        let Ok(ron_text) = to_canonical_loc_delta_patch_ron(&patch) else {
            panic!("to_canonical_loc_delta_patch_ron failed");
        };
        assert!(!ron_text.contains("\r\n"));
        assert!(ron_text.ends_with('\n'));
        let Ok(from_ron) = parse_loc_delta_patch_ron_str(&ron_text, "unit.loc.patch.ron") else {
            panic!("parse_loc_delta_patch_ron_str failed");
        };
        assert_eq!(from_ron, patch);

        let Ok(json_text) = to_canonical_loc_delta_patch_json(&patch) else {
            panic!("to_canonical_loc_delta_patch_json failed");
        };
        assert!(!json_text.contains("\r\n"));
        assert!(json_text.ends_with('\n'));
        let Ok(from_json) = parse_loc_delta_patch_json_str(&json_text, "unit.loc.patch.json")
        else {
            panic!("parse_loc_delta_patch_json_str failed");
        };
        assert_eq!(from_json, patch);
    }

    #[test]
    fn prevalidation_rejects_digest_drift_empty_key_and_conflicting_ops() {
        let base = sample_base_bundle();
        let target = sample_target_bundle();
        let Ok(patch) = compute_loc_delta_patch(&base, &target) else {
            panic!("compute_loc_delta_patch failed");
        };

        let mut drifted = base.clone();
        drifted.insert_entry("menu.quit", LocRonEntry::new("离开游戏"));
        assert!(matches!(
            apply_loc_delta_patch(&drifted, &patch),
            Err(LocDeltaPatchError::BaseDigestMismatch { .. })
        ));

        let mut empty_key_patch = patch.clone();
        empty_key_patch
            .operations
            .push(LocDeltaOp::Remove { key: String::new() });
        assert!(matches!(
            empty_key_patch.validate(),
            Err(LocDeltaPatchError::InvalidEntryKey { .. })
        ));

        let mut dup_key_patch = patch.clone();
        dup_key_patch.operations.push(LocDeltaOp::Remove {
            key: String::from("menu.quit"),
        });
        assert!(matches!(
            dup_key_patch.validate(),
            Err(LocDeltaPatchError::ConflictingOperation { .. })
        ));

        let mut conflict_plural_patch = patch;
        conflict_plural_patch.operations = vec![LocDeltaOp::Modify {
            key: String::from("hud.hp"),
            changes: LocEntryModification {
                text: None,
                context: Some(LocOptionalFieldDelta::Clear),
                upsert_plurals: [(String::from("one"), String::from("x"))]
                    .into_iter()
                    .collect(),
                remove_plurals: [String::from("one")].into_iter().collect(),
                upsert_variants: Default::default(),
                remove_variants: Default::default(),
            },
        }];
        assert!(matches!(
            conflict_plural_patch.validate(),
            Err(LocDeltaPatchError::ConflictingOperation { .. })
        ));
    }

    #[test]
    fn atomic_disk_apply_and_fault_injection_auto_rollback_preserve_original() {
        let Ok(tmp) = TempDir::new() else {
            panic!("failed to create temp dir");
        };
        let target_path = tmp.path().join("zh-Hans-CN.loc.ron");
        let base = sample_base_bundle();
        let target = sample_target_bundle();
        let Ok(base_digest) = compute_loc_ron_digest_hex(&base) else {
            panic!("base digest failed");
        };
        let Ok(target_digest) = compute_loc_ron_digest_hex(&target) else {
            panic!("target digest failed");
        };
        assert!(atomic_write_loc_ron_file(&target_path, &base).is_ok());
        let Ok(original_disk_bytes) = fs::read(&target_path) else {
            panic!("read original bytes failed");
        };

        let Ok(patch) = compute_loc_delta_patch(&base, &target) else {
            panic!("compute patch failed");
        };
        let journal_path = rollback_journal_path_for(&target_path);

        let err = apply_loc_delta_patch_atomic_with_fault(
            &target_path,
            &patch,
            &journal_path,
            LocPatchFaultInjection::AfterTargetWriteBeforeCommit,
        );
        assert!(matches!(
            err,
            Err(LocDeltaPatchError::RolledBack {
                ref restored_digest_hex,
                ..
            }) if restored_digest_hex == &base_digest
        ));

        let Ok(after_rollback_bytes) = fs::read(&target_path) else {
            panic!("read after rollback failed");
        };
        assert_eq!(after_rollback_bytes, original_disk_bytes);

        let Ok(journal_raw) = fs::read_to_string(&journal_path) else {
            panic!("read rollback journal failed");
        };
        let Ok(journal) = parse_loc_rollback_journal_ron_str(&journal_raw, "rollback.ron") else {
            panic!("parse rollback journal failed");
        };
        assert_eq!(journal.state, LocRollbackJournalState::RolledBack);

        let Ok(recovery) = recover_loc_bundle_from_journal(&journal_path) else {
            panic!("recover_loc_bundle_from_journal failed");
        };
        assert_eq!(recovery.outcome, LocRollbackRecoveryOutcome::Restored);
        assert_eq!(recovery.verified_digest_hex, base_digest);

        let Ok(report) = apply_loc_delta_patch_atomic(&target_path, &patch) else {
            panic!("normal atomic apply failed");
        };
        assert_eq!(report.target_digest_hex, target_digest);
        assert_eq!(report.applied_operations, 3);
    }

    #[test]
    fn canonical_export_is_byte_identical_across_op_order_and_buffer_reuse() {
        let base = sample_base_bundle();
        let target = sample_target_bundle();
        let Ok(patch_a) = compute_loc_delta_patch(&base, &target) else {
            panic!("compute patch failed");
        };
        let mut patch_b = patch_a.clone();
        patch_b.operations.reverse();

        let Ok(ron_a) = to_canonical_loc_delta_patch_ron(&patch_a) else {
            panic!("ron_a failed");
        };
        let Ok(json_a) = to_canonical_loc_delta_patch_json(&patch_a) else {
            panic!("json_a failed");
        };

        let mut reused_ron = String::from("stale-buffer-content\r\n");
        let mut reused_json = String::from("stale-json-content\r\n");
        assert!(to_canonical_loc_delta_patch_ron_into(&patch_b, &mut reused_ron).is_ok());
        assert!(to_canonical_loc_delta_patch_json_into(&patch_b, &mut reused_json).is_ok());

        assert_eq!(ron_a, reused_ron);
        assert_eq!(json_a, reused_json);
        assert_eq!(patch_a.compute_digest(), patch_b.compute_digest());
    }
}
