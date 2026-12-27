//! 多语言文案目录与复数占位符契约增量补丁原子存储引擎（Spec #297）。
//!
//! 本模块提供确定性、零墙钟、零浮点、抗崩溃的多语言文案目录增量补丁持久化、
//! 增量合并预演、复数/占位符契约与锁定保护校验、有界历史回滚、两版补丁差异对比与
//! 多级损坏隔离自愈能力：
//! - 严格强类型数据模型（[`I18nLocaleCatalogDeltaPatchSnapshot`]、[`I18nLocaleCatalogSnapshot`]、
//!   [`I18nLocaleMessageRecord`]、[`I18nLocaleMessageDelta`]、[`I18nLocaleCatalogDeltaPreflightAudit`]），
//!   与 `unbound-engine-assets::i18n_locale_catalog_delta_patch` 契约无缝对齐，全程采用
//!   `BTreeMap`/`BTreeSet` 与规范升序列表，强制 `#[serde(deny_unknown_fields)]`、显式
//!   `schema_version`、逻辑补丁版本号 `logical_patch_version` 与单调逻辑序号 `snapshot_seq`；
//! - 双层域分离 BLAKE3 防篡改校验：业务载荷摘要（`payload_blake3_hex`）与存储信封
//!   完整性摘要（`content_blake3_hex`），外加目录快照摘要（`catalog_blake3_hex`）与
//!   差异报告摘要（`diff_blake3_hex`）；
//! - 增量合并与前置条件校验（[`apply_i18n_locale_catalog_delta_patch_to_catalog`]、
//!   [`apply_i18n_locale_catalog_delta_patch_to_catalog_with_options`]）：严格校验基线
//!   目录标识、BCP-47 语种/回退语种、基线摘要、复数必选 `other` 分支、命名占位符精确匹配
//!   与类型漂移门禁、字符宽度预算与 `Locked`/受保护文案审批门禁，非法输入零副作用拒绝；
//! - 原子落盘与有界历史环（[`I18nLocaleCatalogDeltaPatchStore`]）：`.tmp` 写入 + `sync_all` +
//!   `.bak` 备份 + 原子替换 + 回读校验，支持故障注入回滚、`patch_id` 唯一性校验与
//!   超限历史按最旧序号确定性裁剪；
//! - 多级自愈隔离恢复：主文件损坏时自动隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 ->
//!   安全空状态自愈（[`I18nLocaleCatalogDeltaPatchStore::recover`]、
//!   [`I18nLocaleCatalogDeltaPatchStore::load_active_safe`]），同时提供严格主备恢复接口
//!   （[`I18nLocaleCatalogDeltaPatchStore::recover_from_backup_strict`]），主备均损时返回明确可诊断错误；
//! - 支持按逻辑序号或 `patch_id` 检视历史快照、确定性回滚与两版补丁结构化差异对比
//!   （[`diff_i18n_locale_catalog_delta_patch_snapshots`]）；
//! - 规范 LF 结尾 RON 与手写确定性 JSON 往返编解码（零 `serde_json` 依赖）及
//!   `*_into(&mut String)` 复用缓冲逐字节一致导出。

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

/// 多语言文案目录增量补丁快照当前支持的模式版本号。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认多语言文案目录增量补丁存储子目录名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_STORE_DIR_NAME: &str =
    "i18n_locale_catalog_delta_patches";

/// 当前生效的多语言文案目录增量补丁快照文件名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_locale_catalog_delta_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION: &str = ".i18n_locale_catalog_patch.ron";

/// 原子替换备份文件后缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 补丁业务载荷 BLAKE3 域隔离前缀（与序号/信封元数据无关）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-catalog-delta-patch-payload:v1\0";

/// 补丁快照信封整体完整性 BLAKE3 域隔离前缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-catalog-delta-patch-snapshot:v1\0";

/// 多语言文案目录快照 BLAKE3 域隔离前缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-catalog-snapshot:v1\0";

/// 两版补丁差异报告 BLAKE3 域隔离前缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-locale-catalog-delta-patch-diff:v1\0";

/// 单份补丁允许的最大文案增量条目数。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS: usize = 8192;

/// 单条文案允许的最大命名占位符数量。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PLACEHOLDERS: usize = 32;

/// 单条文案模板最大字节数。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_TEXT_LEN: usize = 4096;

/// 默认有界历史版本保留上限。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 补丁标识符最小长度。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MIN_PATCH_ID_LEN: usize = 2;

/// 补丁标识符最大长度。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PATCH_ID_LEN: usize = 64;

/// 预检审计发现条目最大数量。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 1024;

const CATALOG_ID_MIN_LEN: usize = 2;
const CATALOG_ID_MAX_LEN: usize = 64;
const MESSAGE_KEY_MIN_LEN: usize = 2;
const MESSAGE_KEY_MAX_LEN: usize = 128;
const PLACEHOLDER_NAME_MAX_LEN: usize = 64;
const MAX_NOTES_LEN: usize = 512;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_AUDIT_CODE_LEN: usize = 64;
const MAX_AUDIT_DETAIL_LEN: usize = 512;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 多语言文案目录增量补丁存储引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nLocaleCatalogDeltaPatchStoreError {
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
    /// 逻辑补丁版本号非法（必须 >= 1）。
    InvalidLogicalPatchVersion {
        /// 非法版本号。
        version: u64,
    },
    /// 新保存的逻辑快照序号未严格递增。
    NonMonotonicSequence {
        /// 当前磁盘上的逻辑序号。
        current: u64,
        /// 提议保存的新逻辑序号。
        proposed: u64,
    },
    /// 补丁标识符非法。
    InvalidPatchId {
        /// 原始非法补丁标识符。
        patch_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 补丁标识符与现有生效或历史快照冲突。
    DuplicatePatchId {
        /// 冲突的补丁标识符。
        patch_id: String,
        /// 已占用该标识符的快照序号。
        existing_sequence: u64,
    },
    /// 文案目录标识符非法。
    InvalidCatalogId {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        catalog_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// BCP-47 语种标签非法或未规范化。
    InvalidLocale {
        /// 字段名称。
        field: &'static str,
        /// 原始非法语言标签。
        locale: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 本地化文案键 `message_key` 非法。
    InvalidMessageKey {
        /// 原始非法键名。
        message_key: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 单条本地化文案记录字段非法。
    InvalidMessageRecord {
        /// 所属文案键名。
        message_key: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 复数分支表非空但缺少必选的 `other` 兜底分支。
    MissingPluralOtherBranch {
        /// 所属文案键名。
        message_key: String,
    },
    /// 文案模板中存在格式错误的占位符语法。
    MalformedPlaceholder {
        /// 所属文案键名。
        message_key: String,
        /// 文案形式标签（`default` 或 `plural:<cat>`）。
        form: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 文案或复数分支缺少契约声明的命名占位符。
    MissingPlaceholder {
        /// 所属文案键名。
        message_key: String,
        /// 文案形式标签。
        form: String,
        /// 缺失的占位符名称。
        placeholder: String,
    },
    /// 文案或复数分支出现了契约未声明的多余命名占位符。
    UnexpectedPlaceholder {
        /// 所属文案键名。
        message_key: String,
        /// 文案形式标签。
        form: String,
        /// 多余的占位符名称。
        placeholder: String,
    },
    /// 修改已有文案时命名占位符类型契约发生未经审批的漂移。
    PlaceholderTypeDrift {
        /// 所属文案键名。
        message_key: String,
        /// 漂移的占位符名称。
        placeholder: String,
        /// 基线占位符类型。
        base_type: I18nLocalePlaceholderType,
        /// 目标占位符类型。
        target_type: I18nLocalePlaceholderType,
    },
    /// 译文超出最大字符宽度预算。
    CharWidthBudgetExceeded {
        /// 所属文案键名。
        message_key: String,
        /// 文案形式标签。
        form: String,
        /// 实际 Unicode 标量字符宽度。
        actual_width: u32,
        /// 允许最大字符宽度。
        max_width: u32,
    },
    /// `Locked` 或受保护文案未经审批尝试覆写、降级或删除。
    LockedMessageMutationUnapproved {
        /// 所属文案键名。
        message_key: String,
        /// 当前审核状态。
        status: I18nLocaleMessageStatus,
        /// 当前保护策略。
        protection_policy: I18nLocaleMessageProtectionPolicy,
        /// 尝试执行的操作类型。
        op: I18nLocaleCatalogDeltaOpKind,
        /// 拦截原因。
        reason: String,
    },
    /// 十六进制 BLAKE3 摘要格式非法。
    InvalidDigestHex {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        value: String,
    },
    /// 增量操作载荷语义非法（例如 Add 携带 base、Modify 前后相同等）。
    InvalidDeltaOperation {
        /// 涉及文案键名。
        message_key: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 存在重复的增量 `message_key`。
    DuplicateDeltaKey {
        /// 重复键名。
        message_key: String,
    },
    /// 增量列表未按规范字典序严格递增排列。
    DeltasNotCanonical {
        /// 前一项键名。
        previous_key: String,
        /// 乱序项键名。
        out_of_order_key: String,
    },
    /// 增量合并或应用时的前置条件或目标摘要冲突。
    PreconditionConflict {
        /// 冲突字段或上下文。
        field: &'static str,
        /// 期望状态。
        expected: String,
        /// 实际状态。
        actual: String,
    },
    /// 统计汇总字段与实际增量集合不一致。
    StatsMismatch {
        /// 统计字段名称。
        field: &'static str,
        /// 期望统计值。
        expected: String,
        /// 实际统计值。
        actual: String,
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
    /// 标签、元数据或审计字段非法。
    InvalidMetadataField {
        /// 字段名称。
        field: &'static str,
        /// 校验失败原因。
        reason: String,
    },
    /// 域分离 BLAKE3 摘要或结构完整性校验失败。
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
    /// 目标 `patch_id` 对应的快照不存在。
    PatchIdNotFound {
        /// 目标补丁标识符。
        patch_id: String,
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
    /// 主文件与 `.bak` 备份文件均已损坏或不可用，无法执行主备自愈恢复。
    RecoveryFailed {
        /// 主文件诊断错误。
        active_error: String,
        /// 备份文件诊断错误。
        backup_error: String,
        /// 本次已隔离至 quarantine 的文件数。
        quarantined_count: usize,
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
        /// 目标路径。
        path: String,
        /// 回滚原因。
        reason: String,
    },
    /// 模拟半写崩溃（故意在磁盘残留半写数据，供崩溃恢复测试验证）。
    CrashSimulated {
        /// 操作名称。
        operation: &'static str,
        /// 目标路径。
        path: String,
        /// 模拟原因。
        reason: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// 操作名称。
        operation: &'static str,
        /// 目标路径。
        path: String,
        /// 错误详情。
        message: String,
    },
}

impl fmt::Display for I18nLocaleCatalogDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion {
                kind,
                found,
                expected,
            } => write!(
                f,
                "unsupported schema version for {kind}: found {found}, expected {expected}"
            ),
            Self::InvalidSequence { sequence } => {
                write!(f, "invalid snapshot sequence {sequence} (must be >= 1)")
            }
            Self::InvalidLogicalPatchVersion { version } => {
                write!(f, "invalid logical patch version {version} (must be >= 1)")
            }
            Self::NonMonotonicSequence { current, proposed } => write!(
                f,
                "non-monotonic snapshot sequence: proposed {proposed} must be > current {current}"
            ),
            Self::InvalidPatchId { patch_id, reason } => {
                write!(f, "invalid patch_id `{patch_id}`: {reason}")
            }
            Self::DuplicatePatchId {
                patch_id,
                existing_sequence,
            } => write!(
                f,
                "duplicate patch_id `{patch_id}` already exists at sequence {existing_sequence}"
            ),
            Self::InvalidCatalogId {
                field,
                catalog_id,
                reason,
            } => write!(
                f,
                "invalid catalog_id `{catalog_id}` in `{field}`: {reason}"
            ),
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => write!(f, "invalid locale `{locale}` in `{field}`: {reason}"),
            Self::InvalidMessageKey {
                message_key,
                reason,
            } => write!(f, "invalid message_key `{message_key}`: {reason}"),
            Self::InvalidMessageRecord {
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
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid BLAKE3 hex digest in `{field}`: `{value}` (expected 64 lowercase hex chars)"
            ),
            Self::InvalidDeltaOperation {
                message_key,
                reason,
            } => write!(f, "invalid message delta for `{message_key}`: {reason}"),
            Self::DuplicateDeltaKey { message_key } => {
                write!(f, "duplicate message delta key `{message_key}`")
            }
            Self::DeltasNotCanonical {
                previous_key,
                out_of_order_key,
            } => write!(
                f,
                "message deltas are not in canonical ascending order: `{previous_key}` precedes `{out_of_order_key}`"
            ),
            Self::PreconditionConflict {
                field,
                expected,
                actual,
            } => write!(
                f,
                "precondition conflict in `{field}`: expected {expected}, actual {actual}"
            ),
            Self::StatsMismatch {
                field,
                expected,
                actual,
            } => write!(
                f,
                "stats mismatch in `{field}`: expected {expected}, actual {actual}"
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
                "i18n locale catalog delta patch snapshot sequence {sequence} not found"
            ),
            Self::PatchIdNotFound { patch_id } => {
                write!(f, "i18n locale catalog delta patch `{patch_id}` not found")
            }
            Self::InvalidStoreConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config `{field}` = {value} (must be in 1..={max_allowed})"
            ),
            Self::RecoveryFailed {
                active_error,
                backup_error,
                quarantined_count,
            } => write!(
                f,
                "recovery failed: both active (`{active_error}`) and backup (`{backup_error}`) are corrupted or unavailable (quarantined {quarantined_count} file(s))"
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

impl std::error::Error for I18nLocaleCatalogDeltaPatchStoreError {}

/// CLDR 复数规则分支类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nLocalePluralCategory {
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

impl I18nLocalePluralCategory {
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

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Zero => 1,
            Self::One => 2,
            Self::Two => 3,
            Self::Few => 4,
            Self::Many => 5,
            Self::Other => 6,
        }
    }

    fn from_json_str(
        raw: &str,
        context: &str,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        match raw {
            "zero" | "Zero" => Ok(Self::Zero),
            "one" | "One" => Ok(Self::One),
            "two" | "Two" => Ok(Self::Two),
            "few" | "Few" => Ok(Self::Few),
            "many" | "Many" => Ok(Self::Many),
            "other" | "Other" => Ok(Self::Other),
            other => Err(json_err(
                context,
                format!("unknown I18nLocalePluralCategory `{other}`"),
            )),
        }
    }
}

/// 命名占位符类型契约。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nLocalePlaceholderType {
    /// 通用本地化文本字符串。
    String,
    /// 整数数值（如数量、伤害、等级）。
    Integer,
    /// 定点十进制数值（零浮点字符串表示）。
    FixedDecimal,
    /// 内部稳定标识符或按键/符号名。
    Identifier,
}

impl I18nLocalePlaceholderType {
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

    const fn digest_tag(self) -> u8 {
        match self {
            Self::String => 1,
            Self::Integer => 2,
            Self::FixedDecimal => 3,
            Self::Identifier => 4,
        }
    }

    fn from_json_str(
        raw: &str,
        context: &str,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        match raw {
            "String" => Ok(Self::String),
            "Integer" => Ok(Self::Integer),
            "FixedDecimal" => Ok(Self::FixedDecimal),
            "Identifier" => Ok(Self::Identifier),
            other => Err(json_err(
                context,
                format!("unknown I18nLocalePlaceholderType `{other}`"),
            )),
        }
    }
}

/// 文案翻译审核状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nLocaleMessageStatus {
    /// 草稿态，允许常规迭代修改。
    Draft,
    /// 已审阅态，允许常规版本修订。
    Reviewed,
    /// 已锁定态，未经审批禁止覆写或删除。
    Locked,
    /// 已废弃态，允许在后续版本清理移除。
    Deprecated,
}

impl I18nLocaleMessageStatus {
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

    /// 返回该审核状态是否受锁定门禁保护。
    #[must_use]
    pub const fn is_locked(self) -> bool {
        matches!(self, Self::Locked)
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Draft => 1,
            Self::Reviewed => 2,
            Self::Locked => 3,
            Self::Deprecated => 4,
        }
    }

    fn from_json_str(
        raw: &str,
        context: &str,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        match raw {
            "Draft" => Ok(Self::Draft),
            "Reviewed" => Ok(Self::Reviewed),
            "Locked" => Ok(Self::Locked),
            "Deprecated" => Ok(Self::Deprecated),
            other => Err(json_err(
                context,
                format!("unknown I18nLocaleMessageStatus `{other}`"),
            )),
        }
    }
}

/// 文案保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nLocaleMessageProtectionPolicy {
    /// 常规策略：仅受 `status == Locked` 锁定门禁约束。
    Standard,
    /// 内容锁定：未经审批禁止修改译文内容/复数分支、降级保护策略或删除。
    LockContent,
    /// 契约锁定：未经审批禁止修改占位符契约/字符宽度预算、降级保护策略或删除。
    LockContract,
    /// 完全不可变：未经审批禁止任何修改或删除。
    Immutable,
}

impl I18nLocaleMessageProtectionPolicy {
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

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::LockContent => 2,
            Self::LockContract => 3,
            Self::Immutable => 4,
        }
    }

    fn from_json_str(
        raw: &str,
        context: &str,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "LockContent" => Ok(Self::LockContent),
            "LockContract" => Ok(Self::LockContract),
            "Immutable" => Ok(Self::Immutable),
            other => Err(json_err(
                context,
                format!("unknown I18nLocaleMessageProtectionPolicy `{other}`"),
            )),
        }
    }
}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nLocaleCatalogDeltaOpKind {
    /// 新增文案条目。
    Add,
    /// 修改已有文案条目。
    Modify,
    /// 删除已有文案条目。
    Remove,
}

impl I18nLocaleCatalogDeltaOpKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Modify => 2,
            Self::Remove => 3,
        }
    }

    fn from_json_str(
        raw: &str,
        context: &str,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        match raw {
            "Add" | "add" => Ok(Self::Add),
            "Modify" | "modify" => Ok(Self::Modify),
            "Remove" | "remove" => Ok(Self::Remove),
            other => Err(json_err(
                context,
                format!("unknown I18nLocaleCatalogDeltaOpKind `{other}`"),
            )),
        }
    }
}

/// 单条多语言文案目录持久化记录（含复数分支、占位符契约、宽度预算与保护策略）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleMessageRecord {
    /// 确定性文案键（`[a-z0-9][a-z0-9._-]{1,127}`）。
    pub message_key: String,
    /// 默认文案文本（去除首尾空白、非空、无控制字符）。
    pub default_text: String,
    /// 可选 CLDR 复数规则分支映射（非空时必须包含 `Other` 分支）。
    pub plural_forms: BTreeMap<I18nLocalePluralCategory, String>,
    /// 命名占位符类型契约映射。
    pub placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
    /// 可选最大字符宽度预算（按 Unicode 标量字符数计算，若指定须 `>= 1`）。
    pub max_char_width: Option<u32>,
    /// 翻译审核状态。
    pub status: I18nLocaleMessageStatus,
    /// 文案保护策略。
    pub protection_policy: I18nLocaleMessageProtectionPolicy,
    /// 可选人工注释与语境说明。
    pub notes: String,
}

impl I18nLocaleMessageRecord {
    /// 构造并规范化校验一条多语言文案目录记录。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        message_key: impl Into<String>,
        default_text: impl Into<String>,
        plural_forms: BTreeMap<I18nLocalePluralCategory, String>,
        placeholders: BTreeMap<String, I18nLocalePlaceholderType>,
        max_char_width: Option<u32>,
        status: I18nLocaleMessageStatus,
        protection_policy: I18nLocaleMessageProtectionPolicy,
        notes: impl Into<String>,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        let normalized_plurals = plural_forms
            .into_iter()
            .map(|(cat, text)| (cat, normalize_trimmed(&text)))
            .collect();
        let record = Self {
            message_key: message_key.into(),
            default_text: normalize_trimmed(&default_text.into()),
            plural_forms: normalized_plurals,
            placeholders,
            max_char_width,
            status,
            protection_policy,
            notes: normalize_trimmed(&notes.into()),
        };
        record.validate()?;
        Ok(record)
    }

    /// 校验键格式、复数必选 `other` 分支、命名占位符精确一致性、字符宽度预算与备注边界。
    pub fn validate(&self) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
        validate_i18n_locale_message_key(&self.message_key)?;

        if self.placeholders.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PLACEHOLDERS {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
                field: "entry.placeholders",
                actual: self.placeholders.len(),
                max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PLACEHOLDERS,
            });
        }
        for name in self.placeholders.keys() {
            if !is_valid_placeholder_contract_name(name) {
                return Err(
                    I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageRecord {
                        message_key: self.message_key.clone(),
                        reason: format!(
                            "invalid placeholder contract name `{name}` (expected ASCII [a-zA-Z_][a-zA-Z0-9_.-]*, <= {PLACEHOLDER_NAME_MAX_LEN} bytes)"
                        ),
                    },
                );
            }
        }

        if let Some(budget) = self.max_char_width
            && budget == 0
        {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageRecord {
                    message_key: self.message_key.clone(),
                    reason: String::from("max_char_width budget must be >= 1 when specified"),
                },
            );
        }

        validate_message_text_form(
            &self.message_key,
            "default",
            &self.default_text,
            &self.placeholders,
            self.max_char_width,
        )?;

        if !self.plural_forms.is_empty()
            && !self
                .plural_forms
                .contains_key(&I18nLocalePluralCategory::Other)
        {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::MissingPluralOtherBranch {
                    message_key: self.message_key.clone(),
                },
            );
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
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageRecord {
                    message_key: self.message_key.clone(),
                    reason: format!(
                        "notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters"
                    ),
                },
            );
        }

        Ok(())
    }

    /// 返回该文案条目是否受锁定或保护策略约束。
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.status.is_locked() || self.protection_policy.is_protected()
    }
}

/// 持久化层多语言文案目录完整快照（用于与增量补丁前置基底校验和增量应用对接）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogSnapshot {
    /// 模式版本号（固定为 [`I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 文案目录唯一标识符。
    pub catalog_id: String,
    /// 规范化 BCP-47 语种标签。
    pub locale: String,
    /// 规范化 BCP-47 回退语种标签。
    pub fallback_locale: String,
    /// 按 `message_key` 升序映射的本地化文案条目表。
    pub entries: BTreeMap<String, I18nLocaleMessageRecord>,
    /// 确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 目录内容域分离 BLAKE3 摘要（64 位小写十六进制）。
    pub catalog_blake3_hex: String,
}

impl I18nLocaleCatalogSnapshot {
    /// 构造并校验一份多语言文案目录快照。
    pub fn new(
        snapshot_seq: u64,
        catalog_id: impl Into<String>,
        locale: impl AsRef<str>,
        fallback_locale: impl AsRef<str>,
        entries: impl IntoIterator<Item = I18nLocaleMessageRecord>,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        Self::with_metadata(
            snapshot_seq,
            catalog_id,
            locale,
            fallback_locale,
            entries,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造附带标签与扩展元数据的多语言文案目录快照。
    pub fn with_metadata(
        snapshot_seq: u64,
        catalog_id: impl Into<String>,
        locale: impl AsRef<str>,
        fallback_locale: impl AsRef<str>,
        entries: impl IntoIterator<Item = I18nLocaleMessageRecord>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        if snapshot_seq == 0 {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let catalog_id = catalog_id.into();
        validate_i18n_locale_catalog_id("catalog_id", &catalog_id)?;
        let locale = normalize_locale("locale", locale.as_ref())?;
        let fallback_locale = normalize_locale("fallback_locale", fallback_locale.as_ref())?;
        validate_tags_and_metadata(&tags, &metadata)?;

        let mut map = BTreeMap::new();
        for entry in entries {
            entry.validate()?;
            let key = entry.message_key.clone();
            if map.insert(key.clone(), entry).is_some() {
                return Err(I18nLocaleCatalogDeltaPatchStoreError::DuplicateDeltaKey {
                    message_key: key,
                });
            }
        }
        if map.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
                field: "entries",
                actual: map.len(),
                max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS,
            });
        }

        let mut snapshot = Self {
            schema_version: I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            catalog_id,
            locale,
            fallback_locale,
            entries: map,
            tags,
            metadata,
            catalog_blake3_hex: String::new(),
        };
        snapshot.catalog_blake3_hex = snapshot.compute_catalog_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 统计目录中所有文案的 CLDR 复数分支总数。
    #[must_use]
    pub fn total_plural_forms_count(&self) -> u64 {
        self.entries
            .values()
            .map(|entry| entry.plural_forms.len() as u64)
            .sum()
    }

    /// 计算目录内容的域分离 BLAKE3 摘要（与 `snapshot_seq`/信封标签无关）。
    #[must_use]
    pub fn compute_catalog_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_LOCALE_CATALOG_DELTA_PATCH_CATALOG_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.catalog_id);
        hash_str(&mut hasher, &self.locale);
        hash_str(&mut hasher, &self.fallback_locale);
        hash_usize(&mut hasher, self.entries.len());
        for (key, entry) in &self.entries {
            hash_str(&mut hasher, key);
            hash_message_record(&mut hasher, entry);
        }
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验目录快照的全部结构、契约与域分离 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
        if self.schema_version != I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::UnsupportedSchemaVersion {
                    kind: "I18nLocaleCatalogSnapshot",
                    found: self.schema_version,
                    expected: I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        if self.snapshot_seq == 0 {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        validate_i18n_locale_catalog_id("catalog_id", &self.catalog_id)?;
        validate_canonical_locale("locale", &self.locale)?;
        validate_canonical_locale("fallback_locale", &self.fallback_locale)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;
        if self.entries.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
                field: "entries",
                actual: self.entries.len(),
                max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS,
            });
        }
        for (key, entry) in &self.entries {
            validate_i18n_locale_message_key(key)?;
            entry.validate()?;
            if key != &entry.message_key {
                return Err(
                    I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageRecord {
                        message_key: key.clone(),
                        reason: format!(
                            "map key `{key}` does not match entry.message_key `{}`",
                            entry.message_key
                        ),
                    },
                );
            }
        }
        validate_digest_hex("catalog_blake3_hex", &self.catalog_blake3_hex)?;
        let expected = self.compute_catalog_blake3_hex();
        if self.catalog_blake3_hex != expected {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::IntegrityMismatch {
                context: format!("catalog `{}` catalog_blake3_hex", self.catalog_id),
                expected,
                actual: self.catalog_blake3_hex.clone(),
            });
        }
        Ok(())
    }
}

/// 单条多语言文案增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleMessageDelta {
    /// 规范化文案键名。
    pub message_key: String,
    /// 增量操作类别。
    pub op: I18nLocaleCatalogDeltaOpKind,
    /// 基线文案记录（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_entry: Option<I18nLocaleMessageRecord>,
    /// 目标文案记录（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_entry: Option<I18nLocaleMessageRecord>,
}

impl I18nLocaleMessageDelta {
    /// 构造并校验一条多语言文案增量记录。
    pub fn new(
        message_key: impl Into<String>,
        op: I18nLocaleCatalogDeltaOpKind,
        base_entry: Option<I18nLocaleMessageRecord>,
        target_entry: Option<I18nLocaleMessageRecord>,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        let delta = Self {
            message_key: message_key.into(),
            op,
            base_entry,
            target_entry,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验增量记录结构、键一致性及文案条目复数/占位符契约。
    pub fn validate(&self) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
        validate_i18n_locale_message_key(&self.message_key)?;
        let check_entry = |entry: &I18nLocaleMessageRecord,
                           role: &'static str|
         -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
            entry.validate()?;
            if entry.message_key != self.message_key {
                return Err(
                    I18nLocaleCatalogDeltaPatchStoreError::InvalidDeltaOperation {
                        message_key: self.message_key.clone(),
                        reason: format!(
                            "{role} message_key `{}` does not match delta key `{}`",
                            entry.message_key, self.message_key
                        ),
                    },
                );
            }
            Ok(())
        };
        match self.op {
            I18nLocaleCatalogDeltaOpKind::Add => {
                if self.base_entry.is_some() {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::InvalidDeltaOperation {
                            message_key: self.message_key.clone(),
                            reason: String::from("Add requires base_entry=None"),
                        },
                    );
                }
                let Some(target) = self.target_entry.as_ref() else {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::InvalidDeltaOperation {
                            message_key: self.message_key.clone(),
                            reason: String::from("Add requires target_entry=Some"),
                        },
                    );
                };
                check_entry(target, "target_entry")?;
            }
            I18nLocaleCatalogDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_entry.as_ref(), self.target_entry.as_ref())
                else {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::InvalidDeltaOperation {
                            message_key: self.message_key.clone(),
                            reason: String::from(
                                "Modify requires both base_entry and target_entry",
                            ),
                        },
                    );
                };
                check_entry(base, "base_entry")?;
                check_entry(target, "target_entry")?;
                if base == target {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::InvalidDeltaOperation {
                            message_key: self.message_key.clone(),
                            reason: String::from("Modify base_entry and target_entry must differ"),
                        },
                    );
                }
            }
            I18nLocaleCatalogDeltaOpKind::Remove => {
                if self.target_entry.is_some() {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::InvalidDeltaOperation {
                            message_key: self.message_key.clone(),
                            reason: String::from("Remove requires target_entry=None"),
                        },
                    );
                }
                let Some(base) = self.base_entry.as_ref() else {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::InvalidDeltaOperation {
                            message_key: self.message_key.clone(),
                            reason: String::from("Remove requires base_entry=Some"),
                        },
                    );
                };
                check_entry(base, "base_entry")?;
            }
        }
        Ok(())
    }
}

/// 多语言文案目录增量补丁确定性统计摘要（纯整数，零浮点）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchStats {
    /// 新增文案条目数。
    pub messages_added: u64,
    /// 修改文案条目数。
    pub messages_modified: u64,
    /// 删除文案条目数。
    pub messages_removed: u64,
    /// 涉及受保护/锁定文案修改数。
    pub locked_messages_modified: u64,
    /// 涉及受保护/锁定文案删除数。
    pub locked_messages_removed: u64,
    /// 涉及命名占位符类型契约漂移的条目数。
    pub placeholder_type_drifts: u64,
    /// `catalog_id` 是否变化。
    pub catalog_id_changed: bool,
    /// `locale` 是否变化。
    pub locale_changed: bool,
    /// `fallback_locale` 是否变化。
    pub fallback_locale_changed: bool,
    /// 涉及变更的基线复数分支总数。
    pub base_total_plural_forms: u64,
    /// 涉及变更的目标复数分支总数。
    pub target_total_plural_forms: u64,
    /// 复数分支净变化（目标 - 基线，饱和算术）。
    pub net_plural_forms_delta: i64,
}

impl I18nLocaleCatalogDeltaPatchStats {
    /// 返回全部增量条目总数。
    #[must_use]
    pub const fn total_delta_count(&self) -> u64 {
        self.messages_added
            .saturating_add(self.messages_modified)
            .saturating_add(self.messages_removed)
    }

    /// 根据增量列表与目录头变更确定性计算统计摘要。
    #[must_use]
    pub fn compute(
        base_catalog_id: &str,
        target_catalog_id: &str,
        base_locale: &str,
        target_locale: &str,
        base_fallback_locale: &str,
        target_fallback_locale: &str,
        message_deltas: &[I18nLocaleMessageDelta],
    ) -> Self {
        let mut stats = Self {
            catalog_id_changed: base_catalog_id != target_catalog_id,
            locale_changed: base_locale != target_locale,
            fallback_locale_changed: base_fallback_locale != target_fallback_locale,
            ..Self::default()
        };
        for delta in message_deltas {
            match delta.op {
                I18nLocaleCatalogDeltaOpKind::Add => stats.messages_added += 1,
                I18nLocaleCatalogDeltaOpKind::Modify => {
                    stats.messages_modified += 1;
                    if let (Some(base), Some(target)) =
                        (delta.base_entry.as_ref(), delta.target_entry.as_ref())
                    {
                        if requires_protected_mutation_approval(base, Some(target)) {
                            stats.locked_messages_modified += 1;
                        }
                        if first_placeholder_type_drift(base, target).is_some() {
                            stats.placeholder_type_drifts += 1;
                        }
                    }
                }
                I18nLocaleCatalogDeltaOpKind::Remove => {
                    stats.messages_removed += 1;
                    if let Some(base) = delta.base_entry.as_ref()
                        && base.is_protected()
                    {
                        stats.locked_messages_removed += 1;
                    }
                }
            }
            if let Some(base) = delta.base_entry.as_ref() {
                stats.base_total_plural_forms = stats
                    .base_total_plural_forms
                    .saturating_add(base.plural_forms.len() as u64);
            }
            if let Some(target) = delta.target_entry.as_ref() {
                stats.target_total_plural_forms = stats
                    .target_total_plural_forms
                    .saturating_add(target.plural_forms.len() as u64);
            }
        }
        let delta_i128 =
            i128::from(stats.target_total_plural_forms) - i128::from(stats.base_total_plural_forms);
        stats.net_plural_forms_delta =
            delta_i128.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        stats
    }
}

/// 补丁预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nLocaleCatalogDeltaAuditStatus {
    /// 通过预检，无告警或阻断项。
    Clean,
    /// 存在非阻断告警（例如受保护文案变更或占位符类型漂移需审批放行）。
    Warning,
    /// 存在阻断性冲突或违规项。
    Blocked,
}

impl I18nLocaleCatalogDeltaAuditStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Clean => 1,
            Self::Warning => 2,
            Self::Blocked => 3,
        }
    }

    fn from_json_str(
        raw: &str,
        context: &str,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(json_err(
                context,
                format!("unknown I18nLocaleCatalogDeltaAuditStatus `{other}`"),
            )),
        }
    }
}

/// 单条补丁预检审计发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaAuditFinding {
    /// 机器可读审计规则代码。
    pub code: String,
    /// 发现项严重等级。
    pub severity: I18nLocaleCatalogDeltaAuditStatus,
    /// 关联的文案键名或目录字段。
    pub target_key: String,
    /// 人类可读详情说明。
    pub detail: String,
}

/// 补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPreflightAudit {
    /// 整体预检裁决状态。
    pub status: I18nLocaleCatalogDeltaAuditStatus,
    /// 规范升序排列的审计发现列表。
    pub findings: Vec<I18nLocaleCatalogDeltaAuditFinding>,
}

impl Default for I18nLocaleCatalogDeltaPreflightAudit {
    fn default() -> Self {
        Self {
            status: I18nLocaleCatalogDeltaAuditStatus::Clean,
            findings: Vec::new(),
        }
    }
}

impl I18nLocaleCatalogDeltaPreflightAudit {
    /// 校验预检审计报告字段合法性及状态一致性。
    pub fn validate(&self) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
        if self.findings.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        let mut derived = I18nLocaleCatalogDeltaAuditStatus::Clean;
        for (idx, finding) in self.findings.iter().enumerate() {
            if finding.code.is_empty() || finding.code.len() > MAX_AUDIT_CODE_LEN {
                return Err(
                    I18nLocaleCatalogDeltaPatchStoreError::InvalidMetadataField {
                        field: "preflight_audit.findings.code",
                        reason: format!("finding code length must be in 1..={MAX_AUDIT_CODE_LEN}"),
                    },
                );
            }
            if finding.detail.is_empty() || finding.detail.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(
                    I18nLocaleCatalogDeltaPatchStoreError::InvalidMetadataField {
                        field: "preflight_audit.findings.detail",
                        reason: format!(
                            "finding detail length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                        ),
                    },
                );
            }
            if finding.target_key.is_empty() || finding.target_key.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(
                    I18nLocaleCatalogDeltaPatchStoreError::InvalidMetadataField {
                        field: "preflight_audit.findings.target_key",
                        reason: format!(
                            "finding target_key length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                        ),
                    },
                );
            }
            if idx > 0 && self.findings[idx - 1] > *finding {
                return Err(I18nLocaleCatalogDeltaPatchStoreError::DeltasNotCanonical {
                    previous_key: self.findings[idx - 1].code.clone(),
                    out_of_order_key: finding.code.clone(),
                });
            }
            if finding.severity > derived {
                derived = finding.severity;
            }
        }
        if self.status < derived {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.status",
                    reason: format!(
                        "audit status {:?} is lower than highest finding severity {:?}",
                        self.status, derived
                    ),
                },
            );
        }
        Ok(())
    }
}

/// 增量应用审批门禁选项（与 `LocaleCatalogDeltaPreflightOptions` 对齐）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaApprovalOptions {
    /// 是否全局放行对 `Locked` 或受保护文案的覆写、降级或删除（默认 `false`）。
    pub allow_locked_message_mutation: bool,
    /// 已获审批允许覆写或删除的锁定/受保护 `message_key` 白名单。
    pub approved_locked_message_keys: BTreeSet<String>,
    /// 是否全局放行命名占位符类型契约漂移（默认 `false`）。
    pub allow_placeholder_type_drift: bool,
    /// 已获审批允许占位符类型契约变更的 `message_key` 白名单。
    pub approved_placeholder_drift_keys: BTreeSet<String>,
}

impl I18nLocaleCatalogDeltaApprovalOptions {
    /// 构造带指定锁定文案审批白名单的门禁选项。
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

    /// 构造带指定占位符类型漂移审批白名单的门禁选项。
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

    fn is_locked_mutation_approved(&self, message_key: &str) -> bool {
        self.allow_locked_message_mutation
            || self.approved_locked_message_keys.contains(message_key)
    }

    fn is_placeholder_drift_approved(&self, message_key: &str) -> bool {
        self.allow_placeholder_type_drift
            || self.approved_placeholder_drift_keys.contains(message_key)
    }
}

/// 构造多语言文案目录增量补丁快照的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchBuildParams {
    /// 显式单调递增的逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 显式逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符（规范小写字母/数字/`._-`）。
    pub patch_id: String,
    /// 基线文案目录标识符。
    pub base_catalog_id: String,
    /// 目标文案目录标识符。
    pub target_catalog_id: String,
    /// 基线语种标签（BCP-47）。
    pub base_locale: String,
    /// 目标语种标签（BCP-47）。
    pub target_locale: String,
    /// 基线回退语种标签（BCP-47）。
    pub base_fallback_locale: String,
    /// 目标回退语种标签（BCP-47）。
    pub target_fallback_locale: String,
    /// 基线目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_catalog_blake3_hex: String,
    /// 目标目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub target_catalog_blake3_hex: String,
    /// 本地化文案条目增量列表（输入顺序无关，构造时按 `message_key` 规范排序）。
    pub message_deltas: Vec<I18nLocaleMessageDelta>,
    /// 可选额外预检审计发现项。
    pub extra_audit_findings: Vec<I18nLocaleCatalogDeltaAuditFinding>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
}

/// 持久化落盘的多语言文案目录增量补丁完整快照（带双层域分离 BLAKE3 摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchSnapshot {
    /// 模式版本号（固定为 [`I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线文案目录标识符。
    pub base_catalog_id: String,
    /// 目标文案目录标识符。
    pub target_catalog_id: String,
    /// 基线语种标签（规范化 BCP-47）。
    pub base_locale: String,
    /// 目标语种标签（规范化 BCP-47）。
    pub target_locale: String,
    /// 基线回退语种标签（规范化 BCP-47）。
    pub base_fallback_locale: String,
    /// 目标回退语种标签（规范化 BCP-47）。
    pub target_fallback_locale: String,
    /// 基线目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_catalog_blake3_hex: String,
    /// 目标目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub target_catalog_blake3_hex: String,
    /// 本地化文案增量列表（按 `message_key` 严格升序）。
    pub message_deltas: Vec<I18nLocaleMessageDelta>,
    /// 补丁确定性统计摘要。
    pub stats: I18nLocaleCatalogDeltaPatchStats,
    /// 补丁预检审计报告。
    pub preflight_audit: I18nLocaleCatalogDeltaPreflightAudit,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 摘要（覆盖补丁版本、目录头、基线/目标摘要、文案增量、统计与预检审计）。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要（覆盖 schema、序号、补丁标识、业务载荷摘要、标签与元数据）。
    pub content_blake3_hex: String,
}

impl I18nLocaleCatalogDeltaPatchSnapshot {
    /// 根据参数包构造规范化排序、完成预检审计并附带双层 BLAKE3 摘要的补丁快照（跨输入顺序确定性）。
    pub fn build(
        params: I18nLocaleCatalogDeltaPatchBuildParams,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        if params.snapshot_seq == 0 {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidSequence {
                sequence: params.snapshot_seq,
            });
        }
        if params.logical_patch_version == 0 {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: params.logical_patch_version,
                },
            );
        }
        let patch_id = validate_i18n_locale_catalog_delta_patch_id(&params.patch_id)?;
        validate_i18n_locale_catalog_id("base_catalog_id", &params.base_catalog_id)?;
        validate_i18n_locale_catalog_id("target_catalog_id", &params.target_catalog_id)?;
        let base_locale = normalize_locale("base_locale", &params.base_locale)?;
        let target_locale = normalize_locale("target_locale", &params.target_locale)?;
        let base_fallback_locale =
            normalize_locale("base_fallback_locale", &params.base_fallback_locale)?;
        let target_fallback_locale =
            normalize_locale("target_fallback_locale", &params.target_fallback_locale)?;
        validate_digest_hex("base_catalog_blake3_hex", &params.base_catalog_blake3_hex)?;
        validate_digest_hex(
            "target_catalog_blake3_hex",
            &params.target_catalog_blake3_hex,
        )?;
        validate_tags_and_metadata(&params.tags, &params.metadata)?;

        if params.message_deltas.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
                field: "message_deltas",
                actual: params.message_deltas.len(),
                max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS,
            });
        }

        let mut message_deltas = Vec::with_capacity(params.message_deltas.len());
        for d in params.message_deltas {
            d.validate()?;
            message_deltas.push(d);
        }
        message_deltas.sort_by(|a, b| a.message_key.cmp(&b.message_key));
        ensure_unique_sorted_message_deltas(&message_deltas)?;

        let stats = I18nLocaleCatalogDeltaPatchStats::compute(
            &params.base_catalog_id,
            &params.target_catalog_id,
            &base_locale,
            &target_locale,
            &base_fallback_locale,
            &target_fallback_locale,
            &message_deltas,
        );

        let mut findings = params.extra_audit_findings;
        collect_deterministic_audit_findings(&message_deltas, &mut findings);
        findings.sort();
        findings.dedup();
        let status = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(I18nLocaleCatalogDeltaAuditStatus::Clean);
        let preflight_audit = I18nLocaleCatalogDeltaPreflightAudit { status, findings };
        preflight_audit.validate()?;

        let mut snapshot = Self {
            schema_version: I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq: params.snapshot_seq,
            logical_patch_version: params.logical_patch_version,
            patch_id,
            base_catalog_id: params.base_catalog_id,
            target_catalog_id: params.target_catalog_id,
            base_locale,
            target_locale,
            base_fallback_locale,
            target_fallback_locale,
            base_catalog_blake3_hex: params.base_catalog_blake3_hex,
            target_catalog_blake3_hex: params.target_catalog_blake3_hex,
            message_deltas,
            stats,
            preflight_audit,
            tags: params.tags,
            metadata: params.metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 便捷从两份完整多语言文案目录快照确定性规划并构造增量补丁快照。
    #[allow(clippy::too_many_arguments)]
    pub fn plan_from_catalogs(
        base: &I18nLocaleCatalogSnapshot,
        target: &I18nLocaleCatalogSnapshot,
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;

        let mut all_keys = BTreeSet::new();
        for k in base.entries.keys() {
            all_keys.insert(k.as_str());
        }
        for k in target.entries.keys() {
            all_keys.insert(k.as_str());
        }

        let mut message_deltas = Vec::new();
        for key in all_keys {
            match (base.entries.get(key), target.entries.get(key)) {
                (None, Some(t)) => {
                    message_deltas.push(I18nLocaleMessageDelta::new(
                        key,
                        I18nLocaleCatalogDeltaOpKind::Add,
                        None,
                        Some(t.clone()),
                    )?);
                }
                (Some(b), Some(t)) if b != t => {
                    message_deltas.push(I18nLocaleMessageDelta::new(
                        key,
                        I18nLocaleCatalogDeltaOpKind::Modify,
                        Some(b.clone()),
                        Some(t.clone()),
                    )?);
                }
                (Some(b), None) => {
                    message_deltas.push(I18nLocaleMessageDelta::new(
                        key,
                        I18nLocaleCatalogDeltaOpKind::Remove,
                        Some(b.clone()),
                        None,
                    )?);
                }
                _ => {}
            }
        }

        Self::build(I18nLocaleCatalogDeltaPatchBuildParams {
            snapshot_seq,
            logical_patch_version,
            patch_id: patch_id.into(),
            base_catalog_id: base.catalog_id.clone(),
            target_catalog_id: target.catalog_id.clone(),
            base_locale: base.locale.clone(),
            target_locale: target.locale.clone(),
            base_fallback_locale: base.fallback_locale.clone(),
            target_fallback_locale: target.fallback_locale.clone(),
            base_catalog_blake3_hex: base.catalog_blake3_hex.clone(),
            target_catalog_blake3_hex: target.catalog_blake3_hex.clone(),
            message_deltas,
            extra_audit_findings: Vec::new(),
            tags,
            metadata,
        })
    }

    /// 计算业务载荷域隔离 BLAKE3 摘要（与 `snapshot_seq`/`patch_id`/信封标签无关）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_LOCALE_CATALOG_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_catalog_id);
        hash_str(&mut hasher, &self.target_catalog_id);
        hash_str(&mut hasher, &self.base_locale);
        hash_str(&mut hasher, &self.target_locale);
        hash_str(&mut hasher, &self.base_fallback_locale);
        hash_str(&mut hasher, &self.target_fallback_locale);
        hash_str(&mut hasher, &self.base_catalog_blake3_hex);
        hash_str(&mut hasher, &self.target_catalog_blake3_hex);

        hash_usize(&mut hasher, self.message_deltas.len());
        for d in &self.message_deltas {
            hash_str(&mut hasher, &d.message_key);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_message_record(&mut hasher, d.base_entry.as_ref());
            hash_opt_message_record(&mut hasher, d.target_entry.as_ref());
        }

        hash_stats(&mut hasher, &self.stats);
        hash_audit(&mut hasher, &self.preflight_audit);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算存储信封整体完整性 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_LOCALE_CATALOG_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.snapshot_seq);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_str(&mut hasher, &self.payload_blake3_hex);
        hash_usize(&mut hasher, self.tags.len());
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        hash_usize(&mut hasher, self.metadata.len());
        for (k, v) in &self.metadata {
            hash_str(&mut hasher, k);
            hash_str(&mut hasher, v);
        }
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验快照全部结构约束、规范顺序、统计一致性、复数/占位符契约及双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
        if self.schema_version != I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::UnsupportedSchemaVersion {
                    kind: "I18nLocaleCatalogDeltaPatchSnapshot",
                    found: self.schema_version,
                    expected: I18N_LOCALE_CATALOG_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        if self.snapshot_seq == 0 {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: self.logical_patch_version,
                },
            );
        }
        let norm_patch_id = validate_i18n_locale_catalog_delta_patch_id(&self.patch_id)?;
        if norm_patch_id != self.patch_id {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidPatchId {
                patch_id: self.patch_id.clone(),
                reason: format!("expected canonical patch_id `{norm_patch_id}`"),
            });
        }
        validate_i18n_locale_catalog_id("base_catalog_id", &self.base_catalog_id)?;
        validate_i18n_locale_catalog_id("target_catalog_id", &self.target_catalog_id)?;
        validate_canonical_locale("base_locale", &self.base_locale)?;
        validate_canonical_locale("target_locale", &self.target_locale)?;
        validate_canonical_locale("base_fallback_locale", &self.base_fallback_locale)?;
        validate_canonical_locale("target_fallback_locale", &self.target_fallback_locale)?;
        validate_digest_hex("base_catalog_blake3_hex", &self.base_catalog_blake3_hex)?;
        validate_digest_hex("target_catalog_blake3_hex", &self.target_catalog_blake3_hex)?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        if self.message_deltas.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
                field: "message_deltas",
                actual: self.message_deltas.len(),
                max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for d in &self.message_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_message_deltas(&self.message_deltas)?;

        let expected_stats = I18nLocaleCatalogDeltaPatchStats::compute(
            &self.base_catalog_id,
            &self.target_catalog_id,
            &self.base_locale,
            &self.target_locale,
            &self.base_fallback_locale,
            &self.target_fallback_locale,
            &self.message_deltas,
        );
        if self.stats != expected_stats {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::StatsMismatch {
                field: "stats",
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }
        self.preflight_audit.validate()?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch `{}` payload_blake3_hex", self.patch_id),
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch `{}` content_blake3_hex", self.patch_id),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    /// 提取轻量摘要视图。
    #[must_use]
    pub fn summary(&self) -> I18nLocaleCatalogDeltaPatchSummary {
        I18nLocaleCatalogDeltaPatchSummary {
            snapshot_seq: self.snapshot_seq,
            logical_patch_version: self.logical_patch_version,
            patch_id: self.patch_id.clone(),
            base_catalog_id: self.base_catalog_id.clone(),
            target_catalog_id: self.target_catalog_id.clone(),
            base_locale: self.base_locale.clone(),
            target_locale: self.target_locale.clone(),
            base_catalog_blake3_hex: self.base_catalog_blake3_hex.clone(),
            target_catalog_blake3_hex: self.target_catalog_blake3_hex.clone(),
            total_deltas: self.stats.total_delta_count(),
            audit_status: self.preflight_audit.status,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 使用默认严格门禁将多语言文案目录增量补丁确定性地应用到基线目录快照。
pub fn apply_i18n_locale_catalog_delta_patch_to_catalog(
    base: &I18nLocaleCatalogSnapshot,
    patch: &I18nLocaleCatalogDeltaPatchSnapshot,
    next_snapshot_seq: u64,
) -> Result<I18nLocaleCatalogSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
    apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
        base,
        patch,
        next_snapshot_seq,
        &I18nLocaleCatalogDeltaApprovalOptions::default(),
    )
}

/// 使用显式审批门禁将多语言文案目录增量补丁确定性地应用到基线目录快照，并校验全部前置条件与目标摘要。
pub fn apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
    base: &I18nLocaleCatalogSnapshot,
    patch: &I18nLocaleCatalogDeltaPatchSnapshot,
    next_snapshot_seq: u64,
    options: &I18nLocaleCatalogDeltaApprovalOptions,
) -> Result<I18nLocaleCatalogSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
    if next_snapshot_seq == 0 {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidSequence {
            sequence: next_snapshot_seq,
        });
    }
    base.validate()?;
    patch.validate()?;

    if patch.preflight_audit.status == I18nLocaleCatalogDeltaAuditStatus::Blocked {
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                field: "preflight_audit.status",
                expected: String::from("Clean or Warning"),
                actual: String::from("Blocked"),
            },
        );
    }
    if base.catalog_id != patch.base_catalog_id {
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                field: "base_catalog_id",
                expected: patch.base_catalog_id.clone(),
                actual: base.catalog_id.clone(),
            },
        );
    }
    if base.locale != patch.base_locale {
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                field: "base_locale",
                expected: patch.base_locale.clone(),
                actual: base.locale.clone(),
            },
        );
    }
    if base.fallback_locale != patch.base_fallback_locale {
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                field: "base_fallback_locale",
                expected: patch.base_fallback_locale.clone(),
                actual: base.fallback_locale.clone(),
            },
        );
    }
    if base.catalog_blake3_hex != patch.base_catalog_blake3_hex {
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                field: "base_catalog_blake3_hex",
                expected: patch.base_catalog_blake3_hex.clone(),
                actual: base.catalog_blake3_hex.clone(),
            },
        );
    }

    let mut staged = base.entries.clone();
    for delta in &patch.message_deltas {
        match delta.op {
            I18nLocaleCatalogDeltaOpKind::Add => {
                if staged.contains_key(&delta.message_key) {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                            field: "message_deltas",
                            expected: format!("absent `{}`", delta.message_key),
                            actual: format!("existing `{}`", delta.message_key),
                        },
                    );
                }
                if let Some(target) = delta.target_entry.clone() {
                    staged.insert(delta.message_key.clone(), target);
                }
            }
            I18nLocaleCatalogDeltaOpKind::Modify => {
                let Some(existing) = staged.get(&delta.message_key) else {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                            field: "message_deltas",
                            expected: format!("existing `{}`", delta.message_key),
                            actual: String::from("absent"),
                        },
                    );
                };
                if delta.base_entry.as_ref() != Some(existing) {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                            field: "message_deltas",
                            expected: format!("matching base_entry for `{}`", delta.message_key),
                            actual: format!("diverged message `{}`", delta.message_key),
                        },
                    );
                }
                let Some(target) = delta.target_entry.clone() else {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::InvalidDeltaOperation {
                            message_key: delta.message_key.clone(),
                            reason: String::from("Modify missing target_entry"),
                        },
                    );
                };
                check_protected_message_mutation(
                    &delta.message_key,
                    delta.op,
                    existing,
                    Some(&target),
                    options,
                )?;
                check_placeholder_type_drift(&delta.message_key, existing, &target, options)?;
                staged.insert(delta.message_key.clone(), target);
            }
            I18nLocaleCatalogDeltaOpKind::Remove => {
                let Some(existing) = staged.get(&delta.message_key) else {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                            field: "message_deltas",
                            expected: format!("existing `{}`", delta.message_key),
                            actual: String::from("absent"),
                        },
                    );
                };
                if delta.base_entry.as_ref() != Some(existing) {
                    return Err(
                        I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                            field: "message_deltas",
                            expected: format!("matching base_entry for `{}`", delta.message_key),
                            actual: format!("diverged message `{}`", delta.message_key),
                        },
                    );
                }
                check_protected_message_mutation(
                    &delta.message_key,
                    delta.op,
                    existing,
                    None,
                    options,
                )?;
                staged.remove(&delta.message_key);
            }
        }
    }

    let merged = I18nLocaleCatalogSnapshot::with_metadata(
        next_snapshot_seq,
        patch.target_catalog_id.clone(),
        &patch.target_locale,
        &patch.target_fallback_locale,
        staged.into_values(),
        base.tags.clone(),
        base.metadata.clone(),
    )?;

    if merged.catalog_blake3_hex != patch.target_catalog_blake3_hex {
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                field: "target_catalog_blake3_hex",
                expected: patch.target_catalog_blake3_hex.clone(),
                actual: merged.catalog_blake3_hex.clone(),
            },
        );
    }

    Ok(merged)
}

/// 补丁快照轻量摘要视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线目录标识符。
    pub base_catalog_id: String,
    /// 目标目录标识符。
    pub target_catalog_id: String,
    /// 基线语种标签。
    pub base_locale: String,
    /// 目标语种标签。
    pub target_locale: String,
    /// 基线目录 BLAKE3 摘要。
    pub base_catalog_blake3_hex: String,
    /// 目标目录 BLAKE3 摘要。
    pub target_catalog_blake3_hex: String,
    /// 文案增量总条目数。
    pub total_deltas: u64,
    /// 预检审计状态。
    pub audit_status: I18nLocaleCatalogDeltaAuditStatus,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 存储引擎容量配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchStoreConfig {
    /// 有界历史快照最大保留数量（默认 16，最大 256）。
    pub max_history: usize,
    /// 隔离区坏文件最大保留数量（默认 32，最大 256）。
    pub max_quarantine_files: usize,
}

impl Default for I18nLocaleCatalogDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine_files: I18N_LOCALE_CATALOG_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl I18nLocaleCatalogDeltaPatchStoreConfig {
    /// 校验配置边界合法性。
    pub fn validate(&self) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
        if self.max_history == 0
            || self.max_history > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_HISTORY_LIMIT
        {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 原子写入故障注入模式（用于验证崩溃回滚与自愈恢复）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nLocaleCatalogDeltaPatchFaultInjection {
    /// 正常执行，不注入故障。
    #[default]
    None,
    /// 在临时文件替换主文件前注入失败，原激活文件保持不变。
    FailBeforeReplace,
    /// 在替换阶段注入失败并自动从 `.bak` 恢复原激活文件。
    FailDuringReplaceRollback,
    /// 故意写入截断半写数据至主文件以模拟突然断电崩溃（保留 `.bak` 供恢复验证）。
    SimulateHalfWriteCrash,
}

/// 原子保存操作返回报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchSaveReport {
    /// 已保存并激活的快照序号。
    pub snapshot_seq: u64,
    /// 已保存并激活的补丁标识符。
    pub patch_id: String,
    /// 激活快照文件路径。
    pub active_path: PathBuf,
    /// 历史快照归档路径。
    pub history_path: PathBuf,
    /// 写入的规范化 RON 字节数。
    pub bytes_written: usize,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 因超出 `max_history` 而被确定性裁剪的旧历史序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
}

/// 回滚操作返回报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchRollbackReport {
    /// 回滚源历史快照序号。
    pub source_sequence: u64,
    /// 回滚源补丁标识符。
    pub source_patch_id: String,
    /// 回滚后新激活的逻辑快照序号。
    pub new_sequence: u64,
    /// 回滚后新激活的补丁标识符。
    pub new_patch_id: String,
    /// 业务载荷 BLAKE3 摘要（与源历史一致）。
    pub payload_blake3_hex: String,
    /// 新快照存储信封 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 因超出 `max_history` 被裁剪的旧历史序号列表。
    pub pruned_sequences: Vec<u64>,
}

/// 隔离区坏文件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchQuarantineRecord {
    /// 原始坏文件路径。
    pub original_path: PathBuf,
    /// 隔离区落盘路径。
    pub quarantine_path: PathBuf,
    /// 隔离原因说明。
    pub reason: String,
}

/// 损坏自愈恢复来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nLocaleCatalogDeltaPatchRecoverySource {
    /// 无需恢复，原激活快照完好。
    ActiveIntact,
    /// 从 `.bak` 备份文件恢复。
    BackupRestored,
    /// 从最新有效历史快照恢复。
    HistoryRestored,
    /// 无有效激活、备份或历史快照，降级为空存储状态。
    DegradedToEmpty,
}

/// 存储损坏隔离与自愈恢复报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchRecoveryReport {
    /// 恢复来源状态。
    pub source: I18nLocaleCatalogDeltaPatchRecoverySource,
    /// 恢复后当前生效的快照摘要（若降级为空则为 `None`）。
    pub recovered_summary: Option<I18nLocaleCatalogDeltaPatchSummary>,
    /// 清理的残留临时文件列表。
    pub cleaned_temp_files: Vec<PathBuf>,
    /// 本次隔离的损坏/篡改文件记录。
    pub quarantined_files: Vec<I18nLocaleCatalogDeltaPatchQuarantineRecord>,
    /// 因超出隔离区上限被裁剪的旧隔离文件路径。
    pub pruned_quarantine_files: Vec<PathBuf>,
}

/// 安全加载结果（包含加载快照及可能触发的自愈恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchSafeLoadOutcome {
    /// 当前可用的生效快照（空存储或降级为空时为 `None`）。
    pub snapshot: Option<I18nLocaleCatalogDeltaPatchSnapshot>,
    /// 若触发自愈恢复则携带恢复报告，否则为 `None`。
    pub recovery: Option<I18nLocaleCatalogDeltaPatchRecoveryReport>,
}

/// 两版补丁间单条增量项的变更方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nLocaleCatalogDeltaPatchDiffChangeKind {
    /// 仅在目标补丁中新增该增量项。
    Added,
    /// 两版补丁均包含该键，但增量内容发生变化。
    Modified,
    /// 仅在源补丁中存在，目标补丁中已移除该增量项。
    Removed,
}

/// 两版补丁差异项记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchDiffEntry {
    /// 文案键名 `message_key`。
    pub message_key: String,
    /// 变更方向。
    pub change: I18nLocaleCatalogDeltaPatchDiffChangeKind,
    /// 源补丁中的操作类型（新增项为 `None`）。
    pub from_op: Option<I18nLocaleCatalogDeltaOpKind>,
    /// 目标补丁中的操作类型（移除项为 `None`）。
    pub to_op: Option<I18nLocaleCatalogDeltaOpKind>,
}

/// 两版多语言文案目录增量补丁快照的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchDiff {
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 源补丁标识符。
    pub from_patch_id: String,
    /// 目标补丁标识符。
    pub to_patch_id: String,
    /// 源逻辑补丁版本号。
    pub from_logical_patch_version: u64,
    /// 目标逻辑补丁版本号。
    pub to_logical_patch_version: u64,
    /// 基线目录摘要是否发生变化。
    pub base_catalog_changed: bool,
    /// 目标目录摘要是否发生变化。
    pub target_catalog_changed: bool,
    /// 语种或回退语种是否发生变化。
    pub locale_changed: bool,
    /// 预检审计状态是否发生变化。
    pub audit_status_changed: bool,
    /// 文案增量差异列表（按 `message_key` 升序）。
    pub message_delta_changes: Vec<I18nLocaleCatalogDeltaPatchDiffEntry>,
    /// 差异报告确定性 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl I18nLocaleCatalogDeltaPatchDiff {
    /// 判断两版补丁在业务载荷层面是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.base_catalog_changed
            && !self.target_catalog_changed
            && !self.locale_changed
            && !self.audit_status_changed
            && self.message_delta_changes.is_empty()
    }
}

/// 计算两版多语言文案目录增量补丁快照的确定性结构化差异。
pub fn diff_i18n_locale_catalog_delta_patch_snapshots(
    from: &I18nLocaleCatalogDeltaPatchSnapshot,
    to: &I18nLocaleCatalogDeltaPatchSnapshot,
) -> Result<I18nLocaleCatalogDeltaPatchDiff, I18nLocaleCatalogDeltaPatchStoreError> {
    from.validate()?;
    to.validate()?;

    let mut from_map: BTreeMap<&str, &I18nLocaleMessageDelta> = BTreeMap::new();
    for item in &from.message_deltas {
        from_map.insert(item.message_key.as_str(), item);
    }
    let mut to_map: BTreeMap<&str, &I18nLocaleMessageDelta> = BTreeMap::new();
    for item in &to.message_deltas {
        to_map.insert(item.message_key.as_str(), item);
    }

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(from_map.keys().copied());
    all_keys.extend(to_map.keys().copied());

    let mut message_delta_changes = Vec::new();
    for key in all_keys {
        match (from_map.get(key), to_map.get(key)) {
            (None, Some(&to_item)) => {
                message_delta_changes.push(I18nLocaleCatalogDeltaPatchDiffEntry {
                    message_key: key.to_owned(),
                    change: I18nLocaleCatalogDeltaPatchDiffChangeKind::Added,
                    from_op: None,
                    to_op: Some(to_item.op),
                });
            }
            (Some(&from_item), None) => {
                message_delta_changes.push(I18nLocaleCatalogDeltaPatchDiffEntry {
                    message_key: key.to_owned(),
                    change: I18nLocaleCatalogDeltaPatchDiffChangeKind::Removed,
                    from_op: Some(from_item.op),
                    to_op: None,
                });
            }
            (Some(&from_item), Some(&to_item)) if from_item != to_item => {
                message_delta_changes.push(I18nLocaleCatalogDeltaPatchDiffEntry {
                    message_key: key.to_owned(),
                    change: I18nLocaleCatalogDeltaPatchDiffChangeKind::Modified,
                    from_op: Some(from_item.op),
                    to_op: Some(to_item.op),
                });
            }
            _ => {}
        }
    }

    let base_catalog_changed = from.base_catalog_blake3_hex != to.base_catalog_blake3_hex
        || from.base_catalog_id != to.base_catalog_id;
    let target_catalog_changed = from.target_catalog_blake3_hex != to.target_catalog_blake3_hex
        || from.target_catalog_id != to.target_catalog_id;
    let locale_changed = from.base_locale != to.base_locale
        || from.target_locale != to.target_locale
        || from.base_fallback_locale != to.base_fallback_locale
        || from.target_fallback_locale != to.target_fallback_locale;
    let audit_status_changed = from.preflight_audit.status != to.preflight_audit.status;

    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_LOCALE_CATALOG_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.snapshot_seq);
    hash_u64(&mut hasher, to.snapshot_seq);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, from.logical_patch_version);
    hash_u64(&mut hasher, to.logical_patch_version);
    hasher.update(&[
        u8::from(base_catalog_changed),
        u8::from(target_catalog_changed),
        u8::from(locale_changed),
        u8::from(audit_status_changed),
    ]);
    hash_usize(&mut hasher, message_delta_changes.len());
    for e in &message_delta_changes {
        hash_str(&mut hasher, &e.message_key);
        let change_tag = match e.change {
            I18nLocaleCatalogDeltaPatchDiffChangeKind::Added => 1,
            I18nLocaleCatalogDeltaPatchDiffChangeKind::Modified => 2,
            I18nLocaleCatalogDeltaPatchDiffChangeKind::Removed => 3,
        };
        hasher.update(&[change_tag]);
        hasher.update(&[e
            .from_op
            .map_or(0, I18nLocaleCatalogDeltaOpKind::digest_tag)]);
        hasher.update(&[e.to_op.map_or(0, I18nLocaleCatalogDeltaOpKind::digest_tag)]);
    }
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

    Ok(I18nLocaleCatalogDeltaPatchDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_logical_patch_version: from.logical_patch_version,
        to_logical_patch_version: to.logical_patch_version,
        base_catalog_changed,
        target_catalog_changed,
        locale_changed,
        audit_status_changed,
        message_delta_changes,
        diff_blake3_hex,
    })
}

/// 多语言文案目录增量补丁原子存储引擎。
#[derive(Debug, Clone)]
pub struct I18nLocaleCatalogDeltaPatchStore {
    root_dir: PathBuf,
    config: I18nLocaleCatalogDeltaPatchStoreConfig,
}

impl I18nLocaleCatalogDeltaPatchStore {
    /// 使用默认配置打开或初始化存储目录。
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        Self::open_with_config(root_dir, I18nLocaleCatalogDeltaPatchStoreConfig::default())
    }

    /// 使用指定配置打开或初始化存储目录。
    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: I18nLocaleCatalogDeltaPatchStoreConfig,
    ) -> Result<Self, I18nLocaleCatalogDeltaPatchStoreError> {
        config.validate()?;
        let root_dir = root_dir.as_ref().to_path_buf();
        let store = Self { root_dir, config };
        store.ensure_directories()?;
        Ok(store)
    }

    /// 返回存储根目录路径。
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// 返回当前生效快照文件路径。
    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.root_dir
            .join(I18N_LOCALE_CATALOG_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照 `.bak` 备份路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    /// 返回有界历史快照目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_LOCALE_CATALOG_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前生效的存储容量配置。
    #[must_use]
    pub const fn config(&self) -> I18nLocaleCatalogDeltaPatchStoreConfig {
        self.config
    }

    /// 原子保存并激活一份多语言文案目录增量补丁快照。
    pub fn save_snapshot(
        &self,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
    ) -> Result<I18nLocaleCatalogDeltaPatchSaveReport, I18nLocaleCatalogDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, I18nLocaleCatalogDeltaPatchFaultInjection::None)
    }

    /// 带可选故障注入的原子保存与激活操作。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
        fault: I18nLocaleCatalogDeltaPatchFaultInjection,
    ) -> Result<I18nLocaleCatalogDeltaPatchSaveReport, I18nLocaleCatalogDeltaPatchStoreError> {
        snapshot.validate()?;
        self.ensure_directories()?;

        // 校验序号严格单调递增。
        let active_existing = self.load_active()?;
        let history_entries = self.scan_valid_history_summaries()?;
        let mut max_seq = active_existing
            .as_ref()
            .map_or(0, |existing| existing.snapshot_seq);
        for item in &history_entries {
            if item.snapshot_seq > max_seq {
                max_seq = item.snapshot_seq;
            }
        }
        if snapshot.snapshot_seq <= max_seq {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::NonMonotonicSequence {
                    current: max_seq,
                    proposed: snapshot.snapshot_seq,
                },
            );
        }

        // 校验 `patch_id` 在激活快照及保留历史中唯一。
        if let Some(existing) = active_existing.as_ref()
            && existing.patch_id == snapshot.patch_id
        {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::DuplicatePatchId {
                patch_id: snapshot.patch_id.clone(),
                existing_sequence: existing.snapshot_seq,
            });
        }
        for item in &history_entries {
            if item.patch_id == snapshot.patch_id {
                return Err(I18nLocaleCatalogDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                    existing_sequence: item.snapshot_seq,
                });
            }
        }

        let canonical_ron = to_canonical_i18n_locale_catalog_delta_patch_ron(snapshot)?;
        let bytes = canonical_ron.as_bytes();
        let history_path = self.history_file_path(snapshot.snapshot_seq);
        let active_path = self.active_path();

        atomic_write_verified_file(
            &history_path,
            bytes,
            I18nLocaleCatalogDeltaPatchFaultInjection::None,
        )?;

        if let Err(err) = atomic_write_verified_file(&active_path, bytes, fault) {
            if !matches!(
                err,
                I18nLocaleCatalogDeltaPatchStoreError::CrashSimulated { .. }
            ) {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history_if_needed(snapshot.snapshot_seq)?;

        Ok(I18nLocaleCatalogDeltaPatchSaveReport {
            snapshot_seq: snapshot.snapshot_seq,
            patch_id: snapshot.patch_id.clone(),
            active_path,
            history_path,
            bytes_written: bytes.len(),
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pruned_sequences,
        })
    }

    /// 严格读取当前生效的补丁快照（文件损坏或篡改时直接返回错误）。
    pub fn load_active(
        &self,
    ) -> Result<Option<I18nLocaleCatalogDeltaPatchSnapshot>, I18nLocaleCatalogDeltaPatchStoreError>
    {
        let active_path = self.active_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = read_and_validate_snapshot_file(&active_path)?;
        Ok(Some(snapshot))
    }

    /// 安全加载当前生效的补丁快照：若损坏/篡改则自动执行隔离与多级自愈恢复。
    pub fn load_active_safe(
        &self,
    ) -> Result<I18nLocaleCatalogDeltaPatchSafeLoadOutcome, I18nLocaleCatalogDeltaPatchStoreError>
    {
        match self.load_active() {
            Ok(snapshot) => Ok(I18nLocaleCatalogDeltaPatchSafeLoadOutcome {
                snapshot,
                recovery: None,
            }),
            Err(_) => {
                let recovery = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(I18nLocaleCatalogDeltaPatchSafeLoadOutcome {
                    snapshot,
                    recovery: Some(recovery),
                })
            }
        }
    }

    /// 严格主备自愈恢复：主文件损坏时隔离至 `quarantine/` 并尝试从 `.bak` 恢复；
    /// 若主文件与 `.bak` 均损坏或不可用，则将坏文件隔离并返回明确可诊断的
    /// [`I18nLocaleCatalogDeltaPatchStoreError::RecoveryFailed`] 错误。
    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<I18nLocaleCatalogDeltaPatchRecoveryReport, I18nLocaleCatalogDeltaPatchStoreError>
    {
        self.ensure_directories()?;
        let mut cleaned_temp_files = Vec::new();
        let mut quarantined_files = Vec::new();

        for path in sorted_dir_files(&self.root_dir)? {
            if is_temp_file(&path) {
                fs::remove_file(&path).map_err(|e| io_err("remove_temp_file", &path, e))?;
                cleaned_temp_files.push(path);
            }
        }

        let active_path = self.active_path();
        let backup_path = self.active_backup_path();

        let active_err_msg = if active_path.exists() {
            match read_and_validate_snapshot_file(&active_path) {
                Ok(active) => {
                    let pruned_quarantine_files = self.prune_quarantine_if_needed()?;
                    return Ok(I18nLocaleCatalogDeltaPatchRecoveryReport {
                        source: I18nLocaleCatalogDeltaPatchRecoverySource::ActiveIntact,
                        recovered_summary: Some(active.summary()),
                        cleaned_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(err) => {
                    let msg = err.to_string();
                    let record = self.quarantine_file(&active_path, &msg)?;
                    quarantined_files.push(record);
                    msg
                }
            }
        } else {
            String::from("active snapshot file missing")
        };

        if backup_path.exists() {
            match read_and_validate_snapshot_file(&backup_path) {
                Ok(backup_snap) => {
                    let canonical = to_canonical_i18n_locale_catalog_delta_patch_ron(&backup_snap)?;
                    atomic_write_verified_file(
                        &active_path,
                        canonical.as_bytes(),
                        I18nLocaleCatalogDeltaPatchFaultInjection::None,
                    )?;
                    let pruned_quarantine_files = self.prune_quarantine_if_needed()?;
                    return Ok(I18nLocaleCatalogDeltaPatchRecoveryReport {
                        source: I18nLocaleCatalogDeltaPatchRecoverySource::BackupRestored,
                        recovered_summary: Some(backup_snap.summary()),
                        cleaned_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(err) => {
                    let backup_err_msg = err.to_string();
                    let record = self.quarantine_file(&backup_path, &backup_err_msg)?;
                    quarantined_files.push(record);
                    let _ = self.prune_quarantine_if_needed()?;
                    return Err(I18nLocaleCatalogDeltaPatchStoreError::RecoveryFailed {
                        active_error: active_err_msg,
                        backup_error: backup_err_msg,
                        quarantined_count: quarantined_files.len(),
                    });
                }
            }
        }

        let _ = self.prune_quarantine_if_needed()?;
        Err(I18nLocaleCatalogDeltaPatchStoreError::RecoveryFailed {
            active_error: active_err_msg,
            backup_error: String::from("backup `.bak` file missing"),
            quarantined_count: quarantined_files.len(),
        })
    }

    /// 清理残留临时文件、隔离损坏/篡改/不兼容文件，并按 `.bak` -> 最新有效历史 -> 安全空状态自愈。
    pub fn recover(
        &self,
    ) -> Result<I18nLocaleCatalogDeltaPatchRecoveryReport, I18nLocaleCatalogDeltaPatchStoreError>
    {
        self.ensure_directories()?;

        let mut cleaned_temp_files = Vec::new();
        let mut quarantined_files = Vec::new();

        // 1. 清理根目录与历史目录下的残留 `.tmp` 文件。
        for dir in [self.root_dir.clone(), self.history_dir()] {
            for path in sorted_dir_files(&dir)? {
                if is_temp_file(&path) {
                    fs::remove_file(&path).map_err(|e| io_err("remove_temp_file", &path, e))?;
                    cleaned_temp_files.push(path);
                }
            }
        }

        // 2. 扫描历史目录，隔离无效历史文件。
        let mut valid_history: Vec<(u64, PathBuf, I18nLocaleCatalogDeltaPatchSnapshot)> =
            Vec::new();
        for path in sorted_dir_files(&self.history_dir())? {
            if !is_history_snapshot_file(&path) {
                continue;
            }
            match read_and_validate_snapshot_file(&path) {
                Ok(snapshot) => {
                    valid_history.push((snapshot.snapshot_seq, path, snapshot));
                }
                Err(err) => {
                    let record = self.quarantine_file(&path, &err.to_string())?;
                    quarantined_files.push(record);
                }
            }
        }
        valid_history.sort_by_key(|(seq, _, _)| *seq);

        // 3. 检查激活快照完整性，若损坏则隔离并尝试从 `.bak` 或最新有效历史恢复。
        let active_path = self.active_path();
        let backup_path = self.active_backup_path();

        let (source, recovered_summary) = if active_path.exists() {
            match read_and_validate_snapshot_file(&active_path) {
                Ok(active) => (
                    I18nLocaleCatalogDeltaPatchRecoverySource::ActiveIntact,
                    Some(active.summary()),
                ),
                Err(err) => {
                    let record = self.quarantine_file(&active_path, &err.to_string())?;
                    quarantined_files.push(record);
                    self.restore_active_from_backup_or_history(
                        &backup_path,
                        &valid_history,
                        &mut quarantined_files,
                    )?
                }
            }
        } else {
            self.restore_active_from_backup_or_history(
                &backup_path,
                &valid_history,
                &mut quarantined_files,
            )?
        };

        let pruned_quarantine_files = self.prune_quarantine_if_needed()?;

        Ok(I18nLocaleCatalogDeltaPatchRecoveryReport {
            source,
            recovered_summary,
            cleaned_temp_files,
            quarantined_files,
            pruned_quarantine_files,
        })
    }

    /// 按逻辑快照序号升序返回全部有效历史快照摘要。
    pub fn list_history(
        &self,
    ) -> Result<Vec<I18nLocaleCatalogDeltaPatchSummary>, I18nLocaleCatalogDeltaPatchStoreError>
    {
        self.scan_valid_history_summaries()
    }

    /// 按逻辑快照序号读取历史快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidSequence { sequence });
        }
        let path = self.history_file_path(sequence);
        if !path.exists() {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot_file(&path)
    }

    /// 按补丁标识符 `patch_id` 查找并读取对应快照（优先检查生效快照，再检索历史）。
    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
        let norm_id = validate_i18n_locale_catalog_delta_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == norm_id
        {
            return Ok(active);
        }
        for path in sorted_dir_files(&self.history_dir())? {
            if !is_history_snapshot_file(&path) {
                continue;
            }
            if let Ok(snapshot) = read_and_validate_snapshot_file(&path)
                && snapshot.patch_id == norm_id
            {
                return Ok(snapshot);
            }
        }
        Err(I18nLocaleCatalogDeltaPatchStoreError::PatchIdNotFound { patch_id: norm_id })
    }

    /// 按逻辑序号回滚至指定历史快照，并以严格递增的新序号与新 `patch_id` 原子持久化。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
        new_seq: u64,
        rollback_patch_id: impl AsRef<str>,
    ) -> Result<I18nLocaleCatalogDeltaPatchRollbackReport, I18nLocaleCatalogDeltaPatchStoreError>
    {
        let target = self.load_history_sequence(target_seq)?;
        self.commit_rollback_snapshot(&target, new_seq, rollback_patch_id.as_ref())
    }

    /// 按 `patch_id` 回滚至指定历史快照，并以严格递增的新序号与新 `patch_id` 原子持久化。
    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        new_seq: u64,
        rollback_patch_id: impl AsRef<str>,
    ) -> Result<I18nLocaleCatalogDeltaPatchRollbackReport, I18nLocaleCatalogDeltaPatchStoreError>
    {
        let target = self.load_by_patch_id(target_patch_id)?;
        self.commit_rollback_snapshot(&target, new_seq, rollback_patch_id.as_ref())
    }

    /// 对比有界历史中任意两个逻辑序号对应补丁快照的结构化差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<I18nLocaleCatalogDeltaPatchDiff, I18nLocaleCatalogDeltaPatchStoreError> {
        let from = self.load_history_sequence(from_seq)?;
        let to = self.load_history_sequence(to_seq)?;
        diff_i18n_locale_catalog_delta_patch_snapshots(&from, &to)
    }

    /// 读取当前生效补丁并以默认严格门禁增量应用到给定的基线多语言文案目录快照。
    pub fn apply_active_to_catalog_snapshot(
        &self,
        base: &I18nLocaleCatalogSnapshot,
        next_snapshot_seq: u64,
    ) -> Result<I18nLocaleCatalogSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
        self.apply_active_to_catalog_snapshot_with_options(
            base,
            next_snapshot_seq,
            &I18nLocaleCatalogDeltaApprovalOptions::default(),
        )
    }

    /// 读取当前生效补丁并以显式审批门禁增量应用到给定的基线多语言文案目录快照。
    pub fn apply_active_to_catalog_snapshot_with_options(
        &self,
        base: &I18nLocaleCatalogSnapshot,
        next_snapshot_seq: u64,
        options: &I18nLocaleCatalogDeltaApprovalOptions,
    ) -> Result<I18nLocaleCatalogSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::PreconditionConflict {
                    field: "active_patch",
                    expected: String::from("present active locale catalog delta patch snapshot"),
                    actual: String::from("empty store"),
                },
            );
        };
        apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
            base,
            &active,
            next_snapshot_seq,
            options,
        )
    }

    fn commit_rollback_snapshot(
        &self,
        target: &I18nLocaleCatalogDeltaPatchSnapshot,
        new_seq: u64,
        rollback_patch_id: &str,
    ) -> Result<I18nLocaleCatalogDeltaPatchRollbackReport, I18nLocaleCatalogDeltaPatchStoreError>
    {
        let norm_patch_id = validate_i18n_locale_catalog_delta_patch_id(rollback_patch_id)?;
        let mut metadata = target.metadata.clone();
        metadata.insert(
            String::from("rollback_from_seq"),
            target.snapshot_seq.to_string(),
        );
        metadata.insert(
            String::from("rollback_from_patch_id"),
            target.patch_id.clone(),
        );
        validate_tags_and_metadata(&target.tags, &metadata)?;

        let mut rolled = target.clone();
        rolled.snapshot_seq = new_seq;
        rolled.patch_id = norm_patch_id;
        rolled.metadata = metadata;
        rolled.payload_blake3_hex = rolled.compute_payload_blake3_hex();
        rolled.content_blake3_hex = rolled.compute_content_blake3_hex();

        let report = self.save_snapshot(&rolled)?;
        Ok(I18nLocaleCatalogDeltaPatchRollbackReport {
            source_sequence: target.snapshot_seq,
            source_patch_id: target.patch_id.clone(),
            new_sequence: report.snapshot_seq,
            new_patch_id: report.patch_id,
            payload_blake3_hex: report.payload_blake3_hex,
            content_blake3_hex: report.content_blake3_hex,
            pruned_sequences: report.pruned_sequences,
        })
    }

    fn restore_active_from_backup_or_history(
        &self,
        backup_path: &Path,
        valid_history: &[(u64, PathBuf, I18nLocaleCatalogDeltaPatchSnapshot)],
        quarantined_files: &mut Vec<I18nLocaleCatalogDeltaPatchQuarantineRecord>,
    ) -> Result<
        (
            I18nLocaleCatalogDeltaPatchRecoverySource,
            Option<I18nLocaleCatalogDeltaPatchSummary>,
        ),
        I18nLocaleCatalogDeltaPatchStoreError,
    > {
        let active_path = self.active_path();
        if backup_path.exists() {
            match read_and_validate_snapshot_file(backup_path) {
                Ok(backup_snap) => {
                    let canonical = to_canonical_i18n_locale_catalog_delta_patch_ron(&backup_snap)?;
                    atomic_write_verified_file(
                        &active_path,
                        canonical.as_bytes(),
                        I18nLocaleCatalogDeltaPatchFaultInjection::None,
                    )?;
                    return Ok((
                        I18nLocaleCatalogDeltaPatchRecoverySource::BackupRestored,
                        Some(backup_snap.summary()),
                    ));
                }
                Err(err) => {
                    let record = self.quarantine_file(backup_path, &err.to_string())?;
                    quarantined_files.push(record);
                }
            }
        }

        if let Some((_, _, latest_snap)) = valid_history.last() {
            let canonical = to_canonical_i18n_locale_catalog_delta_patch_ron(latest_snap)?;
            atomic_write_verified_file(
                &active_path,
                canonical.as_bytes(),
                I18nLocaleCatalogDeltaPatchFaultInjection::None,
            )?;
            return Ok((
                I18nLocaleCatalogDeltaPatchRecoverySource::HistoryRestored,
                Some(latest_snap.summary()),
            ));
        }

        Ok((
            I18nLocaleCatalogDeltaPatchRecoverySource::DegradedToEmpty,
            None,
        ))
    }

    fn ensure_directories(&self) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
        for dir in [
            self.root_dir.clone(),
            self.history_dir(),
            self.quarantine_dir(),
        ] {
            fs::create_dir_all(&dir).map_err(|e| io_err("create_dir_all", &dir, e))?;
        }
        Ok(())
    }

    fn history_file_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    fn scan_valid_history_summaries(
        &self,
    ) -> Result<Vec<I18nLocaleCatalogDeltaPatchSummary>, I18nLocaleCatalogDeltaPatchStoreError>
    {
        let mut summaries = Vec::new();
        for path in sorted_dir_files(&self.history_dir())? {
            if !is_history_snapshot_file(&path) {
                continue;
            }
            let snap = read_and_validate_snapshot_file(&path)?;
            summaries.push(snap.summary());
        }
        summaries.sort_by_key(|s| s.snapshot_seq);
        Ok(summaries)
    }

    fn prune_history_if_needed(
        &self,
        protected_seq: u64,
    ) -> Result<Vec<u64>, I18nLocaleCatalogDeltaPatchStoreError> {
        let mut seq_paths: Vec<(u64, PathBuf)> = Vec::new();
        for path in sorted_dir_files(&self.history_dir())? {
            if !is_history_snapshot_file(&path) {
                continue;
            }
            if let Ok(snap) = read_and_validate_snapshot_file(&path) {
                seq_paths.push((snap.snapshot_seq, path));
            }
        }
        seq_paths.sort_by_key(|(seq, _)| *seq);

        let mut pruned = Vec::new();
        while seq_paths.len() > self.config.max_history {
            if let Some(pos) = seq_paths.iter().position(|(seq, _)| *seq != protected_seq) {
                let (seq, path) = seq_paths.remove(pos);
                fs::remove_file(&path).map_err(|e| io_err("prune_history", &path, e))?;
                pruned.push(seq);
            } else {
                break;
            }
        }
        Ok(pruned)
    }

    fn quarantine_file(
        &self,
        original_path: &Path,
        reason: &str,
    ) -> Result<I18nLocaleCatalogDeltaPatchQuarantineRecord, I18nLocaleCatalogDeltaPatchStoreError>
    {
        let bytes =
            fs::read(original_path).map_err(|e| io_err("read_for_quarantine", original_path, e))?;
        let hash = blake3::hash(&bytes);
        let hash_hex = encode_hex(hash.as_bytes());
        let stem = original_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let quarantine_name = format!(
            "{stem}_{}{I18N_LOCALE_CATALOG_DELTA_PATCH_QUARANTINE_SUFFIX}",
            &hash_hex[..16]
        );
        let quarantine_path = self.quarantine_dir().join(quarantine_name);
        fs::write(&quarantine_path, &bytes)
            .map_err(|e| io_err("write_quarantine", &quarantine_path, e))?;
        fs::remove_file(original_path)
            .map_err(|e| io_err("remove_quarantined_source", original_path, e))?;
        Ok(I18nLocaleCatalogDeltaPatchQuarantineRecord {
            original_path: original_path.to_path_buf(),
            quarantine_path,
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine_if_needed(
        &self,
    ) -> Result<Vec<PathBuf>, I18nLocaleCatalogDeltaPatchStoreError> {
        let mut files = sorted_dir_files(&self.quarantine_dir())?;
        let mut pruned = Vec::new();
        while files.len() > self.config.max_quarantine_files {
            let oldest = files.remove(0);
            fs::remove_file(&oldest).map_err(|e| io_err("prune_quarantine", &oldest, e))?;
            pruned.push(oldest);
        }
        Ok(pruned)
    }
}

/// 校验并规范化补丁唯一标识符（2..=64 字符，首字符为小写 ASCII 字母或数字，允许 `a-z0-9._-`）。
pub fn validate_i18n_locale_catalog_delta_patch_id(
    raw: &str,
) -> Result<String, I18nLocaleCatalogDeltaPatchStoreError> {
    if raw.len() < I18N_LOCALE_CATALOG_DELTA_PATCH_MIN_PATCH_ID_LEN
        || raw.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PATCH_ID_LEN
    {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: format!(
                "length must be in {I18N_LOCALE_CATALOG_DELTA_PATCH_MIN_PATCH_ID_LEN}..={I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PATCH_ID_LEN}"
            ),
        });
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: String::from("must start with lowercase ASCII letter or digit"),
        });
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidPatchId {
                patch_id: raw.to_owned(),
                reason: String::from("only lowercase ASCII letters, digits, '.', '_', '-' allowed"),
            });
        }
    }
    if raw.contains("..") {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: String::from("must not contain consecutive dots `..`"),
        });
    }
    Ok(raw.to_owned())
}

/// 校验文案目录标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_i18n_locale_catalog_id(
    field: &'static str,
    value: &str,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    let bytes = value.as_bytes();
    if bytes.len() < CATALOG_ID_MIN_LEN || bytes.len() > CATALOG_ID_MAX_LEN {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidCatalogId {
            field,
            catalog_id: value.to_owned(),
            reason: format!("length must be within {CATALOG_ID_MIN_LEN}..={CATALOG_ID_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidCatalogId {
            field,
            catalog_id: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidCatalogId {
            field,
            catalog_id: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 校验本地化文案键 `message_key` 格式（长度 2..=128，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_i18n_locale_message_key(
    key: &str,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    let bytes = key.as_bytes();
    if bytes.len() < MESSAGE_KEY_MIN_LEN || bytes.len() > MESSAGE_KEY_MAX_LEN {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageKey {
            message_key: key.to_owned(),
            reason: format!("length must be within {MESSAGE_KEY_MIN_LEN}..={MESSAGE_KEY_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageKey {
            message_key: key.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageKey {
            message_key: key.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    if key.contains("..") {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageKey {
            message_key: key.to_owned(),
            reason: String::from("must not contain consecutive dots `..`"),
        });
    }
    Ok(())
}

// ============================================================================
// 规范 LF RON 编解码
// ============================================================================

/// 将补丁快照编码为规范 LF 结尾的 RON 文本。
pub fn to_canonical_i18n_locale_catalog_delta_patch_ron(
    snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
) -> Result<String, I18nLocaleCatalogDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_locale_catalog_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将补丁快照编码并写入复用的目标字符串缓冲（与 [`to_canonical_i18n_locale_catalog_delta_patch_ron`] 逐字节一致）。
pub fn to_canonical_i18n_locale_catalog_delta_patch_ron_into(
    snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let encoded = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|e| {
        I18nLocaleCatalogDeltaPatchStoreError::RonCodec {
            context: format!("serialize patch `{}`", snapshot.patch_id),
            message: e.to_string(),
        }
    })?;
    for chunk in encoded.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if out.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: out.len(),
            max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析并校验 RON 文本格式的补丁快照（兼容 CRLF 输入，拒绝未知字段与超深嵌套）。
pub fn parse_i18n_locale_catalog_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
    if input.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH)
        .map_err(|e| map_ron_safety_error(context, e))?;
    let snapshot: I18nLocaleCatalogDeltaPatchSnapshot =
        ron::de::from_str(input).map_err(|e| I18nLocaleCatalogDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: e.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 严格解析并校验 UTF-8 字节流格式的 RON 补丁快照。
pub fn parse_i18n_locale_catalog_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
    if bytes.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        I18nLocaleCatalogDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: e.valid_up_to(),
            message: e.to_string(),
        }
    })?;
    parse_i18n_locale_catalog_delta_patch_ron_str(text, context)
}

// ============================================================================
// 手写确定性 JSON 编解码（零 `serde_json` 依赖）
// ============================================================================

/// 将补丁快照编码为确定性 LF 结尾 JSON 文本。
pub fn to_canonical_i18n_locale_catalog_delta_patch_json(
    snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
) -> Result<String, I18nLocaleCatalogDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_locale_catalog_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将补丁快照编码并写入复用的目标字符串缓冲（与 [`to_canonical_i18n_locale_catalog_delta_patch_json`] 逐字节一致）。
pub fn to_canonical_i18n_locale_catalog_delta_patch_json_into(
    snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    write_snapshot_json(snapshot, out);
    out.push('\n');
    if out.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: out.len(),
            max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析并校验 JSON 文本格式的补丁快照（拒绝浮点数、重复键、未知字段与超深嵌套）。
pub fn parse_i18n_locale_catalog_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
    if input.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let mut parser = StrictJsonParser::new(input, context);
    let root = parser.parse_value(0)?;
    parser.expect_eof()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 严格解析并校验 UTF-8 字节流格式的 JSON 补丁快照。
pub fn parse_i18n_locale_catalog_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
    if bytes.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        I18nLocaleCatalogDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: e.valid_up_to(),
            message: e.to_string(),
        }
    })?;
    parse_i18n_locale_catalog_delta_patch_json_str(text, context)
}

// ============================================================================
// 内部校验、占位符解析、哈希与原子落盘辅助
// ============================================================================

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

fn normalize_locale(
    field: &'static str,
    raw: &str,
) -> Result<String, I18nLocaleCatalogDeltaPatchStoreError> {
    validate_bcp47_locale(raw, field).map_err(|e| {
        I18nLocaleCatalogDeltaPatchStoreError::InvalidLocale {
            field,
            locale: raw.to_owned(),
            reason: e.to_string(),
        }
    })
}

fn validate_canonical_locale(
    field: &'static str,
    raw: &str,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    let normalized = normalize_locale(field, raw)?;
    if normalized != raw {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidLocale {
            field,
            locale: raw.to_owned(),
            reason: format!("expected canonical BCP-47 locale `{normalized}`"),
        });
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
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

fn extract_named_placeholders(text: &str) -> Result<BTreeSet<String>, String> {
    let mut found = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    i += 2;
                    continue;
                }
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != b'}' {
                    if bytes[end] == b'{' {
                        return Err(format!("nested `{{` in placeholder at byte {end}"));
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    return Err(format!("unclosed `{{` at byte {i}"));
                }
                let name = std::str::from_utf8(&bytes[start..end])
                    .map_err(|_| String::from("invalid UTF-8 inside placeholder"))?;
                if !is_valid_placeholder_contract_name(name) {
                    return Err(format!("invalid placeholder name `{{{name}}}`"));
                }
                found.insert(name.to_owned());
                i = end + 1;
            }
            b'}' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'}' {
                    i += 2;
                    continue;
                }
                return Err(format!("unmatched `}}` at byte {i}"));
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(found)
}

fn validate_message_text_form(
    message_key: &str,
    form: &str,
    text: &str,
    declared_placeholders: &BTreeMap<String, I18nLocalePlaceholderType>,
    max_char_width: Option<u32>,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    if text.is_empty()
        || text.len() > I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_TEXT_LEN
        || text.chars().any(char::is_control)
        || text.trim() != text
    {
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::InvalidMessageRecord {
                message_key: message_key.to_owned(),
                reason: format!(
                    "{form} text must be trimmed, non-empty, <= {I18N_LOCALE_CATALOG_DELTA_PATCH_MAX_TEXT_LEN} bytes, and contain no control characters"
                ),
            },
        );
    }

    if let Some(max_width) = max_char_width {
        let actual_width = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
        if actual_width > max_width {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::CharWidthBudgetExceeded {
                    message_key: message_key.to_owned(),
                    form: form.to_owned(),
                    actual_width,
                    max_width,
                },
            );
        }
    }

    let extracted = extract_named_placeholders(text).map_err(|reason| {
        I18nLocaleCatalogDeltaPatchStoreError::MalformedPlaceholder {
            message_key: message_key.to_owned(),
            form: form.to_owned(),
            reason,
        }
    })?;

    for declared in declared_placeholders.keys() {
        if !extracted.contains(declared) {
            return Err(I18nLocaleCatalogDeltaPatchStoreError::MissingPlaceholder {
                message_key: message_key.to_owned(),
                form: form.to_owned(),
                placeholder: declared.clone(),
            });
        }
    }
    for found in &extracted {
        if !declared_placeholders.contains_key(found) {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::UnexpectedPlaceholder {
                    message_key: message_key.to_owned(),
                    form: form.to_owned(),
                    placeholder: found.clone(),
                },
            );
        }
    }
    Ok(())
}

fn requires_protected_mutation_approval(
    base: &I18nLocaleMessageRecord,
    target: Option<&I18nLocaleMessageRecord>,
) -> bool {
    if !base.is_protected() {
        return false;
    }
    let Some(next) = target else {
        return true;
    };
    if base.status.is_locked()
        || base.protection_policy == I18nLocaleMessageProtectionPolicy::Immutable
    {
        return base != next;
    }
    match base.protection_policy {
        I18nLocaleMessageProtectionPolicy::Standard => false,
        I18nLocaleMessageProtectionPolicy::LockContent => {
            base.default_text != next.default_text
                || base.plural_forms != next.plural_forms
                || (next.protection_policy != I18nLocaleMessageProtectionPolicy::LockContent
                    && next.protection_policy != I18nLocaleMessageProtectionPolicy::Immutable)
        }
        I18nLocaleMessageProtectionPolicy::LockContract => {
            base.placeholders != next.placeholders
                || base.max_char_width != next.max_char_width
                || (next.protection_policy != I18nLocaleMessageProtectionPolicy::LockContract
                    && next.protection_policy != I18nLocaleMessageProtectionPolicy::Immutable)
        }
        I18nLocaleMessageProtectionPolicy::Immutable => base != next,
    }
}

fn check_protected_message_mutation(
    message_key: &str,
    op: I18nLocaleCatalogDeltaOpKind,
    base: &I18nLocaleMessageRecord,
    target: Option<&I18nLocaleMessageRecord>,
    options: &I18nLocaleCatalogDeltaApprovalOptions,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    if op == I18nLocaleCatalogDeltaOpKind::Add
        || !requires_protected_mutation_approval(base, target)
    {
        return Ok(());
    }
    if !options.is_locked_mutation_approved(message_key) {
        let reason = match op {
            I18nLocaleCatalogDeltaOpKind::Remove => String::from(
                "locked or protected message cannot be removed without explicit approval",
            ),
            I18nLocaleCatalogDeltaOpKind::Modify => String::from(
                "locked or protected message cannot be overwritten or downgraded without explicit approval",
            ),
            I18nLocaleCatalogDeltaOpKind::Add => String::new(),
        };
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::LockedMessageMutationUnapproved {
                message_key: message_key.to_owned(),
                status: base.status,
                protection_policy: base.protection_policy,
                op,
                reason,
            },
        );
    }
    Ok(())
}

fn first_placeholder_type_drift(
    base: &I18nLocaleMessageRecord,
    target: &I18nLocaleMessageRecord,
) -> Option<(String, I18nLocalePlaceholderType, I18nLocalePlaceholderType)> {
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
    base: &I18nLocaleMessageRecord,
    target: &I18nLocaleMessageRecord,
    options: &I18nLocaleCatalogDeltaApprovalOptions,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    let Some((placeholder, base_type, target_type)) = first_placeholder_type_drift(base, target)
    else {
        return Ok(());
    };
    if !options.is_placeholder_drift_approved(message_key) {
        return Err(
            I18nLocaleCatalogDeltaPatchStoreError::PlaceholderTypeDrift {
                message_key: message_key.to_owned(),
                placeholder,
                base_type,
                target_type,
            },
        );
    }
    Ok(())
}

fn ensure_unique_sorted_message_deltas(
    deltas: &[I18nLocaleMessageDelta],
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        match pair[0].message_key.cmp(&pair[1].message_key) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(I18nLocaleCatalogDeltaPatchStoreError::DuplicateDeltaKey {
                    message_key: pair[1].message_key.clone(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(I18nLocaleCatalogDeltaPatchStoreError::DeltasNotCanonical {
                    previous_key: pair[0].message_key.clone(),
                    out_of_order_key: pair[1].message_key.clone(),
                });
            }
        }
    }
    Ok(())
}

fn collect_deterministic_audit_findings(
    message_deltas: &[I18nLocaleMessageDelta],
    findings: &mut Vec<I18nLocaleCatalogDeltaAuditFinding>,
) {
    for d in message_deltas {
        match d.op {
            I18nLocaleCatalogDeltaOpKind::Modify => {
                if let (Some(base), Some(target)) = (d.base_entry.as_ref(), d.target_entry.as_ref())
                {
                    if requires_protected_mutation_approval(base, Some(target)) {
                        findings.push(I18nLocaleCatalogDeltaAuditFinding {
                            code: String::from("PROTECTED_MESSAGE_MUTATION_REQUIRES_APPROVAL"),
                            severity: I18nLocaleCatalogDeltaAuditStatus::Warning,
                            target_key: d.message_key.clone(),
                            detail: format!(
                                "modifying protected message `{}` (status={}, policy={}) requires approval",
                                d.message_key,
                                base.status.as_str(),
                                base.protection_policy.as_str()
                            ),
                        });
                    }
                    if let Some((ph, base_ty, target_ty)) =
                        first_placeholder_type_drift(base, target)
                    {
                        findings.push(I18nLocaleCatalogDeltaAuditFinding {
                            code: String::from("PLACEHOLDER_TYPE_DRIFT_REQUIRES_APPROVAL"),
                            severity: I18nLocaleCatalogDeltaAuditStatus::Warning,
                            target_key: d.message_key.clone(),
                            detail: format!(
                                "placeholder `{{{ph}}}` type drifted from {} to {}",
                                base_ty.as_str(),
                                target_ty.as_str()
                            ),
                        });
                    }
                }
            }
            I18nLocaleCatalogDeltaOpKind::Remove => {
                if let Some(base) = d.base_entry.as_ref()
                    && base.is_protected()
                {
                    findings.push(I18nLocaleCatalogDeltaAuditFinding {
                        code: String::from("PROTECTED_MESSAGE_REMOVAL_REQUIRES_APPROVAL"),
                        severity: I18nLocaleCatalogDeltaAuditStatus::Warning,
                        target_key: d.message_key.clone(),
                        detail: format!(
                            "removing protected message `{}` (status={}, policy={}) requires approval",
                            d.message_key,
                            base.status.as_str(),
                            base.protection_policy.as_str()
                        ),
                    });
                }
            }
            I18nLocaleCatalogDeltaOpKind::Add => {}
        }
    }
}

fn validate_tags_and_metadata(
    tags: &BTreeSet<String>,
    metadata: &BTreeMap<String, String>,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::InvalidMetadataField {
                    field: "tags",
                    reason: format!("invalid tag `{tag}`"),
                },
            );
        }
    }
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(I18nLocaleCatalogDeltaPatchStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (k, v) in metadata {
        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN || k.chars().any(char::is_control) {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::InvalidMetadataField {
                    field: "metadata.key",
                    reason: format!("invalid metadata key `{k}`"),
                },
            );
        }
        if v.len() > MAX_METADATA_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::InvalidMetadataField {
                    field: "metadata.value",
                    reason: format!("invalid metadata value for key `{k}`"),
                },
            );
        }
    }
    Ok(())
}

fn hash_u32(hasher: &mut blake3::Hasher, v: u32) {
    hasher.update(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, v: u64) {
    hasher.update(&v.to_le_bytes());
}

fn hash_i64(hasher: &mut blake3::Hasher, v: i64) {
    hasher.update(&v.to_le_bytes());
}

fn hash_usize(hasher: &mut blake3::Hasher, v: usize) {
    hash_u64(hasher, v as u64);
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hash_usize(hasher, s.len());
    hasher.update(s.as_bytes());
}

fn hash_message_record(hasher: &mut blake3::Hasher, r: &I18nLocaleMessageRecord) {
    hash_str(hasher, &r.message_key);
    hash_str(hasher, &r.default_text);
    hash_usize(hasher, r.plural_forms.len());
    for (cat, text) in &r.plural_forms {
        hasher.update(&[cat.digest_tag()]);
        hash_str(hasher, text);
    }
    hash_usize(hasher, r.placeholders.len());
    for (name, ty) in &r.placeholders {
        hash_str(hasher, name);
        hasher.update(&[ty.digest_tag()]);
    }
    match r.max_char_width {
        None => {
            hasher.update(&[0]);
        }
        Some(w) => {
            hasher.update(&[1]);
            hash_u32(hasher, w);
        }
    }
    hasher.update(&[r.status.digest_tag(), r.protection_policy.digest_tag()]);
    hash_str(hasher, &r.notes);
}

fn hash_opt_message_record(hasher: &mut blake3::Hasher, entry: Option<&I18nLocaleMessageRecord>) {
    match entry {
        None => {
            hasher.update(&[0]);
        }
        Some(r) => {
            hasher.update(&[1]);
            hash_message_record(hasher, r);
        }
    }
}

fn hash_stats(hasher: &mut blake3::Hasher, s: &I18nLocaleCatalogDeltaPatchStats) {
    hash_u64(hasher, s.messages_added);
    hash_u64(hasher, s.messages_modified);
    hash_u64(hasher, s.messages_removed);
    hash_u64(hasher, s.locked_messages_modified);
    hash_u64(hasher, s.locked_messages_removed);
    hash_u64(hasher, s.placeholder_type_drifts);
    hasher.update(&[
        u8::from(s.catalog_id_changed),
        u8::from(s.locale_changed),
        u8::from(s.fallback_locale_changed),
    ]);
    hash_u64(hasher, s.base_total_plural_forms);
    hash_u64(hasher, s.target_total_plural_forms);
    hash_i64(hasher, s.net_plural_forms_delta);
}

fn hash_audit(hasher: &mut blake3::Hasher, audit: &I18nLocaleCatalogDeltaPreflightAudit) {
    hasher.update(&[audit.status.digest_tag()]);
    hash_usize(hasher, audit.findings.len());
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hasher.update(&[f.severity.digest_tag()]);
        hash_str(hasher, &f.target_key);
        hash_str(hasher, &f.detail);
    }
}

fn read_and_validate_snapshot_file(
    path: &Path,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
    let bytes = fs::read(path).map_err(|e| io_err("read_snapshot", path, e))?;
    parse_i18n_locale_catalog_delta_patch_ron_bytes(&bytes, &path.display().to_string())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_LOCALE_CATALOG_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn is_temp_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX))
}

fn is_history_snapshot_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(I18N_LOCALE_CATALOG_DELTA_PATCH_FILE_EXTENSION))
}

fn sorted_dir_files(dir: &Path) -> Result<Vec<PathBuf>, I18nLocaleCatalogDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| io_err("read_dir", dir, e))? {
        let entry = entry.map_err(|e| io_err("read_dir_entry", dir, e))?;
        let path = entry.path();
        if path.is_file() {
            paths.push(path);
        }
    }
    paths.sort();
    Ok(paths)
}

fn atomic_write_verified_file(
    target_path: &Path,
    bytes: &[u8],
    fault: I18nLocaleCatalogDeltaPatchFaultInjection,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    let parent = target_path
        .parent()
        .ok_or_else(|| I18nLocaleCatalogDeltaPatchStoreError::Io {
            operation: "resolve_parent",
            path: target_path.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent).map_err(|e| io_err("create_dir_all", parent, e))?;

    let backup_path = backup_path_for(target_path);
    let had_existing = target_path.exists();
    if had_existing {
        fs::copy(target_path, &backup_path).map_err(|e| io_err("copy_backup", &backup_path, e))?;
        if let Ok(file) = fs::File::open(&backup_path) {
            let _ = file.sync_all();
        }
    }

    if fault == I18nLocaleCatalogDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let half = (bytes.len() / 2).max(1).min(bytes.len());
        fs::write(target_path, &bytes[..half])
            .map_err(|e| io_err("simulate_half_write", target_path, e))?;
        return Err(I18nLocaleCatalogDeltaPatchStoreError::CrashSimulated {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected half-write crash"),
        });
    }

    let mut temp: NamedTempFile = Builder::new()
        .prefix(".i18n_locale_catalog_patch_")
        .suffix(I18N_LOCALE_CATALOG_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|e| io_err("create_temp_file", parent, e))?;
    temp.write_all(bytes)
        .map_err(|e| io_err("write_temp_file", temp.path(), e))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| io_err("sync_temp_file", temp.path(), e))?;

    if fault == I18nLocaleCatalogDeltaPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(I18nLocaleCatalogDeltaPatchStoreError::RolledBack {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    if fault == I18nLocaleCatalogDeltaPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        if had_existing && backup_path.exists() {
            let _ = fs::copy(&backup_path, target_path);
        }
        return Err(I18nLocaleCatalogDeltaPatchStoreError::RolledBack {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    let mut current_temp = temp;
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match current_temp.persist(target_path) {
            Ok(_) => {
                last_err = None;
                break;
            }
            Err(persist_err) => {
                let kind = persist_err.error.kind();
                current_temp = persist_err.file;
                last_err = Some(persist_err.error);
                if !matches!(
                    kind,
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                ) {
                    break;
                }
            }
        }
    }
    if let Some(err) = last_err {
        if had_existing && backup_path.exists() {
            let _ = fs::copy(&backup_path, target_path);
        }
        return Err(io_err("persist_atomic", target_path, err));
    }

    let readback = fs::read(target_path).map_err(|e| io_err("readback_verify", target_path, e))?;
    if readback != bytes {
        if had_existing && backup_path.exists() {
            let _ = fs::copy(&backup_path, target_path);
        }
        return Err(I18nLocaleCatalogDeltaPatchStoreError::RolledBack {
            operation: "readback_verify",
            path: target_path.display().to_string(),
            reason: String::from("readback bytes mismatch; restored from .bak"),
        });
    }

    Ok(())
}

fn map_ron_safety_error(context: &str, err: PersistError) -> I18nLocaleCatalogDeltaPatchStoreError {
    match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            I18nLocaleCatalogDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => I18nLocaleCatalogDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    }
}

fn io_err(
    operation: &'static str,
    path: &Path,
    err: std::io::Error,
) -> I18nLocaleCatalogDeltaPatchStoreError {
    I18nLocaleCatalogDeltaPatchStoreError::Io {
        operation,
        path: path.display().to_string(),
        message: err.to_string(),
    }
}

fn json_err(context: &str, message: impl Into<String>) -> I18nLocaleCatalogDeltaPatchStoreError {
    I18nLocaleCatalogDeltaPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

// ============================================================================
// 手写确定性 JSON 序列化实现
// ============================================================================

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_opt_message_record_json(out: &mut String, entry: Option<&I18nLocaleMessageRecord>) {
    let Some(r) = entry else {
        out.push_str("null");
        return;
    };
    out.push_str("{\"message_key\": ");
    write_json_str(out, &r.message_key);
    out.push_str(", \"default_text\": ");
    write_json_str(out, &r.default_text);
    out.push_str(", \"plural_forms\": {");
    for (idx, (cat, text)) in r.plural_forms.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, cat.as_str());
        out.push_str(": ");
        write_json_str(out, text);
    }
    out.push_str("}, \"placeholders\": {");
    for (idx, (name, ty)) in r.placeholders.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, name);
        out.push_str(": ");
        write_json_str(out, ty.as_str());
    }
    out.push_str("}, \"max_char_width\": ");
    match r.max_char_width {
        None => out.push_str("null"),
        Some(w) => {
            let _ = write!(out, "{w}");
        }
    }
    out.push_str(", \"status\": ");
    write_json_str(out, r.status.as_str());
    out.push_str(", \"protection_policy\": ");
    write_json_str(out, r.protection_policy.as_str());
    out.push_str(", \"notes\": ");
    write_json_str(out, &r.notes);
    out.push('}');
}

fn write_snapshot_json(s: &I18nLocaleCatalogDeltaPatchSnapshot, out: &mut String) {
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", s.schema_version);
    let _ = writeln!(out, "  \"snapshot_seq\": {},", s.snapshot_seq);
    let _ = writeln!(
        out,
        "  \"logical_patch_version\": {},",
        s.logical_patch_version
    );
    out.push_str("  \"patch_id\": ");
    write_json_str(out, &s.patch_id);
    out.push_str(",\n  \"base_catalog_id\": ");
    write_json_str(out, &s.base_catalog_id);
    out.push_str(",\n  \"target_catalog_id\": ");
    write_json_str(out, &s.target_catalog_id);
    out.push_str(",\n  \"base_locale\": ");
    write_json_str(out, &s.base_locale);
    out.push_str(",\n  \"target_locale\": ");
    write_json_str(out, &s.target_locale);
    out.push_str(",\n  \"base_fallback_locale\": ");
    write_json_str(out, &s.base_fallback_locale);
    out.push_str(",\n  \"target_fallback_locale\": ");
    write_json_str(out, &s.target_fallback_locale);
    out.push_str(",\n  \"base_catalog_blake3_hex\": ");
    write_json_str(out, &s.base_catalog_blake3_hex);
    out.push_str(",\n  \"target_catalog_blake3_hex\": ");
    write_json_str(out, &s.target_catalog_blake3_hex);

    // message_deltas
    out.push_str(",\n  \"message_deltas\": [");
    if !s.message_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.message_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"message_key\": ");
            write_json_str(out, &d.message_key);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_entry\": ");
            write_opt_message_record_json(out, d.base_entry.as_ref());
            out.push_str(", \"target_entry\": ");
            write_opt_message_record_json(out, d.target_entry.as_ref());
            out.push('}');
            if idx + 1 < s.message_deltas.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, 1);
    }
    out.push(']');

    // stats
    let st = &s.stats;
    out.push_str(",\n  \"stats\": {\n");
    let _ = writeln!(out, "    \"messages_added\": {},", st.messages_added);
    let _ = writeln!(out, "    \"messages_modified\": {},", st.messages_modified);
    let _ = writeln!(out, "    \"messages_removed\": {},", st.messages_removed);
    let _ = writeln!(
        out,
        "    \"locked_messages_modified\": {},",
        st.locked_messages_modified
    );
    let _ = writeln!(
        out,
        "    \"locked_messages_removed\": {},",
        st.locked_messages_removed
    );
    let _ = writeln!(
        out,
        "    \"placeholder_type_drifts\": {},",
        st.placeholder_type_drifts
    );
    let _ = writeln!(
        out,
        "    \"catalog_id_changed\": {},",
        st.catalog_id_changed
    );
    let _ = writeln!(out, "    \"locale_changed\": {},", st.locale_changed);
    let _ = writeln!(
        out,
        "    \"fallback_locale_changed\": {},",
        st.fallback_locale_changed
    );
    let _ = writeln!(
        out,
        "    \"base_total_plural_forms\": {},",
        st.base_total_plural_forms
    );
    let _ = writeln!(
        out,
        "    \"target_total_plural_forms\": {},",
        st.target_total_plural_forms
    );
    let _ = writeln!(
        out,
        "    \"net_plural_forms_delta\": {}",
        st.net_plural_forms_delta
    );
    out.push_str("  }");

    // preflight_audit
    out.push_str(",\n  \"preflight_audit\": {\n    \"status\": ");
    write_json_str(out, s.preflight_audit.status.as_str());
    out.push_str(",\n    \"findings\": [");
    if !s.preflight_audit.findings.is_empty() {
        out.push('\n');
        for (idx, f) in s.preflight_audit.findings.iter().enumerate() {
            write_indent(out, 3);
            out.push_str("{\"code\": ");
            write_json_str(out, &f.code);
            out.push_str(", \"severity\": ");
            write_json_str(out, f.severity.as_str());
            out.push_str(", \"target_key\": ");
            write_json_str(out, &f.target_key);
            out.push_str(", \"detail\": ");
            write_json_str(out, &f.detail);
            out.push('}');
            if idx + 1 < s.preflight_audit.findings.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, 2);
    }
    out.push_str("]\n  }");

    // tags
    out.push_str(",\n  \"tags\": [");
    for (idx, tag) in s.tags.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, tag);
    }
    out.push(']');

    // metadata
    out.push_str(",\n  \"metadata\": {");
    for (idx, (k, v)) in s.metadata.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, k);
        out.push_str(": ");
        write_json_str(out, v);
    }
    out.push('}');

    out.push_str(",\n  \"payload_blake3_hex\": ");
    write_json_str(out, &s.payload_blake3_hex);
    out.push_str(",\n  \"content_blake3_hex\": ");
    write_json_str(out, &s.content_blake3_hex);
    out.push_str("\n}");
}

// ============================================================================
// 严格手写 JSON 解析器（拒绝浮点、重复键、未知字段与超深嵌套）
// ============================================================================

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
}

impl<'a> StrictJsonParser<'a> {
    fn new(input: &'a str, context: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn expect_eof(&mut self) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(json_err(
                self.context,
                format!("unexpected trailing content at byte {}", self.pos),
            ));
        }
        Ok(())
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nLocaleCatalogDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(
                I18nLocaleCatalogDeltaPatchStoreError::NestingDepthExceeded {
                    depth,
                    max_depth: DEFAULT_MAX_NESTING_DEPTH,
                },
            );
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(json_err(self.context, "unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonValue::Bool(true))
                } else {
                    Err(json_err(self.context, "invalid literal"))
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonValue::Bool(false))
                } else {
                    Err(json_err(self.context, "invalid literal"))
                }
            }
            b'n' => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonValue::Null)
                } else {
                    Err(json_err(self.context, "invalid literal"))
                }
            }
            b'-' | b'0'..=b'9' => self.parse_int().map(JsonValue::Int),
            other => Err(json_err(
                self.context,
                format!(
                    "unexpected byte `{}` at position {}",
                    other as char, self.pos
                ),
            )),
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nLocaleCatalogDeltaPatchStoreError> {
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
                return Err(json_err(
                    self.context,
                    format!("expected `:` after key `{key}`"),
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(json_err(
                    self.context,
                    format!("duplicate JSON object key `{key}`"),
                ));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(json_err(
                        self.context,
                        format!("expected `,` or `}}` at byte {}", self.pos),
                    ));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, I18nLocaleCatalogDeltaPatchStoreError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(json_err(
                        self.context,
                        format!("expected `,` or `]` at byte {}", self.pos),
                    ));
                }
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, I18nLocaleCatalogDeltaPatchStoreError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(json_err(
                self.context,
                format!("expected `\"` at byte {}", self.pos),
            ));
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
                    return Err(json_err(self.context, "unterminated escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0C'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = char::from_u32(u32::from(code))
                            .ok_or_else(|| json_err(self.context, "invalid unicode escape"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(json_err(
                            self.context,
                            format!("unsupported escape `\\{}`", other as char),
                        ));
                    }
                }
            } else if b < 0x20 {
                return Err(json_err(
                    self.context,
                    "unescaped control character in JSON string",
                ));
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|e| json_err(self.context, e.to_string()))?;
                let Some(ch) = rest.chars().next() else {
                    return Err(json_err(self.context, "unexpected EOF in string"));
                };
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(json_err(self.context, "unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, I18nLocaleCatalogDeltaPatchStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(json_err(self.context, "truncated \\uXXXX escape"));
        };
        self.pos += 4;
        let hex_str =
            std::str::from_utf8(slice).map_err(|e| json_err(self.context, e.to_string()))?;
        u16::from_str_radix(hex_str, 16)
            .map_err(|e| json_err(self.context, format!("invalid hex escape: {e}")))
    }

    fn parse_int(&mut self) -> Result<i128, I18nLocaleCatalogDeltaPatchStoreError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(json_err(self.context, "invalid integer literal"));
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(json_err(
                self.context,
                "floating-point numbers are forbidden in deterministic JSON",
            ));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| json_err(self.context, e.to_string()))?;
        raw.parse::<i128>()
            .map_err(|e| json_err(self.context, format!("integer out of range `{raw}`: {e}")))
    }
}

fn expect_obj<'a>(
    v: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, I18nLocaleCatalogDeltaPatchStoreError> {
    match v {
        JsonValue::Object(m) => Ok(m),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn check_allowed_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), I18nLocaleCatalogDeltaPatchStoreError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(context, format!("unknown JSON field `{key}`")));
        }
    }
    Ok(())
}

fn req_field<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, I18nLocaleCatalogDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str(
    v: &JsonValue,
    context: &str,
) -> Result<String, I18nLocaleCatalogDeltaPatchStoreError> {
    match v {
        JsonValue::Str(s) => Ok(s.clone()),
        _ => Err(json_err(context, "expected JSON string")),
    }
}

fn expect_bool(
    v: &JsonValue,
    context: &str,
) -> Result<bool, I18nLocaleCatalogDeltaPatchStoreError> {
    match v {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(context, "expected JSON boolean")),
    }
}

fn expect_u32(v: &JsonValue, context: &str) -> Result<u32, I18nLocaleCatalogDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(context, "u32 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_u64(v: &JsonValue, context: &str) -> Result<u64, I18nLocaleCatalogDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(context, "u64 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_i64(v: &JsonValue, context: &str) -> Result<i64, I18nLocaleCatalogDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => i64::try_from(*n).map_err(|_| json_err(context, "i64 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_array<'a>(
    v: &'a JsonValue,
    context: &str,
) -> Result<&'a [JsonValue], I18nLocaleCatalogDeltaPatchStoreError> {
    match v {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(context, "expected JSON array")),
    }
}

fn decode_opt_message_record_json(
    v: &JsonValue,
    context: &str,
) -> Result<Option<I18nLocaleMessageRecord>, I18nLocaleCatalogDeltaPatchStoreError> {
    if matches!(v, JsonValue::Null) {
        return Ok(None);
    }
    let obj = expect_obj(v, context)?;
    check_allowed_keys(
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
        context,
    )?;
    let mut plural_forms = BTreeMap::new();
    for (k, val) in expect_obj(req_field(obj, "plural_forms", context)?, context)? {
        let cat = I18nLocalePluralCategory::from_json_str(k, context)?;
        if plural_forms
            .insert(cat, expect_str(val, context)?)
            .is_some()
        {
            return Err(json_err(
                context,
                format!("duplicate plural category `{}`", cat.as_str()),
            ));
        }
    }
    let mut placeholders = BTreeMap::new();
    for (k, val) in expect_obj(req_field(obj, "placeholders", context)?, context)? {
        let ty = I18nLocalePlaceholderType::from_json_str(&expect_str(val, context)?, context)?;
        placeholders.insert(k.clone(), ty);
    }
    let max_char_width = match req_field(obj, "max_char_width", context)? {
        JsonValue::Null => None,
        other => Some(expect_u32(other, context)?),
    };
    Ok(Some(I18nLocaleMessageRecord {
        message_key: expect_str(req_field(obj, "message_key", context)?, context)?,
        default_text: expect_str(req_field(obj, "default_text", context)?, context)?,
        plural_forms,
        placeholders,
        max_char_width,
        status: I18nLocaleMessageStatus::from_json_str(
            &expect_str(req_field(obj, "status", context)?, context)?,
            context,
        )?,
        protection_policy: I18nLocaleMessageProtectionPolicy::from_json_str(
            &expect_str(req_field(obj, "protection_policy", context)?, context)?,
            context,
        )?,
        notes: expect_str(req_field(obj, "notes", context)?, context)?,
    }))
}

fn decode_snapshot_json(
    root: &JsonValue,
    context: &str,
) -> Result<I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStoreError> {
    let obj = expect_obj(root, context)?;
    check_allowed_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_catalog_id",
            "target_catalog_id",
            "base_locale",
            "target_locale",
            "base_fallback_locale",
            "target_fallback_locale",
            "base_catalog_blake3_hex",
            "target_catalog_blake3_hex",
            "message_deltas",
            "stats",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let mut message_deltas = Vec::new();
    for item in expect_array(req_field(obj, "message_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(
            d,
            &["message_key", "op", "base_entry", "target_entry"],
            context,
        )?;
        message_deltas.push(I18nLocaleMessageDelta {
            message_key: expect_str(req_field(d, "message_key", context)?, context)?,
            op: I18nLocaleCatalogDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_entry: decode_opt_message_record_json(
                req_field(d, "base_entry", context)?,
                context,
            )?,
            target_entry: decode_opt_message_record_json(
                req_field(d, "target_entry", context)?,
                context,
            )?,
        });
    }

    let stats_obj = expect_obj(req_field(obj, "stats", context)?, context)?;
    check_allowed_keys(
        stats_obj,
        &[
            "messages_added",
            "messages_modified",
            "messages_removed",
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
        context,
    )?;
    let stats = I18nLocaleCatalogDeltaPatchStats {
        messages_added: expect_u64(req_field(stats_obj, "messages_added", context)?, context)?,
        messages_modified: expect_u64(
            req_field(stats_obj, "messages_modified", context)?,
            context,
        )?,
        messages_removed: expect_u64(req_field(stats_obj, "messages_removed", context)?, context)?,
        locked_messages_modified: expect_u64(
            req_field(stats_obj, "locked_messages_modified", context)?,
            context,
        )?,
        locked_messages_removed: expect_u64(
            req_field(stats_obj, "locked_messages_removed", context)?,
            context,
        )?,
        placeholder_type_drifts: expect_u64(
            req_field(stats_obj, "placeholder_type_drifts", context)?,
            context,
        )?,
        catalog_id_changed: expect_bool(
            req_field(stats_obj, "catalog_id_changed", context)?,
            context,
        )?,
        locale_changed: expect_bool(req_field(stats_obj, "locale_changed", context)?, context)?,
        fallback_locale_changed: expect_bool(
            req_field(stats_obj, "fallback_locale_changed", context)?,
            context,
        )?,
        base_total_plural_forms: expect_u64(
            req_field(stats_obj, "base_total_plural_forms", context)?,
            context,
        )?,
        target_total_plural_forms: expect_u64(
            req_field(stats_obj, "target_total_plural_forms", context)?,
            context,
        )?,
        net_plural_forms_delta: expect_i64(
            req_field(stats_obj, "net_plural_forms_delta", context)?,
            context,
        )?,
    };

    let audit_obj = expect_obj(req_field(obj, "preflight_audit", context)?, context)?;
    check_allowed_keys(audit_obj, &["status", "findings"], context)?;
    let mut findings = Vec::new();
    for item in expect_array(req_field(audit_obj, "findings", context)?, context)? {
        let f_obj = expect_obj(item, context)?;
        check_allowed_keys(
            f_obj,
            &["code", "severity", "target_key", "detail"],
            context,
        )?;
        findings.push(I18nLocaleCatalogDeltaAuditFinding {
            code: expect_str(req_field(f_obj, "code", context)?, context)?,
            severity: I18nLocaleCatalogDeltaAuditStatus::from_json_str(
                &expect_str(req_field(f_obj, "severity", context)?, context)?,
                context,
            )?,
            target_key: expect_str(req_field(f_obj, "target_key", context)?, context)?,
            detail: expect_str(req_field(f_obj, "detail", context)?, context)?,
        });
    }
    let preflight_audit = I18nLocaleCatalogDeltaPreflightAudit {
        status: I18nLocaleCatalogDeltaAuditStatus::from_json_str(
            &expect_str(req_field(audit_obj, "status", context)?, context)?,
            context,
        )?,
        findings,
    };

    let mut tags = BTreeSet::new();
    for item in expect_array(req_field(obj, "tags", context)?, context)? {
        tags.insert(expect_str(item, context)?);
    }

    let mut metadata = BTreeMap::new();
    for (k, v) in expect_obj(req_field(obj, "metadata", context)?, context)? {
        metadata.insert(k.clone(), expect_str(v, context)?);
    }

    Ok(I18nLocaleCatalogDeltaPatchSnapshot {
        schema_version: expect_u32(req_field(obj, "schema_version", context)?, context)?,
        snapshot_seq: expect_u64(req_field(obj, "snapshot_seq", context)?, context)?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", context)?,
            context,
        )?,
        patch_id: expect_str(req_field(obj, "patch_id", context)?, context)?,
        base_catalog_id: expect_str(req_field(obj, "base_catalog_id", context)?, context)?,
        target_catalog_id: expect_str(req_field(obj, "target_catalog_id", context)?, context)?,
        base_locale: expect_str(req_field(obj, "base_locale", context)?, context)?,
        target_locale: expect_str(req_field(obj, "target_locale", context)?, context)?,
        base_fallback_locale: expect_str(
            req_field(obj, "base_fallback_locale", context)?,
            context,
        )?,
        target_fallback_locale: expect_str(
            req_field(obj, "target_fallback_locale", context)?,
            context,
        )?,
        base_catalog_blake3_hex: expect_str(
            req_field(obj, "base_catalog_blake3_hex", context)?,
            context,
        )?,
        target_catalog_blake3_hex: expect_str(
            req_field(obj, "target_catalog_blake3_hex", context)?,
            context,
        )?,
        message_deltas,
        stats,
        preflight_audit,
        tags,
        metadata,
        payload_blake3_hex: expect_str(req_field(obj, "payload_blake3_hex", context)?, context)?,
        content_blake3_hex: expect_str(req_field(obj, "content_blake3_hex", context)?, context)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_msg(
        key: &str,
        default_text: &str,
        plurals: &[(I18nLocalePluralCategory, &str)],
        placeholders: &[(&str, I18nLocalePlaceholderType)],
        max_width: Option<u32>,
        status: I18nLocaleMessageStatus,
        policy: I18nLocaleMessageProtectionPolicy,
    ) -> I18nLocaleMessageRecord {
        I18nLocaleMessageRecord::new(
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
            "unit test note",
        )
        .expect("valid message record")
    }

    fn sample_catalog_pair() -> (I18nLocaleCatalogSnapshot, I18nLocaleCatalogSnapshot) {
        let base = I18nLocaleCatalogSnapshot::new(
            1,
            "ui-core-v1",
            "en-us",
            "en",
            [
                sample_msg(
                    "hud.kills",
                    "{count} kills",
                    &[
                        (I18nLocalePluralCategory::One, "{count} kill"),
                        (I18nLocalePluralCategory::Other, "{count} kills"),
                    ],
                    &[("count", I18nLocalePlaceholderType::Integer)],
                    Some(32),
                    I18nLocaleMessageStatus::Reviewed,
                    I18nLocaleMessageProtectionPolicy::Standard,
                ),
                sample_msg(
                    "ui.play",
                    "Play",
                    &[],
                    &[],
                    Some(16),
                    I18nLocaleMessageStatus::Draft,
                    I18nLocaleMessageProtectionPolicy::Standard,
                ),
            ],
        )
        .expect("base catalog");

        let target = I18nLocaleCatalogSnapshot::new(
            2,
            "ui-core-v2",
            "en-US",
            "en",
            [
                sample_msg(
                    "hud.kills",
                    "{count} eliminations",
                    &[
                        (I18nLocalePluralCategory::Zero, "No kills ({count})"),
                        (I18nLocalePluralCategory::One, "{count} elimination"),
                        (I18nLocalePluralCategory::Other, "{count} eliminations"),
                    ],
                    &[("count", I18nLocalePlaceholderType::Integer)],
                    Some(32),
                    I18nLocaleMessageStatus::Reviewed,
                    I18nLocaleMessageProtectionPolicy::Standard,
                ),
                sample_msg(
                    "ui.play",
                    "Start Game",
                    &[],
                    &[],
                    Some(16),
                    I18nLocaleMessageStatus::Reviewed,
                    I18nLocaleMessageProtectionPolicy::Standard,
                ),
                sample_msg(
                    "ui.quit",
                    "Quit",
                    &[],
                    &[],
                    Some(16),
                    I18nLocaleMessageStatus::Draft,
                    I18nLocaleMessageProtectionPolicy::Standard,
                ),
            ],
        )
        .expect("target catalog");

        (base, target)
    }

    #[test]
    fn unit_plural_other_placeholder_and_width_validation() {
        // 复数表非空但缺少 other 必须拦截
        assert!(matches!(
            I18nLocaleMessageRecord::new(
                "hud.kills",
                "{count} kills",
                BTreeMap::from([(I18nLocalePluralCategory::One, String::from("{count} kill"))]),
                BTreeMap::from([(String::from("count"), I18nLocalePlaceholderType::Integer)]),
                Some(32),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
                "missing other",
            ),
            Err(I18nLocaleCatalogDeltaPatchStoreError::MissingPluralOtherBranch { .. })
        ));

        // 占位符缺失拦截
        assert!(matches!(
            I18nLocaleMessageRecord::new(
                "hud.hp",
                "HP: {current}",
                BTreeMap::new(),
                BTreeMap::from([
                    (String::from("current"), I18nLocalePlaceholderType::Integer),
                    (String::from("max"), I18nLocalePlaceholderType::Integer),
                ]),
                Some(32),
                I18nLocaleMessageStatus::Draft,
                I18nLocaleMessageProtectionPolicy::Standard,
                "missing max",
            ),
            Err(I18nLocaleCatalogDeltaPatchStoreError::MissingPlaceholder { placeholder, .. })
                if placeholder == "max"
        ));

        // 多余未声明占位符拦截
        assert!(matches!(
            I18nLocaleMessageRecord::new(
                "hud.greet",
                "Hello {player} ({rank})",
                BTreeMap::new(),
                BTreeMap::from([(String::from("player"), I18nLocalePlaceholderType::String)]),
                Some(64),
                I18nLocaleMessageStatus::Draft,
                I18nLocaleMessageProtectionPolicy::Standard,
                "extra rank",
            ),
            Err(I18nLocaleCatalogDeltaPatchStoreError::UnexpectedPlaceholder { placeholder, .. })
                if placeholder == "rank"
        ));

        // 字符宽度预算超限拦截
        assert!(matches!(
            I18nLocaleMessageRecord::new(
                "ui.btn_play",
                "Start Adventure Now",
                BTreeMap::new(),
                BTreeMap::new(),
                Some(8),
                I18nLocaleMessageStatus::Reviewed,
                I18nLocaleMessageProtectionPolicy::Standard,
                "too wide",
            ),
            Err(
                I18nLocaleCatalogDeltaPatchStoreError::CharWidthBudgetExceeded {
                    actual_width: 19,
                    max_width: 8,
                    ..
                }
            )
        ));
    }

    #[test]
    fn unit_plan_and_apply_catalog_delta_matches_target() {
        let (base, target) = sample_catalog_pair();
        let patch = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            1,
            1,
            "loc-patch-v1",
            BTreeSet::from([String::from("spec-297")]),
            BTreeMap::from([(String::from("channel"), String::from("stable"))]),
        )
        .expect("plan patch");

        assert_eq!(patch.stats.messages_added, 1);
        assert_eq!(patch.stats.messages_modified, 2);
        assert_eq!(patch.stats.messages_removed, 0);
        assert_eq!(patch.stats.net_plural_forms_delta, 1);
        assert_eq!(
            patch.preflight_audit.status,
            I18nLocaleCatalogDeltaAuditStatus::Clean
        );

        let merged =
            apply_i18n_locale_catalog_delta_patch_to_catalog(&base, &patch, 2).expect("apply");
        assert_eq!(merged.catalog_blake3_hex, target.catalog_blake3_hex);
        assert_eq!(merged.entries, target.entries);
    }

    #[test]
    fn unit_locked_message_and_placeholder_type_drift_approval_guards() {
        let base = I18nLocaleCatalogSnapshot::new(
            1,
            "ui-guard-v1",
            "en-US",
            "en",
            [
                sample_msg(
                    "hud.kills",
                    "{count} kills",
                    &[
                        (I18nLocalePluralCategory::One, "{count} kill"),
                        (I18nLocalePluralCategory::Other, "{count} kills"),
                    ],
                    &[("count", I18nLocalePlaceholderType::Integer)],
                    Some(32),
                    I18nLocaleMessageStatus::Locked,
                    I18nLocaleMessageProtectionPolicy::LockContent,
                ),
                sample_msg(
                    "hud.cooldown",
                    "Cooldown: {sec}s",
                    &[],
                    &[("sec", I18nLocalePlaceholderType::FixedDecimal)],
                    Some(32),
                    I18nLocaleMessageStatus::Reviewed,
                    I18nLocaleMessageProtectionPolicy::Standard,
                ),
            ],
        )
        .expect("base");

        let target = I18nLocaleCatalogSnapshot::new(
            2,
            "ui-guard-v2",
            "en-US",
            "en",
            [
                sample_msg(
                    "hud.kills",
                    "{count} eliminations",
                    &[
                        (I18nLocalePluralCategory::One, "{count} elimination"),
                        (I18nLocalePluralCategory::Other, "{count} eliminations"),
                    ],
                    &[("count", I18nLocalePlaceholderType::Integer)],
                    Some(32),
                    I18nLocaleMessageStatus::Locked,
                    I18nLocaleMessageProtectionPolicy::LockContent,
                ),
                sample_msg(
                    "hud.cooldown",
                    "Cooldown: {sec}s",
                    &[],
                    &[("sec", I18nLocalePlaceholderType::String)],
                    Some(32),
                    I18nLocaleMessageStatus::Reviewed,
                    I18nLocaleMessageProtectionPolicy::Standard,
                ),
            ],
        )
        .expect("target");

        let patch = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            1,
            1,
            "guard-patch-01",
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("patch");
        assert_eq!(patch.stats.locked_messages_modified, 1);
        assert_eq!(patch.stats.placeholder_type_drifts, 1);
        assert_eq!(
            patch.preflight_audit.status,
            I18nLocaleCatalogDeltaAuditStatus::Warning
        );

        // 未审批时拦截占位符类型漂移
        assert!(matches!(
            apply_i18n_locale_catalog_delta_patch_to_catalog(&base, &patch, 2),
            Err(I18nLocaleCatalogDeltaPatchStoreError::PlaceholderTypeDrift { .. })
        ));

        // 仅审批占位符漂移仍拦截锁定文案
        let drift_only = I18nLocaleCatalogDeltaApprovalOptions::with_approved_placeholder_drifts([
            "hud.cooldown",
        ]);
        assert!(matches!(
            apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
                &base,
                &patch,
                2,
                &drift_only
            ),
            Err(I18nLocaleCatalogDeltaPatchStoreError::LockedMessageMutationUnapproved { .. })
        ));

        // 均审批后成功应用
        let mut both =
            I18nLocaleCatalogDeltaApprovalOptions::with_approved_locked_messages(["hud.kills"]);
        both.approved_placeholder_drift_keys
            .insert(String::from("hud.cooldown"));
        let applied =
            apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(&base, &patch, 2, &both)
                .expect("apply with approval");
        assert_eq!(applied.catalog_blake3_hex, target.catalog_blake3_hex);
    }

    #[test]
    fn unit_ron_and_json_roundtrip_into_and_reject_unknown_or_float() {
        let (base, target) = sample_catalog_pair();
        let patch = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            1,
            1,
            "roundtrip-01",
            BTreeSet::from([String::from("l10n")]),
            BTreeMap::from([(String::from("author"), String::from("persist-track"))]),
        )
        .expect("patch");

        let ron_text = to_canonical_i18n_locale_catalog_delta_patch_ron(&patch).expect("ron");
        assert!(!ron_text.contains("\r\n"));
        assert!(ron_text.ends_with('\n'));
        let mut ron_buf = String::from("stale-buffer");
        to_canonical_i18n_locale_catalog_delta_patch_ron_into(&patch, &mut ron_buf)
            .expect("ron_into");
        assert_eq!(ron_text, ron_buf);
        let parsed_ron =
            parse_i18n_locale_catalog_delta_patch_ron_str(&ron_text, "ron").expect("parse ron");
        assert_eq!(patch, parsed_ron);

        let json_text = to_canonical_i18n_locale_catalog_delta_patch_json(&patch).expect("json");
        assert!(!json_text.contains("\r\n"));
        assert!(json_text.ends_with('\n'));
        let mut json_buf = String::from("stale-buffer");
        to_canonical_i18n_locale_catalog_delta_patch_json_into(&patch, &mut json_buf)
            .expect("json_into");
        assert_eq!(json_text, json_buf);
        let parsed_json =
            parse_i18n_locale_catalog_delta_patch_json_str(&json_text, "json").expect("parse json");
        assert_eq!(patch, parsed_json);

        // 拒绝 JSON 浮点数与未知字段
        assert!(matches!(
            parse_i18n_locale_catalog_delta_patch_json_str(r#"{"schema_version": 1.5}"#, "float"),
            Err(I18nLocaleCatalogDeltaPatchStoreError::JsonCodec { .. })
        ));
        let unknown_json = json_text.replacen("{\n", "{\n  \"unknown_extra\": 1,\n", 1);
        assert!(matches!(
            parse_i18n_locale_catalog_delta_patch_json_str(&unknown_json, "unknown_json"),
            Err(I18nLocaleCatalogDeltaPatchStoreError::JsonCodec { .. })
        ));
        let unknown_ron = ron_text.replacen("(\n", "(\n    unknown_extra: 1,\n", 1);
        assert!(matches!(
            parse_i18n_locale_catalog_delta_patch_ron_str(&unknown_ron, "unknown_ron"),
            Err(I18nLocaleCatalogDeltaPatchStoreError::RonCodec { .. })
        ));
    }

    #[test]
    fn unit_store_atomic_fault_rollback_and_strict_backup_recovery() {
        let temp = TempDir::new().expect("tempdir");
        let store = I18nLocaleCatalogDeltaPatchStore::open(temp.path()).expect("open");
        let (base, target) = sample_catalog_pair();

        let p1 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            1,
            1,
            "patch-001",
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("p1");
        let r1 = store.save_snapshot(&p1).expect("save p1");
        assert_eq!(r1.snapshot_seq, 1);

        let p2 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            2,
            2,
            "patch-002",
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("p2");
        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                I18nLocaleCatalogDeltaPatchFaultInjection::FailBeforeReplace,
            ),
            Err(I18nLocaleCatalogDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("active"), Some(p1.clone()));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                I18nLocaleCatalogDeltaPatchFaultInjection::SimulateHalfWriteCrash,
            ),
            Err(I18nLocaleCatalogDeltaPatchStoreError::CrashSimulated { .. })
        ));
        assert!(store.load_active().is_err());

        // 严格主备恢复：隔离损坏主文件并从 .bak 恢复 p1
        let strict_rec = store.recover_from_backup_strict().expect("strict recover");
        assert_eq!(
            strict_rec.source,
            I18nLocaleCatalogDeltaPatchRecoverySource::BackupRestored
        );
        assert_eq!(strict_rec.quarantined_files.len(), 1);
        assert_eq!(store.load_active().expect("restored"), Some(p1));

        // 主备均损时返回明确可诊断 RecoveryFailed 错误
        fs::write(store.active_path(), b"broken primary").expect("corrupt primary");
        fs::write(store.active_backup_path(), b"broken backup").expect("corrupt backup");
        let err = store
            .recover_from_backup_strict()
            .expect_err("both corrupted must fail");
        assert!(matches!(
            err,
            I18nLocaleCatalogDeltaPatchStoreError::RecoveryFailed {
                quarantined_count: 2,
                ..
            }
        ));
    }
}
