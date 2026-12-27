//! Mod 本地化覆写层增量补丁原子存储引擎（Spec #297 / Spec #293）。
//!
//! 本模块提供确定性、零墙钟、零浮点、抗崩溃的 Mod 本地化覆写层增量补丁持久化、
//! 增量合并预演、命名空间/键名锁定保护策略与占位符契约校验、有界历史回滚、
//! 两版补丁差异对比与多级损坏隔离自愈能力：
//! - 严格强类型数据模型（[`ModI18nOverlayDeltaPatchSnapshot`]、[`ModI18nOverlayManifestSnapshot`]、
//!   [`ModI18nOverlayLayerRecord`]、[`ModI18nOverlayLayerDelta`]、[`ModI18nOverlayEntryDelta`]、
//!   [`ModI18nOverlayPolicyDelta`]、[`ModI18nOverlayPlaceholderContractDelta`]、
//!   [`ModI18nOverlayDeltaPreflightAudit`]），与 `unbound-engine-assets::mod_i18n_overlay_delta_patch`
//!   契约无缝对齐，全程采用 `BTreeMap`/`BTreeSet` 与规范升序列表，强制
//!   `#[serde(deny_unknown_fields)]`、显式 `schema_version`、逻辑补丁版本号
//!   `logical_patch_version` 与单调逻辑序号 `snapshot_seq`；
//! - 双层域分离 BLAKE3 防篡改校验：业务载荷摘要（`payload_blake3_hex`）与存储信封
//!   完整性摘要（`content_blake3_hex`），外加清单快照摘要（`manifest_blake3_hex`）与
//!   差异报告摘要（`diff_blake3_hex`）；
//! - 增量合并与前置条件校验（[`apply_mod_i18n_overlay_delta_patch_to_manifest`]、
//!   [`apply_mod_i18n_overlay_delta_patch_to_manifest_with_options`]）：严格校验基线
//!   清单标识、默认语种、基线摘要、合法 BCP-47 语种标签、非空键名、占位符契约一致性，
//!   以及 `Protected` / `Immutable` 命名空间与键名越权覆写审批门禁，非法输入零副作用拒绝；
//! - 原子落盘与有界历史环（[`ModI18nOverlayDeltaPatchStore`]）：`.tmp` 写入 + `sync_all` +
//!   `.bak` 备份 + 原子替换 + 回读校验，支持故障注入回滚、`patch_id` 唯一性校验与
//!   超限历史按最旧序号确定性裁剪；
//! - 多级自愈隔离恢复：主文件损坏时自动隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 ->
//!   安全空状态自愈（[`ModI18nOverlayDeltaPatchStore::recover`]、
//!   [`ModI18nOverlayDeltaPatchStore::load_active_safe`]），同时提供严格主备恢复接口
//!   （[`ModI18nOverlayDeltaPatchStore::recover_from_backup_strict`]），主备均损时返回明确可诊断错误；
//! - 支持按逻辑序号或 `patch_id` 检视历史快照、确定性回滚与两版补丁结构化差异对比
//!   （[`diff_mod_i18n_overlay_delta_patch_snapshots`]）；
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

/// Mod 本地化覆写层增量补丁快照当前支持的模式版本号。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认 Mod 本地化覆写层增量补丁存储子目录名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_i18n_overlay_delta_patches";

/// 当前生效的 Mod 本地化覆写层增量补丁快照文件名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_i18n_overlay_delta_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_FILE_EXTENSION: &str = ".mod_i18n_overlay_patch.ron";

/// 原子替换备份文件后缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 补丁业务载荷 BLAKE3 域隔离前缀（与序号/信封元数据无关）。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-i18n-overlay-delta-patch-payload:v1\0";

/// 补丁快照信封整体完整性 BLAKE3 域隔离前缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-i18n-overlay-delta-patch-snapshot:v1\0";

/// Mod 本地化覆写层清单快照 BLAKE3 域隔离前缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-i18n-overlay-manifest-snapshot:v1\0";

/// 两版补丁差异报告 BLAKE3 域隔离前缀。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-i18n-overlay-delta-patch-diff:v1\0";

/// 单份补丁允许的最大增量条目数。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS: usize = 8192;

/// 单条文案允许的最大命名占位符数量。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PLACEHOLDERS: usize = 32;

/// 单条覆写文本最大字节数。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_TEXT_LEN: usize = 4096;

/// 默认有界历史版本保留上限。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 补丁标识符最小长度。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MIN_PATCH_ID_LEN: usize = 2;

/// 补丁标识符最大长度。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PATCH_ID_LEN: usize = 64;

/// 预检审计发现条目最大数量。
pub const MOD_I18N_OVERLAY_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 1024;

const MANIFEST_ID_MIN_LEN: usize = 2;
const MANIFEST_ID_MAX_LEN: usize = 64;
const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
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

/// Mod 本地化覆写层增量补丁存储引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaPatchStoreError {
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
    /// 清单标识符非法。
    InvalidManifestId {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        manifest_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// Mod 标识符非法。
    InvalidModId {
        /// 原始非法值。
        mod_id: String,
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
    /// 本地化键名或命名空间非法。
    InvalidMessageKey {
        /// 原始非法键名。
        key: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 覆写文本或备注内容非法。
    InvalidOverlayText {
        /// 关联键名或上下文。
        key: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 覆写文本中存在格式错误的占位符语法。
    MalformedPlaceholder {
        /// 所属键名。
        message_key: String,
        /// 关联上下文（例如 `mod_id/locale`）。
        context: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 覆写文本缺少契约声明的命名占位符。
    MissingPlaceholder {
        /// 所属键名。
        message_key: String,
        /// 关联上下文（例如 `mod_id/locale`）。
        context: String,
        /// 缺失的占位符名称。
        placeholder: String,
    },
    /// 覆写文本出现了契约未声明的多余命名占位符。
    UnexpectedPlaceholder {
        /// 所属键名。
        message_key: String,
        /// 关联上下文（例如 `mod_id/locale`）。
        context: String,
        /// 多余的占位符名称。
        placeholder: String,
    },
    /// 受保护或不可变命名空间/键名未经审批尝试覆写或降级保护策略。
    LockedOverlayMutationUnapproved {
        /// 关联目标（键名或命名空间）。
        target: String,
        /// 生效保护策略。
        policy: ModI18nOverlayLockPolicy,
        /// 尝试执行的操作类型。
        op: ModI18nOverlayDeltaOpKind,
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
    /// 增量操作载荷语义非法。
    InvalidDeltaOperation {
        /// 涉及目标标识。
        target: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 存在重复的增量目标键。
    DuplicateDeltaKey {
        /// 字段类别。
        field: &'static str,
        /// 重复键名。
        key: String,
    },
    /// 增量或发现列表未按规范字典序严格递增排列。
    DeltasNotCanonical {
        /// 字段类别。
        field: &'static str,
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

impl fmt::Display for ModI18nOverlayDeltaPatchStoreError {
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
            Self::InvalidManifestId {
                field,
                manifest_id,
                reason,
            } => write!(
                f,
                "invalid manifest_id `{manifest_id}` in `{field}`: {reason}"
            ),
            Self::InvalidModId { mod_id, reason } => {
                write!(f, "invalid mod_id `{mod_id}`: {reason}")
            }
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => write!(f, "invalid locale `{locale}` in `{field}`: {reason}"),
            Self::InvalidMessageKey { key, reason } => {
                write!(f, "invalid message key/namespace `{key}`: {reason}")
            }
            Self::InvalidOverlayText { key, reason } => {
                write!(f, "invalid overlay text for `{key}`: {reason}")
            }
            Self::MalformedPlaceholder {
                message_key,
                context,
                reason,
            } => write!(
                f,
                "malformed placeholder in `{message_key}` ({context}): {reason}"
            ),
            Self::MissingPlaceholder {
                message_key,
                context,
                placeholder,
            } => write!(
                f,
                "overlay `{message_key}` ({context}) is missing required placeholder `{{{placeholder}}}`"
            ),
            Self::UnexpectedPlaceholder {
                message_key,
                context,
                placeholder,
            } => write!(
                f,
                "overlay `{message_key}` ({context}) contains undeclared placeholder `{{{placeholder}}}`"
            ),
            Self::LockedOverlayMutationUnapproved {
                target,
                policy,
                op,
                reason,
            } => write!(
                f,
                "unapproved {} on locked overlay target `{target}` (policy `{}`): {reason}",
                op.as_str(),
                policy.as_str()
            ),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid BLAKE3 hex digest in `{field}`: `{value}` (expected 64 lowercase hex chars)"
            ),
            Self::InvalidDeltaOperation { target, reason } => {
                write!(f, "invalid delta operation for `{target}`: {reason}")
            }
            Self::DuplicateDeltaKey { field, key } => {
                write!(f, "duplicate delta key `{key}` in `{field}`")
            }
            Self::DeltasNotCanonical {
                field,
                previous_key,
                out_of_order_key,
            } => write!(
                f,
                "deltas in `{field}` are not in canonical ascending order: `{previous_key}` precedes `{out_of_order_key}`"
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
                "mod i18n overlay delta patch snapshot sequence {sequence} not found"
            ),
            Self::PatchIdNotFound { patch_id } => {
                write!(f, "mod i18n overlay delta patch `{patch_id}` not found")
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

impl std::error::Error for ModI18nOverlayDeltaPatchStoreError {}

/// 命名空间或键名锁定保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModI18nOverlayLockPolicy {
    /// 未锁定，允许任意 Mod 覆写。
    Unlocked,
    /// 受保护，需显式审批白名单或策略放行才允许覆写或降级保护。
    Protected,
    /// 不可变锁定，默认禁止任何 Mod 覆写或降级，仅当显式启用不可变审批覆盖时允许。
    Immutable,
}

impl ModI18nOverlayLockPolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "Unlocked",
            Self::Protected => "Protected",
            Self::Immutable => "Immutable",
        }
    }

    /// 判断该策略是否启用了锁定保护门禁。
    #[must_use]
    pub const fn is_locked(self) -> bool {
        !matches!(self, Self::Unlocked)
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Unlocked => 1,
            Self::Protected => 2,
            Self::Immutable => 3,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        match raw {
            "Unlocked" => Ok(Self::Unlocked),
            "Protected" => Ok(Self::Protected),
            "Immutable" => Ok(Self::Immutable),
            other => Err(json_err(
                context,
                format!("unknown ModI18nOverlayLockPolicy `{other}`"),
            )),
        }
    }
}

/// 保护策略作用域类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModI18nOverlayPolicyTargetKind {
    /// 命名空间前缀级锁定策略（匹配自身及 `<ns>.*`）。
    Namespace,
    /// 精确文案键级锁定策略。
    Key,
}

impl ModI18nOverlayPolicyTargetKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Namespace => "Namespace",
            Self::Key => "Key",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Namespace => 1,
            Self::Key => 2,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        match raw {
            "Namespace" => Ok(Self::Namespace),
            "Key" => Ok(Self::Key),
            other => Err(json_err(
                context,
                format!("unknown ModI18nOverlayPolicyTargetKind `{other}`"),
            )),
        }
    }
}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModI18nOverlayDeltaOpKind {
    /// 新增条目。
    Add,
    /// 修改已有条目。
    Modify,
    /// 移除已有条目。
    Remove,
}

impl ModI18nOverlayDeltaOpKind {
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

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        match raw {
            "Add" | "add" => Ok(Self::Add),
            "Modify" | "modify" => Ok(Self::Modify),
            "Remove" | "remove" => Ok(Self::Remove),
            other => Err(json_err(
                context,
                format!("unknown ModI18nOverlayDeltaOpKind `{other}`"),
            )),
        }
    }
}

/// 单个 Mod 的本地化覆写层持久化记录（含优先级与多语种覆写映射）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayLayerRecord {
    /// 规范化 Mod 唯一标识符。
    pub mod_id: String,
    /// Mod 本地化覆写层优先级（整数，数值越高优先级越高）。
    pub priority: i32,
    /// 按规范化 BCP-47 语种 -> `message_key` -> 覆写文本组织的确定性映射。
    pub locales: BTreeMap<String, BTreeMap<String, String>>,
    /// 可选人工备注说明。
    pub notes: String,
}

impl ModI18nOverlayLayerRecord {
    /// 构造并规范化校验单个 Mod 的本地化覆写层记录。
    pub fn new(
        mod_id: impl Into<String>,
        priority: i32,
        locales: BTreeMap<String, BTreeMap<String, String>>,
        notes: impl Into<String>,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        let mod_id = mod_id.into();
        validate_mod_i18n_overlay_mod_id(&mod_id)?;
        let mut normalized_locales: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for (raw_locale, entries) in locales {
            let norm_locale = normalize_locale("layer.locale", &raw_locale)?;
            let target_map = normalized_locales.entry(norm_locale).or_default();
            for (key, raw_text) in entries {
                validate_mod_i18n_overlay_key(&key)?;
                let text = normalize_trimmed(&raw_text);
                validate_overlay_text_syntax(&key, &mod_id, &text)?;
                target_map.insert(key, text);
            }
        }
        let record = Self {
            mod_id,
            priority,
            locales: normalized_locales,
            notes: normalize_trimmed(&notes.into()),
        };
        record.validate()?;
        Ok(record)
    }

    /// 校验 Mod 层标识符、所有 BCP-47 语种标签、键名、文本与备注合法性。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        validate_mod_i18n_overlay_mod_id(&self.mod_id)?;
        for (locale, entries) in &self.locales {
            validate_canonical_locale("layer.locale", locale)?;
            for (key, text) in entries {
                validate_mod_i18n_overlay_key(key)?;
                let ctx = format!("{}/{locale}", self.mod_id);
                validate_overlay_text_syntax(key, &ctx, text)?;
            }
        }
        validate_notes(&self.mod_id, &self.notes)?;
        Ok(())
    }
}

/// 持久化层 Mod 本地化覆写清单完整快照（与增量补丁前置基底校验和增量应用直接对接）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayManifestSnapshot {
    /// 模式版本号（固定为 [`MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 清单唯一标识符。
    pub manifest_id: String,
    /// 默认回退语种（规范化 BCP-47）。
    pub default_locale: String,
    /// 按 `mod_id` 升序映射的 Mod 本地化覆写层表。
    pub mod_layers: BTreeMap<String, ModI18nOverlayLayerRecord>,
    /// 命名空间级锁定保护策略表（例如 `"core"` -> `Immutable`）。
    pub namespace_policies: BTreeMap<String, ModI18nOverlayLockPolicy>,
    /// 精确键名级锁定保护策略表（例如 `"ui.title"` -> `Protected`）。
    pub key_policies: BTreeMap<String, ModI18nOverlayLockPolicy>,
    /// 键名占位符契约元数据（`message_key` -> 必须完全匹配的命名占位符集合）。
    pub placeholder_contracts: BTreeMap<String, BTreeSet<String>>,
    /// 确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 清单内容域分离 BLAKE3 摘要（64 位小写十六进制）。
    pub manifest_blake3_hex: String,
}

impl ModI18nOverlayManifestSnapshot {
    /// 构造并校验一份 Mod 本地化覆写清单快照。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        manifest_id: impl Into<String>,
        default_locale: impl AsRef<str>,
        mod_layers: impl IntoIterator<Item = ModI18nOverlayLayerRecord>,
        namespace_policies: BTreeMap<String, ModI18nOverlayLockPolicy>,
        key_policies: BTreeMap<String, ModI18nOverlayLockPolicy>,
        placeholder_contracts: BTreeMap<String, BTreeSet<String>>,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        Self::with_metadata(
            snapshot_seq,
            manifest_id,
            default_locale,
            mod_layers,
            namespace_policies,
            key_policies,
            placeholder_contracts,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造附带标签与扩展元数据的 Mod 本地化覆写清单快照。
    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        snapshot_seq: u64,
        manifest_id: impl Into<String>,
        default_locale: impl AsRef<str>,
        mod_layers: impl IntoIterator<Item = ModI18nOverlayLayerRecord>,
        namespace_policies: BTreeMap<String, ModI18nOverlayLockPolicy>,
        key_policies: BTreeMap<String, ModI18nOverlayLockPolicy>,
        placeholder_contracts: BTreeMap<String, BTreeSet<String>>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        if snapshot_seq == 0 {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let manifest_id = manifest_id.into();
        validate_mod_i18n_overlay_manifest_id("manifest_id", &manifest_id)?;
        let default_locale = normalize_locale("default_locale", default_locale.as_ref())?;
        validate_tags_and_metadata(&tags, &metadata)?;

        let mut layers_map = BTreeMap::new();
        for layer in mod_layers {
            layer.validate()?;
            let id = layer.mod_id.clone();
            if layers_map.insert(id.clone(), layer).is_some() {
                return Err(ModI18nOverlayDeltaPatchStoreError::DuplicateDeltaKey {
                    field: "mod_layers",
                    key: id,
                });
            }
        }

        let mut snapshot = Self {
            schema_version: MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            manifest_id,
            default_locale,
            mod_layers: layers_map,
            namespace_policies,
            key_policies,
            placeholder_contracts,
            tags,
            metadata,
            manifest_blake3_hex: String::new(),
        };
        snapshot.manifest_blake3_hex = snapshot.compute_manifest_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算指定键名在当前清单下生效的最高锁定保护策略（综合命名空间前缀策略与精确键名策略）。
    #[must_use]
    pub fn effective_lock_policy_for_key(&self, message_key: &str) -> ModI18nOverlayLockPolicy {
        effective_lock_policy(&self.namespace_policies, &self.key_policies, message_key)
    }

    /// 计算清单内容的域分离 BLAKE3 摘要（与 `snapshot_seq`/信封标签无关）。
    #[must_use]
    pub fn compute_manifest_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_I18N_OVERLAY_DELTA_PATCH_MANIFEST_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.manifest_id);
        hash_str(&mut hasher, &self.default_locale);

        hash_usize(&mut hasher, self.mod_layers.len());
        for (mod_id, layer) in &self.mod_layers {
            hash_str(&mut hasher, mod_id);
            hash_i32(&mut hasher, layer.priority);
            hash_str(&mut hasher, &layer.notes);
            hash_usize(&mut hasher, layer.locales.len());
            for (locale, entries) in &layer.locales {
                hash_str(&mut hasher, locale);
                hash_usize(&mut hasher, entries.len());
                for (key, text) in entries {
                    hash_str(&mut hasher, key);
                    hash_str(&mut hasher, text);
                }
            }
        }

        hash_usize(&mut hasher, self.namespace_policies.len());
        for (ns, policy) in &self.namespace_policies {
            hash_str(&mut hasher, ns);
            hasher.update(&[policy.digest_tag()]);
        }

        hash_usize(&mut hasher, self.key_policies.len());
        for (key, policy) in &self.key_policies {
            hash_str(&mut hasher, key);
            hasher.update(&[policy.digest_tag()]);
        }

        hash_usize(&mut hasher, self.placeholder_contracts.len());
        for (key, placeholders) in &self.placeholder_contracts {
            hash_str(&mut hasher, key);
            hash_placeholder_set(&mut hasher, placeholders);
        }

        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验清单快照的全部结构、保护策略、占位符契约一致性及域分离 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        if self.schema_version != MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModI18nOverlayDeltaPatchStoreError::UnsupportedSchemaVersion {
                    kind: "ModI18nOverlayManifestSnapshot",
                    found: self.schema_version,
                    expected: MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        if self.snapshot_seq == 0 {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        validate_mod_i18n_overlay_manifest_id("manifest_id", &self.manifest_id)?;
        validate_canonical_locale("default_locale", &self.default_locale)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        for ns in self.namespace_policies.keys() {
            validate_mod_i18n_overlay_key(ns)?;
        }
        for key in self.key_policies.keys() {
            validate_mod_i18n_overlay_key(key)?;
        }
        for (key, placeholders) in &self.placeholder_contracts {
            validate_mod_i18n_overlay_key(key)?;
            validate_placeholder_contract_set(key, placeholders)?;
        }

        let mut total_entries = 0_usize;
        for (mod_id, layer) in &self.mod_layers {
            validate_mod_i18n_overlay_mod_id(mod_id)?;
            layer.validate()?;
            if mod_id != &layer.mod_id {
                return Err(ModI18nOverlayDeltaPatchStoreError::InvalidModId {
                    mod_id: mod_id.clone(),
                    reason: format!(
                        "map key `{mod_id}` does not match layer.mod_id `{}`",
                        layer.mod_id
                    ),
                });
            }
            for (locale, entries) in &layer.locales {
                total_entries = total_entries.saturating_add(entries.len());
                if total_entries > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS {
                    return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
                        field: "mod_layers.entries",
                        actual: total_entries,
                        max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS,
                    });
                }
                for (key, text) in entries {
                    if let Some(contract) = self.placeholder_contracts.get(key) {
                        let ctx = format!("{mod_id}/{locale}");
                        verify_text_matches_placeholder_contract(key, &ctx, text, contract)?;
                    }
                }
            }
        }

        validate_digest_hex("manifest_blake3_hex", &self.manifest_blake3_hex)?;
        let expected = self.compute_manifest_blake3_hex();
        if self.manifest_blake3_hex != expected {
            return Err(ModI18nOverlayDeltaPatchStoreError::IntegrityMismatch {
                context: format!("manifest `{}` manifest_blake3_hex", self.manifest_id),
                expected,
                actual: self.manifest_blake3_hex.clone(),
            });
        }
        Ok(())
    }
}

/// 单条 Mod 覆写层元信息（优先级与备注）增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayLayerDelta {
    /// 规范化 Mod 唯一标识符。
    pub mod_id: String,
    /// 增量操作类别。
    pub op: ModI18nOverlayDeltaOpKind,
    /// 基线优先级（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_priority: Option<i32>,
    /// 目标优先级（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_priority: Option<i32>,
    /// 基线备注（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_notes: Option<String>,
    /// 目标备注（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_notes: Option<String>,
}

impl ModI18nOverlayLayerDelta {
    /// 构造并校验一条 Mod 覆写层增量记录。
    pub fn new(
        mod_id: impl Into<String>,
        op: ModI18nOverlayDeltaOpKind,
        base_priority: Option<i32>,
        target_priority: Option<i32>,
        base_notes: Option<String>,
        target_notes: Option<String>,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        let delta = Self {
            mod_id: mod_id.into(),
            op,
            base_priority,
            target_priority,
            base_notes: base_notes.map(|s| normalize_trimmed(&s)),
            target_notes: target_notes.map(|s| normalize_trimmed(&s)),
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验层增量操作语义合法性。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        validate_mod_i18n_overlay_mod_id(&self.mod_id)?;
        if let Some(notes) = self.base_notes.as_deref() {
            validate_notes(&self.mod_id, notes)?;
        }
        if let Some(notes) = self.target_notes.as_deref() {
            validate_notes(&self.mod_id, notes)?;
        }
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if self.base_priority.is_some()
                    || self.base_notes.is_some()
                    || self.target_priority.is_none()
                    || self.target_notes.is_none()
                {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.mod_id.clone(),
                        reason: String::from("Add layer delta requires base=None and target=Some"),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                if self.base_priority.is_none()
                    || self.base_notes.is_none()
                    || self.target_priority.is_none()
                    || self.target_notes.is_none()
                {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.mod_id.clone(),
                        reason: String::from(
                            "Modify layer delta requires both base and target priority/notes",
                        ),
                    });
                }
                if self.base_priority == self.target_priority
                    && self.base_notes == self.target_notes
                {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.mod_id.clone(),
                        reason: String::from("Modify layer delta must change priority or notes"),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if self.base_priority.is_none()
                    || self.base_notes.is_none()
                    || self.target_priority.is_some()
                    || self.target_notes.is_some()
                {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.mod_id.clone(),
                        reason: String::from(
                            "Remove layer delta requires base=Some and target=None",
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// 单条 Mod 语种本地化覆写条目增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayEntryDelta {
    /// 所属 Mod 标识符。
    pub mod_id: String,
    /// 规范化 BCP-47 语种标签。
    pub locale: String,
    /// 规范化本地化文案键名。
    pub message_key: String,
    /// 增量操作类别。
    pub op: ModI18nOverlayDeltaOpKind,
    /// 基线覆写文本（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_text: Option<String>,
    /// 目标覆写文本（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_text: Option<String>,
}

impl ModI18nOverlayEntryDelta {
    /// 构造并规范化校验一条 Mod 本地化覆写条目增量记录。
    pub fn new(
        mod_id: impl Into<String>,
        locale: impl AsRef<str>,
        message_key: impl Into<String>,
        op: ModI18nOverlayDeltaOpKind,
        base_text: Option<String>,
        target_text: Option<String>,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        let locale = normalize_locale("entry_delta.locale", locale.as_ref())?;
        let delta = Self {
            mod_id: mod_id.into(),
            locale,
            message_key: message_key.into(),
            op,
            base_text: base_text.map(|s| normalize_trimmed(&s)),
            target_text: target_text.map(|s| normalize_trimmed(&s)),
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 返回规范化复合键字符串 `<mod_id>|<locale>|<message_key>`。
    #[must_use]
    pub fn composite_key(&self) -> String {
        format!("{}|{}|{}", self.mod_id, self.locale, self.message_key)
    }

    /// 校验条目增量合法性（Mod ID、BCP-47 语种、键名、占位符语法与操作语义）。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        validate_mod_i18n_overlay_mod_id(&self.mod_id)?;
        validate_canonical_locale("entry_delta.locale", &self.locale)?;
        validate_mod_i18n_overlay_key(&self.message_key)?;
        let ctx = format!("{}/{}", self.mod_id, self.locale);
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if self.base_text.is_some() {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from("Add entry delta requires base_text=None"),
                    });
                }
                let Some(target) = self.target_text.as_deref() else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from("Add entry delta requires target_text=Some"),
                    });
                };
                validate_overlay_text_syntax(&self.message_key, &ctx, target)?;
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_text.as_deref(), self.target_text.as_deref())
                else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from(
                            "Modify entry delta requires both base_text and target_text",
                        ),
                    });
                };
                validate_overlay_text_syntax(&self.message_key, &ctx, base)?;
                validate_overlay_text_syntax(&self.message_key, &ctx, target)?;
                if base == target {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from(
                            "Modify entry delta base_text and target_text must differ",
                        ),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if self.target_text.is_some() {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from("Remove entry delta requires target_text=None"),
                    });
                }
                let Some(base) = self.base_text.as_deref() else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from("Remove entry delta requires base_text=Some"),
                    });
                };
                validate_overlay_text_syntax(&self.message_key, &ctx, base)?;
            }
        }
        Ok(())
    }
}

/// 单条命名空间或键名锁定保护策略增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayPolicyDelta {
    /// 保护作用域类别（命名空间或精确键名）。
    pub target_kind: ModI18nOverlayPolicyTargetKind,
    /// 目标命名空间前缀或文案键名。
    pub target: String,
    /// 增量操作类别。
    pub op: ModI18nOverlayDeltaOpKind,
    /// 基线锁定策略（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_policy: Option<ModI18nOverlayLockPolicy>,
    /// 目标锁定策略（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_policy: Option<ModI18nOverlayLockPolicy>,
}

impl ModI18nOverlayPolicyDelta {
    /// 构造并校验一条保护策略增量记录。
    pub fn new(
        target_kind: ModI18nOverlayPolicyTargetKind,
        target: impl Into<String>,
        op: ModI18nOverlayDeltaOpKind,
        base_policy: Option<ModI18nOverlayLockPolicy>,
        target_policy: Option<ModI18nOverlayLockPolicy>,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        let delta = Self {
            target_kind,
            target: target.into(),
            op,
            base_policy,
            target_policy,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 返回规范化复合键 `<kind>:<target>`。
    #[must_use]
    pub fn composite_key(&self) -> String {
        format!("{}:{}", self.target_kind.as_str(), self.target)
    }

    /// 校验保护策略增量合法性。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        validate_mod_i18n_overlay_key(&self.target)?;
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if self.base_policy.is_some() || self.target_policy.is_none() {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from(
                            "Add policy delta requires base_policy=None and target_policy=Some",
                        ),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let (Some(base), Some(target)) = (self.base_policy, self.target_policy) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from(
                            "Modify policy delta requires both base_policy and target_policy",
                        ),
                    });
                };
                if base == target {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from("Modify policy delta must change lock policy"),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if self.base_policy.is_none() || self.target_policy.is_some() {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.composite_key(),
                        reason: String::from(
                            "Remove policy delta requires base_policy=Some and target_policy=None",
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// 单条键名占位符契约元数据增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayPlaceholderContractDelta {
    /// 关联文案键名。
    pub message_key: String,
    /// 增量操作类别。
    pub op: ModI18nOverlayDeltaOpKind,
    /// 基线占位符集合（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_placeholders: Option<BTreeSet<String>>,
    /// 目标占位符集合（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_placeholders: Option<BTreeSet<String>>,
}

impl ModI18nOverlayPlaceholderContractDelta {
    /// 构造并校验一条占位符契约增量记录。
    pub fn new(
        message_key: impl Into<String>,
        op: ModI18nOverlayDeltaOpKind,
        base_placeholders: Option<BTreeSet<String>>,
        target_placeholders: Option<BTreeSet<String>>,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        let delta = Self {
            message_key: message_key.into(),
            op,
            base_placeholders,
            target_placeholders,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验占位符契约增量合法性。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        validate_mod_i18n_overlay_key(&self.message_key)?;
        if let Some(base) = self.base_placeholders.as_ref() {
            validate_placeholder_contract_set(&self.message_key, base)?;
        }
        if let Some(target) = self.target_placeholders.as_ref() {
            validate_placeholder_contract_set(&self.message_key, target)?;
        }
        match self.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if self.base_placeholders.is_some() || self.target_placeholders.is_none() {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.message_key.clone(),
                        reason: String::from(
                            "Add placeholder contract delta requires base=None and target=Some",
                        ),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let (Some(base), Some(target)) = (
                    self.base_placeholders.as_ref(),
                    self.target_placeholders.as_ref(),
                ) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.message_key.clone(),
                        reason: String::from(
                            "Modify placeholder contract delta requires both base and target",
                        ),
                    });
                };
                if base == target {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.message_key.clone(),
                        reason: String::from(
                            "Modify placeholder contract delta must change placeholder set",
                        ),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if self.base_placeholders.is_none() || self.target_placeholders.is_some() {
                    return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDeltaOperation {
                        target: self.message_key.clone(),
                        reason: String::from(
                            "Remove placeholder contract delta requires base=Some and target=None",
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Mod 本地化覆写层增量补丁确定性统计摘要（纯整数，零浮点）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaPatchStats {
    /// 新增 Mod 覆写层数。
    pub layers_added: u64,
    /// 修改 Mod 覆写层数。
    pub layers_modified: u64,
    /// 移除 Mod 覆写层数。
    pub layers_removed: u64,
    /// 新增语种覆写条目数。
    pub entries_added: u64,
    /// 修改语种覆写条目数。
    pub entries_modified: u64,
    /// 移除语种覆写条目数。
    pub entries_removed: u64,
    /// 新增保护策略条目数。
    pub policies_added: u64,
    /// 修改保护策略条目数。
    pub policies_modified: u64,
    /// 移除保护策略条目数。
    pub policies_removed: u64,
    /// 新增占位符契约条目数。
    pub contracts_added: u64,
    /// 修改占位符契约条目数。
    pub contracts_modified: u64,
    /// 移除占位符契约条目数。
    pub contracts_removed: u64,
    /// `manifest_id` 是否变化。
    pub manifest_id_changed: bool,
    /// `default_locale` 是否变化。
    pub default_locale_changed: bool,
}

impl ModI18nOverlayDeltaPatchStats {
    /// 返回全部增量条目总数。
    #[must_use]
    pub const fn total_delta_count(&self) -> u64 {
        self.layers_added
            .saturating_add(self.layers_modified)
            .saturating_add(self.layers_removed)
            .saturating_add(self.entries_added)
            .saturating_add(self.entries_modified)
            .saturating_add(self.entries_removed)
            .saturating_add(self.policies_added)
            .saturating_add(self.policies_modified)
            .saturating_add(self.policies_removed)
            .saturating_add(self.contracts_added)
            .saturating_add(self.contracts_modified)
            .saturating_add(self.contracts_removed)
    }

    /// 根据各类增量列表与清单头变更确定性计算统计摘要。
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn compute(
        base_manifest_id: &str,
        target_manifest_id: &str,
        base_default_locale: &str,
        target_default_locale: &str,
        layer_deltas: &[ModI18nOverlayLayerDelta],
        entry_deltas: &[ModI18nOverlayEntryDelta],
        policy_deltas: &[ModI18nOverlayPolicyDelta],
        contract_deltas: &[ModI18nOverlayPlaceholderContractDelta],
    ) -> Self {
        let mut stats = Self {
            manifest_id_changed: base_manifest_id != target_manifest_id,
            default_locale_changed: base_default_locale != target_default_locale,
            ..Self::default()
        };
        for d in layer_deltas {
            match d.op {
                ModI18nOverlayDeltaOpKind::Add => stats.layers_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => stats.layers_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => stats.layers_removed += 1,
            }
        }
        for d in entry_deltas {
            match d.op {
                ModI18nOverlayDeltaOpKind::Add => stats.entries_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => stats.entries_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => stats.entries_removed += 1,
            }
        }
        for d in policy_deltas {
            match d.op {
                ModI18nOverlayDeltaOpKind::Add => stats.policies_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => stats.policies_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => stats.policies_removed += 1,
            }
        }
        for d in contract_deltas {
            match d.op {
                ModI18nOverlayDeltaOpKind::Add => stats.contracts_added += 1,
                ModI18nOverlayDeltaOpKind::Modify => stats.contracts_modified += 1,
                ModI18nOverlayDeltaOpKind::Remove => stats.contracts_removed += 1,
            }
        }
        stats
    }
}

/// 补丁预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModI18nOverlayDeltaAuditStatus {
    /// 通过预检，无告警或阻断项。
    Clean,
    /// 存在需审批放行的风险告警（例如触及受保护/不可变命名空间或策略降级）。
    Warning,
    /// 存在阻断性冲突或违规项，禁止直接应用。
    Blocked,
}

impl ModI18nOverlayDeltaAuditStatus {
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

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(json_err(
                context,
                format!("unknown ModI18nOverlayDeltaAuditStatus `{other}`"),
            )),
        }
    }
}

/// 单条补丁预检审计发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaAuditFinding {
    /// 机器可读审计规则代码。
    pub code: String,
    /// 发现项严重等级。
    pub severity: ModI18nOverlayDeltaAuditStatus,
    /// 关联的 Mod、命名空间或键名标识。
    pub target_key: String,
    /// 人类可读详情说明。
    pub detail: String,
}

/// 补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaPreflightAudit {
    /// 整体预检裁决状态。
    pub status: ModI18nOverlayDeltaAuditStatus,
    /// 规范升序排列的审计发现列表。
    pub findings: Vec<ModI18nOverlayDeltaAuditFinding>,
}

impl Default for ModI18nOverlayDeltaPreflightAudit {
    fn default() -> Self {
        Self {
            status: ModI18nOverlayDeltaAuditStatus::Clean,
            findings: Vec::new(),
        }
    }
}

impl ModI18nOverlayDeltaPreflightAudit {
    /// 校验预检审计报告字段合法性、规范顺序与状态一致性。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        if self.findings.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        let mut derived = ModI18nOverlayDeltaAuditStatus::Clean;
        for (idx, finding) in self.findings.iter().enumerate() {
            if finding.code.is_empty() || finding.code.len() > MAX_AUDIT_CODE_LEN {
                return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.code",
                    reason: format!("finding code length must be in 1..={MAX_AUDIT_CODE_LEN}"),
                });
            }
            if finding.detail.is_empty() || finding.detail.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.detail",
                    reason: format!("finding detail length must be in 1..={MAX_AUDIT_DETAIL_LEN}"),
                });
            }
            if finding.target_key.is_empty() || finding.target_key.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.target_key",
                    reason: format!(
                        "finding target_key length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                    ),
                });
            }
            if idx > 0 && self.findings[idx - 1] > *finding {
                return Err(ModI18nOverlayDeltaPatchStoreError::DeltasNotCanonical {
                    field: "preflight_audit.findings",
                    previous_key: self.findings[idx - 1].code.clone(),
                    out_of_order_key: finding.code.clone(),
                });
            }
            if finding.severity > derived {
                derived = finding.severity;
            }
        }
        if self.status < derived {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMetadataField {
                field: "preflight_audit.status",
                reason: format!(
                    "audit status {:?} is lower than highest finding severity {:?}",
                    self.status, derived
                ),
            });
        }
        Ok(())
    }
}

/// 增量应用审批门禁选项（控制 `Protected` / `Immutable` 命名空间与键名越权覆写审批）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaApprovalOptions {
    /// 是否全局放行 `Protected` 命名空间或键名的覆写与策略降级（默认 `false`）。
    pub allow_protected_override: bool,
    /// 已获审批允许覆写或策略降级的 `Protected` 命名空间前缀白名单。
    pub approved_protected_namespaces: BTreeSet<String>,
    /// 已获审批允许覆写或策略降级的 `Protected` 精确键名白名单。
    pub approved_protected_keys: BTreeSet<String>,
    /// 是否全局放行 `Immutable` 不可变目标的覆写与策略降级（默认 `false`）。
    pub allow_immutable_override: bool,
    /// 已获审批允许覆写受保护目标的信任 Mod 白名单（仅对 `Protected` 生效，不影响 `Immutable`）。
    pub approved_mods: BTreeSet<String>,
}

impl ModI18nOverlayDeltaApprovalOptions {
    /// 构造带指定 `Protected` 命名空间白名单的审批门禁选项。
    #[must_use]
    pub fn with_approved_protected_namespaces(
        namespaces: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            approved_protected_namespaces: namespaces.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// 构造带指定 `Protected` 精确键名白名单的审批门禁选项。
    #[must_use]
    pub fn with_approved_protected_keys(keys: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            approved_protected_keys: keys.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    fn is_entry_mutation_approved(
        &self,
        mod_id: &str,
        message_key: &str,
        policy: ModI18nOverlayLockPolicy,
    ) -> bool {
        match policy {
            ModI18nOverlayLockPolicy::Unlocked => true,
            ModI18nOverlayLockPolicy::Protected => {
                self.allow_protected_override
                    || self.approved_mods.contains(mod_id)
                    || self.approved_protected_keys.contains(message_key)
                    || self
                        .approved_protected_namespaces
                        .iter()
                        .any(|ns| key_matches_namespace(message_key, ns))
            }
            ModI18nOverlayLockPolicy::Immutable => self.allow_immutable_override,
        }
    }

    fn is_policy_downgrade_approved(
        &self,
        target_kind: ModI18nOverlayPolicyTargetKind,
        target: &str,
        base_policy: ModI18nOverlayLockPolicy,
    ) -> bool {
        match base_policy {
            ModI18nOverlayLockPolicy::Unlocked => true,
            ModI18nOverlayLockPolicy::Protected => {
                self.allow_protected_override
                    || match target_kind {
                        ModI18nOverlayPolicyTargetKind::Namespace => {
                            self.approved_protected_namespaces.contains(target)
                        }
                        ModI18nOverlayPolicyTargetKind::Key => {
                            self.approved_protected_keys.contains(target)
                                || self
                                    .approved_protected_namespaces
                                    .iter()
                                    .any(|ns| key_matches_namespace(target, ns))
                        }
                    }
            }
            ModI18nOverlayLockPolicy::Immutable => self.allow_immutable_override,
        }
    }
}

/// 构造 Mod 本地化覆写层增量补丁快照的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchBuildParams {
    /// 显式单调递增的逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 显式逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符（规范小写字母/数字/`._-`）。
    pub patch_id: String,
    /// 基线清单标识符。
    pub base_manifest_id: String,
    /// 目标清单标识符。
    pub target_manifest_id: String,
    /// 基线默认语种（BCP-47）。
    pub base_default_locale: String,
    /// 目标默认语种（BCP-47）。
    pub target_default_locale: String,
    /// 基线清单快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_manifest_blake3_hex: String,
    /// 目标清单快照 BLAKE3 摘要（64 位小写十六进制）。
    pub target_manifest_blake3_hex: String,
    /// Mod 覆写层元信息增量列表（构造时自动按 `mod_id` 规范排序）。
    pub layer_deltas: Vec<ModI18nOverlayLayerDelta>,
    /// Mod 语种覆写条目增量列表（构造时自动按 `(mod_id, locale, message_key)` 规范排序）。
    pub entry_deltas: Vec<ModI18nOverlayEntryDelta>,
    /// 命名空间/键名锁定保护策略增量列表（构造时自动按 `(target_kind, target)` 规范排序）。
    pub policy_deltas: Vec<ModI18nOverlayPolicyDelta>,
    /// 占位符契约元数据增量列表（构造时自动按 `message_key` 规范排序）。
    pub contract_deltas: Vec<ModI18nOverlayPlaceholderContractDelta>,
    /// 可选额外预检审计发现项。
    pub extra_audit_findings: Vec<ModI18nOverlayDeltaAuditFinding>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
}

/// 持久化落盘的 Mod 本地化覆写层增量补丁完整快照（带双层域分离 BLAKE3 摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaPatchSnapshot {
    /// 模式版本号（固定为 [`MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线清单标识符。
    pub base_manifest_id: String,
    /// 目标清单标识符。
    pub target_manifest_id: String,
    /// 基线默认语种（规范化 BCP-47）。
    pub base_default_locale: String,
    /// 目标默认语种（规范化 BCP-47）。
    pub target_default_locale: String,
    /// 基线清单快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_manifest_blake3_hex: String,
    /// 目标清单快照 BLAKE3 摘要（64 位小写十六进制）。
    pub target_manifest_blake3_hex: String,
    /// Mod 覆写层增量列表（按 `mod_id` 严格升序）。
    pub layer_deltas: Vec<ModI18nOverlayLayerDelta>,
    /// Mod 语种覆写条目增量列表（按 `(mod_id, locale, message_key)` 严格升序）。
    pub entry_deltas: Vec<ModI18nOverlayEntryDelta>,
    /// 命名空间/键名锁定保护策略增量列表（按 `(target_kind, target)` 严格升序）。
    pub policy_deltas: Vec<ModI18nOverlayPolicyDelta>,
    /// 占位符契约元数据增量列表（按 `message_key` 严格升序）。
    pub contract_deltas: Vec<ModI18nOverlayPlaceholderContractDelta>,
    /// 补丁确定性统计摘要。
    pub stats: ModI18nOverlayDeltaPatchStats,
    /// 补丁预检审计报告。
    pub preflight_audit: ModI18nOverlayDeltaPreflightAudit,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 摘要（覆盖补丁版本、清单头、基线/目标摘要、各类增量、统计与预检审计）。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要（覆盖 schema、序号、补丁标识、业务载荷摘要、标签与元数据）。
    pub content_blake3_hex: String,
}

impl ModI18nOverlayDeltaPatchSnapshot {
    /// 根据参数包构造规范化排序、完成预检审计并附带双层 BLAKE3 摘要的补丁快照（跨输入顺序确定性）。
    pub fn build(
        params: ModI18nOverlayDeltaPatchBuildParams,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        if params.snapshot_seq == 0 {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidSequence {
                sequence: params.snapshot_seq,
            });
        }
        if params.logical_patch_version == 0 {
            return Err(
                ModI18nOverlayDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: params.logical_patch_version,
                },
            );
        }
        let patch_id = validate_mod_i18n_overlay_delta_patch_id(&params.patch_id)?;
        validate_mod_i18n_overlay_manifest_id("base_manifest_id", &params.base_manifest_id)?;
        validate_mod_i18n_overlay_manifest_id("target_manifest_id", &params.target_manifest_id)?;
        let base_default_locale =
            normalize_locale("base_default_locale", &params.base_default_locale)?;
        let target_default_locale =
            normalize_locale("target_default_locale", &params.target_default_locale)?;
        validate_digest_hex("base_manifest_blake3_hex", &params.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &params.target_manifest_blake3_hex,
        )?;
        validate_tags_and_metadata(&params.tags, &params.metadata)?;

        let total_deltas = params
            .layer_deltas
            .len()
            .saturating_add(params.entry_deltas.len())
            .saturating_add(params.policy_deltas.len())
            .saturating_add(params.contract_deltas.len());
        if total_deltas > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS {
            return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS,
            });
        }

        let mut layer_deltas = params.layer_deltas;
        for d in &layer_deltas {
            d.validate()?;
        }
        layer_deltas.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));
        ensure_unique_sorted_layer_deltas(&layer_deltas)?;

        let mut entry_deltas = params.entry_deltas;
        for d in &entry_deltas {
            d.validate()?;
        }
        entry_deltas.sort_by(|a, b| {
            (&a.mod_id, &a.locale, &a.message_key).cmp(&(&b.mod_id, &b.locale, &b.message_key))
        });
        ensure_unique_sorted_entry_deltas(&entry_deltas)?;

        let mut policy_deltas = params.policy_deltas;
        for d in &policy_deltas {
            d.validate()?;
        }
        policy_deltas.sort_by(|a, b| (a.target_kind, &a.target).cmp(&(b.target_kind, &b.target)));
        ensure_unique_sorted_policy_deltas(&policy_deltas)?;

        let mut contract_deltas = params.contract_deltas;
        for d in &contract_deltas {
            d.validate()?;
        }
        contract_deltas.sort_by(|a, b| a.message_key.cmp(&b.message_key));
        ensure_unique_sorted_contract_deltas(&contract_deltas)?;

        let stats = ModI18nOverlayDeltaPatchStats::compute(
            &params.base_manifest_id,
            &params.target_manifest_id,
            &base_default_locale,
            &target_default_locale,
            &layer_deltas,
            &entry_deltas,
            &policy_deltas,
            &contract_deltas,
        );

        let mut findings = params.extra_audit_findings;
        collect_deterministic_policy_downgrade_findings(&policy_deltas, &mut findings);
        findings.sort();
        findings.dedup();
        let status = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(ModI18nOverlayDeltaAuditStatus::Clean);
        let preflight_audit = ModI18nOverlayDeltaPreflightAudit { status, findings };
        preflight_audit.validate()?;

        let mut snapshot = Self {
            schema_version: MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq: params.snapshot_seq,
            logical_patch_version: params.logical_patch_version,
            patch_id,
            base_manifest_id: params.base_manifest_id,
            target_manifest_id: params.target_manifest_id,
            base_default_locale,
            target_default_locale,
            base_manifest_blake3_hex: params.base_manifest_blake3_hex,
            target_manifest_blake3_hex: params.target_manifest_blake3_hex,
            layer_deltas,
            entry_deltas,
            policy_deltas,
            contract_deltas,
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

    /// 从两份完整 Mod 本地化覆写清单快照确定性规划并构造增量补丁快照。
    #[allow(clippy::too_many_arguments)]
    pub fn plan_from_manifests(
        base: &ModI18nOverlayManifestSnapshot,
        target: &ModI18nOverlayManifestSnapshot,
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;

        // 1. 规划 Mod 覆写层元信息增量
        let mut all_mods: BTreeSet<&str> = BTreeSet::new();
        all_mods.extend(base.mod_layers.keys().map(String::as_str));
        all_mods.extend(target.mod_layers.keys().map(String::as_str));

        let mut layer_deltas = Vec::new();
        let mut entry_deltas = Vec::new();
        for mod_id in all_mods {
            match (base.mod_layers.get(mod_id), target.mod_layers.get(mod_id)) {
                (None, Some(t)) => {
                    layer_deltas.push(ModI18nOverlayLayerDelta::new(
                        mod_id,
                        ModI18nOverlayDeltaOpKind::Add,
                        None,
                        Some(t.priority),
                        None,
                        Some(t.notes.clone()),
                    )?);
                    for (locale, entries) in &t.locales {
                        for (key, text) in entries {
                            entry_deltas.push(ModI18nOverlayEntryDelta::new(
                                mod_id,
                                locale,
                                key,
                                ModI18nOverlayDeltaOpKind::Add,
                                None,
                                Some(text.clone()),
                            )?);
                        }
                    }
                }
                (Some(b), None) => {
                    layer_deltas.push(ModI18nOverlayLayerDelta::new(
                        mod_id,
                        ModI18nOverlayDeltaOpKind::Remove,
                        Some(b.priority),
                        None,
                        Some(b.notes.clone()),
                        None,
                    )?);
                    for (locale, entries) in &b.locales {
                        for (key, text) in entries {
                            entry_deltas.push(ModI18nOverlayEntryDelta::new(
                                mod_id,
                                locale,
                                key,
                                ModI18nOverlayDeltaOpKind::Remove,
                                Some(text.clone()),
                                None,
                            )?);
                        }
                    }
                }
                (Some(b), Some(t)) => {
                    if b.priority != t.priority || b.notes != t.notes {
                        layer_deltas.push(ModI18nOverlayLayerDelta::new(
                            mod_id,
                            ModI18nOverlayDeltaOpKind::Modify,
                            Some(b.priority),
                            Some(t.priority),
                            Some(b.notes.clone()),
                            Some(t.notes.clone()),
                        )?);
                    }
                    let mut all_locales: BTreeSet<&str> = BTreeSet::new();
                    all_locales.extend(b.locales.keys().map(String::as_str));
                    all_locales.extend(t.locales.keys().map(String::as_str));
                    for locale in all_locales {
                        let b_map = b.locales.get(locale);
                        let t_map = t.locales.get(locale);
                        let mut all_keys: BTreeSet<&str> = BTreeSet::new();
                        if let Some(m) = b_map {
                            all_keys.extend(m.keys().map(String::as_str));
                        }
                        if let Some(m) = t_map {
                            all_keys.extend(m.keys().map(String::as_str));
                        }
                        for key in all_keys {
                            let b_txt = b_map.and_then(|m| m.get(key));
                            let t_txt = t_map.and_then(|m| m.get(key));
                            match (b_txt, t_txt) {
                                (None, Some(tv)) => {
                                    entry_deltas.push(ModI18nOverlayEntryDelta::new(
                                        mod_id,
                                        locale,
                                        key,
                                        ModI18nOverlayDeltaOpKind::Add,
                                        None,
                                        Some(tv.clone()),
                                    )?);
                                }
                                (Some(bv), Some(tv)) if bv != tv => {
                                    entry_deltas.push(ModI18nOverlayEntryDelta::new(
                                        mod_id,
                                        locale,
                                        key,
                                        ModI18nOverlayDeltaOpKind::Modify,
                                        Some(bv.clone()),
                                        Some(tv.clone()),
                                    )?);
                                }
                                (Some(bv), None) => {
                                    entry_deltas.push(ModI18nOverlayEntryDelta::new(
                                        mod_id,
                                        locale,
                                        key,
                                        ModI18nOverlayDeltaOpKind::Remove,
                                        Some(bv.clone()),
                                        None,
                                    )?);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                (None, None) => {}
            }
        }

        // 2. 规划保护策略增量（命名空间与精确键名）
        let mut policy_deltas = Vec::new();
        plan_policy_map_deltas(
            ModI18nOverlayPolicyTargetKind::Namespace,
            &base.namespace_policies,
            &target.namespace_policies,
            &mut policy_deltas,
        )?;
        plan_policy_map_deltas(
            ModI18nOverlayPolicyTargetKind::Key,
            &base.key_policies,
            &target.key_policies,
            &mut policy_deltas,
        )?;

        // 3. 规划占位符契约增量
        let mut contract_deltas = Vec::new();
        let mut all_contract_keys: BTreeSet<&str> = BTreeSet::new();
        all_contract_keys.extend(base.placeholder_contracts.keys().map(String::as_str));
        all_contract_keys.extend(target.placeholder_contracts.keys().map(String::as_str));
        for key in all_contract_keys {
            match (
                base.placeholder_contracts.get(key),
                target.placeholder_contracts.get(key),
            ) {
                (None, Some(tv)) => {
                    contract_deltas.push(ModI18nOverlayPlaceholderContractDelta::new(
                        key,
                        ModI18nOverlayDeltaOpKind::Add,
                        None,
                        Some(tv.clone()),
                    )?);
                }
                (Some(bv), Some(tv)) if bv != tv => {
                    contract_deltas.push(ModI18nOverlayPlaceholderContractDelta::new(
                        key,
                        ModI18nOverlayDeltaOpKind::Modify,
                        Some(bv.clone()),
                        Some(tv.clone()),
                    )?);
                }
                (Some(bv), None) => {
                    contract_deltas.push(ModI18nOverlayPlaceholderContractDelta::new(
                        key,
                        ModI18nOverlayDeltaOpKind::Remove,
                        Some(bv.clone()),
                        None,
                    )?);
                }
                _ => {}
            }
        }

        // 4. 收集涉及基线受保护/不可变目标覆写的预检告警
        let mut extra_audit_findings = Vec::new();
        for d in &entry_deltas {
            let eff = base.effective_lock_policy_for_key(&d.message_key);
            if eff.is_locked() {
                extra_audit_findings.push(ModI18nOverlayDeltaAuditFinding {
                    code: match eff {
                        ModI18nOverlayLockPolicy::Protected => {
                            String::from("PROTECTED_OVERLAY_MUTATION_REQUIRES_APPROVAL")
                        }
                        ModI18nOverlayLockPolicy::Immutable => {
                            String::from("IMMUTABLE_OVERLAY_MUTATION_REQUIRES_APPROVAL")
                        }
                        ModI18nOverlayLockPolicy::Unlocked => String::new(),
                    },
                    severity: ModI18nOverlayDeltaAuditStatus::Warning,
                    target_key: d.composite_key(),
                    detail: format!(
                        "{} on locked key `{}` (policy={}) requires explicit approval",
                        d.op.as_str(),
                        d.message_key,
                        eff.as_str()
                    ),
                });
            }
        }

        Self::build(ModI18nOverlayDeltaPatchBuildParams {
            snapshot_seq,
            logical_patch_version,
            patch_id: patch_id.into(),
            base_manifest_id: base.manifest_id.clone(),
            target_manifest_id: target.manifest_id.clone(),
            base_default_locale: base.default_locale.clone(),
            target_default_locale: target.default_locale.clone(),
            base_manifest_blake3_hex: base.manifest_blake3_hex.clone(),
            target_manifest_blake3_hex: target.manifest_blake3_hex.clone(),
            layer_deltas,
            entry_deltas,
            policy_deltas,
            contract_deltas,
            extra_audit_findings,
            tags,
            metadata,
        })
    }

    /// 计算业务载荷域隔离 BLAKE3 摘要（与 `snapshot_seq`/`patch_id`/信封标签无关）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_I18N_OVERLAY_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_manifest_id);
        hash_str(&mut hasher, &self.target_manifest_id);
        hash_str(&mut hasher, &self.base_default_locale);
        hash_str(&mut hasher, &self.target_default_locale);
        hash_str(&mut hasher, &self.base_manifest_blake3_hex);
        hash_str(&mut hasher, &self.target_manifest_blake3_hex);

        hash_usize(&mut hasher, self.layer_deltas.len());
        for d in &self.layer_deltas {
            hash_str(&mut hasher, &d.mod_id);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_i32(&mut hasher, d.base_priority);
            hash_opt_i32(&mut hasher, d.target_priority);
            hash_opt_str(&mut hasher, d.base_notes.as_deref());
            hash_opt_str(&mut hasher, d.target_notes.as_deref());
        }

        hash_usize(&mut hasher, self.entry_deltas.len());
        for d in &self.entry_deltas {
            hash_str(&mut hasher, &d.mod_id);
            hash_str(&mut hasher, &d.locale);
            hash_str(&mut hasher, &d.message_key);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_str(&mut hasher, d.base_text.as_deref());
            hash_opt_str(&mut hasher, d.target_text.as_deref());
        }

        hash_usize(&mut hasher, self.policy_deltas.len());
        for d in &self.policy_deltas {
            hasher.update(&[d.target_kind.digest_tag()]);
            hash_str(&mut hasher, &d.target);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_lock_policy(&mut hasher, d.base_policy);
            hash_opt_lock_policy(&mut hasher, d.target_policy);
        }

        hash_usize(&mut hasher, self.contract_deltas.len());
        for d in &self.contract_deltas {
            hash_str(&mut hasher, &d.message_key);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_placeholder_set(&mut hasher, d.base_placeholders.as_ref());
            hash_opt_placeholder_set(&mut hasher, d.target_placeholders.as_ref());
        }

        hash_stats(&mut hasher, &self.stats);
        hash_audit(&mut hasher, &self.preflight_audit);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算存储信封整体完整性 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_I18N_OVERLAY_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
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

    /// 校验快照全部结构约束、规范顺序、统计一致性及双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        if self.schema_version != MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModI18nOverlayDeltaPatchStoreError::UnsupportedSchemaVersion {
                    kind: "ModI18nOverlayDeltaPatchSnapshot",
                    found: self.schema_version,
                    expected: MOD_I18N_OVERLAY_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        if self.snapshot_seq == 0 {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(
                ModI18nOverlayDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: self.logical_patch_version,
                },
            );
        }
        let norm_patch_id = validate_mod_i18n_overlay_delta_patch_id(&self.patch_id)?;
        if norm_patch_id != self.patch_id {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidPatchId {
                patch_id: self.patch_id.clone(),
                reason: format!("expected canonical patch_id `{norm_patch_id}`"),
            });
        }
        validate_mod_i18n_overlay_manifest_id("base_manifest_id", &self.base_manifest_id)?;
        validate_mod_i18n_overlay_manifest_id("target_manifest_id", &self.target_manifest_id)?;
        validate_canonical_locale("base_default_locale", &self.base_default_locale)?;
        validate_canonical_locale("target_default_locale", &self.target_default_locale)?;
        validate_digest_hex("base_manifest_blake3_hex", &self.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &self.target_manifest_blake3_hex,
        )?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        let total_deltas = self
            .layer_deltas
            .len()
            .saturating_add(self.entry_deltas.len())
            .saturating_add(self.policy_deltas.len())
            .saturating_add(self.contract_deltas.len());
        if total_deltas > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS {
            return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for d in &self.layer_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_layer_deltas(&self.layer_deltas)?;

        for d in &self.entry_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_entry_deltas(&self.entry_deltas)?;

        for d in &self.policy_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_policy_deltas(&self.policy_deltas)?;

        for d in &self.contract_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_contract_deltas(&self.contract_deltas)?;

        let expected_stats = ModI18nOverlayDeltaPatchStats::compute(
            &self.base_manifest_id,
            &self.target_manifest_id,
            &self.base_default_locale,
            &self.target_default_locale,
            &self.layer_deltas,
            &self.entry_deltas,
            &self.policy_deltas,
            &self.contract_deltas,
        );
        if self.stats != expected_stats {
            return Err(ModI18nOverlayDeltaPatchStoreError::StatsMismatch {
                field: "stats",
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }
        self.preflight_audit.validate()?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(ModI18nOverlayDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch `{}` payload_blake3_hex", self.patch_id),
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(ModI18nOverlayDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch `{}` content_blake3_hex", self.patch_id),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    /// 提取轻量摘要视图。
    #[must_use]
    pub fn summary(&self) -> ModI18nOverlayDeltaPatchSummary {
        ModI18nOverlayDeltaPatchSummary {
            snapshot_seq: self.snapshot_seq,
            logical_patch_version: self.logical_patch_version,
            patch_id: self.patch_id.clone(),
            base_manifest_id: self.base_manifest_id.clone(),
            target_manifest_id: self.target_manifest_id.clone(),
            base_default_locale: self.base_default_locale.clone(),
            target_default_locale: self.target_default_locale.clone(),
            base_manifest_blake3_hex: self.base_manifest_blake3_hex.clone(),
            target_manifest_blake3_hex: self.target_manifest_blake3_hex.clone(),
            total_deltas: self.stats.total_delta_count(),
            audit_status: self.preflight_audit.status,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 使用默认严格门禁将 Mod 本地化覆写层增量补丁确定性地应用到基线清单快照（零副作用拒绝非法输入）。
pub fn apply_mod_i18n_overlay_delta_patch_to_manifest(
    base: &ModI18nOverlayManifestSnapshot,
    patch: &ModI18nOverlayDeltaPatchSnapshot,
    next_snapshot_seq: u64,
) -> Result<ModI18nOverlayManifestSnapshot, ModI18nOverlayDeltaPatchStoreError> {
    apply_mod_i18n_overlay_delta_patch_to_manifest_with_options(
        base,
        patch,
        next_snapshot_seq,
        &ModI18nOverlayDeltaApprovalOptions::default(),
    )
}

/// 使用显式审批门禁将 Mod 本地化覆写层增量补丁确定性地应用到基线清单快照，并校验全部前置条件、锁定策略、占位符契约与目标摘要。
pub fn apply_mod_i18n_overlay_delta_patch_to_manifest_with_options(
    base: &ModI18nOverlayManifestSnapshot,
    patch: &ModI18nOverlayDeltaPatchSnapshot,
    next_snapshot_seq: u64,
    options: &ModI18nOverlayDeltaApprovalOptions,
) -> Result<ModI18nOverlayManifestSnapshot, ModI18nOverlayDeltaPatchStoreError> {
    if next_snapshot_seq == 0 {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidSequence {
            sequence: next_snapshot_seq,
        });
    }
    base.validate()?;
    patch.validate()?;

    if patch.preflight_audit.status == ModI18nOverlayDeltaAuditStatus::Blocked {
        return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
            field: "preflight_audit.status",
            expected: String::from("Clean or Warning"),
            actual: String::from("Blocked"),
        });
    }
    if base.manifest_id != patch.base_manifest_id {
        return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
            field: "base_manifest_id",
            expected: patch.base_manifest_id.clone(),
            actual: base.manifest_id.clone(),
        });
    }
    if base.default_locale != patch.base_default_locale {
        return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
            field: "base_default_locale",
            expected: patch.base_default_locale.clone(),
            actual: base.default_locale.clone(),
        });
    }
    if base.manifest_blake3_hex != patch.base_manifest_blake3_hex {
        return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
            field: "base_manifest_blake3_hex",
            expected: patch.base_manifest_blake3_hex.clone(),
            actual: base.manifest_blake3_hex.clone(),
        });
    }

    // 全部变更在临时克隆副本上执行，确保任意失败时对调用方基线零副作用。
    let mut staged_layers = base.mod_layers.clone();
    let mut staged_ns_policies = base.namespace_policies.clone();
    let mut staged_key_policies = base.key_policies.clone();
    let mut staged_contracts = base.placeholder_contracts.clone();

    // 1. 应用锁定保护策略增量（降级 Protected / Immutable 必须经过审批）。
    for d in &patch.policy_deltas {
        let map = match d.target_kind {
            ModI18nOverlayPolicyTargetKind::Namespace => &mut staged_ns_policies,
            ModI18nOverlayPolicyTargetKind::Key => &mut staged_key_policies,
        };
        match d.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if map.contains_key(&d.target) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "policy_deltas",
                        expected: format!("absent `{}`", d.composite_key()),
                        actual: format!("existing `{}`", d.composite_key()),
                    });
                }
                if let Some(target_policy) = d.target_policy {
                    map.insert(d.target.clone(), target_policy);
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let Some(&existing) = map.get(&d.target) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "policy_deltas",
                        expected: format!("existing `{}`", d.composite_key()),
                        actual: String::from("absent"),
                    });
                };
                if d.base_policy != Some(existing) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "policy_deltas",
                        expected: format!("base_policy {:?}", d.base_policy),
                        actual: format!("existing {:?}", existing),
                    });
                }
                if let Some(target_policy) = d.target_policy {
                    if target_policy < existing
                        && !options.is_policy_downgrade_approved(d.target_kind, &d.target, existing)
                    {
                        return Err(
                            ModI18nOverlayDeltaPatchStoreError::LockedOverlayMutationUnapproved {
                                target: d.composite_key(),
                                policy: existing,
                                op: d.op,
                                reason: format!(
                                    "downgrading lock policy from `{}` to `{}` requires approval",
                                    existing.as_str(),
                                    target_policy.as_str()
                                ),
                            },
                        );
                    }
                    map.insert(d.target.clone(), target_policy);
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                let Some(&existing) = map.get(&d.target) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "policy_deltas",
                        expected: format!("existing `{}`", d.composite_key()),
                        actual: String::from("absent"),
                    });
                };
                if d.base_policy != Some(existing) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "policy_deltas",
                        expected: format!("base_policy {:?}", d.base_policy),
                        actual: format!("existing {:?}", existing),
                    });
                }
                if existing.is_locked()
                    && !options.is_policy_downgrade_approved(d.target_kind, &d.target, existing)
                {
                    return Err(
                        ModI18nOverlayDeltaPatchStoreError::LockedOverlayMutationUnapproved {
                            target: d.composite_key(),
                            policy: existing,
                            op: d.op,
                            reason: format!(
                                "removing `{}` lock policy requires approval",
                                existing.as_str()
                            ),
                        },
                    );
                }
                map.remove(&d.target);
            }
        }
    }

    // 2. 应用占位符契约元数据增量。
    for d in &patch.contract_deltas {
        match d.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if staged_contracts.contains_key(&d.message_key) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "contract_deltas",
                        expected: format!("absent `{}`", d.message_key),
                        actual: format!("existing `{}`", d.message_key),
                    });
                }
                if let Some(target) = d.target_placeholders.clone() {
                    staged_contracts.insert(d.message_key.clone(), target);
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let Some(existing) = staged_contracts.get(&d.message_key) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "contract_deltas",
                        expected: format!("existing `{}`", d.message_key),
                        actual: String::from("absent"),
                    });
                };
                if d.base_placeholders.as_ref() != Some(existing) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "contract_deltas",
                        expected: format!("matching base_placeholders for `{}`", d.message_key),
                        actual: format!("diverged contract for `{}`", d.message_key),
                    });
                }
                if let Some(target) = d.target_placeholders.clone() {
                    staged_contracts.insert(d.message_key.clone(), target);
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                let Some(existing) = staged_contracts.get(&d.message_key) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "contract_deltas",
                        expected: format!("existing `{}`", d.message_key),
                        actual: String::from("absent"),
                    });
                };
                if d.base_placeholders.as_ref() != Some(existing) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "contract_deltas",
                        expected: format!("matching base_placeholders for `{}`", d.message_key),
                        actual: format!("diverged contract for `{}`", d.message_key),
                    });
                }
                staged_contracts.remove(&d.message_key);
            }
        }
    }

    // 3. 预创建新增 Mod 层与修改已有 Mod 层元信息（Remove 层留到条目移除完成后执行）。
    for d in &patch.layer_deltas {
        match d.op {
            ModI18nOverlayDeltaOpKind::Add => {
                if staged_layers.contains_key(&d.mod_id) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "layer_deltas",
                        expected: format!("absent layer `{}`", d.mod_id),
                        actual: format!("existing layer `{}`", d.mod_id),
                    });
                }
                staged_layers.insert(
                    d.mod_id.clone(),
                    ModI18nOverlayLayerRecord {
                        mod_id: d.mod_id.clone(),
                        priority: d.target_priority.unwrap_or(0),
                        locales: BTreeMap::new(),
                        notes: d.target_notes.clone().unwrap_or_default(),
                    },
                );
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let Some(existing) = staged_layers.get_mut(&d.mod_id) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "layer_deltas",
                        expected: format!("existing layer `{}`", d.mod_id),
                        actual: String::from("absent"),
                    });
                };
                if d.base_priority != Some(existing.priority)
                    || d.base_notes.as_deref() != Some(existing.notes.as_str())
                {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "layer_deltas",
                        expected: format!("matching base layer metadata for `{}`", d.mod_id),
                        actual: format!("diverged layer `{}`", d.mod_id),
                    });
                }
                if let Some(p) = d.target_priority {
                    existing.priority = p;
                }
                if let Some(n) = d.target_notes.clone() {
                    existing.notes = n;
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {}
        }
    }

    // 4. 应用语种覆写条目增量，严格校验基线/目标锁定策略门禁与占位符契约一致性。
    for d in &patch.entry_deltas {
        let base_policy = base.effective_lock_policy_for_key(&d.message_key);
        let staged_policy =
            effective_lock_policy(&staged_ns_policies, &staged_key_policies, &d.message_key);
        let enforced_policy = base_policy.max(staged_policy);
        if enforced_policy.is_locked()
            && !options.is_entry_mutation_approved(&d.mod_id, &d.message_key, enforced_policy)
        {
            return Err(
                ModI18nOverlayDeltaPatchStoreError::LockedOverlayMutationUnapproved {
                    target: d.message_key.clone(),
                    policy: enforced_policy,
                    op: d.op,
                    reason: format!(
                        "mod `{}` cannot {} key `{}` under `{}` policy without explicit approval",
                        d.mod_id,
                        d.op.as_str(),
                        d.message_key,
                        enforced_policy.as_str()
                    ),
                },
            );
        }

        let Some(layer) = staged_layers.get_mut(&d.mod_id) else {
            return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                field: "entry_deltas",
                expected: format!("existing mod layer `{}`", d.mod_id),
                actual: String::from("absent"),
            });
        };

        let ctx = format!("{}/{}", d.mod_id, d.locale);
        match d.op {
            ModI18nOverlayDeltaOpKind::Add => {
                let locale_map = layer.locales.entry(d.locale.clone()).or_default();
                if locale_map.contains_key(&d.message_key) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "entry_deltas",
                        expected: format!("absent `{}`", d.composite_key()),
                        actual: format!("existing `{}`", d.composite_key()),
                    });
                }
                if let Some(target_text) = d.target_text.as_deref() {
                    if let Some(contract) = staged_contracts.get(&d.message_key) {
                        verify_text_matches_placeholder_contract(
                            &d.message_key,
                            &ctx,
                            target_text,
                            contract,
                        )?;
                    }
                    locale_map.insert(d.message_key.clone(), target_text.to_owned());
                }
            }
            ModI18nOverlayDeltaOpKind::Modify => {
                let Some(locale_map) = layer.locales.get_mut(&d.locale) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "entry_deltas",
                        expected: format!("existing locale `{}` in `{}`", d.locale, d.mod_id),
                        actual: String::from("absent"),
                    });
                };
                let Some(existing) = locale_map.get(&d.message_key) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "entry_deltas",
                        expected: format!("existing `{}`", d.composite_key()),
                        actual: String::from("absent"),
                    });
                };
                if d.base_text.as_deref() != Some(existing.as_str()) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "entry_deltas",
                        expected: format!("matching base_text for `{}`", d.composite_key()),
                        actual: format!("diverged text for `{}`", d.composite_key()),
                    });
                }
                if let Some(target_text) = d.target_text.as_deref() {
                    if let Some(contract) = staged_contracts.get(&d.message_key) {
                        verify_text_matches_placeholder_contract(
                            &d.message_key,
                            &ctx,
                            target_text,
                            contract,
                        )?;
                    }
                    locale_map.insert(d.message_key.clone(), target_text.to_owned());
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                let Some(locale_map) = layer.locales.get_mut(&d.locale) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "entry_deltas",
                        expected: format!("existing locale `{}` in `{}`", d.locale, d.mod_id),
                        actual: String::from("absent"),
                    });
                };
                let Some(existing) = locale_map.get(&d.message_key) else {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "entry_deltas",
                        expected: format!("existing `{}`", d.composite_key()),
                        actual: String::from("absent"),
                    });
                };
                if d.base_text.as_deref() != Some(existing.as_str()) {
                    return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                        field: "entry_deltas",
                        expected: format!("matching base_text for `{}`", d.composite_key()),
                        actual: format!("diverged text for `{}`", d.composite_key()),
                    });
                }
                locale_map.remove(&d.message_key);
                if locale_map.is_empty() {
                    layer.locales.remove(&d.locale);
                }
            }
        }
    }

    // 5. 移除标记为 Remove 的 Mod 层。
    for d in &patch.layer_deltas {
        if d.op == ModI18nOverlayDeltaOpKind::Remove {
            let Some(existing) = staged_layers.get(&d.mod_id) else {
                return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                    field: "layer_deltas",
                    expected: format!("existing layer `{}`", d.mod_id),
                    actual: String::from("absent"),
                });
            };
            if d.base_priority != Some(existing.priority)
                || d.base_notes.as_deref() != Some(existing.notes.as_str())
            {
                return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                    field: "layer_deltas",
                    expected: format!("matching base layer metadata for `{}`", d.mod_id),
                    actual: format!("diverged layer `{}`", d.mod_id),
                });
            }
            staged_layers.remove(&d.mod_id);
        }
    }

    let merged = ModI18nOverlayManifestSnapshot::with_metadata(
        next_snapshot_seq,
        patch.target_manifest_id.clone(),
        &patch.target_default_locale,
        staged_layers.into_values(),
        staged_ns_policies,
        staged_key_policies,
        staged_contracts,
        base.tags.clone(),
        base.metadata.clone(),
    )?;

    if merged.manifest_blake3_hex != patch.target_manifest_blake3_hex {
        return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
            field: "target_manifest_blake3_hex",
            expected: patch.target_manifest_blake3_hex.clone(),
            actual: merged.manifest_blake3_hex.clone(),
        });
    }

    Ok(merged)
}

/// 补丁快照轻量摘要视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModI18nOverlayDeltaPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线清单标识符。
    pub base_manifest_id: String,
    /// 目标清单标识符。
    pub target_manifest_id: String,
    /// 基线默认语种。
    pub base_default_locale: String,
    /// 目标默认语种。
    pub target_default_locale: String,
    /// 基线清单 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标清单 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// 全部增量条目总数。
    pub total_deltas: u64,
    /// 预检审计状态。
    pub audit_status: ModI18nOverlayDeltaAuditStatus,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 存储引擎容量配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchStoreConfig {
    /// 有界历史快照最大保留数量（默认 16，最大 256）。
    pub max_history: usize,
    /// 隔离区坏文件最大保留数量（默认 32，最大 256）。
    pub max_quarantine_files: usize,
}

impl Default for ModI18nOverlayDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine_files: MOD_I18N_OVERLAY_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl ModI18nOverlayDeltaPatchStoreConfig {
    /// 校验配置边界合法性。
    pub fn validate(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
        if self.max_history == 0
            || self.max_history > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_HISTORY_LIMIT
        {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 原子写入故障注入模式（用于验证崩溃回滚与自愈恢复）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModI18nOverlayDeltaPatchFaultInjection {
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
pub struct ModI18nOverlayDeltaPatchSaveReport {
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
pub struct ModI18nOverlayDeltaPatchRollbackReport {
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
pub struct ModI18nOverlayDeltaPatchQuarantineRecord {
    /// 原始坏文件路径。
    pub original_path: PathBuf,
    /// 隔离区落盘路径。
    pub quarantine_path: PathBuf,
    /// 隔离原因说明。
    pub reason: String,
}

/// 损坏自愈恢复来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModI18nOverlayDeltaPatchRecoverySource {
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
pub struct ModI18nOverlayDeltaPatchRecoveryReport {
    /// 恢复来源状态。
    pub source: ModI18nOverlayDeltaPatchRecoverySource,
    /// 恢复后当前生效的快照摘要（若降级为空则为 `None`）。
    pub recovered_summary: Option<ModI18nOverlayDeltaPatchSummary>,
    /// 清理的残留临时文件列表。
    pub cleaned_temp_files: Vec<PathBuf>,
    /// 本次隔离的损坏/篡改文件记录。
    pub quarantined_files: Vec<ModI18nOverlayDeltaPatchQuarantineRecord>,
    /// 因超出隔离区上限被裁剪的旧隔离文件路径。
    pub pruned_quarantine_files: Vec<PathBuf>,
}

/// 安全加载结果（包含加载快照及可能触发的自愈恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchSafeLoadOutcome {
    /// 当前可用的生效快照（空存储或降级为空时为 `None`）。
    pub snapshot: Option<ModI18nOverlayDeltaPatchSnapshot>,
    /// 若触发自愈恢复则携带恢复报告，否则为 `None`。
    pub recovery: Option<ModI18nOverlayDeltaPatchRecoveryReport>,
}

/// 两版补丁间单条增量项的变更方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModI18nOverlayDeltaPatchDiffChangeKind {
    /// 仅在目标补丁中新增该增量项。
    Added,
    /// 两版补丁均包含该目标键，但增量内容发生变化。
    Modified,
    /// 仅在源补丁中存在，目标补丁中已移除该增量项。
    Removed,
}

/// 两版补丁差异项记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchDiffEntry {
    /// 目标标识键。
    pub key: String,
    /// 变更方向。
    pub change: ModI18nOverlayDeltaPatchDiffChangeKind,
    /// 源补丁中的操作类型（新增项为 `None`）。
    pub from_op: Option<ModI18nOverlayDeltaOpKind>,
    /// 目标补丁中的操作类型（移除项为 `None`）。
    pub to_op: Option<ModI18nOverlayDeltaOpKind>,
}

/// 两版 Mod 本地化覆写层增量补丁快照的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayDeltaPatchDiff {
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
    /// 基线清单摘要或标识是否发生变化。
    pub base_manifest_changed: bool,
    /// 目标清单摘要或标识是否发生变化。
    pub target_manifest_changed: bool,
    /// 默认语种是否发生变化。
    pub default_locale_changed: bool,
    /// 预检审计状态是否发生变化。
    pub audit_status_changed: bool,
    /// Mod 覆写层增量差异列表（按 `mod_id` 升序）。
    pub layer_delta_changes: Vec<ModI18nOverlayDeltaPatchDiffEntry>,
    /// 语种覆写条目增量差异列表（按复合键升序）。
    pub entry_delta_changes: Vec<ModI18nOverlayDeltaPatchDiffEntry>,
    /// 锁定保护策略增量差异列表（按复合键升序）。
    pub policy_delta_changes: Vec<ModI18nOverlayDeltaPatchDiffEntry>,
    /// 占位符契约增量差异列表（按 `message_key` 升序）。
    pub contract_delta_changes: Vec<ModI18nOverlayDeltaPatchDiffEntry>,
    /// 差异报告确定性 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModI18nOverlayDeltaPatchDiff {
    /// 判断两版补丁在业务载荷层面是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.base_manifest_changed
            && !self.target_manifest_changed
            && !self.default_locale_changed
            && !self.audit_status_changed
            && self.layer_delta_changes.is_empty()
            && self.entry_delta_changes.is_empty()
            && self.policy_delta_changes.is_empty()
            && self.contract_delta_changes.is_empty()
    }
}

/// 计算两版 Mod 本地化覆写层增量补丁快照的确定性结构化差异。
pub fn diff_mod_i18n_overlay_delta_patch_snapshots(
    from: &ModI18nOverlayDeltaPatchSnapshot,
    to: &ModI18nOverlayDeltaPatchSnapshot,
) -> Result<ModI18nOverlayDeltaPatchDiff, ModI18nOverlayDeltaPatchStoreError> {
    from.validate()?;
    to.validate()?;

    let layer_delta_changes = diff_keyed_slice(
        &from.layer_deltas,
        &to.layer_deltas,
        |d| d.mod_id.clone(),
        |d| d.op,
    );
    let entry_delta_changes = diff_keyed_slice(
        &from.entry_deltas,
        &to.entry_deltas,
        ModI18nOverlayEntryDelta::composite_key,
        |d| d.op,
    );
    let policy_delta_changes = diff_keyed_slice(
        &from.policy_deltas,
        &to.policy_deltas,
        ModI18nOverlayPolicyDelta::composite_key,
        |d| d.op,
    );
    let contract_delta_changes = diff_keyed_slice(
        &from.contract_deltas,
        &to.contract_deltas,
        |d| d.message_key.clone(),
        |d| d.op,
    );

    let base_manifest_changed = from.base_manifest_blake3_hex != to.base_manifest_blake3_hex
        || from.base_manifest_id != to.base_manifest_id;
    let target_manifest_changed = from.target_manifest_blake3_hex != to.target_manifest_blake3_hex
        || from.target_manifest_id != to.target_manifest_id;
    let default_locale_changed = from.base_default_locale != to.base_default_locale
        || from.target_default_locale != to.target_default_locale;
    let audit_status_changed = from.preflight_audit.status != to.preflight_audit.status;

    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_I18N_OVERLAY_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.snapshot_seq);
    hash_u64(&mut hasher, to.snapshot_seq);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, from.logical_patch_version);
    hash_u64(&mut hasher, to.logical_patch_version);
    hasher.update(&[
        u8::from(base_manifest_changed),
        u8::from(target_manifest_changed),
        u8::from(default_locale_changed),
        u8::from(audit_status_changed),
    ]);
    hash_diff_entries(&mut hasher, &layer_delta_changes);
    hash_diff_entries(&mut hasher, &entry_delta_changes);
    hash_diff_entries(&mut hasher, &policy_delta_changes);
    hash_diff_entries(&mut hasher, &contract_delta_changes);
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

    Ok(ModI18nOverlayDeltaPatchDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_logical_patch_version: from.logical_patch_version,
        to_logical_patch_version: to.logical_patch_version,
        base_manifest_changed,
        target_manifest_changed,
        default_locale_changed,
        audit_status_changed,
        layer_delta_changes,
        entry_delta_changes,
        policy_delta_changes,
        contract_delta_changes,
        diff_blake3_hex,
    })
}

/// Mod 本地化覆写层增量补丁原子存储引擎。
#[derive(Debug, Clone)]
pub struct ModI18nOverlayDeltaPatchStore {
    root_dir: PathBuf,
    config: ModI18nOverlayDeltaPatchStoreConfig,
}

impl ModI18nOverlayDeltaPatchStore {
    /// 使用默认配置打开或初始化存储目录。
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
        Self::open_with_config(root_dir, ModI18nOverlayDeltaPatchStoreConfig::default())
    }

    /// 使用指定配置打开或初始化存储目录。
    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: ModI18nOverlayDeltaPatchStoreConfig,
    ) -> Result<Self, ModI18nOverlayDeltaPatchStoreError> {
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
            .join(MOD_I18N_OVERLAY_DELTA_PATCH_ACTIVE_FILE_NAME)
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
            .join(MOD_I18N_OVERLAY_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前生效的存储容量配置。
    #[must_use]
    pub const fn config(&self) -> ModI18nOverlayDeltaPatchStoreConfig {
        self.config
    }

    /// 原子保存并激活一份 Mod 本地化覆写层增量补丁快照。
    pub fn save_snapshot(
        &self,
        snapshot: &ModI18nOverlayDeltaPatchSnapshot,
    ) -> Result<ModI18nOverlayDeltaPatchSaveReport, ModI18nOverlayDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, ModI18nOverlayDeltaPatchFaultInjection::None)
    }

    /// 带可选故障注入的原子保存与激活操作。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModI18nOverlayDeltaPatchSnapshot,
        fault: ModI18nOverlayDeltaPatchFaultInjection,
    ) -> Result<ModI18nOverlayDeltaPatchSaveReport, ModI18nOverlayDeltaPatchStoreError> {
        snapshot.validate()?;
        self.ensure_directories()?;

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
            return Err(ModI18nOverlayDeltaPatchStoreError::NonMonotonicSequence {
                current: max_seq,
                proposed: snapshot.snapshot_seq,
            });
        }

        if let Some(existing) = active_existing.as_ref()
            && existing.patch_id == snapshot.patch_id
        {
            return Err(ModI18nOverlayDeltaPatchStoreError::DuplicatePatchId {
                patch_id: snapshot.patch_id.clone(),
                existing_sequence: existing.snapshot_seq,
            });
        }
        for item in &history_entries {
            if item.patch_id == snapshot.patch_id {
                return Err(ModI18nOverlayDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                    existing_sequence: item.snapshot_seq,
                });
            }
        }

        let canonical_ron = to_canonical_mod_i18n_overlay_delta_patch_ron(snapshot)?;
        let bytes = canonical_ron.as_bytes();
        let history_path = self.history_file_path(snapshot.snapshot_seq);
        let active_path = self.active_path();

        atomic_write_verified_file(
            &history_path,
            bytes,
            ModI18nOverlayDeltaPatchFaultInjection::None,
        )?;

        if let Err(err) = atomic_write_verified_file(&active_path, bytes, fault) {
            if !matches!(
                err,
                ModI18nOverlayDeltaPatchStoreError::CrashSimulated { .. }
            ) {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history_if_needed(snapshot.snapshot_seq)?;

        Ok(ModI18nOverlayDeltaPatchSaveReport {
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
    ) -> Result<Option<ModI18nOverlayDeltaPatchSnapshot>, ModI18nOverlayDeltaPatchStoreError> {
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
    ) -> Result<ModI18nOverlayDeltaPatchSafeLoadOutcome, ModI18nOverlayDeltaPatchStoreError> {
        match self.load_active() {
            Ok(snapshot) => Ok(ModI18nOverlayDeltaPatchSafeLoadOutcome {
                snapshot,
                recovery: None,
            }),
            Err(_) => {
                let recovery = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(ModI18nOverlayDeltaPatchSafeLoadOutcome {
                    snapshot,
                    recovery: Some(recovery),
                })
            }
        }
    }

    /// 严格主备自愈恢复：主文件损坏时隔离至 `quarantine/` 并尝试从 `.bak` 恢复；
    /// 若主文件与 `.bak` 均损坏或不可用，则隔离坏文件并返回明确的
    /// [`ModI18nOverlayDeltaPatchStoreError::RecoveryFailed`] 错误。
    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<ModI18nOverlayDeltaPatchRecoveryReport, ModI18nOverlayDeltaPatchStoreError> {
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
                    return Ok(ModI18nOverlayDeltaPatchRecoveryReport {
                        source: ModI18nOverlayDeltaPatchRecoverySource::ActiveIntact,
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
                    let canonical = to_canonical_mod_i18n_overlay_delta_patch_ron(&backup_snap)?;
                    atomic_write_verified_file(
                        &active_path,
                        canonical.as_bytes(),
                        ModI18nOverlayDeltaPatchFaultInjection::None,
                    )?;
                    let pruned_quarantine_files = self.prune_quarantine_if_needed()?;
                    return Ok(ModI18nOverlayDeltaPatchRecoveryReport {
                        source: ModI18nOverlayDeltaPatchRecoverySource::BackupRestored,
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
                    return Err(ModI18nOverlayDeltaPatchStoreError::RecoveryFailed {
                        active_error: active_err_msg,
                        backup_error: backup_err_msg,
                        quarantined_count: quarantined_files.len(),
                    });
                }
            }
        }

        let _ = self.prune_quarantine_if_needed()?;
        Err(ModI18nOverlayDeltaPatchStoreError::RecoveryFailed {
            active_error: active_err_msg,
            backup_error: String::from("backup `.bak` file missing"),
            quarantined_count: quarantined_files.len(),
        })
    }

    /// 清理残留临时文件、隔离损坏/篡改/不兼容文件，并按 `.bak` -> 最新有效历史 -> 安全空状态自愈。
    pub fn recover(
        &self,
    ) -> Result<ModI18nOverlayDeltaPatchRecoveryReport, ModI18nOverlayDeltaPatchStoreError> {
        self.ensure_directories()?;

        let mut cleaned_temp_files = Vec::new();
        let mut quarantined_files = Vec::new();

        for dir in [self.root_dir.clone(), self.history_dir()] {
            for path in sorted_dir_files(&dir)? {
                if is_temp_file(&path) {
                    fs::remove_file(&path).map_err(|e| io_err("remove_temp_file", &path, e))?;
                    cleaned_temp_files.push(path);
                }
            }
        }

        let mut valid_history: Vec<(u64, PathBuf, ModI18nOverlayDeltaPatchSnapshot)> = Vec::new();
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

        let active_path = self.active_path();
        let backup_path = self.active_backup_path();

        let (source, recovered_summary) = if active_path.exists() {
            match read_and_validate_snapshot_file(&active_path) {
                Ok(active) => (
                    ModI18nOverlayDeltaPatchRecoverySource::ActiveIntact,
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

        Ok(ModI18nOverlayDeltaPatchRecoveryReport {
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
    ) -> Result<Vec<ModI18nOverlayDeltaPatchSummary>, ModI18nOverlayDeltaPatchStoreError> {
        self.scan_valid_history_summaries()
    }

    /// 按逻辑快照序号读取历史快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidSequence { sequence });
        }
        let path = self.history_file_path(sequence);
        if !path.exists() {
            return Err(ModI18nOverlayDeltaPatchStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot_file(&path)
    }

    /// 按补丁标识符 `patch_id` 查找并读取对应快照（优先检查生效快照，再检索历史）。
    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStoreError> {
        let norm_id = validate_mod_i18n_overlay_delta_patch_id(patch_id)?;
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
        Err(ModI18nOverlayDeltaPatchStoreError::PatchIdNotFound { patch_id: norm_id })
    }

    /// 按逻辑序号回滚至指定历史快照，并以严格递增的新序号与新 `patch_id` 原子持久化。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
        new_seq: u64,
        rollback_patch_id: impl AsRef<str>,
    ) -> Result<ModI18nOverlayDeltaPatchRollbackReport, ModI18nOverlayDeltaPatchStoreError> {
        let target = self.load_history_sequence(target_seq)?;
        self.commit_rollback_snapshot(&target, new_seq, rollback_patch_id.as_ref())
    }

    /// 按 `patch_id` 回滚至指定历史快照，并以严格递增的新序号与新 `patch_id` 原子持久化。
    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        new_seq: u64,
        rollback_patch_id: impl AsRef<str>,
    ) -> Result<ModI18nOverlayDeltaPatchRollbackReport, ModI18nOverlayDeltaPatchStoreError> {
        let target = self.load_by_patch_id(target_patch_id)?;
        self.commit_rollback_snapshot(&target, new_seq, rollback_patch_id.as_ref())
    }

    /// 对比有界历史中任意两个逻辑序号对应补丁快照的结构化差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<ModI18nOverlayDeltaPatchDiff, ModI18nOverlayDeltaPatchStoreError> {
        let from = self.load_history_sequence(from_seq)?;
        let to = self.load_history_sequence(to_seq)?;
        diff_mod_i18n_overlay_delta_patch_snapshots(&from, &to)
    }

    /// 读取当前生效补丁并以默认严格门禁增量应用到给定的基线清单快照。
    pub fn apply_active_to_manifest_snapshot(
        &self,
        base: &ModI18nOverlayManifestSnapshot,
        next_snapshot_seq: u64,
    ) -> Result<ModI18nOverlayManifestSnapshot, ModI18nOverlayDeltaPatchStoreError> {
        self.apply_active_to_manifest_snapshot_with_options(
            base,
            next_snapshot_seq,
            &ModI18nOverlayDeltaApprovalOptions::default(),
        )
    }

    /// 读取当前生效补丁并以显式审批门禁增量应用到给定的基线清单快照。
    pub fn apply_active_to_manifest_snapshot_with_options(
        &self,
        base: &ModI18nOverlayManifestSnapshot,
        next_snapshot_seq: u64,
        options: &ModI18nOverlayDeltaApprovalOptions,
    ) -> Result<ModI18nOverlayManifestSnapshot, ModI18nOverlayDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(ModI18nOverlayDeltaPatchStoreError::PreconditionConflict {
                field: "active_patch",
                expected: String::from("present active mod i18n overlay delta patch snapshot"),
                actual: String::from("empty store"),
            });
        };
        apply_mod_i18n_overlay_delta_patch_to_manifest_with_options(
            base,
            &active,
            next_snapshot_seq,
            options,
        )
    }

    fn commit_rollback_snapshot(
        &self,
        target: &ModI18nOverlayDeltaPatchSnapshot,
        new_seq: u64,
        rollback_patch_id: &str,
    ) -> Result<ModI18nOverlayDeltaPatchRollbackReport, ModI18nOverlayDeltaPatchStoreError> {
        let norm_patch_id = validate_mod_i18n_overlay_delta_patch_id(rollback_patch_id)?;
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
        Ok(ModI18nOverlayDeltaPatchRollbackReport {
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
        valid_history: &[(u64, PathBuf, ModI18nOverlayDeltaPatchSnapshot)],
        quarantined_files: &mut Vec<ModI18nOverlayDeltaPatchQuarantineRecord>,
    ) -> Result<
        (
            ModI18nOverlayDeltaPatchRecoverySource,
            Option<ModI18nOverlayDeltaPatchSummary>,
        ),
        ModI18nOverlayDeltaPatchStoreError,
    > {
        let active_path = self.active_path();
        if backup_path.exists() {
            match read_and_validate_snapshot_file(backup_path) {
                Ok(backup_snap) => {
                    let canonical = to_canonical_mod_i18n_overlay_delta_patch_ron(&backup_snap)?;
                    atomic_write_verified_file(
                        &active_path,
                        canonical.as_bytes(),
                        ModI18nOverlayDeltaPatchFaultInjection::None,
                    )?;
                    return Ok((
                        ModI18nOverlayDeltaPatchRecoverySource::BackupRestored,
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
            let canonical = to_canonical_mod_i18n_overlay_delta_patch_ron(latest_snap)?;
            atomic_write_verified_file(
                &active_path,
                canonical.as_bytes(),
                ModI18nOverlayDeltaPatchFaultInjection::None,
            )?;
            return Ok((
                ModI18nOverlayDeltaPatchRecoverySource::HistoryRestored,
                Some(latest_snap.summary()),
            ));
        }

        Ok((
            ModI18nOverlayDeltaPatchRecoverySource::DegradedToEmpty,
            None,
        ))
    }

    fn ensure_directories(&self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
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
            "seq_{sequence:020}{MOD_I18N_OVERLAY_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    fn scan_valid_history_summaries(
        &self,
    ) -> Result<Vec<ModI18nOverlayDeltaPatchSummary>, ModI18nOverlayDeltaPatchStoreError> {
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
    ) -> Result<Vec<u64>, ModI18nOverlayDeltaPatchStoreError> {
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
    ) -> Result<ModI18nOverlayDeltaPatchQuarantineRecord, ModI18nOverlayDeltaPatchStoreError> {
        let bytes =
            fs::read(original_path).map_err(|e| io_err("read_for_quarantine", original_path, e))?;
        let hash = blake3::hash(&bytes);
        let hash_hex = encode_hex(hash.as_bytes());
        let stem = original_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let quarantine_name = format!(
            "{stem}_{}{MOD_I18N_OVERLAY_DELTA_PATCH_QUARANTINE_SUFFIX}",
            &hash_hex[..16]
        );
        let quarantine_path = self.quarantine_dir().join(quarantine_name);
        fs::write(&quarantine_path, &bytes)
            .map_err(|e| io_err("write_quarantine", &quarantine_path, e))?;
        fs::remove_file(original_path)
            .map_err(|e| io_err("remove_quarantined_source", original_path, e))?;
        Ok(ModI18nOverlayDeltaPatchQuarantineRecord {
            original_path: original_path.to_path_buf(),
            quarantine_path,
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine_if_needed(
        &self,
    ) -> Result<Vec<PathBuf>, ModI18nOverlayDeltaPatchStoreError> {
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

/// 校验并规范化补丁唯一标识符（2..=64 字符，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`，禁止 `..`）。
pub fn validate_mod_i18n_overlay_delta_patch_id(
    raw: &str,
) -> Result<String, ModI18nOverlayDeltaPatchStoreError> {
    if raw.len() < MOD_I18N_OVERLAY_DELTA_PATCH_MIN_PATCH_ID_LEN
        || raw.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PATCH_ID_LEN
    {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: format!(
                "length must be in {MOD_I18N_OVERLAY_DELTA_PATCH_MIN_PATCH_ID_LEN}..={MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PATCH_ID_LEN}"
            ),
        });
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: String::from("must start with lowercase ASCII letter or digit"),
        });
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidPatchId {
                patch_id: raw.to_owned(),
                reason: String::from("only lowercase ASCII letters, digits, '.', '_', '-' allowed"),
            });
        }
    }
    if raw.contains("..") {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: String::from("must not contain consecutive dots `..`"),
        });
    }
    Ok(raw.to_owned())
}

/// 校验清单标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_mod_i18n_overlay_manifest_id(
    field: &'static str,
    value: &str,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    let bytes = value.as_bytes();
    if bytes.len() < MANIFEST_ID_MIN_LEN || bytes.len() > MANIFEST_ID_MAX_LEN {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidManifestId {
            field,
            manifest_id: value.to_owned(),
            reason: format!("length must be within {MANIFEST_ID_MIN_LEN}..={MANIFEST_ID_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidManifestId {
            field,
            manifest_id: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidManifestId {
            field,
            manifest_id: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 校验 Mod 标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`，禁止 `..`）。
pub fn validate_mod_i18n_overlay_mod_id(
    mod_id: &str,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    let bytes = mod_id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidModId {
            mod_id: mod_id.to_owned(),
            reason: format!("length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidModId {
            mod_id: mod_id.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidModId {
            mod_id: mod_id.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    if mod_id.contains("..") {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidModId {
            mod_id: mod_id.to_owned(),
            reason: String::from("must not contain consecutive dots `..`"),
        });
    }
    Ok(())
}

/// 校验本地化键名或命名空间格式（长度 2..=128，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`，禁止 `..` 与末尾 `.`）。
pub fn validate_mod_i18n_overlay_key(key: &str) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    let bytes = key.as_bytes();
    if bytes.len() < MESSAGE_KEY_MIN_LEN || bytes.len() > MESSAGE_KEY_MAX_LEN {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMessageKey {
            key: key.to_owned(),
            reason: format!("length must be within {MESSAGE_KEY_MIN_LEN}..={MESSAGE_KEY_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMessageKey {
            key: key.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMessageKey {
            key: key.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    if key.contains("..") || key.ends_with('.') {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMessageKey {
            key: key.to_owned(),
            reason: String::from("must not contain consecutive dots `..` or trailing `.`"),
        });
    }
    Ok(())
}

// ============================================================================
// 规范 LF RON 编解码
// ============================================================================

/// 将补丁快照编码为规范 LF 结尾的 RON 文本。
pub fn to_canonical_mod_i18n_overlay_delta_patch_ron(
    snapshot: &ModI18nOverlayDeltaPatchSnapshot,
) -> Result<String, ModI18nOverlayDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_i18n_overlay_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将补丁快照编码并写入复用的目标字符串缓冲（与 [`to_canonical_mod_i18n_overlay_delta_patch_ron`] 逐字节一致）。
pub fn to_canonical_mod_i18n_overlay_delta_patch_ron_into(
    snapshot: &ModI18nOverlayDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let encoded = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|e| {
        ModI18nOverlayDeltaPatchStoreError::RonCodec {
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
    if out.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: out.len(),
            max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析并校验 RON 文本格式的补丁快照（兼容 CRLF 输入，拒绝未知字段与超深嵌套）。
pub fn parse_mod_i18n_overlay_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStoreError> {
    if input.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH)
        .map_err(|e| map_ron_safety_error(context, e))?;
    let snapshot: ModI18nOverlayDeltaPatchSnapshot =
        ron::de::from_str(input).map_err(|e| ModI18nOverlayDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: e.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 严格解析并校验 UTF-8 字节流格式的 RON 补丁快照。
pub fn parse_mod_i18n_overlay_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStoreError> {
    if bytes.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        ModI18nOverlayDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: e.valid_up_to(),
            message: e.to_string(),
        }
    })?;
    parse_mod_i18n_overlay_delta_patch_ron_str(text, context)
}

// ============================================================================
// 手写确定性 JSON 编解码（零 `serde_json` 依赖）
// ============================================================================

/// 将补丁快照编码为确定性 LF 结尾 JSON 文本。
pub fn to_canonical_mod_i18n_overlay_delta_patch_json(
    snapshot: &ModI18nOverlayDeltaPatchSnapshot,
) -> Result<String, ModI18nOverlayDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_i18n_overlay_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将补丁快照编码并写入复用的目标字符串缓冲（与 [`to_canonical_mod_i18n_overlay_delta_patch_json`] 逐字节一致）。
pub fn to_canonical_mod_i18n_overlay_delta_patch_json_into(
    snapshot: &ModI18nOverlayDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    write_snapshot_json(snapshot, out);
    out.push('\n');
    if out.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: out.len(),
            max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析并校验 JSON 文本格式的补丁快照（拒绝浮点数、重复键、未知字段与超深嵌套）。
pub fn parse_mod_i18n_overlay_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStoreError> {
    if input.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES,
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
pub fn parse_mod_i18n_overlay_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStoreError> {
    if bytes.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        ModI18nOverlayDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: e.valid_up_to(),
            message: e.to_string(),
        }
    })?;
    parse_mod_i18n_overlay_delta_patch_json_str(text, context)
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
) -> Result<String, ModI18nOverlayDeltaPatchStoreError> {
    validate_bcp47_locale(raw, field).map_err(|e| {
        ModI18nOverlayDeltaPatchStoreError::InvalidLocale {
            field,
            locale: raw.to_owned(),
            reason: e.to_string(),
        }
    })
}

fn validate_canonical_locale(
    field: &'static str,
    raw: &str,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    let normalized = normalize_locale(field, raw)?;
    if normalized != raw {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidLocale {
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
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_notes(context: &str, notes: &str) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    if notes.len() > MAX_NOTES_LEN || notes.chars().any(char::is_control) || notes.trim() != notes {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidOverlayText {
            key: context.to_owned(),
            reason: format!(
                "notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters"
            ),
        });
    }
    Ok(())
}

fn is_valid_placeholder_name(name: &str) -> bool {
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

fn validate_placeholder_contract_set(
    message_key: &str,
    placeholders: &BTreeSet<String>,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    if placeholders.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PLACEHOLDERS {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "placeholder_contracts",
            actual: placeholders.len(),
            max_allowed: MOD_I18N_OVERLAY_DELTA_PATCH_MAX_PLACEHOLDERS,
        });
    }
    for name in placeholders {
        if !is_valid_placeholder_name(name) {
            return Err(ModI18nOverlayDeltaPatchStoreError::MalformedPlaceholder {
                message_key: message_key.to_owned(),
                context: String::from("placeholder_contract"),
                reason: format!("invalid placeholder contract name `{name}`"),
            });
        }
    }
    Ok(())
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
                if !is_valid_placeholder_name(name) {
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

fn validate_overlay_text_syntax(
    message_key: &str,
    context: &str,
    text: &str,
) -> Result<BTreeSet<String>, ModI18nOverlayDeltaPatchStoreError> {
    if text.is_empty()
        || text.len() > MOD_I18N_OVERLAY_DELTA_PATCH_MAX_TEXT_LEN
        || text.chars().any(char::is_control)
        || text.trim() != text
    {
        return Err(ModI18nOverlayDeltaPatchStoreError::InvalidOverlayText {
            key: message_key.to_owned(),
            reason: format!(
                "text in {context} must be trimmed, non-empty, <= {MOD_I18N_OVERLAY_DELTA_PATCH_MAX_TEXT_LEN} bytes, and contain no control characters"
            ),
        });
    }
    extract_named_placeholders(text).map_err(|reason| {
        ModI18nOverlayDeltaPatchStoreError::MalformedPlaceholder {
            message_key: message_key.to_owned(),
            context: context.to_owned(),
            reason,
        }
    })
}

fn verify_text_matches_placeholder_contract(
    message_key: &str,
    context: &str,
    text: &str,
    contract: &BTreeSet<String>,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    let extracted = validate_overlay_text_syntax(message_key, context, text)?;
    for declared in contract {
        if !extracted.contains(declared) {
            return Err(ModI18nOverlayDeltaPatchStoreError::MissingPlaceholder {
                message_key: message_key.to_owned(),
                context: context.to_owned(),
                placeholder: declared.clone(),
            });
        }
    }
    for found in &extracted {
        if !contract.contains(found) {
            return Err(ModI18nOverlayDeltaPatchStoreError::UnexpectedPlaceholder {
                message_key: message_key.to_owned(),
                context: context.to_owned(),
                placeholder: found.clone(),
            });
        }
    }
    Ok(())
}

fn key_matches_namespace(message_key: &str, namespace: &str) -> bool {
    message_key == namespace
        || (message_key.len() > namespace.len()
            && message_key.starts_with(namespace)
            && message_key.as_bytes()[namespace.len()] == b'.')
}

fn effective_lock_policy(
    namespace_policies: &BTreeMap<String, ModI18nOverlayLockPolicy>,
    key_policies: &BTreeMap<String, ModI18nOverlayLockPolicy>,
    message_key: &str,
) -> ModI18nOverlayLockPolicy {
    let mut effective = key_policies
        .get(message_key)
        .copied()
        .unwrap_or(ModI18nOverlayLockPolicy::Unlocked);
    for (ns, &policy) in namespace_policies {
        if key_matches_namespace(message_key, ns) && policy > effective {
            effective = policy;
        }
    }
    effective
}

fn plan_policy_map_deltas(
    kind: ModI18nOverlayPolicyTargetKind,
    base: &BTreeMap<String, ModI18nOverlayLockPolicy>,
    target: &BTreeMap<String, ModI18nOverlayLockPolicy>,
    out: &mut Vec<ModI18nOverlayPolicyDelta>,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(base.keys().map(String::as_str));
    all_keys.extend(target.keys().map(String::as_str));
    for key in all_keys {
        match (base.get(key).copied(), target.get(key).copied()) {
            (None, Some(tp)) => {
                out.push(ModI18nOverlayPolicyDelta::new(
                    kind,
                    key,
                    ModI18nOverlayDeltaOpKind::Add,
                    None,
                    Some(tp),
                )?);
            }
            (Some(bp), Some(tp)) if bp != tp => {
                out.push(ModI18nOverlayPolicyDelta::new(
                    kind,
                    key,
                    ModI18nOverlayDeltaOpKind::Modify,
                    Some(bp),
                    Some(tp),
                )?);
            }
            (Some(bp), None) => {
                out.push(ModI18nOverlayPolicyDelta::new(
                    kind,
                    key,
                    ModI18nOverlayDeltaOpKind::Remove,
                    Some(bp),
                    None,
                )?);
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_deterministic_policy_downgrade_findings(
    policy_deltas: &[ModI18nOverlayPolicyDelta],
    findings: &mut Vec<ModI18nOverlayDeltaAuditFinding>,
) {
    for d in policy_deltas {
        match d.op {
            ModI18nOverlayDeltaOpKind::Modify => {
                if let (Some(base), Some(target)) = (d.base_policy, d.target_policy)
                    && target < base
                {
                    findings.push(ModI18nOverlayDeltaAuditFinding {
                        code: String::from("LOCK_POLICY_DOWNGRADE_REQUIRES_APPROVAL"),
                        severity: ModI18nOverlayDeltaAuditStatus::Warning,
                        target_key: d.composite_key(),
                        detail: format!(
                            "downgrading {} from {} to {} requires approval",
                            d.composite_key(),
                            base.as_str(),
                            target.as_str()
                        ),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Remove => {
                if let Some(base) = d.base_policy
                    && base.is_locked()
                {
                    findings.push(ModI18nOverlayDeltaAuditFinding {
                        code: String::from("LOCK_POLICY_REMOVAL_REQUIRES_APPROVAL"),
                        severity: ModI18nOverlayDeltaAuditStatus::Warning,
                        target_key: d.composite_key(),
                        detail: format!(
                            "removing {} policy ({}) requires approval",
                            d.composite_key(),
                            base.as_str()
                        ),
                    });
                }
            }
            ModI18nOverlayDeltaOpKind::Add => {}
        }
    }
}

fn ensure_unique_sorted_layer_deltas(
    deltas: &[ModI18nOverlayLayerDelta],
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        match pair[0].mod_id.cmp(&pair[1].mod_id) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(ModI18nOverlayDeltaPatchStoreError::DuplicateDeltaKey {
                    field: "layer_deltas",
                    key: pair[1].mod_id.clone(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(ModI18nOverlayDeltaPatchStoreError::DeltasNotCanonical {
                    field: "layer_deltas",
                    previous_key: pair[0].mod_id.clone(),
                    out_of_order_key: pair[1].mod_id.clone(),
                });
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_entry_deltas(
    deltas: &[ModI18nOverlayEntryDelta],
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        let a = (&pair[0].mod_id, &pair[0].locale, &pair[0].message_key);
        let b = (&pair[1].mod_id, &pair[1].locale, &pair[1].message_key);
        match a.cmp(&b) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(ModI18nOverlayDeltaPatchStoreError::DuplicateDeltaKey {
                    field: "entry_deltas",
                    key: pair[1].composite_key(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(ModI18nOverlayDeltaPatchStoreError::DeltasNotCanonical {
                    field: "entry_deltas",
                    previous_key: pair[0].composite_key(),
                    out_of_order_key: pair[1].composite_key(),
                });
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_policy_deltas(
    deltas: &[ModI18nOverlayPolicyDelta],
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        let a = (pair[0].target_kind, &pair[0].target);
        let b = (pair[1].target_kind, &pair[1].target);
        match a.cmp(&b) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(ModI18nOverlayDeltaPatchStoreError::DuplicateDeltaKey {
                    field: "policy_deltas",
                    key: pair[1].composite_key(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(ModI18nOverlayDeltaPatchStoreError::DeltasNotCanonical {
                    field: "policy_deltas",
                    previous_key: pair[0].composite_key(),
                    out_of_order_key: pair[1].composite_key(),
                });
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_contract_deltas(
    deltas: &[ModI18nOverlayPlaceholderContractDelta],
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        match pair[0].message_key.cmp(&pair[1].message_key) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(ModI18nOverlayDeltaPatchStoreError::DuplicateDeltaKey {
                    field: "contract_deltas",
                    key: pair[1].message_key.clone(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(ModI18nOverlayDeltaPatchStoreError::DeltasNotCanonical {
                    field: "contract_deltas",
                    previous_key: pair[0].message_key.clone(),
                    out_of_order_key: pair[1].message_key.clone(),
                });
            }
        }
    }
    Ok(())
}

fn diff_keyed_slice<T, FK, FO>(
    from: &[T],
    to: &[T],
    key_fn: FK,
    op_fn: FO,
) -> Vec<ModI18nOverlayDeltaPatchDiffEntry>
where
    T: PartialEq,
    FK: Fn(&T) -> String,
    FO: Fn(&T) -> ModI18nOverlayDeltaOpKind,
{
    let mut from_map: BTreeMap<String, &T> = BTreeMap::new();
    for item in from {
        from_map.insert(key_fn(item), item);
    }
    let mut to_map: BTreeMap<String, &T> = BTreeMap::new();
    for item in to {
        to_map.insert(key_fn(item), item);
    }

    let mut all_keys: BTreeSet<String> = BTreeSet::new();
    all_keys.extend(from_map.keys().cloned());
    all_keys.extend(to_map.keys().cloned());

    let mut out = Vec::new();
    for key in all_keys {
        match (from_map.get(&key), to_map.get(&key)) {
            (None, Some(&to_item)) => {
                out.push(ModI18nOverlayDeltaPatchDiffEntry {
                    key,
                    change: ModI18nOverlayDeltaPatchDiffChangeKind::Added,
                    from_op: None,
                    to_op: Some(op_fn(to_item)),
                });
            }
            (Some(&from_item), None) => {
                out.push(ModI18nOverlayDeltaPatchDiffEntry {
                    key,
                    change: ModI18nOverlayDeltaPatchDiffChangeKind::Removed,
                    from_op: Some(op_fn(from_item)),
                    to_op: None,
                });
            }
            (Some(&from_item), Some(&to_item)) if from_item != to_item => {
                out.push(ModI18nOverlayDeltaPatchDiffEntry {
                    key,
                    change: ModI18nOverlayDeltaPatchDiffChangeKind::Modified,
                    from_op: Some(op_fn(from_item)),
                    to_op: Some(op_fn(to_item)),
                });
            }
            _ => {}
        }
    }
    out
}

fn validate_tags_and_metadata(
    tags: &BTreeSet<String>,
    metadata: &BTreeMap<String, String>,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("invalid tag `{tag}`"),
            });
        }
    }
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(ModI18nOverlayDeltaPatchStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (k, v) in metadata {
        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN || k.chars().any(char::is_control) {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("invalid metadata key `{k}`"),
            });
        }
        if v.len() > MAX_METADATA_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(ModI18nOverlayDeltaPatchStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("invalid metadata value for key `{k}`"),
            });
        }
    }
    Ok(())
}

fn hash_u32(hasher: &mut blake3::Hasher, v: u32) {
    hasher.update(&v.to_le_bytes());
}

fn hash_i32(hasher: &mut blake3::Hasher, v: i32) {
    hasher.update(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, v: u64) {
    hasher.update(&v.to_le_bytes());
}

fn hash_usize(hasher: &mut blake3::Hasher, v: usize) {
    hash_u64(hasher, v as u64);
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hash_usize(hasher, s.len());
    hasher.update(s.as_bytes());
}

fn hash_opt_i32(hasher: &mut blake3::Hasher, v: Option<i32>) {
    match v {
        None => {
            hasher.update(&[0]);
        }
        Some(n) => {
            hasher.update(&[1]);
            hash_i32(hasher, n);
        }
    }
}

fn hash_opt_str(hasher: &mut blake3::Hasher, v: Option<&str>) {
    match v {
        None => {
            hasher.update(&[0]);
        }
        Some(s) => {
            hasher.update(&[1]);
            hash_str(hasher, s);
        }
    }
}

fn hash_opt_lock_policy(hasher: &mut blake3::Hasher, v: Option<ModI18nOverlayLockPolicy>) {
    match v {
        None => {
            hasher.update(&[0]);
        }
        Some(p) => {
            hasher.update(&[1, p.digest_tag()]);
        }
    }
}

fn hash_placeholder_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hash_usize(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_opt_placeholder_set(hasher: &mut blake3::Hasher, set: Option<&BTreeSet<String>>) {
    match set {
        None => {
            hasher.update(&[0]);
        }
        Some(s) => {
            hasher.update(&[1]);
            hash_placeholder_set(hasher, s);
        }
    }
}

fn hash_stats(hasher: &mut blake3::Hasher, s: &ModI18nOverlayDeltaPatchStats) {
    hash_u64(hasher, s.layers_added);
    hash_u64(hasher, s.layers_modified);
    hash_u64(hasher, s.layers_removed);
    hash_u64(hasher, s.entries_added);
    hash_u64(hasher, s.entries_modified);
    hash_u64(hasher, s.entries_removed);
    hash_u64(hasher, s.policies_added);
    hash_u64(hasher, s.policies_modified);
    hash_u64(hasher, s.policies_removed);
    hash_u64(hasher, s.contracts_added);
    hash_u64(hasher, s.contracts_modified);
    hash_u64(hasher, s.contracts_removed);
    hasher.update(&[
        u8::from(s.manifest_id_changed),
        u8::from(s.default_locale_changed),
    ]);
}

fn hash_audit(hasher: &mut blake3::Hasher, audit: &ModI18nOverlayDeltaPreflightAudit) {
    hasher.update(&[audit.status.digest_tag()]);
    hash_usize(hasher, audit.findings.len());
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hasher.update(&[f.severity.digest_tag()]);
        hash_str(hasher, &f.target_key);
        hash_str(hasher, &f.detail);
    }
}

fn hash_diff_entries(hasher: &mut blake3::Hasher, entries: &[ModI18nOverlayDeltaPatchDiffEntry]) {
    hash_usize(hasher, entries.len());
    for e in entries {
        hash_str(hasher, &e.key);
        let change_tag = match e.change {
            ModI18nOverlayDeltaPatchDiffChangeKind::Added => 1,
            ModI18nOverlayDeltaPatchDiffChangeKind::Modified => 2,
            ModI18nOverlayDeltaPatchDiffChangeKind::Removed => 3,
        };
        hasher.update(&[change_tag]);
        hasher.update(&[e.from_op.map_or(0, ModI18nOverlayDeltaOpKind::digest_tag)]);
        hasher.update(&[e.to_op.map_or(0, ModI18nOverlayDeltaOpKind::digest_tag)]);
    }
}

fn read_and_validate_snapshot_file(
    path: &Path,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStoreError> {
    let bytes = fs::read(path).map_err(|e| io_err("read_snapshot", path, e))?;
    parse_mod_i18n_overlay_delta_patch_ron_bytes(&bytes, &path.display().to_string())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_I18N_OVERLAY_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn is_temp_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX))
}

fn is_history_snapshot_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(MOD_I18N_OVERLAY_DELTA_PATCH_FILE_EXTENSION))
}

fn sorted_dir_files(dir: &Path) -> Result<Vec<PathBuf>, ModI18nOverlayDeltaPatchStoreError> {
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
    fault: ModI18nOverlayDeltaPatchFaultInjection,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
    let parent = target_path
        .parent()
        .ok_or_else(|| ModI18nOverlayDeltaPatchStoreError::Io {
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

    if fault == ModI18nOverlayDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let half = (bytes.len() / 2).max(1).min(bytes.len());
        fs::write(target_path, &bytes[..half])
            .map_err(|e| io_err("simulate_half_write", target_path, e))?;
        return Err(ModI18nOverlayDeltaPatchStoreError::CrashSimulated {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected half-write crash"),
        });
    }

    let mut temp: NamedTempFile = Builder::new()
        .prefix(".mod_i18n_overlay_patch_")
        .suffix(MOD_I18N_OVERLAY_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|e| io_err("create_temp_file", parent, e))?;
    temp.write_all(bytes)
        .map_err(|e| io_err("write_temp_file", temp.path(), e))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| io_err("sync_temp_file", temp.path(), e))?;

    if fault == ModI18nOverlayDeltaPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModI18nOverlayDeltaPatchStoreError::RolledBack {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    if fault == ModI18nOverlayDeltaPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        if had_existing && backup_path.exists() {
            let _ = fs::copy(&backup_path, target_path);
        }
        return Err(ModI18nOverlayDeltaPatchStoreError::RolledBack {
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
        return Err(ModI18nOverlayDeltaPatchStoreError::RolledBack {
            operation: "readback_verify",
            path: target_path.display().to_string(),
            reason: String::from("readback bytes mismatch; restored from .bak"),
        });
    }

    Ok(())
}

fn map_ron_safety_error(context: &str, err: PersistError) -> ModI18nOverlayDeltaPatchStoreError {
    match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModI18nOverlayDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModI18nOverlayDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    }
}

fn io_err(
    operation: &'static str,
    path: &Path,
    err: std::io::Error,
) -> ModI18nOverlayDeltaPatchStoreError {
    ModI18nOverlayDeltaPatchStoreError::Io {
        operation,
        path: path.display().to_string(),
        message: err.to_string(),
    }
}

fn json_err(context: &str, message: impl Into<String>) -> ModI18nOverlayDeltaPatchStoreError {
    ModI18nOverlayDeltaPatchStoreError::JsonCodec {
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

fn write_opt_json_str(out: &mut String, val: Option<&str>) {
    match val {
        None => out.push_str("null"),
        Some(s) => write_json_str(out, s),
    }
}

fn write_opt_json_i32(out: &mut String, val: Option<i32>) {
    match val {
        None => out.push_str("null"),
        Some(n) => {
            let _ = write!(out, "{n}");
        }
    }
}

fn write_opt_json_policy(out: &mut String, val: Option<ModI18nOverlayLockPolicy>) {
    match val {
        None => out.push_str("null"),
        Some(p) => write_json_str(out, p.as_str()),
    }
}

fn write_opt_json_str_set(out: &mut String, val: Option<&BTreeSet<String>>) {
    let Some(set) = val else {
        out.push_str("null");
        return;
    };
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_snapshot_json(s: &ModI18nOverlayDeltaPatchSnapshot, out: &mut String) {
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
    out.push_str(",\n  \"base_manifest_id\": ");
    write_json_str(out, &s.base_manifest_id);
    out.push_str(",\n  \"target_manifest_id\": ");
    write_json_str(out, &s.target_manifest_id);
    out.push_str(",\n  \"base_default_locale\": ");
    write_json_str(out, &s.base_default_locale);
    out.push_str(",\n  \"target_default_locale\": ");
    write_json_str(out, &s.target_default_locale);
    out.push_str(",\n  \"base_manifest_blake3_hex\": ");
    write_json_str(out, &s.base_manifest_blake3_hex);
    out.push_str(",\n  \"target_manifest_blake3_hex\": ");
    write_json_str(out, &s.target_manifest_blake3_hex);

    // layer_deltas
    out.push_str(",\n  \"layer_deltas\": [");
    if !s.layer_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.layer_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"mod_id\": ");
            write_json_str(out, &d.mod_id);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_priority\": ");
            write_opt_json_i32(out, d.base_priority);
            out.push_str(", \"target_priority\": ");
            write_opt_json_i32(out, d.target_priority);
            out.push_str(", \"base_notes\": ");
            write_opt_json_str(out, d.base_notes.as_deref());
            out.push_str(", \"target_notes\": ");
            write_opt_json_str(out, d.target_notes.as_deref());
            out.push('}');
            if idx + 1 < s.layer_deltas.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, 1);
    }
    out.push(']');

    // entry_deltas
    out.push_str(",\n  \"entry_deltas\": [");
    if !s.entry_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.entry_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"mod_id\": ");
            write_json_str(out, &d.mod_id);
            out.push_str(", \"locale\": ");
            write_json_str(out, &d.locale);
            out.push_str(", \"message_key\": ");
            write_json_str(out, &d.message_key);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_text\": ");
            write_opt_json_str(out, d.base_text.as_deref());
            out.push_str(", \"target_text\": ");
            write_opt_json_str(out, d.target_text.as_deref());
            out.push('}');
            if idx + 1 < s.entry_deltas.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, 1);
    }
    out.push(']');

    // policy_deltas
    out.push_str(",\n  \"policy_deltas\": [");
    if !s.policy_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.policy_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"target_kind\": ");
            write_json_str(out, d.target_kind.as_str());
            out.push_str(", \"target\": ");
            write_json_str(out, &d.target);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_policy\": ");
            write_opt_json_policy(out, d.base_policy);
            out.push_str(", \"target_policy\": ");
            write_opt_json_policy(out, d.target_policy);
            out.push('}');
            if idx + 1 < s.policy_deltas.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, 1);
    }
    out.push(']');

    // contract_deltas
    out.push_str(",\n  \"contract_deltas\": [");
    if !s.contract_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.contract_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"message_key\": ");
            write_json_str(out, &d.message_key);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_placeholders\": ");
            write_opt_json_str_set(out, d.base_placeholders.as_ref());
            out.push_str(", \"target_placeholders\": ");
            write_opt_json_str_set(out, d.target_placeholders.as_ref());
            out.push('}');
            if idx + 1 < s.contract_deltas.len() {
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
    let _ = writeln!(out, "    \"layers_added\": {},", st.layers_added);
    let _ = writeln!(out, "    \"layers_modified\": {},", st.layers_modified);
    let _ = writeln!(out, "    \"layers_removed\": {},", st.layers_removed);
    let _ = writeln!(out, "    \"entries_added\": {},", st.entries_added);
    let _ = writeln!(out, "    \"entries_modified\": {},", st.entries_modified);
    let _ = writeln!(out, "    \"entries_removed\": {},", st.entries_removed);
    let _ = writeln!(out, "    \"policies_added\": {},", st.policies_added);
    let _ = writeln!(out, "    \"policies_modified\": {},", st.policies_modified);
    let _ = writeln!(out, "    \"policies_removed\": {},", st.policies_removed);
    let _ = writeln!(out, "    \"contracts_added\": {},", st.contracts_added);
    let _ = writeln!(
        out,
        "    \"contracts_modified\": {},",
        st.contracts_modified
    );
    let _ = writeln!(out, "    \"contracts_removed\": {},", st.contracts_removed);
    let _ = writeln!(
        out,
        "    \"manifest_id_changed\": {},",
        st.manifest_id_changed
    );
    let _ = writeln!(
        out,
        "    \"default_locale_changed\": {}",
        st.default_locale_changed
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

    fn expect_eof(&mut self) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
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
    ) -> Result<JsonValue, ModI18nOverlayDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(ModI18nOverlayDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: DEFAULT_MAX_NESTING_DEPTH,
            });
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
    ) -> Result<JsonValue, ModI18nOverlayDeltaPatchStoreError> {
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
    ) -> Result<JsonValue, ModI18nOverlayDeltaPatchStoreError> {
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

    fn parse_string(&mut self) -> Result<String, ModI18nOverlayDeltaPatchStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, ModI18nOverlayDeltaPatchStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(json_err(self.context, "truncated \\uXXXX escape"));
        };
        self.pos += 4;
        let hex_str =
            std::str::from_utf8(slice).map_err(|e| json_err(self.context, e.to_string()))?;
        u16::from_str_radix(hex_str, 16)
            .map_err(|e| json_err(self.context, format!("invalid hex escape: {e}")))
    }

    fn parse_int(&mut self) -> Result<i128, ModI18nOverlayDeltaPatchStoreError> {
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
) -> Result<&'a BTreeMap<String, JsonValue>, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Object(m) => Ok(m),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn check_allowed_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ModI18nOverlayDeltaPatchStoreError> {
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
) -> Result<&'a JsonValue, ModI18nOverlayDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str(v: &JsonValue, context: &str) -> Result<String, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Str(s) => Ok(s.clone()),
        _ => Err(json_err(context, "expected JSON string")),
    }
}

fn expect_opt_str(
    v: &JsonValue,
    context: &str,
) -> Result<Option<String>, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(context, "expected JSON string or null")),
    }
}

fn expect_bool(v: &JsonValue, context: &str) -> Result<bool, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(context, "expected JSON boolean")),
    }
}

fn expect_u32(v: &JsonValue, context: &str) -> Result<u32, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(context, "u32 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_opt_i32(
    v: &JsonValue,
    context: &str,
) -> Result<Option<i32>, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Null => Ok(None),
        JsonValue::Int(n) => i32::try_from(*n)
            .map(Some)
            .map_err(|_| json_err(context, "i32 out of range")),
        _ => Err(json_err(context, "expected JSON integer or null")),
    }
}

fn expect_u64(v: &JsonValue, context: &str) -> Result<u64, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(context, "u64 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_array<'a>(
    v: &'a JsonValue,
    context: &str,
) -> Result<&'a [JsonValue], ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(context, "expected JSON array")),
    }
}

fn expect_opt_lock_policy(
    v: &JsonValue,
    context: &str,
) -> Result<Option<ModI18nOverlayLockPolicy>, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => ModI18nOverlayLockPolicy::from_json_str(s, context).map(Some),
        _ => Err(json_err(
            context,
            "expected JSON lock policy string or null",
        )),
    }
}

fn expect_opt_str_set(
    v: &JsonValue,
    context: &str,
) -> Result<Option<BTreeSet<String>>, ModI18nOverlayDeltaPatchStoreError> {
    match v {
        JsonValue::Null => Ok(None),
        JsonValue::Array(items) => {
            let mut set = BTreeSet::new();
            for item in items {
                set.insert(expect_str(item, context)?);
            }
            Ok(Some(set))
        }
        _ => Err(json_err(context, "expected JSON string array or null")),
    }
}

fn decode_snapshot_json(
    root: &JsonValue,
    context: &str,
) -> Result<ModI18nOverlayDeltaPatchSnapshot, ModI18nOverlayDeltaPatchStoreError> {
    let obj = expect_obj(root, context)?;
    check_allowed_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_manifest_id",
            "target_manifest_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
            "layer_deltas",
            "entry_deltas",
            "policy_deltas",
            "contract_deltas",
            "stats",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let mut layer_deltas = Vec::new();
    for item in expect_array(req_field(obj, "layer_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(
            d,
            &[
                "mod_id",
                "op",
                "base_priority",
                "target_priority",
                "base_notes",
                "target_notes",
            ],
            context,
        )?;
        layer_deltas.push(ModI18nOverlayLayerDelta {
            mod_id: expect_str(req_field(d, "mod_id", context)?, context)?,
            op: ModI18nOverlayDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_priority: expect_opt_i32(req_field(d, "base_priority", context)?, context)?,
            target_priority: expect_opt_i32(req_field(d, "target_priority", context)?, context)?,
            base_notes: expect_opt_str(req_field(d, "base_notes", context)?, context)?,
            target_notes: expect_opt_str(req_field(d, "target_notes", context)?, context)?,
        });
    }

    let mut entry_deltas = Vec::new();
    for item in expect_array(req_field(obj, "entry_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(
            d,
            &[
                "mod_id",
                "locale",
                "message_key",
                "op",
                "base_text",
                "target_text",
            ],
            context,
        )?;
        entry_deltas.push(ModI18nOverlayEntryDelta {
            mod_id: expect_str(req_field(d, "mod_id", context)?, context)?,
            locale: expect_str(req_field(d, "locale", context)?, context)?,
            message_key: expect_str(req_field(d, "message_key", context)?, context)?,
            op: ModI18nOverlayDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_text: expect_opt_str(req_field(d, "base_text", context)?, context)?,
            target_text: expect_opt_str(req_field(d, "target_text", context)?, context)?,
        });
    }

    let mut policy_deltas = Vec::new();
    for item in expect_array(req_field(obj, "policy_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(
            d,
            &[
                "target_kind",
                "target",
                "op",
                "base_policy",
                "target_policy",
            ],
            context,
        )?;
        policy_deltas.push(ModI18nOverlayPolicyDelta {
            target_kind: ModI18nOverlayPolicyTargetKind::from_json_str(
                &expect_str(req_field(d, "target_kind", context)?, context)?,
                context,
            )?,
            target: expect_str(req_field(d, "target", context)?, context)?,
            op: ModI18nOverlayDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_policy: expect_opt_lock_policy(req_field(d, "base_policy", context)?, context)?,
            target_policy: expect_opt_lock_policy(
                req_field(d, "target_policy", context)?,
                context,
            )?,
        });
    }

    let mut contract_deltas = Vec::new();
    for item in expect_array(req_field(obj, "contract_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(
            d,
            &[
                "message_key",
                "op",
                "base_placeholders",
                "target_placeholders",
            ],
            context,
        )?;
        contract_deltas.push(ModI18nOverlayPlaceholderContractDelta {
            message_key: expect_str(req_field(d, "message_key", context)?, context)?,
            op: ModI18nOverlayDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_placeholders: expect_opt_str_set(
                req_field(d, "base_placeholders", context)?,
                context,
            )?,
            target_placeholders: expect_opt_str_set(
                req_field(d, "target_placeholders", context)?,
                context,
            )?,
        });
    }

    let stats_obj = expect_obj(req_field(obj, "stats", context)?, context)?;
    check_allowed_keys(
        stats_obj,
        &[
            "layers_added",
            "layers_modified",
            "layers_removed",
            "entries_added",
            "entries_modified",
            "entries_removed",
            "policies_added",
            "policies_modified",
            "policies_removed",
            "contracts_added",
            "contracts_modified",
            "contracts_removed",
            "manifest_id_changed",
            "default_locale_changed",
        ],
        context,
    )?;
    let stats = ModI18nOverlayDeltaPatchStats {
        layers_added: expect_u64(req_field(stats_obj, "layers_added", context)?, context)?,
        layers_modified: expect_u64(req_field(stats_obj, "layers_modified", context)?, context)?,
        layers_removed: expect_u64(req_field(stats_obj, "layers_removed", context)?, context)?,
        entries_added: expect_u64(req_field(stats_obj, "entries_added", context)?, context)?,
        entries_modified: expect_u64(req_field(stats_obj, "entries_modified", context)?, context)?,
        entries_removed: expect_u64(req_field(stats_obj, "entries_removed", context)?, context)?,
        policies_added: expect_u64(req_field(stats_obj, "policies_added", context)?, context)?,
        policies_modified: expect_u64(
            req_field(stats_obj, "policies_modified", context)?,
            context,
        )?,
        policies_removed: expect_u64(req_field(stats_obj, "policies_removed", context)?, context)?,
        contracts_added: expect_u64(req_field(stats_obj, "contracts_added", context)?, context)?,
        contracts_modified: expect_u64(
            req_field(stats_obj, "contracts_modified", context)?,
            context,
        )?,
        contracts_removed: expect_u64(
            req_field(stats_obj, "contracts_removed", context)?,
            context,
        )?,
        manifest_id_changed: expect_bool(
            req_field(stats_obj, "manifest_id_changed", context)?,
            context,
        )?,
        default_locale_changed: expect_bool(
            req_field(stats_obj, "default_locale_changed", context)?,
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
        findings.push(ModI18nOverlayDeltaAuditFinding {
            code: expect_str(req_field(f_obj, "code", context)?, context)?,
            severity: ModI18nOverlayDeltaAuditStatus::from_json_str(
                &expect_str(req_field(f_obj, "severity", context)?, context)?,
                context,
            )?,
            target_key: expect_str(req_field(f_obj, "target_key", context)?, context)?,
            detail: expect_str(req_field(f_obj, "detail", context)?, context)?,
        });
    }
    let preflight_audit = ModI18nOverlayDeltaPreflightAudit {
        status: ModI18nOverlayDeltaAuditStatus::from_json_str(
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

    Ok(ModI18nOverlayDeltaPatchSnapshot {
        schema_version: expect_u32(req_field(obj, "schema_version", context)?, context)?,
        snapshot_seq: expect_u64(req_field(obj, "snapshot_seq", context)?, context)?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", context)?,
            context,
        )?,
        patch_id: expect_str(req_field(obj, "patch_id", context)?, context)?,
        base_manifest_id: expect_str(req_field(obj, "base_manifest_id", context)?, context)?,
        target_manifest_id: expect_str(req_field(obj, "target_manifest_id", context)?, context)?,
        base_default_locale: expect_str(req_field(obj, "base_default_locale", context)?, context)?,
        target_default_locale: expect_str(
            req_field(obj, "target_default_locale", context)?,
            context,
        )?,
        base_manifest_blake3_hex: expect_str(
            req_field(obj, "base_manifest_blake3_hex", context)?,
            context,
        )?,
        target_manifest_blake3_hex: expect_str(
            req_field(obj, "target_manifest_blake3_hex", context)?,
            context,
        )?,
        layer_deltas,
        entry_deltas,
        policy_deltas,
        contract_deltas,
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

    fn sample_layer(
        mod_id: &str,
        priority: i32,
        locales: &[(&str, &[(&str, &str)])],
    ) -> ModI18nOverlayLayerRecord {
        let mut locale_map = BTreeMap::new();
        for &(loc, entries) in locales {
            let mut m = BTreeMap::new();
            for &(k, v) in entries {
                m.insert(k.to_owned(), v.to_owned());
            }
            locale_map.insert(loc.to_owned(), m);
        }
        ModI18nOverlayLayerRecord::new(mod_id, priority, locale_map, "unit test layer")
            .expect("valid layer")
    }

    fn sample_manifest_pair() -> (
        ModI18nOverlayManifestSnapshot,
        ModI18nOverlayManifestSnapshot,
    ) {
        let ns_policies = BTreeMap::from([
            (
                String::from("core.auth"),
                ModI18nOverlayLockPolicy::Immutable,
            ),
            (String::from("ui.hud"), ModI18nOverlayLockPolicy::Protected),
        ]);
        let key_policies = BTreeMap::from([(
            String::from("story.intro"),
            ModI18nOverlayLockPolicy::Unlocked,
        )]);
        let contracts = BTreeMap::from([(
            String::from("story.greet"),
            BTreeSet::from([String::from("player")]),
        )]);

        let base = ModI18nOverlayManifestSnapshot::new(
            1,
            "overlay-v1",
            "en-us",
            [sample_layer(
                "mod.alpha",
                10,
                &[
                    ("en-us", &[("story.greet", "Hello {player}!")]),
                    ("zh-cn", &[("story.greet", "你好 {player}！")]),
                ],
            )],
            ns_policies.clone(),
            key_policies.clone(),
            contracts.clone(),
        )
        .expect("base manifest");

        let target = ModI18nOverlayManifestSnapshot::new(
            2,
            "overlay-v2",
            "en-US",
            [
                sample_layer(
                    "mod.alpha",
                    20,
                    &[
                        ("en-US", &[("story.greet", "Welcome {player}!")]),
                        ("zh-CN", &[("story.greet", "欢迎 {player}！")]),
                    ],
                ),
                sample_layer(
                    "mod.beta",
                    30,
                    &[("en-US", &[("story.intro", "A new chapter begins.")])],
                ),
            ],
            ns_policies,
            key_policies,
            contracts,
        )
        .expect("target manifest");

        (base, target)
    }

    #[test]
    fn unit_plan_and_apply_mod_overlay_delta_matches_target() {
        let (base, target) = sample_manifest_pair();
        let patch = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
            &base,
            &target,
            1,
            1,
            "mod-overlay-v1",
            BTreeSet::from([String::from("spec-297")]),
            BTreeMap::from([(String::from("track"), String::from("persist"))]),
        )
        .expect("plan patch");

        assert_eq!(patch.stats.layers_added, 1);
        assert_eq!(patch.stats.layers_modified, 1);
        assert_eq!(patch.stats.entries_added, 1);
        assert_eq!(patch.stats.entries_modified, 2);
        assert_eq!(
            patch.preflight_audit.status,
            ModI18nOverlayDeltaAuditStatus::Clean
        );

        let merged =
            apply_mod_i18n_overlay_delta_patch_to_manifest(&base, &patch, 2).expect("apply");
        assert_eq!(merged.manifest_blake3_hex, target.manifest_blake3_hex);
        assert_eq!(merged.mod_layers, target.mod_layers);
    }

    #[test]
    fn unit_locked_namespace_and_immutable_approval_guards_zero_side_effects() {
        let (base, _) = sample_manifest_pair();
        let mut target_layers = base.mod_layers.clone();
        target_layers
            .get_mut("mod.alpha")
            .expect("alpha")
            .locales
            .entry(String::from("en-US"))
            .or_default()
            .insert(String::from("ui.hud.hp"), String::from("HP"));

        let target_protected = ModI18nOverlayManifestSnapshot::new(
            2,
            "overlay-protected",
            "en-US",
            target_layers.into_values(),
            base.namespace_policies.clone(),
            base.key_policies.clone(),
            base.placeholder_contracts.clone(),
        )
        .expect("target protected");

        let patch = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
            &base,
            &target_protected,
            1,
            1,
            "protected-patch-01",
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("plan");
        assert_eq!(
            patch.preflight_audit.status,
            ModI18nOverlayDeltaAuditStatus::Warning
        );

        // 未审批时必须拒绝，且不修改基线
        let err = apply_mod_i18n_overlay_delta_patch_to_manifest(&base, &patch, 2)
            .expect_err("must block unapproved protected override");
        assert!(matches!(
            err,
            ModI18nOverlayDeltaPatchStoreError::LockedOverlayMutationUnapproved {
                policy: ModI18nOverlayLockPolicy::Protected,
                ..
            }
        ));

        // 审批对应命名空间后放行
        let opts =
            ModI18nOverlayDeltaApprovalOptions::with_approved_protected_namespaces(["ui.hud"]);
        let applied =
            apply_mod_i18n_overlay_delta_patch_to_manifest_with_options(&base, &patch, 2, &opts)
                .expect("approved protected override");
        assert_eq!(
            applied.manifest_blake3_hex,
            target_protected.manifest_blake3_hex
        );
    }

    #[test]
    fn unit_placeholder_contract_and_bcp47_validation() {
        let contracts = BTreeMap::from([(
            String::from("story.greet"),
            BTreeSet::from([String::from("player")]),
        )]);
        // 缺少声明占位符必须拦截
        let missing = ModI18nOverlayManifestSnapshot::new(
            1,
            "bad-placeholder",
            "en-US",
            [sample_layer(
                "mod.alpha",
                1,
                &[("en-US", &[("story.greet", "Hello traveler!")])],
            )],
            BTreeMap::new(),
            BTreeMap::new(),
            contracts.clone(),
        );
        assert!(matches!(
            missing,
            Err(ModI18nOverlayDeltaPatchStoreError::MissingPlaceholder { placeholder, .. })
                if placeholder == "player"
        ));

        // 多余未声明占位符必须拦截
        let extra = ModI18nOverlayManifestSnapshot::new(
            1,
            "extra-placeholder",
            "en-US",
            [sample_layer(
                "mod.alpha",
                1,
                &[("en-US", &[("story.greet", "Hello {player} ({title})")])],
            )],
            BTreeMap::new(),
            BTreeMap::new(),
            contracts,
        );
        assert!(matches!(
            extra,
            Err(ModI18nOverlayDeltaPatchStoreError::UnexpectedPlaceholder { placeholder, .. })
                if placeholder == "title"
        ));

        // 非法 BCP-47 语种标签拦截
        let bad_locale = ModI18nOverlayEntryDelta::new(
            "mod.alpha",
            "not_a_valid_locale!!!",
            "story.intro",
            ModI18nOverlayDeltaOpKind::Add,
            None,
            Some(String::from("hi")),
        );
        assert!(matches!(
            bad_locale,
            Err(ModI18nOverlayDeltaPatchStoreError::InvalidLocale { .. })
        ));
    }

    #[test]
    fn unit_ron_and_json_roundtrip_into_and_reject_unknown_float_dup_key() {
        let (base, target) = sample_manifest_pair();
        let patch = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
            &base,
            &target,
            1,
            1,
            "roundtrip-01",
            BTreeSet::from([String::from("l10n")]),
            BTreeMap::from([(String::from("author"), String::from("persist-track"))]),
        )
        .expect("patch");

        let ron_text = to_canonical_mod_i18n_overlay_delta_patch_ron(&patch).expect("ron");
        assert!(!ron_text.contains("\r\n"));
        assert!(ron_text.ends_with('\n'));
        let mut ron_buf = String::from("stale-buffer");
        to_canonical_mod_i18n_overlay_delta_patch_ron_into(&patch, &mut ron_buf).expect("ron_into");
        assert_eq!(ron_text, ron_buf);
        let crlf_ron = ron_text.replace('\n', "\r\n");
        let parsed_ron =
            parse_mod_i18n_overlay_delta_patch_ron_str(&crlf_ron, "crlf_ron").expect("parse ron");
        assert_eq!(patch, parsed_ron);

        let json_text = to_canonical_mod_i18n_overlay_delta_patch_json(&patch).expect("json");
        assert!(!json_text.contains("\r\n"));
        assert!(json_text.ends_with('\n'));
        let mut json_buf = String::from("stale-buffer");
        to_canonical_mod_i18n_overlay_delta_patch_json_into(&patch, &mut json_buf)
            .expect("json_into");
        assert_eq!(json_text, json_buf);
        let parsed_json =
            parse_mod_i18n_overlay_delta_patch_json_str(&json_text, "json").expect("parse json");
        assert_eq!(patch, parsed_json);

        // 拒绝 JSON 浮点数、重复键与未知字段
        assert!(matches!(
            parse_mod_i18n_overlay_delta_patch_json_str(r#"{"schema_version": 1.5}"#, "float"),
            Err(ModI18nOverlayDeltaPatchStoreError::JsonCodec { .. })
        ));
        assert!(matches!(
            parse_mod_i18n_overlay_delta_patch_json_str(
                r#"{"schema_version": 1, "schema_version": 1}"#,
                "dup_key"
            ),
            Err(ModI18nOverlayDeltaPatchStoreError::JsonCodec { .. })
        ));
        let unknown_json = json_text.replacen("{\n", "{\n  \"unknown_extra\": 1,\n", 1);
        assert!(matches!(
            parse_mod_i18n_overlay_delta_patch_json_str(&unknown_json, "unknown_json"),
            Err(ModI18nOverlayDeltaPatchStoreError::JsonCodec { .. })
        ));
        let unknown_ron = ron_text.replacen("(\n", "(\n    unknown_extra: 1,\n", 1);
        assert!(matches!(
            parse_mod_i18n_overlay_delta_patch_ron_str(&unknown_ron, "unknown_ron"),
            Err(ModI18nOverlayDeltaPatchStoreError::RonCodec { .. })
        ));
    }

    #[test]
    fn unit_store_fault_injection_rollback_and_strict_backup_recovery() {
        let temp = TempDir::new().expect("tempdir");
        let store = ModI18nOverlayDeltaPatchStore::open(temp.path()).expect("open");
        let (base, target) = sample_manifest_pair();

        let p1 = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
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

        let p2 = ModI18nOverlayDeltaPatchSnapshot::plan_from_manifests(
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
                ModI18nOverlayDeltaPatchFaultInjection::FailBeforeReplace,
            ),
            Err(ModI18nOverlayDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("active"), Some(p1.clone()));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModI18nOverlayDeltaPatchFaultInjection::FailDuringReplaceRollback,
            ),
            Err(ModI18nOverlayDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("active"), Some(p1.clone()));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModI18nOverlayDeltaPatchFaultInjection::SimulateHalfWriteCrash,
            ),
            Err(ModI18nOverlayDeltaPatchStoreError::CrashSimulated { .. })
        ));
        assert!(store.load_active().is_err());

        let strict_rec = store.recover_from_backup_strict().expect("strict recover");
        assert_eq!(
            strict_rec.source,
            ModI18nOverlayDeltaPatchRecoverySource::BackupRestored
        );
        assert_eq!(strict_rec.quarantined_files.len(), 1);
        assert_eq!(store.load_active().expect("restored"), Some(p1));

        fs::write(store.active_path(), b"broken primary").expect("corrupt primary");
        fs::write(store.active_backup_path(), b"broken backup").expect("corrupt backup");
        let err = store
            .recover_from_backup_strict()
            .expect_err("both corrupted must fail");
        assert!(matches!(
            err,
            ModI18nOverlayDeltaPatchStoreError::RecoveryFailed {
                quarantined_count: 2,
                ..
            }
        ));
    }
}
