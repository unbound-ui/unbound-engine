//! Mod 沙箱资源配额增量补丁原子存储引擎（Spec #293）。
//!
//! 本模块提供确定性、零墙钟、零浮点、抗崩溃的 Mod 沙箱资源配额增量补丁持久化、
//! 增量合并预演、配额数值边界与硬上限校验、高危提权扩容/锁定配额审批门禁、
//! 有界历史回滚、两版补丁差异对比与多级损坏隔离自愈能力：
//! - 严格强类型数据模型（[`ModSandboxQuotaDeltaPatchSnapshot`]、[`ModSandboxQuotaCatalogSnapshot`]、
//!   [`ModSandboxQuotaEntry`]、[`ModSandboxQuotaLimits`]、[`ModSandboxQuotaEntryDelta`]、
//!   [`ModSandboxQuotaDeltaPreflightAudit`]），全程采用 `BTreeMap`/`BTreeSet` 与规范升序列表，
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version`、逻辑补丁版本号
//!   `logical_patch_version` 与单调逻辑序号 `snapshot_seq`；
//! - 双层域分离 BLAKE3 防篡改校验：业务载荷摘要（`payload_blake3_hex`）与存储信封
//!   完整性摘要（`content_blake3_hex`），外加配额目录快照摘要（`catalog_blake3_hex`）与
//!   差异报告摘要（`diff_blake3_hex`）；
//! - 增量合并与前置条件校验（[`apply_mod_sandbox_quota_delta_patch_to_catalog`]、
//!   [`apply_mod_sandbox_quota_delta_patch_to_catalog_with_options`]）：严格校验基线
//!   配置档案标识、基线摘要、整数配额边界与硬上限（内存/CPU 预算/帧时间片/文件句柄/
//!   资产缓存上限/速率阈值）、高危提权扩容审批门禁及锁定/受保护 Mod 沙箱配额审批门禁，
//!   非法输入零副作用拒绝；
//! - 原子落盘与有界历史环（[`ModSandboxQuotaDeltaPatchStore`]）：`.tmp` 写入 + `sync_all` +
//!   `.bak` 备份 + 原子替换 + 回读校验，支持故障注入回滚、`patch_id` 唯一性校验与
//!   超限历史按最旧序号确定性裁剪；
//! - 多级自愈隔离恢复：主文件损坏时自动隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 ->
//!   安全空状态自愈（[`ModSandboxQuotaDeltaPatchStore::recover`]、
//!   [`ModSandboxQuotaDeltaPatchStore::load_active_safe`]），同时提供严格主备恢复接口
//!   （[`ModSandboxQuotaDeltaPatchStore::recover_from_backup_strict`]），主备均损时返回明确可诊断错误；
//! - 支持按逻辑序号或 `patch_id` 检视历史快照、确定性回滚与两版补丁结构化差异对比
//!   （[`diff_mod_sandbox_quota_delta_patch_snapshots`]）；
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
use crate::mod_fingerprint::{DIGEST_HEX_LEN, validate_mod_id};

/// Mod 沙箱资源配额增量补丁快照当前支持的模式版本号。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认 Mod 沙箱资源配额增量补丁存储子目录名。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_sandbox_quota_delta_patches";

/// 当前生效的 Mod 沙箱资源配额增量补丁快照文件名。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_sandbox_quota_delta_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION: &str = ".mod_sandbox_quota_patch.ron";

/// 原子替换备份文件后缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 补丁业务载荷 BLAKE3 域隔离前缀（与序号/信封元数据无关）。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-quota-delta-patch-payload:v1\0";

/// 补丁快照信封整体完整性 BLAKE3 域隔离前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-quota-delta-patch-snapshot:v1\0";

/// Mod 沙箱资源配额目录快照 BLAKE3 域隔离前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-quota-catalog-snapshot:v1\0";

/// 两版补丁差异报告 BLAKE3 域隔离前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-quota-delta-patch-diff:v1\0";

/// 单份补丁或目录允许的最大 Mod 配额条目数。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS: usize = 2048;

/// 默认有界历史版本保留上限。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 补丁标识符最小长度。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_MIN_PATCH_ID_LEN: usize = 2;

/// 补丁标识符最大长度。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PATCH_ID_LEN: usize = 64;

/// 预检审计发现条目最大数量。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 1024;

/// 万分比标度上限（10_000 = 100.00%）。
pub const MOD_SANDBOX_QUOTA_BPS_SCALE: u32 = 10_000;

/// 单个 Mod 沙箱内存配额系统硬上限（4 GiB）。
pub const MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// 单个 Mod 沙箱 CPU 预算系统硬上限（1_000_000 微秒 = 1 秒）。
pub const MOD_SANDBOX_QUOTA_HARD_MAX_CPU_BUDGET_US: u64 = 1_000_000;

/// 单个 Mod 沙箱单帧时间片系统硬上限（16_667 微秒）。
pub const MOD_SANDBOX_QUOTA_HARD_MAX_FRAME_SLICE_US: u64 = 16_667;

/// 单个 Mod 沙箱文件句柄数系统硬上限。
pub const MOD_SANDBOX_QUOTA_HARD_MAX_FILE_HANDLES: u32 = 4096;

/// 单个 Mod 沙箱资产缓存字节数系统硬上限（2 GiB）。
pub const MOD_SANDBOX_QUOTA_HARD_MAX_ASSET_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// 单个 Mod 沙箱速率阈值系统硬上限（每秒操作数）。
pub const MOD_SANDBOX_QUOTA_HARD_MAX_RATE_OPS_PER_SEC: u64 = 1_000_000;

const PROFILE_ID_MIN_LEN: usize = 2;
const PROFILE_ID_MAX_LEN: usize = 64;
const MAX_SET_ENTRIES_PER_MOD: usize = 128;
const MAX_SET_ENTRY_LEN: usize = 128;
const MAX_NOTES_LEN: usize = 512;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_AUDIT_CODE_LEN: usize = 64;
const MAX_AUDIT_DETAIL_LEN: usize = 512;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// Mod 沙箱资源配额增量补丁存储引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxQuotaDeltaPatchStoreError {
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
    /// 配置档案标识符非法。
    InvalidProfileId {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        profile_id: String,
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
    /// 单条 Mod 沙箱配额记录字段或数值边界非法。
    InvalidQuotaEntry {
        /// 所属 Mod 标识符。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 配额数值超出系统或策略硬上限。
    HardCeilingExceeded {
        /// 所属 Mod 标识符。
        mod_id: String,
        /// 超限字段名称。
        field: &'static str,
        /// 实际请求值。
        actual: u64,
        /// 允许的最大硬上限。
        max_allowed: u64,
    },
    /// 高危提权扩容（增大资源上限/降级严格档位/关闭摘要校验/移除拒绝扩展名）未经审批。
    PrivilegeEscalationUnapproved {
        /// 所属 Mod 标识符。
        mod_id: String,
        /// 涉及字段名称。
        field: &'static str,
        /// 拦截原因。
        reason: String,
    },
    /// 锁定或受保护 Mod 沙箱配额未经审批尝试修改、降级保护策略或删除。
    LockedQuotaMutationUnapproved {
        /// 所属 Mod 标识符。
        mod_id: String,
        /// 当前锁定保护策略。
        lock_policy: ModSandboxQuotaLockPolicy,
        /// 尝试执行的操作类型。
        op: ModSandboxQuotaDeltaOpKind,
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
        /// 涉及 Mod 标识符。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 存在重复的增量 `mod_id`。
    DuplicateDeltaKey {
        /// 重复 Mod 标识符。
        mod_id: String,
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

impl fmt::Display for ModSandboxQuotaDeltaPatchStoreError {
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
            Self::InvalidProfileId {
                field,
                profile_id,
                reason,
            } => write!(
                f,
                "invalid profile_id `{profile_id}` in `{field}`: {reason}"
            ),
            Self::InvalidModId { mod_id, reason } => {
                write!(f, "invalid mod_id `{mod_id}`: {reason}")
            }
            Self::InvalidQuotaEntry { mod_id, reason } => {
                write!(f, "invalid mod sandbox quota entry `{mod_id}`: {reason}")
            }
            Self::HardCeilingExceeded {
                mod_id,
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "hard ceiling exceeded for `{mod_id}` field `{field}`: actual {actual}, max allowed {max_allowed}"
            ),
            Self::PrivilegeEscalationUnapproved {
                mod_id,
                field,
                reason,
            } => write!(
                f,
                "unapproved privilege escalation for `{mod_id}` on `{field}`: {reason}"
            ),
            Self::LockedQuotaMutationUnapproved {
                mod_id,
                lock_policy,
                op,
                reason,
            } => write!(
                f,
                "unapproved {} of locked mod sandbox quota `{mod_id}` (policy `{}`): {reason}",
                op.as_str(),
                lock_policy.as_str()
            ),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid BLAKE3 hex digest in `{field}`: `{value}` (expected 64 lowercase hex chars)"
            ),
            Self::InvalidDeltaOperation { mod_id, reason } => {
                write!(f, "invalid quota delta for `{mod_id}`: {reason}")
            }
            Self::DuplicateDeltaKey { mod_id } => {
                write!(f, "duplicate quota delta key `{mod_id}`")
            }
            Self::DeltasNotCanonical {
                previous_key,
                out_of_order_key,
            } => write!(
                f,
                "quota deltas are not in canonical ascending order: `{previous_key}` precedes `{out_of_order_key}`"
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
                "mod sandbox quota delta patch snapshot sequence {sequence} not found"
            ),
            Self::PatchIdNotFound { patch_id } => {
                write!(f, "mod sandbox quota delta patch `{patch_id}` not found")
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

impl std::error::Error for ModSandboxQuotaDeltaPatchStoreError {}

/// Mod 沙箱资源配额权限档位（数值秩越高表示权限越宽松）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxQuotaTier {
    /// 严格隔离档位。
    Strict,
    /// 标准社区 Mod 档位。
    Standard,
    /// 自定义精细调优档位。
    Custom,
    /// 提权扩展档位（高危，切入需审批）。
    Elevated,
}

impl ModSandboxQuotaTier {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Standard => "Standard",
            Self::Custom => "Custom",
            Self::Elevated => "Elevated",
        }
    }

    const fn strictness_rank(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::Standard => 1,
            Self::Custom => 2,
            Self::Elevated => 3,
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Strict => 1,
            Self::Standard => 2,
            Self::Custom => 3,
            Self::Elevated => 4,
        }
    }

    fn from_json_str(
        raw: &str,
        context: &str,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        match raw {
            "Strict" => Ok(Self::Strict),
            "Standard" => Ok(Self::Standard),
            "Custom" => Ok(Self::Custom),
            "Elevated" => Ok(Self::Elevated),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxQuotaTier `{other}`"),
            )),
        }
    }
}

/// Mod 沙箱配额锁定/保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxQuotaLockPolicy {
    /// 未锁定，允许常规收紧或审批后扩容。
    Unlocked,
    /// 锁定配额上限：未经审批禁止提权扩容、降级锁定策略或删除条目。
    LockCeiling,
    /// 完全不可变：未经审批禁止任何修改或删除。
    Immutable,
}

impl ModSandboxQuotaLockPolicy {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "Unlocked",
            Self::LockCeiling => "LockCeiling",
            Self::Immutable => "Immutable",
        }
    }

    /// 返回该策略是否启用了锁定保护门禁。
    #[must_use]
    pub const fn is_locked(self) -> bool {
        !matches!(self, Self::Unlocked)
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Unlocked => 1,
            Self::LockCeiling => 2,
            Self::Immutable => 3,
        }
    }

    fn from_json_str(
        raw: &str,
        context: &str,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        match raw {
            "Unlocked" => Ok(Self::Unlocked),
            "LockCeiling" => Ok(Self::LockCeiling),
            "Immutable" => Ok(Self::Immutable),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxQuotaLockPolicy `{other}`"),
            )),
        }
    }
}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxQuotaDeltaOpKind {
    /// 新增 Mod 沙箱配额条目。
    Add,
    /// 修改已有 Mod 沙箱配额条目。
    Modify,
    /// 移除已有 Mod 沙箱配额条目。
    Remove,
}

impl ModSandboxQuotaDeltaOpKind {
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
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        match raw {
            "Add" | "add" => Ok(Self::Add),
            "Modify" | "modify" => Ok(Self::Modify),
            "Remove" | "remove" => Ok(Self::Remove),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxQuotaDeltaOpKind `{other}`"),
            )),
        }
    }
}

/// 单个 Mod 沙箱的整数资源配额上限配置（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaLimits {
    /// 沙箱堆/工作内存上限（字节，须在 `1..=MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES`）。
    pub max_memory_bytes: u64,
    /// 沙箱每周期 CPU 预算上限（微秒，须在 `1..=MOD_SANDBOX_QUOTA_HARD_MAX_CPU_BUDGET_US`）。
    pub max_cpu_budget_us: u64,
    /// 沙箱单帧时间片上限（微秒，须在 `1..=MOD_SANDBOX_QUOTA_HARD_MAX_FRAME_SLICE_US` 且 `<= max_cpu_budget_us`）。
    pub max_frame_slice_us: u64,
    /// 允许同时打开的文件句柄上限（须在 `1..=MOD_SANDBOX_QUOTA_HARD_MAX_FILE_HANDLES`）。
    pub max_file_handles: u32,
    /// 资产缓存字节上限（须在 `1..=MOD_SANDBOX_QUOTA_HARD_MAX_ASSET_CACHE_BYTES`）。
    pub max_asset_cache_bytes: u64,
    /// 宿主 API / VFS 调用速率阈值（ops/sec，须在 `1..=MOD_SANDBOX_QUOTA_HARD_MAX_RATE_OPS_PER_SEC`）。
    pub max_rate_ops_per_sec: u64,
    /// 告警阈值万分比（`1..=MOD_SANDBOX_QUOTA_BPS_SCALE`）。
    pub warning_threshold_bps: u32,
    /// 是否强制要求所有加载资产携带有效内容 BLAKE3 摘要。
    pub require_content_digest: bool,
}

impl ModSandboxQuotaLimits {
    /// 构造严格沙箱预设配额。
    #[must_use]
    pub const fn strict_preset() -> Self {
        Self {
            max_memory_bytes: 64 * 1024 * 1024,
            max_cpu_budget_us: 20_000,
            max_frame_slice_us: 2_000,
            max_file_handles: 32,
            max_asset_cache_bytes: 32 * 1024 * 1024,
            max_rate_ops_per_sec: 1_000,
            warning_threshold_bps: 7_500,
            require_content_digest: true,
        }
    }

    /// 构造标准沙箱预设配额。
    #[must_use]
    pub const fn standard_preset() -> Self {
        Self {
            max_memory_bytes: 256 * 1024 * 1024,
            max_cpu_budget_us: 80_000,
            max_frame_slice_us: 4_000,
            max_file_handles: 128,
            max_asset_cache_bytes: 128 * 1024 * 1024,
            max_rate_ops_per_sec: 5_000,
            warning_threshold_bps: 8_000,
            require_content_digest: true,
        }
    }

    /// 校验全部整数配额边界、帧时间片不超 CPU 预算及系统硬上限。
    pub fn validate(&self, mod_id: &str) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
        if self.max_memory_bytes == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: mod_id.to_owned(),
                reason: String::from("max_memory_bytes must be >= 1"),
            });
        }
        if self.max_memory_bytes > MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES {
            return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
                mod_id: mod_id.to_owned(),
                field: "max_memory_bytes",
                actual: self.max_memory_bytes,
                max_allowed: MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES,
            });
        }
        if self.max_cpu_budget_us == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: mod_id.to_owned(),
                reason: String::from("max_cpu_budget_us must be >= 1"),
            });
        }
        if self.max_cpu_budget_us > MOD_SANDBOX_QUOTA_HARD_MAX_CPU_BUDGET_US {
            return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
                mod_id: mod_id.to_owned(),
                field: "max_cpu_budget_us",
                actual: self.max_cpu_budget_us,
                max_allowed: MOD_SANDBOX_QUOTA_HARD_MAX_CPU_BUDGET_US,
            });
        }
        if self.max_frame_slice_us == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: mod_id.to_owned(),
                reason: String::from("max_frame_slice_us must be >= 1"),
            });
        }
        if self.max_frame_slice_us > MOD_SANDBOX_QUOTA_HARD_MAX_FRAME_SLICE_US {
            return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
                mod_id: mod_id.to_owned(),
                field: "max_frame_slice_us",
                actual: self.max_frame_slice_us,
                max_allowed: MOD_SANDBOX_QUOTA_HARD_MAX_FRAME_SLICE_US,
            });
        }
        if self.max_frame_slice_us > self.max_cpu_budget_us {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: mod_id.to_owned(),
                reason: format!(
                    "max_frame_slice_us ({}) must be <= max_cpu_budget_us ({})",
                    self.max_frame_slice_us, self.max_cpu_budget_us
                ),
            });
        }
        if self.max_file_handles == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: mod_id.to_owned(),
                reason: String::from("max_file_handles must be >= 1"),
            });
        }
        if self.max_file_handles > MOD_SANDBOX_QUOTA_HARD_MAX_FILE_HANDLES {
            return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
                mod_id: mod_id.to_owned(),
                field: "max_file_handles",
                actual: u64::from(self.max_file_handles),
                max_allowed: u64::from(MOD_SANDBOX_QUOTA_HARD_MAX_FILE_HANDLES),
            });
        }
        if self.max_asset_cache_bytes == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: mod_id.to_owned(),
                reason: String::from("max_asset_cache_bytes must be >= 1"),
            });
        }
        if self.max_asset_cache_bytes > MOD_SANDBOX_QUOTA_HARD_MAX_ASSET_CACHE_BYTES {
            return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
                mod_id: mod_id.to_owned(),
                field: "max_asset_cache_bytes",
                actual: self.max_asset_cache_bytes,
                max_allowed: MOD_SANDBOX_QUOTA_HARD_MAX_ASSET_CACHE_BYTES,
            });
        }
        if self.max_rate_ops_per_sec == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: mod_id.to_owned(),
                reason: String::from("max_rate_ops_per_sec must be >= 1"),
            });
        }
        if self.max_rate_ops_per_sec > MOD_SANDBOX_QUOTA_HARD_MAX_RATE_OPS_PER_SEC {
            return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
                mod_id: mod_id.to_owned(),
                field: "max_rate_ops_per_sec",
                actual: self.max_rate_ops_per_sec,
                max_allowed: MOD_SANDBOX_QUOTA_HARD_MAX_RATE_OPS_PER_SEC,
            });
        }
        if self.warning_threshold_bps == 0
            || self.warning_threshold_bps > MOD_SANDBOX_QUOTA_BPS_SCALE
        {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: mod_id.to_owned(),
                reason: format!(
                    "warning_threshold_bps ({}) must be in 1..={MOD_SANDBOX_QUOTA_BPS_SCALE}",
                    self.warning_threshold_bps
                ),
            });
        }
        Ok(())
    }
}

/// 单条 Mod 沙箱资源配额持久化记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaEntry {
    /// 规范化 Mod 唯一标识符。
    pub mod_id: String,
    /// 配额权限档位。
    pub tier: ModSandboxQuotaTier,
    /// 整数资源配额上限。
    pub limits: ModSandboxQuotaLimits,
    /// 锁定/保护策略。
    pub lock_policy: ModSandboxQuotaLockPolicy,
    /// 允许挂载的虚拟域集合（规范小写有序集合）。
    pub allowed_mount_domains: BTreeSet<String>,
    /// 禁止加载的文件扩展名集合（规范小写无前导 `.`）。
    pub denied_extensions: BTreeSet<String>,
    /// 可选人工备注说明。
    pub notes: String,
}

impl ModSandboxQuotaEntry {
    /// 构造并规范化校验一条 Mod 沙箱资源配额记录。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mod_id: impl Into<String>,
        tier: ModSandboxQuotaTier,
        limits: ModSandboxQuotaLimits,
        lock_policy: ModSandboxQuotaLockPolicy,
        allowed_mount_domains: BTreeSet<String>,
        denied_extensions: BTreeSet<String>,
        notes: impl Into<String>,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        let entry = Self {
            mod_id: mod_id.into(),
            tier,
            limits,
            lock_policy,
            allowed_mount_domains,
            denied_extensions,
            notes: normalize_trimmed(&notes.into()),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验 `mod_id`、整数配额边界、集合条目规范性与备注合法性。
    pub fn validate(&self) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|e| {
            ModSandboxQuotaDeltaPatchStoreError::InvalidModId {
                mod_id: self.mod_id.clone(),
                reason: e.to_string(),
            }
        })?;
        self.limits.validate(&self.mod_id)?;

        if self.allowed_mount_domains.len() > MAX_SET_ENTRIES_PER_MOD {
            return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
                field: "entry.allowed_mount_domains",
                actual: self.allowed_mount_domains.len(),
                max_allowed: MAX_SET_ENTRIES_PER_MOD,
            });
        }
        for domain in &self.allowed_mount_domains {
            validate_normalized_set_token(&self.mod_id, "allowed_mount_domains", domain, false)?;
        }

        if self.denied_extensions.len() > MAX_SET_ENTRIES_PER_MOD {
            return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
                field: "entry.denied_extensions",
                actual: self.denied_extensions.len(),
                max_allowed: MAX_SET_ENTRIES_PER_MOD,
            });
        }
        for ext in &self.denied_extensions {
            validate_normalized_set_token(&self.mod_id, "denied_extensions", ext, true)?;
        }

        if self.notes.len() > MAX_NOTES_LEN
            || self.notes.chars().any(char::is_control)
            || self.notes.trim() != self.notes
        {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                mod_id: self.mod_id.clone(),
                reason: format!(
                    "notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters"
                ),
            });
        }

        Ok(())
    }

    /// 返回该配额条目是否受锁定保护门禁约束。
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.lock_policy.is_locked()
    }
}

/// 持久化层 Mod 沙箱资源配额目录完整快照（用于基线校验和增量应用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaCatalogSnapshot {
    /// 模式版本号（固定为 [`MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 配额配置档案唯一标识符。
    pub policy_profile_id: String,
    /// 按 `mod_id` 升序映射的 Mod 沙箱配额表。
    pub entries: BTreeMap<String, ModSandboxQuotaEntry>,
    /// 确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 目录内容域分离 BLAKE3 摘要（64 位小写十六进制）。
    pub catalog_blake3_hex: String,
}

impl ModSandboxQuotaCatalogSnapshot {
    /// 构造并校验一份 Mod 沙箱资源配额目录快照。
    pub fn new(
        snapshot_seq: u64,
        policy_profile_id: impl Into<String>,
        entries: impl IntoIterator<Item = ModSandboxQuotaEntry>,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        Self::with_metadata(
            snapshot_seq,
            policy_profile_id,
            entries,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造附带标签与扩展元数据的 Mod 沙箱资源配额目录快照。
    pub fn with_metadata(
        snapshot_seq: u64,
        policy_profile_id: impl Into<String>,
        entries: impl IntoIterator<Item = ModSandboxQuotaEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        if snapshot_seq == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let policy_profile_id = policy_profile_id.into();
        validate_mod_sandbox_quota_profile_id("policy_profile_id", &policy_profile_id)?;
        validate_tags_and_metadata(&tags, &metadata)?;

        let mut map = BTreeMap::new();
        for entry in entries {
            entry.validate()?;
            let key = entry.mod_id.clone();
            if map.insert(key.clone(), entry).is_some() {
                return Err(ModSandboxQuotaDeltaPatchStoreError::DuplicateDeltaKey { mod_id: key });
            }
        }
        if map.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS {
            return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
                field: "entries",
                actual: map.len(),
                max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS,
            });
        }

        let mut snapshot = Self {
            schema_version: MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            policy_profile_id,
            entries: map,
            tags,
            metadata,
            catalog_blake3_hex: String::new(),
        };
        snapshot.catalog_blake3_hex = snapshot.compute_catalog_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 统计目录中全部 Mod 的内存配额总和（饱和加法）。
    #[must_use]
    pub fn total_memory_bytes(&self) -> u64 {
        self.entries.values().fold(0_u64, |acc, e| {
            acc.saturating_add(e.limits.max_memory_bytes)
        })
    }

    /// 计算目录内容的域分离 BLAKE3 摘要（与 `snapshot_seq`/信封标签无关）。
    #[must_use]
    pub fn compute_catalog_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SANDBOX_QUOTA_DELTA_PATCH_CATALOG_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.policy_profile_id);
        hash_usize(&mut hasher, self.entries.len());
        for (key, entry) in &self.entries {
            hash_str(&mut hasher, key);
            hash_quota_entry(&mut hasher, entry);
        }
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 校验目录快照的全部结构、配额边界与域分离 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
        if self.schema_version != MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModSandboxQuotaDeltaPatchStoreError::UnsupportedSchemaVersion {
                    kind: "ModSandboxQuotaCatalogSnapshot",
                    found: self.schema_version,
                    expected: MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        if self.snapshot_seq == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        validate_mod_sandbox_quota_profile_id("policy_profile_id", &self.policy_profile_id)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;
        if self.entries.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS {
            return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
                field: "entries",
                actual: self.entries.len(),
                max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS,
            });
        }
        for (key, entry) in &self.entries {
            validate_mod_id(key).map_err(|e| {
                ModSandboxQuotaDeltaPatchStoreError::InvalidModId {
                    mod_id: key.clone(),
                    reason: e.to_string(),
                }
            })?;
            entry.validate()?;
            if key != &entry.mod_id {
                return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
                    mod_id: key.clone(),
                    reason: format!(
                        "map key `{key}` does not match entry.mod_id `{}`",
                        entry.mod_id
                    ),
                });
            }
        }
        validate_digest_hex("catalog_blake3_hex", &self.catalog_blake3_hex)?;
        let expected = self.compute_catalog_blake3_hex();
        if self.catalog_blake3_hex != expected {
            return Err(ModSandboxQuotaDeltaPatchStoreError::IntegrityMismatch {
                context: format!("catalog `{}` catalog_blake3_hex", self.policy_profile_id),
                expected,
                actual: self.catalog_blake3_hex.clone(),
            });
        }
        Ok(())
    }
}

/// 单条 Mod 沙箱资源配额增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaEntryDelta {
    /// 规范化 Mod 标识符。
    pub mod_id: String,
    /// 增量操作类别。
    pub op: ModSandboxQuotaDeltaOpKind,
    /// 基线配额记录（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_entry: Option<ModSandboxQuotaEntry>,
    /// 目标配额记录（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_entry: Option<ModSandboxQuotaEntry>,
}

impl ModSandboxQuotaEntryDelta {
    /// 构造并校验一条 Mod 沙箱资源配额增量记录。
    pub fn new(
        mod_id: impl Into<String>,
        op: ModSandboxQuotaDeltaOpKind,
        base_entry: Option<ModSandboxQuotaEntry>,
        target_entry: Option<ModSandboxQuotaEntry>,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        let delta = Self {
            mod_id: mod_id.into(),
            op,
            base_entry,
            target_entry,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验增量记录结构、键一致性及配额边界。
    pub fn validate(&self) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|e| {
            ModSandboxQuotaDeltaPatchStoreError::InvalidModId {
                mod_id: self.mod_id.clone(),
                reason: e.to_string(),
            }
        })?;
        let check_entry = |entry: &ModSandboxQuotaEntry,
                           role: &'static str|
         -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
            entry.validate()?;
            if entry.mod_id != self.mod_id {
                return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                    mod_id: self.mod_id.clone(),
                    reason: format!(
                        "{role} mod_id `{}` does not match delta mod_id `{}`",
                        entry.mod_id, self.mod_id
                    ),
                });
            }
            Ok(())
        };
        match self.op {
            ModSandboxQuotaDeltaOpKind::Add => {
                if self.base_entry.is_some() {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Add requires base_entry=None"),
                    });
                }
                let Some(target) = self.target_entry.as_ref() else {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Add requires target_entry=Some"),
                    });
                };
                check_entry(target, "target_entry")?;
            }
            ModSandboxQuotaDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_entry.as_ref(), self.target_entry.as_ref())
                else {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Modify requires both base_entry and target_entry"),
                    });
                };
                check_entry(base, "base_entry")?;
                check_entry(target, "target_entry")?;
                if base == target {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Modify base_entry and target_entry must differ"),
                    });
                }
            }
            ModSandboxQuotaDeltaOpKind::Remove => {
                if self.target_entry.is_some() {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Remove requires target_entry=None"),
                    });
                }
                let Some(base) = self.base_entry.as_ref() else {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Remove requires base_entry=Some"),
                    });
                };
                check_entry(base, "base_entry")?;
            }
        }
        Ok(())
    }
}

/// Mod 沙箱资源配额增量补丁确定性统计摘要（纯整数，零浮点）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchStats {
    /// 新增 Mod 配额条目数。
    pub entries_added: u64,
    /// 修改 Mod 配额条目数。
    pub entries_modified: u64,
    /// 移除 Mod 配额条目数。
    pub entries_removed: u64,
    /// 涉及高危提权扩容的条目数（新增 `Elevated` 或修改中存在扩容/降档/放宽摘要校验/移除拒绝扩展名）。
    pub privilege_escalations: u64,
    /// 涉及配额收紧的条目数。
    pub quota_tightenings: u64,
    /// 涉及锁定/受保护条目修改数。
    pub locked_entries_modified: u64,
    /// 涉及锁定/受保护条目删除数。
    pub locked_entries_removed: u64,
    /// `policy_profile_id` 是否变化。
    pub profile_id_changed: bool,
    /// 涉及变更的基线内存配额总字节数（饱和求和）。
    pub base_total_memory_bytes: u64,
    /// 涉及变更的目标内存配额总字节数（饱和求和）。
    pub target_total_memory_bytes: u64,
    /// 内存配额净变化字节数（目标 - 基线，饱和算术）。
    pub net_memory_bytes_delta: i64,
}

impl ModSandboxQuotaDeltaPatchStats {
    /// 返回全部增量条目总数。
    #[must_use]
    pub const fn total_delta_count(&self) -> u64 {
        self.entries_added
            .saturating_add(self.entries_modified)
            .saturating_add(self.entries_removed)
    }

    /// 根据增量列表与档案标识变更确定性计算统计摘要。
    #[must_use]
    pub fn compute(
        base_profile_id: &str,
        target_profile_id: &str,
        quota_deltas: &[ModSandboxQuotaEntryDelta],
    ) -> Self {
        let mut stats = Self {
            profile_id_changed: base_profile_id != target_profile_id,
            ..Self::default()
        };
        for delta in quota_deltas {
            match delta.op {
                ModSandboxQuotaDeltaOpKind::Add => {
                    stats.entries_added += 1;
                    if let Some(target) = delta.target_entry.as_ref()
                        && first_add_privilege_escalation(target).is_some()
                    {
                        stats.privilege_escalations += 1;
                    }
                }
                ModSandboxQuotaDeltaOpKind::Modify => {
                    stats.entries_modified += 1;
                    if let (Some(base), Some(target)) =
                        (delta.base_entry.as_ref(), delta.target_entry.as_ref())
                    {
                        if requires_locked_mutation_approval(base, Some(target)) {
                            stats.locked_entries_modified += 1;
                        }
                        if first_modify_privilege_escalation(base, target).is_some() {
                            stats.privilege_escalations += 1;
                        }
                        if is_quota_tightening(base, target) {
                            stats.quota_tightenings += 1;
                        }
                    }
                }
                ModSandboxQuotaDeltaOpKind::Remove => {
                    stats.entries_removed += 1;
                    if let Some(base) = delta.base_entry.as_ref()
                        && base.is_locked()
                    {
                        stats.locked_entries_removed += 1;
                    }
                }
            }
            if let Some(base) = delta.base_entry.as_ref() {
                stats.base_total_memory_bytes = stats
                    .base_total_memory_bytes
                    .saturating_add(base.limits.max_memory_bytes);
            }
            if let Some(target) = delta.target_entry.as_ref() {
                stats.target_total_memory_bytes = stats
                    .target_total_memory_bytes
                    .saturating_add(target.limits.max_memory_bytes);
            }
        }
        let delta_i128 =
            i128::from(stats.target_total_memory_bytes) - i128::from(stats.base_total_memory_bytes);
        stats.net_memory_bytes_delta =
            delta_i128.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        stats
    }
}

/// 补丁预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModSandboxQuotaDeltaAuditStatus {
    /// 通过预检，无告警或阻断项。
    Clean,
    /// 存在非阻断告警（例如高危提权扩容或锁定配额变更需审批放行）。
    Warning,
    /// 存在阻断性冲突或违规项。
    Blocked,
}

impl ModSandboxQuotaDeltaAuditStatus {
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
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxQuotaDeltaAuditStatus `{other}`"),
            )),
        }
    }
}

/// 单条补丁预检审计发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaAuditFinding {
    /// 机器可读审计规则代码。
    pub code: String,
    /// 发现项严重等级。
    pub severity: ModSandboxQuotaDeltaAuditStatus,
    /// 关联的 Mod 标识符或策略字段。
    pub target_mod_id: String,
    /// 人类可读详情说明。
    pub detail: String,
}

/// 补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPreflightAudit {
    /// 整体预检裁决状态。
    pub status: ModSandboxQuotaDeltaAuditStatus,
    /// 规范升序排列的审计发现列表。
    pub findings: Vec<ModSandboxQuotaDeltaAuditFinding>,
}

impl Default for ModSandboxQuotaDeltaPreflightAudit {
    fn default() -> Self {
        Self {
            status: ModSandboxQuotaDeltaAuditStatus::Clean,
            findings: Vec::new(),
        }
    }
}

impl ModSandboxQuotaDeltaPreflightAudit {
    /// 校验预检审计报告字段合法性及状态一致性。
    pub fn validate(&self) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
        if self.findings.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        let mut derived = ModSandboxQuotaDeltaAuditStatus::Clean;
        for (idx, finding) in self.findings.iter().enumerate() {
            if finding.code.is_empty() || finding.code.len() > MAX_AUDIT_CODE_LEN {
                return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.code",
                    reason: format!("finding code length must be in 1..={MAX_AUDIT_CODE_LEN}"),
                });
            }
            if finding.detail.is_empty() || finding.detail.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.detail",
                    reason: format!("finding detail length must be in 1..={MAX_AUDIT_DETAIL_LEN}"),
                });
            }
            if finding.target_mod_id.is_empty()
                || finding.target_mod_id.len() > MAX_AUDIT_DETAIL_LEN
            {
                return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.target_mod_id",
                    reason: format!(
                        "finding target_mod_id length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                    ),
                });
            }
            if idx > 0 && self.findings[idx - 1] > *finding {
                return Err(ModSandboxQuotaDeltaPatchStoreError::DeltasNotCanonical {
                    previous_key: self.findings[idx - 1].code.clone(),
                    out_of_order_key: finding.code.clone(),
                });
            }
            if finding.severity > derived {
                derived = finding.severity;
            }
        }
        if self.status < derived {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidMetadataField {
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

/// 额外策略硬上限与不可移除拒绝项约束。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaHardCeiling {
    /// 可选自定义内存硬上限（字节）。
    pub max_memory_bytes_ceiling: Option<u64>,
    /// 可选自定义 CPU 预算硬上限（微秒）。
    pub max_cpu_budget_us_ceiling: Option<u64>,
    /// 可选自定义单帧时间片硬上限（微秒）。
    pub max_frame_slice_us_ceiling: Option<u64>,
    /// 可选自定义文件句柄硬上限。
    pub max_file_handles_ceiling: Option<u32>,
    /// 可选自定义资产缓存硬上限（字节）。
    pub max_asset_cache_bytes_ceiling: Option<u64>,
    /// 可选自定义速率阈值硬上限（ops/sec）。
    pub max_rate_ops_per_sec_ceiling: Option<u64>,
    /// 是否强制锁定 `require_content_digest == true`（即使放行审批也不得关闭）。
    pub locked_require_content_digest: bool,
    /// 强制保留在拒绝列表中的危险扩展名集合。
    pub locked_denied_extensions: BTreeSet<String>,
}

/// 增量应用审批门禁选项。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaApprovalOptions {
    /// 是否全局放行高危提权扩容（默认 `false`）。
    pub allow_privilege_escalation: bool,
    /// 已获审批允许提权扩容的 `mod_id` 白名单。
    pub approved_escalation_mod_ids: BTreeSet<String>,
    /// 是否全局放行锁定/受保护 Mod 配额修改或删除（默认 `false`）。
    pub allow_locked_entry_mutation: bool,
    /// 已获审批允许修改或删除的锁定 `mod_id` 白名单。
    pub approved_locked_mod_ids: BTreeSet<String>,
    /// 额外硬上限与不可关闭安全锁配置。
    pub hard_ceiling: ModSandboxQuotaHardCeiling,
}

impl ModSandboxQuotaDeltaApprovalOptions {
    /// 构造带指定提权扩容审批白名单的门禁选项。
    #[must_use]
    pub fn with_approved_escalations(mod_ids: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            allow_privilege_escalation: false,
            approved_escalation_mod_ids: mod_ids.into_iter().map(Into::into).collect(),
            allow_locked_entry_mutation: false,
            approved_locked_mod_ids: BTreeSet::new(),
            hard_ceiling: ModSandboxQuotaHardCeiling::default(),
        }
    }

    /// 构造带指定锁定条目修改审批白名单的门禁选项。
    #[must_use]
    pub fn with_approved_locked_mods(mod_ids: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            allow_privilege_escalation: false,
            approved_escalation_mod_ids: BTreeSet::new(),
            allow_locked_entry_mutation: false,
            approved_locked_mod_ids: mod_ids.into_iter().map(Into::into).collect(),
            hard_ceiling: ModSandboxQuotaHardCeiling::default(),
        }
    }

    /// 构造全局放行常规审批项但强制执行指定硬上限的门禁选项。
    #[must_use]
    pub fn approved_with_ceiling(hard_ceiling: ModSandboxQuotaHardCeiling) -> Self {
        Self {
            allow_privilege_escalation: true,
            approved_escalation_mod_ids: BTreeSet::new(),
            allow_locked_entry_mutation: true,
            approved_locked_mod_ids: BTreeSet::new(),
            hard_ceiling,
        }
    }

    fn is_escalation_approved(&self, mod_id: &str) -> bool {
        self.allow_privilege_escalation || self.approved_escalation_mod_ids.contains(mod_id)
    }

    fn is_locked_mutation_approved(&self, mod_id: &str) -> bool {
        self.allow_locked_entry_mutation || self.approved_locked_mod_ids.contains(mod_id)
    }
}

/// 构造 Mod 沙箱资源配额增量补丁快照的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchBuildParams {
    /// 显式单调递增的逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 显式逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符（规范小写字母/数字/`._-`）。
    pub patch_id: String,
    /// 基线配额配置档案标识符。
    pub base_profile_id: String,
    /// 目标配额配置档案标识符。
    pub target_profile_id: String,
    /// 基线目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_catalog_blake3_hex: String,
    /// 目标目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub target_catalog_blake3_hex: String,
    /// Mod 沙箱配额条目增量列表（输入顺序无关，构造时按 `mod_id` 规范排序）。
    pub quota_deltas: Vec<ModSandboxQuotaEntryDelta>,
    /// 可选额外预检审计发现项。
    pub extra_audit_findings: Vec<ModSandboxQuotaDeltaAuditFinding>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
}

/// 持久化落盘的 Mod 沙箱资源配额增量补丁完整快照（带双层域分离 BLAKE3 摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchSnapshot {
    /// 模式版本号（固定为 [`MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线配额配置档案标识符。
    pub base_profile_id: String,
    /// 目标配额配置档案标识符。
    pub target_profile_id: String,
    /// 基线目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_catalog_blake3_hex: String,
    /// 目标目录快照 BLAKE3 摘要（64 位小写十六进制）。
    pub target_catalog_blake3_hex: String,
    /// Mod 沙箱配额增量列表（按 `mod_id` 严格升序）。
    pub quota_deltas: Vec<ModSandboxQuotaEntryDelta>,
    /// 补丁确定性统计摘要。
    pub stats: ModSandboxQuotaDeltaPatchStats,
    /// 补丁预检审计报告。
    pub preflight_audit: ModSandboxQuotaDeltaPreflightAudit,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 摘要（覆盖补丁版本、档案标识、基线/目标摘要、配额增量、统计与预检审计）。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要（覆盖 schema、序号、补丁标识、业务载荷摘要、标签与元数据）。
    pub content_blake3_hex: String,
}

impl ModSandboxQuotaDeltaPatchSnapshot {
    /// 根据参数包构造规范化排序、完成预检审计并附带双层 BLAKE3 摘要的补丁快照（跨输入顺序确定性）。
    pub fn build(
        params: ModSandboxQuotaDeltaPatchBuildParams,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        if params.snapshot_seq == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidSequence {
                sequence: params.snapshot_seq,
            });
        }
        if params.logical_patch_version == 0 {
            return Err(
                ModSandboxQuotaDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: params.logical_patch_version,
                },
            );
        }
        let patch_id = validate_mod_sandbox_quota_delta_patch_id(&params.patch_id)?;
        validate_mod_sandbox_quota_profile_id("base_profile_id", &params.base_profile_id)?;
        validate_mod_sandbox_quota_profile_id("target_profile_id", &params.target_profile_id)?;
        validate_digest_hex("base_catalog_blake3_hex", &params.base_catalog_blake3_hex)?;
        validate_digest_hex(
            "target_catalog_blake3_hex",
            &params.target_catalog_blake3_hex,
        )?;
        validate_tags_and_metadata(&params.tags, &params.metadata)?;

        if params.quota_deltas.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS {
            return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
                field: "quota_deltas",
                actual: params.quota_deltas.len(),
                max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS,
            });
        }

        let mut quota_deltas = Vec::with_capacity(params.quota_deltas.len());
        for d in params.quota_deltas {
            d.validate()?;
            quota_deltas.push(d);
        }
        quota_deltas.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));
        ensure_unique_sorted_quota_deltas(&quota_deltas)?;

        let stats = ModSandboxQuotaDeltaPatchStats::compute(
            &params.base_profile_id,
            &params.target_profile_id,
            &quota_deltas,
        );

        let mut findings = params.extra_audit_findings;
        collect_deterministic_audit_findings(&quota_deltas, &mut findings);
        findings.sort();
        findings.dedup();
        let status = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(ModSandboxQuotaDeltaAuditStatus::Clean);
        let preflight_audit = ModSandboxQuotaDeltaPreflightAudit { status, findings };
        preflight_audit.validate()?;

        let mut snapshot = Self {
            schema_version: MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq: params.snapshot_seq,
            logical_patch_version: params.logical_patch_version,
            patch_id,
            base_profile_id: params.base_profile_id,
            target_profile_id: params.target_profile_id,
            base_catalog_blake3_hex: params.base_catalog_blake3_hex,
            target_catalog_blake3_hex: params.target_catalog_blake3_hex,
            quota_deltas,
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

    /// 便捷从两份完整 Mod 沙箱配额目录快照确定性规划并构造增量补丁快照。
    #[allow(clippy::too_many_arguments)]
    pub fn plan_from_catalogs(
        base: &ModSandboxQuotaCatalogSnapshot,
        target: &ModSandboxQuotaCatalogSnapshot,
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;

        let mut all_keys = BTreeSet::new();
        for k in base.entries.keys() {
            all_keys.insert(k.as_str());
        }
        for k in target.entries.keys() {
            all_keys.insert(k.as_str());
        }

        let mut quota_deltas = Vec::new();
        for key in all_keys {
            match (base.entries.get(key), target.entries.get(key)) {
                (None, Some(t)) => {
                    quota_deltas.push(ModSandboxQuotaEntryDelta::new(
                        key,
                        ModSandboxQuotaDeltaOpKind::Add,
                        None,
                        Some(t.clone()),
                    )?);
                }
                (Some(b), Some(t)) if b != t => {
                    quota_deltas.push(ModSandboxQuotaEntryDelta::new(
                        key,
                        ModSandboxQuotaDeltaOpKind::Modify,
                        Some(b.clone()),
                        Some(t.clone()),
                    )?);
                }
                (Some(b), None) => {
                    quota_deltas.push(ModSandboxQuotaEntryDelta::new(
                        key,
                        ModSandboxQuotaDeltaOpKind::Remove,
                        Some(b.clone()),
                        None,
                    )?);
                }
                _ => {}
            }
        }

        Self::build(ModSandboxQuotaDeltaPatchBuildParams {
            snapshot_seq,
            logical_patch_version,
            patch_id: patch_id.into(),
            base_profile_id: base.policy_profile_id.clone(),
            target_profile_id: target.policy_profile_id.clone(),
            base_catalog_blake3_hex: base.catalog_blake3_hex.clone(),
            target_catalog_blake3_hex: target.catalog_blake3_hex.clone(),
            quota_deltas,
            extra_audit_findings: Vec::new(),
            tags,
            metadata,
        })
    }

    /// 计算业务载荷域隔离 BLAKE3 摘要（与 `snapshot_seq`/`patch_id`/信封标签无关）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SANDBOX_QUOTA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_profile_id);
        hash_str(&mut hasher, &self.target_profile_id);
        hash_str(&mut hasher, &self.base_catalog_blake3_hex);
        hash_str(&mut hasher, &self.target_catalog_blake3_hex);

        hash_usize(&mut hasher, self.quota_deltas.len());
        for d in &self.quota_deltas {
            hash_str(&mut hasher, &d.mod_id);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_quota_entry(&mut hasher, d.base_entry.as_ref());
            hash_opt_quota_entry(&mut hasher, d.target_entry.as_ref());
        }

        hash_stats(&mut hasher, &self.stats);
        hash_audit(&mut hasher, &self.preflight_audit);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算存储信封整体完整性 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_SANDBOX_QUOTA_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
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

    /// 校验快照全部结构约束、规范顺序、配额边界、统计一致性及双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
        if self.schema_version != MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModSandboxQuotaDeltaPatchStoreError::UnsupportedSchemaVersion {
                    kind: "ModSandboxQuotaDeltaPatchSnapshot",
                    found: self.schema_version,
                    expected: MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        if self.snapshot_seq == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(
                ModSandboxQuotaDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: self.logical_patch_version,
                },
            );
        }
        let norm_patch_id = validate_mod_sandbox_quota_delta_patch_id(&self.patch_id)?;
        if norm_patch_id != self.patch_id {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidPatchId {
                patch_id: self.patch_id.clone(),
                reason: format!("expected canonical patch_id `{norm_patch_id}`"),
            });
        }
        validate_mod_sandbox_quota_profile_id("base_profile_id", &self.base_profile_id)?;
        validate_mod_sandbox_quota_profile_id("target_profile_id", &self.target_profile_id)?;
        validate_digest_hex("base_catalog_blake3_hex", &self.base_catalog_blake3_hex)?;
        validate_digest_hex("target_catalog_blake3_hex", &self.target_catalog_blake3_hex)?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        if self.quota_deltas.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS {
            return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
                field: "quota_deltas",
                actual: self.quota_deltas.len(),
                max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for d in &self.quota_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_quota_deltas(&self.quota_deltas)?;

        let expected_stats = ModSandboxQuotaDeltaPatchStats::compute(
            &self.base_profile_id,
            &self.target_profile_id,
            &self.quota_deltas,
        );
        if self.stats != expected_stats {
            return Err(ModSandboxQuotaDeltaPatchStoreError::StatsMismatch {
                field: "stats",
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }
        self.preflight_audit.validate()?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(ModSandboxQuotaDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch `{}` payload_blake3_hex", self.patch_id),
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(ModSandboxQuotaDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch `{}` content_blake3_hex", self.patch_id),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    /// 提取轻量摘要视图。
    #[must_use]
    pub fn summary(&self) -> ModSandboxQuotaDeltaPatchSummary {
        ModSandboxQuotaDeltaPatchSummary {
            snapshot_seq: self.snapshot_seq,
            logical_patch_version: self.logical_patch_version,
            patch_id: self.patch_id.clone(),
            base_profile_id: self.base_profile_id.clone(),
            target_profile_id: self.target_profile_id.clone(),
            base_catalog_blake3_hex: self.base_catalog_blake3_hex.clone(),
            target_catalog_blake3_hex: self.target_catalog_blake3_hex.clone(),
            total_deltas: self.stats.total_delta_count(),
            privilege_escalations: self.stats.privilege_escalations,
            audit_status: self.preflight_audit.status,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 使用默认严格门禁将 Mod 沙箱配额增量补丁确定性地应用到基线目录快照。
pub fn apply_mod_sandbox_quota_delta_patch_to_catalog(
    base: &ModSandboxQuotaCatalogSnapshot,
    patch: &ModSandboxQuotaDeltaPatchSnapshot,
    next_snapshot_seq: u64,
) -> Result<ModSandboxQuotaCatalogSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
    apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(
        base,
        patch,
        next_snapshot_seq,
        &ModSandboxQuotaDeltaApprovalOptions::default(),
    )
}

/// 使用显式审批门禁将 Mod 沙箱配额增量补丁确定性地应用到基线目录快照，并校验全部前置条件、硬上限与目标摘要。
pub fn apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(
    base: &ModSandboxQuotaCatalogSnapshot,
    patch: &ModSandboxQuotaDeltaPatchSnapshot,
    next_snapshot_seq: u64,
    options: &ModSandboxQuotaDeltaApprovalOptions,
) -> Result<ModSandboxQuotaCatalogSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
    if next_snapshot_seq == 0 {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidSequence {
            sequence: next_snapshot_seq,
        });
    }
    base.validate()?;
    patch.validate()?;

    if patch.preflight_audit.status == ModSandboxQuotaDeltaAuditStatus::Blocked {
        return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
            field: "preflight_audit.status",
            expected: String::from("Clean or Warning"),
            actual: String::from("Blocked"),
        });
    }
    if base.policy_profile_id != patch.base_profile_id {
        return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
            field: "base_profile_id",
            expected: patch.base_profile_id.clone(),
            actual: base.policy_profile_id.clone(),
        });
    }
    if base.catalog_blake3_hex != patch.base_catalog_blake3_hex {
        return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
            field: "base_catalog_blake3_hex",
            expected: patch.base_catalog_blake3_hex.clone(),
            actual: base.catalog_blake3_hex.clone(),
        });
    }

    let mut staged = base.entries.clone();
    for delta in &patch.quota_deltas {
        match delta.op {
            ModSandboxQuotaDeltaOpKind::Add => {
                if staged.contains_key(&delta.mod_id) {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
                        field: "quota_deltas",
                        expected: format!("absent `{}`", delta.mod_id),
                        actual: format!("existing `{}`", delta.mod_id),
                    });
                }
                let Some(target) = delta.target_entry.clone() else {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                        mod_id: delta.mod_id.clone(),
                        reason: String::from("Add missing target_entry"),
                    });
                };
                check_add_privilege_escalation(&delta.mod_id, &target, options)?;
                enforce_hard_ceiling(&target, &options.hard_ceiling)?;
                staged.insert(delta.mod_id.clone(), target);
            }
            ModSandboxQuotaDeltaOpKind::Modify => {
                let Some(existing) = staged.get(&delta.mod_id) else {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
                        field: "quota_deltas",
                        expected: format!("existing `{}`", delta.mod_id),
                        actual: String::from("absent"),
                    });
                };
                if delta.base_entry.as_ref() != Some(existing) {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
                        field: "quota_deltas",
                        expected: format!("matching base_entry for `{}`", delta.mod_id),
                        actual: format!("diverged quota entry `{}`", delta.mod_id),
                    });
                }
                let Some(target) = delta.target_entry.clone() else {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDeltaOperation {
                        mod_id: delta.mod_id.clone(),
                        reason: String::from("Modify missing target_entry"),
                    });
                };
                check_locked_entry_mutation(
                    &delta.mod_id,
                    delta.op,
                    existing,
                    Some(&target),
                    options,
                )?;
                check_modify_privilege_escalation(&delta.mod_id, existing, &target, options)?;
                enforce_hard_ceiling(&target, &options.hard_ceiling)?;
                staged.insert(delta.mod_id.clone(), target);
            }
            ModSandboxQuotaDeltaOpKind::Remove => {
                let Some(existing) = staged.get(&delta.mod_id) else {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
                        field: "quota_deltas",
                        expected: format!("existing `{}`", delta.mod_id),
                        actual: String::from("absent"),
                    });
                };
                if delta.base_entry.as_ref() != Some(existing) {
                    return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
                        field: "quota_deltas",
                        expected: format!("matching base_entry for `{}`", delta.mod_id),
                        actual: format!("diverged quota entry `{}`", delta.mod_id),
                    });
                }
                check_locked_entry_mutation(&delta.mod_id, delta.op, existing, None, options)?;
                staged.remove(&delta.mod_id);
            }
        }
    }

    let merged = ModSandboxQuotaCatalogSnapshot::with_metadata(
        next_snapshot_seq,
        patch.target_profile_id.clone(),
        staged.into_values(),
        base.tags.clone(),
        base.metadata.clone(),
    )?;

    if merged.catalog_blake3_hex != patch.target_catalog_blake3_hex {
        return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
            field: "target_catalog_blake3_hex",
            expected: patch.target_catalog_blake3_hex.clone(),
            actual: merged.catalog_blake3_hex.clone(),
        });
    }

    Ok(merged)
}

/// 补丁快照轻量摘要视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线配置档案标识符。
    pub base_profile_id: String,
    /// 目标配置档案标识符。
    pub target_profile_id: String,
    /// 基线目录 BLAKE3 摘要。
    pub base_catalog_blake3_hex: String,
    /// 目标目录 BLAKE3 摘要。
    pub target_catalog_blake3_hex: String,
    /// 配额增量总条目数。
    pub total_deltas: u64,
    /// 高危提权扩容条目数。
    pub privilege_escalations: u64,
    /// 预检审计状态。
    pub audit_status: ModSandboxQuotaDeltaAuditStatus,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 存储引擎容量配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreConfig {
    /// 有界历史快照最大保留数量（默认 16，最大 256）。
    pub max_history: usize,
    /// 隔离区坏文件最大保留数量（默认 32，最大 256）。
    pub max_quarantine_files: usize,
}

impl Default for ModSandboxQuotaDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_SANDBOX_QUOTA_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine_files: MOD_SANDBOX_QUOTA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl ModSandboxQuotaDeltaPatchStoreConfig {
    /// 校验配置边界合法性。
    pub fn validate(&self) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
        if self.max_history == 0
            || self.max_history > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_HISTORY_LIMIT
        {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 原子写入故障注入模式（用于验证崩溃回滚与自愈恢复）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModSandboxQuotaDeltaPatchFaultInjection {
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
pub struct ModSandboxQuotaDeltaPatchSaveReport {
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
pub struct ModSandboxQuotaDeltaPatchRollbackReport {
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
pub struct ModSandboxQuotaDeltaPatchQuarantineRecord {
    /// 原始坏文件路径。
    pub original_path: PathBuf,
    /// 隔离区落盘路径。
    pub quarantine_path: PathBuf,
    /// 隔离原因说明。
    pub reason: String,
}

/// 损坏自愈恢复来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxQuotaDeltaPatchRecoverySource {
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
pub struct ModSandboxQuotaDeltaPatchRecoveryReport {
    /// 恢复来源状态。
    pub source: ModSandboxQuotaDeltaPatchRecoverySource,
    /// 恢复后当前生效的快照摘要（若降级为空则为 `None`）。
    pub recovered_summary: Option<ModSandboxQuotaDeltaPatchSummary>,
    /// 清理的残留临时文件列表。
    pub cleaned_temp_files: Vec<PathBuf>,
    /// 本次隔离的损坏/篡改文件记录。
    pub quarantined_files: Vec<ModSandboxQuotaDeltaPatchQuarantineRecord>,
    /// 因超出隔离区上限被裁剪的旧隔离文件路径。
    pub pruned_quarantine_files: Vec<PathBuf>,
}

/// 安全加载结果（包含加载快照及可能触发的自愈恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchSafeLoadOutcome {
    /// 当前可用的生效快照（空存储或降级为空时为 `None`）。
    pub snapshot: Option<ModSandboxQuotaDeltaPatchSnapshot>,
    /// 若触发自愈恢复则携带恢复报告，否则为 `None`。
    pub recovery: Option<ModSandboxQuotaDeltaPatchRecoveryReport>,
}

/// 两版补丁间单条增量项的变更方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModSandboxQuotaDeltaPatchDiffChangeKind {
    /// 仅在目标补丁中新增该增量项。
    Added,
    /// 两版补丁均包含该 `mod_id`，但增量内容发生变化。
    Modified,
    /// 仅在源补丁中存在，目标补丁中已移除该增量项。
    Removed,
}

/// 两版补丁差异项记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchDiffEntry {
    /// Mod 标识符 `mod_id`。
    pub mod_id: String,
    /// 变更方向。
    pub change: ModSandboxQuotaDeltaPatchDiffChangeKind,
    /// 源补丁中的操作类型（新增项为 `None`）。
    pub from_op: Option<ModSandboxQuotaDeltaOpKind>,
    /// 目标补丁中的操作类型（移除项为 `None`）。
    pub to_op: Option<ModSandboxQuotaDeltaOpKind>,
}

/// 两版 Mod 沙箱资源配额增量补丁快照的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchDiff {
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
    /// 基线目录摘要或配置档案是否发生变化。
    pub base_catalog_changed: bool,
    /// 目标目录摘要或配置档案是否发生变化。
    pub target_catalog_changed: bool,
    /// 预检审计状态是否发生变化。
    pub audit_status_changed: bool,
    /// 配额增量差异列表（按 `mod_id` 升序）。
    pub quota_delta_changes: Vec<ModSandboxQuotaDeltaPatchDiffEntry>,
    /// 差异报告确定性 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModSandboxQuotaDeltaPatchDiff {
    /// 判断两版补丁在业务载荷层面是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.base_catalog_changed
            && !self.target_catalog_changed
            && !self.audit_status_changed
            && self.quota_delta_changes.is_empty()
    }
}

/// 计算两版 Mod 沙箱资源配额增量补丁快照的确定性结构化差异。
pub fn diff_mod_sandbox_quota_delta_patch_snapshots(
    from: &ModSandboxQuotaDeltaPatchSnapshot,
    to: &ModSandboxQuotaDeltaPatchSnapshot,
) -> Result<ModSandboxQuotaDeltaPatchDiff, ModSandboxQuotaDeltaPatchStoreError> {
    from.validate()?;
    to.validate()?;

    let mut from_map: BTreeMap<&str, &ModSandboxQuotaEntryDelta> = BTreeMap::new();
    for item in &from.quota_deltas {
        from_map.insert(item.mod_id.as_str(), item);
    }
    let mut to_map: BTreeMap<&str, &ModSandboxQuotaEntryDelta> = BTreeMap::new();
    for item in &to.quota_deltas {
        to_map.insert(item.mod_id.as_str(), item);
    }

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(from_map.keys().copied());
    all_keys.extend(to_map.keys().copied());

    let mut quota_delta_changes = Vec::new();
    for key in all_keys {
        match (from_map.get(key), to_map.get(key)) {
            (None, Some(&to_item)) => {
                quota_delta_changes.push(ModSandboxQuotaDeltaPatchDiffEntry {
                    mod_id: key.to_owned(),
                    change: ModSandboxQuotaDeltaPatchDiffChangeKind::Added,
                    from_op: None,
                    to_op: Some(to_item.op),
                });
            }
            (Some(&from_item), None) => {
                quota_delta_changes.push(ModSandboxQuotaDeltaPatchDiffEntry {
                    mod_id: key.to_owned(),
                    change: ModSandboxQuotaDeltaPatchDiffChangeKind::Removed,
                    from_op: Some(from_item.op),
                    to_op: None,
                });
            }
            (Some(&from_item), Some(&to_item)) if from_item != to_item => {
                quota_delta_changes.push(ModSandboxQuotaDeltaPatchDiffEntry {
                    mod_id: key.to_owned(),
                    change: ModSandboxQuotaDeltaPatchDiffChangeKind::Modified,
                    from_op: Some(from_item.op),
                    to_op: Some(to_item.op),
                });
            }
            _ => {}
        }
    }

    let base_catalog_changed = from.base_catalog_blake3_hex != to.base_catalog_blake3_hex
        || from.base_profile_id != to.base_profile_id;
    let target_catalog_changed = from.target_catalog_blake3_hex != to.target_catalog_blake3_hex
        || from.target_profile_id != to.target_profile_id;
    let audit_status_changed = from.preflight_audit.status != to.preflight_audit.status;

    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_SANDBOX_QUOTA_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.snapshot_seq);
    hash_u64(&mut hasher, to.snapshot_seq);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, from.logical_patch_version);
    hash_u64(&mut hasher, to.logical_patch_version);
    hasher.update(&[
        u8::from(base_catalog_changed),
        u8::from(target_catalog_changed),
        u8::from(audit_status_changed),
    ]);
    hash_usize(&mut hasher, quota_delta_changes.len());
    for e in &quota_delta_changes {
        hash_str(&mut hasher, &e.mod_id);
        let change_tag = match e.change {
            ModSandboxQuotaDeltaPatchDiffChangeKind::Added => 1,
            ModSandboxQuotaDeltaPatchDiffChangeKind::Modified => 2,
            ModSandboxQuotaDeltaPatchDiffChangeKind::Removed => 3,
        };
        hasher.update(&[change_tag]);
        hasher.update(&[e.from_op.map_or(0, ModSandboxQuotaDeltaOpKind::digest_tag)]);
        hasher.update(&[e.to_op.map_or(0, ModSandboxQuotaDeltaOpKind::digest_tag)]);
    }
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

    Ok(ModSandboxQuotaDeltaPatchDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_logical_patch_version: from.logical_patch_version,
        to_logical_patch_version: to.logical_patch_version,
        base_catalog_changed,
        target_catalog_changed,
        audit_status_changed,
        quota_delta_changes,
        diff_blake3_hex,
    })
}

/// Mod 沙箱资源配额增量补丁原子存储引擎。
#[derive(Debug, Clone)]
pub struct ModSandboxQuotaDeltaPatchStore {
    root_dir: PathBuf,
    config: ModSandboxQuotaDeltaPatchStoreConfig,
}

impl ModSandboxQuotaDeltaPatchStore {
    /// 使用默认配置打开或初始化存储目录。
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
        Self::open_with_config(root_dir, ModSandboxQuotaDeltaPatchStoreConfig::default())
    }

    /// 使用指定配置打开或初始化存储目录。
    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: ModSandboxQuotaDeltaPatchStoreConfig,
    ) -> Result<Self, ModSandboxQuotaDeltaPatchStoreError> {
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
            .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME)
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
            .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前生效的存储容量配置。
    #[must_use]
    pub const fn config(&self) -> ModSandboxQuotaDeltaPatchStoreConfig {
        self.config
    }

    /// 原子保存并激活一份 Mod 沙箱资源配额增量补丁快照。
    pub fn save_snapshot(
        &self,
        snapshot: &ModSandboxQuotaDeltaPatchSnapshot,
    ) -> Result<ModSandboxQuotaDeltaPatchSaveReport, ModSandboxQuotaDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, ModSandboxQuotaDeltaPatchFaultInjection::None)
    }

    /// 带可选故障注入的原子保存与激活操作。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModSandboxQuotaDeltaPatchSnapshot,
        fault: ModSandboxQuotaDeltaPatchFaultInjection,
    ) -> Result<ModSandboxQuotaDeltaPatchSaveReport, ModSandboxQuotaDeltaPatchStoreError> {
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
            return Err(ModSandboxQuotaDeltaPatchStoreError::NonMonotonicSequence {
                current: max_seq,
                proposed: snapshot.snapshot_seq,
            });
        }

        // 校验 `patch_id` 在激活快照及保留历史中唯一。
        if let Some(existing) = active_existing.as_ref()
            && existing.patch_id == snapshot.patch_id
        {
            return Err(ModSandboxQuotaDeltaPatchStoreError::DuplicatePatchId {
                patch_id: snapshot.patch_id.clone(),
                existing_sequence: existing.snapshot_seq,
            });
        }
        for item in &history_entries {
            if item.patch_id == snapshot.patch_id {
                return Err(ModSandboxQuotaDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                    existing_sequence: item.snapshot_seq,
                });
            }
        }

        let canonical_ron = to_canonical_mod_sandbox_quota_delta_patch_ron(snapshot)?;
        let bytes = canonical_ron.as_bytes();
        let history_path = self.history_file_path(snapshot.snapshot_seq);
        let active_path = self.active_path();

        atomic_write_verified_file(
            &history_path,
            bytes,
            ModSandboxQuotaDeltaPatchFaultInjection::None,
        )?;

        if let Err(err) = atomic_write_verified_file(&active_path, bytes, fault) {
            if !matches!(
                err,
                ModSandboxQuotaDeltaPatchStoreError::CrashSimulated { .. }
            ) {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history_if_needed(snapshot.snapshot_seq)?;

        Ok(ModSandboxQuotaDeltaPatchSaveReport {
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
    ) -> Result<Option<ModSandboxQuotaDeltaPatchSnapshot>, ModSandboxQuotaDeltaPatchStoreError>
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
    ) -> Result<ModSandboxQuotaDeltaPatchSafeLoadOutcome, ModSandboxQuotaDeltaPatchStoreError> {
        match self.load_active() {
            Ok(snapshot) => Ok(ModSandboxQuotaDeltaPatchSafeLoadOutcome {
                snapshot,
                recovery: None,
            }),
            Err(_) => {
                let recovery = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(ModSandboxQuotaDeltaPatchSafeLoadOutcome {
                    snapshot,
                    recovery: Some(recovery),
                })
            }
        }
    }

    /// 严格主备自愈恢复：主文件损坏时隔离至 `quarantine/` 并尝试从 `.bak` 恢复；
    /// 若主文件与 `.bak` 均损坏或不可用，则将坏文件隔离并返回明确可诊断的
    /// [`ModSandboxQuotaDeltaPatchStoreError::RecoveryFailed`] 错误。
    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<ModSandboxQuotaDeltaPatchRecoveryReport, ModSandboxQuotaDeltaPatchStoreError> {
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
                    return Ok(ModSandboxQuotaDeltaPatchRecoveryReport {
                        source: ModSandboxQuotaDeltaPatchRecoverySource::ActiveIntact,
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
                    let canonical = to_canonical_mod_sandbox_quota_delta_patch_ron(&backup_snap)?;
                    atomic_write_verified_file(
                        &active_path,
                        canonical.as_bytes(),
                        ModSandboxQuotaDeltaPatchFaultInjection::None,
                    )?;
                    let pruned_quarantine_files = self.prune_quarantine_if_needed()?;
                    return Ok(ModSandboxQuotaDeltaPatchRecoveryReport {
                        source: ModSandboxQuotaDeltaPatchRecoverySource::BackupRestored,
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
                    return Err(ModSandboxQuotaDeltaPatchStoreError::RecoveryFailed {
                        active_error: active_err_msg,
                        backup_error: backup_err_msg,
                        quarantined_count: quarantined_files.len(),
                    });
                }
            }
        }

        let _ = self.prune_quarantine_if_needed()?;
        Err(ModSandboxQuotaDeltaPatchStoreError::RecoveryFailed {
            active_error: active_err_msg,
            backup_error: String::from("backup `.bak` file missing"),
            quarantined_count: quarantined_files.len(),
        })
    }

    /// 清理残留临时文件、隔离损坏/篡改/不兼容文件，并按 `.bak` -> 最新有效历史 -> 安全空状态自愈。
    pub fn recover(
        &self,
    ) -> Result<ModSandboxQuotaDeltaPatchRecoveryReport, ModSandboxQuotaDeltaPatchStoreError> {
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
        let mut valid_history: Vec<(u64, PathBuf, ModSandboxQuotaDeltaPatchSnapshot)> = Vec::new();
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
                    ModSandboxQuotaDeltaPatchRecoverySource::ActiveIntact,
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

        Ok(ModSandboxQuotaDeltaPatchRecoveryReport {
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
    ) -> Result<Vec<ModSandboxQuotaDeltaPatchSummary>, ModSandboxQuotaDeltaPatchStoreError> {
        self.scan_valid_history_summaries()
    }

    /// 按逻辑快照序号读取历史快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidSequence { sequence });
        }
        let path = self.history_file_path(sequence);
        if !path.exists() {
            return Err(ModSandboxQuotaDeltaPatchStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot_file(&path)
    }

    /// 按补丁标识符 `patch_id` 查找并读取对应快照（优先检查生效快照，再检索历史）。
    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
        let norm_id = validate_mod_sandbox_quota_delta_patch_id(patch_id)?;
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
        Err(ModSandboxQuotaDeltaPatchStoreError::PatchIdNotFound { patch_id: norm_id })
    }

    /// 按逻辑序号回滚至指定历史快照，并以严格递增的新序号与新 `patch_id` 原子持久化。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
        new_seq: u64,
        rollback_patch_id: impl AsRef<str>,
    ) -> Result<ModSandboxQuotaDeltaPatchRollbackReport, ModSandboxQuotaDeltaPatchStoreError> {
        let target = self.load_history_sequence(target_seq)?;
        self.commit_rollback_snapshot(&target, new_seq, rollback_patch_id.as_ref())
    }

    /// 按 `patch_id` 回滚至指定历史快照，并以严格递增的新序号与新 `patch_id` 原子持久化。
    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        new_seq: u64,
        rollback_patch_id: impl AsRef<str>,
    ) -> Result<ModSandboxQuotaDeltaPatchRollbackReport, ModSandboxQuotaDeltaPatchStoreError> {
        let target = self.load_by_patch_id(target_patch_id)?;
        self.commit_rollback_snapshot(&target, new_seq, rollback_patch_id.as_ref())
    }

    /// 对比有界历史中任意两个逻辑序号对应补丁快照的结构化差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<ModSandboxQuotaDeltaPatchDiff, ModSandboxQuotaDeltaPatchStoreError> {
        let from = self.load_history_sequence(from_seq)?;
        let to = self.load_history_sequence(to_seq)?;
        diff_mod_sandbox_quota_delta_patch_snapshots(&from, &to)
    }

    /// 读取当前生效补丁并以默认严格门禁增量应用到给定的基线配额目录快照。
    pub fn apply_active_to_catalog_snapshot(
        &self,
        base: &ModSandboxQuotaCatalogSnapshot,
        next_snapshot_seq: u64,
    ) -> Result<ModSandboxQuotaCatalogSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
        self.apply_active_to_catalog_snapshot_with_options(
            base,
            next_snapshot_seq,
            &ModSandboxQuotaDeltaApprovalOptions::default(),
        )
    }

    /// 读取当前生效补丁并以显式审批门禁增量应用到给定的基线配额目录快照。
    pub fn apply_active_to_catalog_snapshot_with_options(
        &self,
        base: &ModSandboxQuotaCatalogSnapshot,
        next_snapshot_seq: u64,
        options: &ModSandboxQuotaDeltaApprovalOptions,
    ) -> Result<ModSandboxQuotaCatalogSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(ModSandboxQuotaDeltaPatchStoreError::PreconditionConflict {
                field: "active_patch",
                expected: String::from("present active mod sandbox quota delta patch snapshot"),
                actual: String::from("empty store"),
            });
        };
        apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(
            base,
            &active,
            next_snapshot_seq,
            options,
        )
    }

    fn commit_rollback_snapshot(
        &self,
        target: &ModSandboxQuotaDeltaPatchSnapshot,
        new_seq: u64,
        rollback_patch_id: &str,
    ) -> Result<ModSandboxQuotaDeltaPatchRollbackReport, ModSandboxQuotaDeltaPatchStoreError> {
        let norm_patch_id = validate_mod_sandbox_quota_delta_patch_id(rollback_patch_id)?;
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
        Ok(ModSandboxQuotaDeltaPatchRollbackReport {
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
        valid_history: &[(u64, PathBuf, ModSandboxQuotaDeltaPatchSnapshot)],
        quarantined_files: &mut Vec<ModSandboxQuotaDeltaPatchQuarantineRecord>,
    ) -> Result<
        (
            ModSandboxQuotaDeltaPatchRecoverySource,
            Option<ModSandboxQuotaDeltaPatchSummary>,
        ),
        ModSandboxQuotaDeltaPatchStoreError,
    > {
        let active_path = self.active_path();
        if backup_path.exists() {
            match read_and_validate_snapshot_file(backup_path) {
                Ok(backup_snap) => {
                    let canonical = to_canonical_mod_sandbox_quota_delta_patch_ron(&backup_snap)?;
                    atomic_write_verified_file(
                        &active_path,
                        canonical.as_bytes(),
                        ModSandboxQuotaDeltaPatchFaultInjection::None,
                    )?;
                    return Ok((
                        ModSandboxQuotaDeltaPatchRecoverySource::BackupRestored,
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
            let canonical = to_canonical_mod_sandbox_quota_delta_patch_ron(latest_snap)?;
            atomic_write_verified_file(
                &active_path,
                canonical.as_bytes(),
                ModSandboxQuotaDeltaPatchFaultInjection::None,
            )?;
            return Ok((
                ModSandboxQuotaDeltaPatchRecoverySource::HistoryRestored,
                Some(latest_snap.summary()),
            ));
        }

        Ok((
            ModSandboxQuotaDeltaPatchRecoverySource::DegradedToEmpty,
            None,
        ))
    }

    fn ensure_directories(&self) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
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
            "seq_{sequence:020}{MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    fn scan_valid_history_summaries(
        &self,
    ) -> Result<Vec<ModSandboxQuotaDeltaPatchSummary>, ModSandboxQuotaDeltaPatchStoreError> {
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
    ) -> Result<Vec<u64>, ModSandboxQuotaDeltaPatchStoreError> {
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
    ) -> Result<ModSandboxQuotaDeltaPatchQuarantineRecord, ModSandboxQuotaDeltaPatchStoreError>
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
            "{stem}_{}{MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_SUFFIX}",
            &hash_hex[..16]
        );
        let quarantine_path = self.quarantine_dir().join(quarantine_name);
        fs::write(&quarantine_path, &bytes)
            .map_err(|e| io_err("write_quarantine", &quarantine_path, e))?;
        fs::remove_file(original_path)
            .map_err(|e| io_err("remove_quarantined_source", original_path, e))?;
        Ok(ModSandboxQuotaDeltaPatchQuarantineRecord {
            original_path: original_path.to_path_buf(),
            quarantine_path,
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine_if_needed(
        &self,
    ) -> Result<Vec<PathBuf>, ModSandboxQuotaDeltaPatchStoreError> {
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
pub fn validate_mod_sandbox_quota_delta_patch_id(
    raw: &str,
) -> Result<String, ModSandboxQuotaDeltaPatchStoreError> {
    if raw.len() < MOD_SANDBOX_QUOTA_DELTA_PATCH_MIN_PATCH_ID_LEN
        || raw.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PATCH_ID_LEN
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: format!(
                "length must be in {MOD_SANDBOX_QUOTA_DELTA_PATCH_MIN_PATCH_ID_LEN}..={MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PATCH_ID_LEN}"
            ),
        });
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: String::from("must start with lowercase ASCII letter or digit"),
        });
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidPatchId {
                patch_id: raw.to_owned(),
                reason: String::from("only lowercase ASCII letters, digits, '.', '_', '-' allowed"),
            });
        }
    }
    if raw.contains("..") {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: String::from("must not contain consecutive dots `..`"),
        });
    }
    Ok(raw.to_owned())
}

/// 校验配额配置档案标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`）。
pub fn validate_mod_sandbox_quota_profile_id(
    field: &'static str,
    value: &str,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    let bytes = value.as_bytes();
    if bytes.len() < PROFILE_ID_MIN_LEN || bytes.len() > PROFILE_ID_MAX_LEN {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidProfileId {
            field,
            profile_id: value.to_owned(),
            reason: format!("length must be within {PROFILE_ID_MIN_LEN}..={PROFILE_ID_MAX_LEN}"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidProfileId {
            field,
            profile_id: value.to_owned(),
            reason: String::from("must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidProfileId {
            field,
            profile_id: value.to_owned(),
            reason: String::from("contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    if value.contains("..") {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidProfileId {
            field,
            profile_id: value.to_owned(),
            reason: String::from("must not contain consecutive dots `..`"),
        });
    }
    Ok(())
}

// ============================================================================
// 规范 LF RON 编解码
// ============================================================================

/// 将补丁快照编码为规范 LF 结尾的 RON 文本。
pub fn to_canonical_mod_sandbox_quota_delta_patch_ron(
    snapshot: &ModSandboxQuotaDeltaPatchSnapshot,
) -> Result<String, ModSandboxQuotaDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_sandbox_quota_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将补丁快照编码并写入复用的目标字符串缓冲（与 [`to_canonical_mod_sandbox_quota_delta_patch_ron`] 逐字节一致）。
pub fn to_canonical_mod_sandbox_quota_delta_patch_ron_into(
    snapshot: &ModSandboxQuotaDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let encoded = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|e| {
        ModSandboxQuotaDeltaPatchStoreError::RonCodec {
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
    if out.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: out.len(),
            max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析并校验 RON 文本格式的补丁快照（兼容 CRLF 输入，拒绝未知字段与超深嵌套）。
pub fn parse_mod_sandbox_quota_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
    if input.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH)
        .map_err(|e| map_ron_safety_error(context, e))?;
    let snapshot: ModSandboxQuotaDeltaPatchSnapshot =
        ron::de::from_str(input).map_err(|e| ModSandboxQuotaDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: e.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 严格解析并校验 UTF-8 字节流格式的 RON 补丁快照。
pub fn parse_mod_sandbox_quota_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
    if bytes.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        ModSandboxQuotaDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: e.valid_up_to(),
            message: e.to_string(),
        }
    })?;
    parse_mod_sandbox_quota_delta_patch_ron_str(text, context)
}

// ============================================================================
// 手写确定性 JSON 编解码（零 `serde_json` 依赖）
// ============================================================================

/// 将补丁快照编码为确定性 LF 结尾 JSON 文本。
pub fn to_canonical_mod_sandbox_quota_delta_patch_json(
    snapshot: &ModSandboxQuotaDeltaPatchSnapshot,
) -> Result<String, ModSandboxQuotaDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_sandbox_quota_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将补丁快照编码并写入复用的目标字符串缓冲（与 [`to_canonical_mod_sandbox_quota_delta_patch_json`] 逐字节一致）。
pub fn to_canonical_mod_sandbox_quota_delta_patch_json_into(
    snapshot: &ModSandboxQuotaDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    write_snapshot_json(snapshot, out);
    out.push('\n');
    if out.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: out.len(),
            max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析并校验 JSON 文本格式的补丁快照（拒绝浮点数、重复键、未知字段与超深嵌套）。
pub fn parse_mod_sandbox_quota_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
    if input.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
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
pub fn parse_mod_sandbox_quota_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
    if bytes.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        ModSandboxQuotaDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: e.valid_up_to(),
            message: e.to_string(),
        }
    })?;
    parse_mod_sandbox_quota_delta_patch_json_str(text, context)
}

// ============================================================================
// 内部校验、门禁评估、哈希与原子落盘辅助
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

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_normalized_set_token(
    mod_id: &str,
    field: &'static str,
    value: &str,
    forbid_leading_dot: bool,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    if value.is_empty() || value.len() > MAX_SET_ENTRY_LEN {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
            mod_id: mod_id.to_owned(),
            reason: format!("{field} token `{value}` length must be in 1..={MAX_SET_ENTRY_LEN}"),
        });
    }
    if value.chars().any(char::is_control) || value.trim() != value {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
            mod_id: mod_id.to_owned(),
            reason: format!(
                "{field} token `{value}` must be trimmed and contain no control characters"
            ),
        });
    }
    if value.to_ascii_lowercase() != value {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
            mod_id: mod_id.to_owned(),
            reason: format!("{field} token `{value}` must be lowercase canonical"),
        });
    }
    if forbid_leading_dot && value.starts_with('.') {
        return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry {
            mod_id: mod_id.to_owned(),
            reason: format!("{field} extension `{value}` must not start with `.`"),
        });
    }
    Ok(())
}

fn first_add_privilege_escalation(target: &ModSandboxQuotaEntry) -> Option<(&'static str, String)> {
    if target.tier == ModSandboxQuotaTier::Elevated {
        return Some((
            "tier",
            String::from("adding an Elevated sandbox quota entry requires approval"),
        ));
    }
    if !target.limits.require_content_digest {
        return Some((
            "require_content_digest",
            String::from(
                "adding a quota entry with require_content_digest=false requires approval",
            ),
        ));
    }
    None
}

fn first_modify_privilege_escalation(
    base: &ModSandboxQuotaEntry,
    target: &ModSandboxQuotaEntry,
) -> Option<(&'static str, String)> {
    if target.tier.strictness_rank() > base.tier.strictness_rank() {
        return Some((
            "tier",
            format!(
                "escalating tier from `{}` to `{}` requires approval",
                base.tier.as_str(),
                target.tier.as_str()
            ),
        ));
    }
    if target.limits.max_memory_bytes > base.limits.max_memory_bytes {
        return Some((
            "max_memory_bytes",
            format!(
                "increasing max_memory_bytes from {} to {} requires approval",
                base.limits.max_memory_bytes, target.limits.max_memory_bytes
            ),
        ));
    }
    if target.limits.max_cpu_budget_us > base.limits.max_cpu_budget_us {
        return Some((
            "max_cpu_budget_us",
            format!(
                "increasing max_cpu_budget_us from {} to {} requires approval",
                base.limits.max_cpu_budget_us, target.limits.max_cpu_budget_us
            ),
        ));
    }
    if target.limits.max_frame_slice_us > base.limits.max_frame_slice_us {
        return Some((
            "max_frame_slice_us",
            format!(
                "increasing max_frame_slice_us from {} to {} requires approval",
                base.limits.max_frame_slice_us, target.limits.max_frame_slice_us
            ),
        ));
    }
    if target.limits.max_file_handles > base.limits.max_file_handles {
        return Some((
            "max_file_handles",
            format!(
                "increasing max_file_handles from {} to {} requires approval",
                base.limits.max_file_handles, target.limits.max_file_handles
            ),
        ));
    }
    if target.limits.max_asset_cache_bytes > base.limits.max_asset_cache_bytes {
        return Some((
            "max_asset_cache_bytes",
            format!(
                "increasing max_asset_cache_bytes from {} to {} requires approval",
                base.limits.max_asset_cache_bytes, target.limits.max_asset_cache_bytes
            ),
        ));
    }
    if target.limits.max_rate_ops_per_sec > base.limits.max_rate_ops_per_sec {
        return Some((
            "max_rate_ops_per_sec",
            format!(
                "increasing max_rate_ops_per_sec from {} to {} requires approval",
                base.limits.max_rate_ops_per_sec, target.limits.max_rate_ops_per_sec
            ),
        ));
    }
    if base.limits.require_content_digest && !target.limits.require_content_digest {
        return Some((
            "require_content_digest",
            String::from("disabling require_content_digest requires approval"),
        ));
    }
    if let Some(removed_ext) = base
        .denied_extensions
        .difference(&target.denied_extensions)
        .next()
    {
        return Some((
            "denied_extensions",
            format!("removing denied extension `{removed_ext}` requires approval"),
        ));
    }
    if let Some(added_domain) = target
        .allowed_mount_domains
        .difference(&base.allowed_mount_domains)
        .next()
    {
        return Some((
            "allowed_mount_domains",
            format!("granting additional mount domain `{added_domain}` requires approval"),
        ));
    }
    None
}

fn is_quota_tightening(base: &ModSandboxQuotaEntry, target: &ModSandboxQuotaEntry) -> bool {
    target.tier.strictness_rank() < base.tier.strictness_rank()
        || target.limits.max_memory_bytes < base.limits.max_memory_bytes
        || target.limits.max_cpu_budget_us < base.limits.max_cpu_budget_us
        || target.limits.max_frame_slice_us < base.limits.max_frame_slice_us
        || target.limits.max_file_handles < base.limits.max_file_handles
        || target.limits.max_asset_cache_bytes < base.limits.max_asset_cache_bytes
        || target.limits.max_rate_ops_per_sec < base.limits.max_rate_ops_per_sec
        || (!base.limits.require_content_digest && target.limits.require_content_digest)
        || target
            .denied_extensions
            .difference(&base.denied_extensions)
            .next()
            .is_some()
        || base
            .allowed_mount_domains
            .difference(&target.allowed_mount_domains)
            .next()
            .is_some()
}

fn requires_locked_mutation_approval(
    base: &ModSandboxQuotaEntry,
    target: Option<&ModSandboxQuotaEntry>,
) -> bool {
    if !base.is_locked() {
        return false;
    }
    let Some(next) = target else {
        return true;
    };
    match base.lock_policy {
        ModSandboxQuotaLockPolicy::Unlocked => false,
        ModSandboxQuotaLockPolicy::Immutable => base != next,
        ModSandboxQuotaLockPolicy::LockCeiling => {
            first_modify_privilege_escalation(base, next).is_some()
                || next.lock_policy == ModSandboxQuotaLockPolicy::Unlocked
        }
    }
}

fn check_locked_entry_mutation(
    mod_id: &str,
    op: ModSandboxQuotaDeltaOpKind,
    base: &ModSandboxQuotaEntry,
    target: Option<&ModSandboxQuotaEntry>,
    options: &ModSandboxQuotaDeltaApprovalOptions,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    if op == ModSandboxQuotaDeltaOpKind::Add || !requires_locked_mutation_approval(base, target) {
        return Ok(());
    }
    if !options.is_locked_mutation_approved(mod_id) {
        let reason = match op {
            ModSandboxQuotaDeltaOpKind::Remove => String::from(
                "locked or immutable mod sandbox quota cannot be removed without explicit approval",
            ),
            ModSandboxQuotaDeltaOpKind::Modify => String::from(
                "locked or immutable mod sandbox quota cannot be escalated or unlocked without explicit approval",
            ),
            ModSandboxQuotaDeltaOpKind::Add => String::new(),
        };
        return Err(
            ModSandboxQuotaDeltaPatchStoreError::LockedQuotaMutationUnapproved {
                mod_id: mod_id.to_owned(),
                lock_policy: base.lock_policy,
                op,
                reason,
            },
        );
    }
    Ok(())
}

fn check_add_privilege_escalation(
    mod_id: &str,
    target: &ModSandboxQuotaEntry,
    options: &ModSandboxQuotaDeltaApprovalOptions,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    if let Some((field, reason)) = first_add_privilege_escalation(target)
        && !options.is_escalation_approved(mod_id)
    {
        return Err(
            ModSandboxQuotaDeltaPatchStoreError::PrivilegeEscalationUnapproved {
                mod_id: mod_id.to_owned(),
                field,
                reason,
            },
        );
    }
    Ok(())
}

fn check_modify_privilege_escalation(
    mod_id: &str,
    base: &ModSandboxQuotaEntry,
    target: &ModSandboxQuotaEntry,
    options: &ModSandboxQuotaDeltaApprovalOptions,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    if let Some((field, reason)) = first_modify_privilege_escalation(base, target)
        && !options.is_escalation_approved(mod_id)
    {
        return Err(
            ModSandboxQuotaDeltaPatchStoreError::PrivilegeEscalationUnapproved {
                mod_id: mod_id.to_owned(),
                field,
                reason,
            },
        );
    }
    Ok(())
}

fn enforce_hard_ceiling(
    entry: &ModSandboxQuotaEntry,
    ceiling: &ModSandboxQuotaHardCeiling,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    if let Some(limit) = ceiling.max_memory_bytes_ceiling
        && entry.limits.max_memory_bytes > limit
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
            mod_id: entry.mod_id.clone(),
            field: "max_memory_bytes",
            actual: entry.limits.max_memory_bytes,
            max_allowed: limit,
        });
    }
    if let Some(limit) = ceiling.max_cpu_budget_us_ceiling
        && entry.limits.max_cpu_budget_us > limit
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
            mod_id: entry.mod_id.clone(),
            field: "max_cpu_budget_us",
            actual: entry.limits.max_cpu_budget_us,
            max_allowed: limit,
        });
    }
    if let Some(limit) = ceiling.max_frame_slice_us_ceiling
        && entry.limits.max_frame_slice_us > limit
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
            mod_id: entry.mod_id.clone(),
            field: "max_frame_slice_us",
            actual: entry.limits.max_frame_slice_us,
            max_allowed: limit,
        });
    }
    if let Some(limit) = ceiling.max_file_handles_ceiling
        && entry.limits.max_file_handles > limit
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
            mod_id: entry.mod_id.clone(),
            field: "max_file_handles",
            actual: u64::from(entry.limits.max_file_handles),
            max_allowed: u64::from(limit),
        });
    }
    if let Some(limit) = ceiling.max_asset_cache_bytes_ceiling
        && entry.limits.max_asset_cache_bytes > limit
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
            mod_id: entry.mod_id.clone(),
            field: "max_asset_cache_bytes",
            actual: entry.limits.max_asset_cache_bytes,
            max_allowed: limit,
        });
    }
    if let Some(limit) = ceiling.max_rate_ops_per_sec_ceiling
        && entry.limits.max_rate_ops_per_sec > limit
    {
        return Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
            mod_id: entry.mod_id.clone(),
            field: "max_rate_ops_per_sec",
            actual: entry.limits.max_rate_ops_per_sec,
            max_allowed: limit,
        });
    }
    if ceiling.locked_require_content_digest && !entry.limits.require_content_digest {
        return Err(
            ModSandboxQuotaDeltaPatchStoreError::PrivilegeEscalationUnapproved {
                mod_id: entry.mod_id.clone(),
                field: "require_content_digest",
                reason: String::from("require_content_digest is locked by hard ceiling"),
            },
        );
    }
    for locked_ext in &ceiling.locked_denied_extensions {
        if !entry.denied_extensions.contains(locked_ext) {
            return Err(
                ModSandboxQuotaDeltaPatchStoreError::PrivilegeEscalationUnapproved {
                    mod_id: entry.mod_id.clone(),
                    field: "denied_extensions",
                    reason: format!("locked denied extension `{locked_ext}` is missing"),
                },
            );
        }
    }
    Ok(())
}

fn ensure_unique_sorted_quota_deltas(
    deltas: &[ModSandboxQuotaEntryDelta],
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        match pair[0].mod_id.cmp(&pair[1].mod_id) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(ModSandboxQuotaDeltaPatchStoreError::DuplicateDeltaKey {
                    mod_id: pair[1].mod_id.clone(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(ModSandboxQuotaDeltaPatchStoreError::DeltasNotCanonical {
                    previous_key: pair[0].mod_id.clone(),
                    out_of_order_key: pair[1].mod_id.clone(),
                });
            }
        }
    }
    Ok(())
}

fn collect_deterministic_audit_findings(
    quota_deltas: &[ModSandboxQuotaEntryDelta],
    findings: &mut Vec<ModSandboxQuotaDeltaAuditFinding>,
) {
    for d in quota_deltas {
        match d.op {
            ModSandboxQuotaDeltaOpKind::Add => {
                if let Some(target) = d.target_entry.as_ref()
                    && let Some((field, reason)) = first_add_privilege_escalation(target)
                {
                    findings.push(ModSandboxQuotaDeltaAuditFinding {
                        code: String::from("PRIVILEGE_ESCALATION_REQUIRES_APPROVAL"),
                        severity: ModSandboxQuotaDeltaAuditStatus::Warning,
                        target_mod_id: d.mod_id.clone(),
                        detail: format!("adding `{}` ({field}): {reason}", d.mod_id),
                    });
                }
            }
            ModSandboxQuotaDeltaOpKind::Modify => {
                if let (Some(base), Some(target)) = (d.base_entry.as_ref(), d.target_entry.as_ref())
                {
                    if requires_locked_mutation_approval(base, Some(target)) {
                        findings.push(ModSandboxQuotaDeltaAuditFinding {
                            code: String::from("LOCKED_QUOTA_MUTATION_REQUIRES_APPROVAL"),
                            severity: ModSandboxQuotaDeltaAuditStatus::Warning,
                            target_mod_id: d.mod_id.clone(),
                            detail: format!(
                                "modifying locked quota `{}` (policy={}) requires approval",
                                d.mod_id,
                                base.lock_policy.as_str()
                            ),
                        });
                    }
                    if let Some((field, reason)) = first_modify_privilege_escalation(base, target) {
                        findings.push(ModSandboxQuotaDeltaAuditFinding {
                            code: String::from("PRIVILEGE_ESCALATION_REQUIRES_APPROVAL"),
                            severity: ModSandboxQuotaDeltaAuditStatus::Warning,
                            target_mod_id: d.mod_id.clone(),
                            detail: format!("modifying `{}` ({field}): {reason}", d.mod_id),
                        });
                    }
                }
            }
            ModSandboxQuotaDeltaOpKind::Remove => {
                if let Some(base) = d.base_entry.as_ref()
                    && base.is_locked()
                {
                    findings.push(ModSandboxQuotaDeltaAuditFinding {
                        code: String::from("LOCKED_QUOTA_REMOVAL_REQUIRES_APPROVAL"),
                        severity: ModSandboxQuotaDeltaAuditStatus::Warning,
                        target_mod_id: d.mod_id.clone(),
                        detail: format!(
                            "removing locked quota `{}` (policy={}) requires approval",
                            d.mod_id,
                            base.lock_policy.as_str()
                        ),
                    });
                }
            }
        }
    }
}

fn validate_tags_and_metadata(
    tags: &BTreeSet<String>,
    metadata: &BTreeMap<String, String>,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("invalid tag `{tag}`"),
            });
        }
    }
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(ModSandboxQuotaDeltaPatchStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (k, v) in metadata {
        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN || k.chars().any(char::is_control) {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("invalid metadata key `{k}`"),
            });
        }
        if v.len() > MAX_METADATA_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(ModSandboxQuotaDeltaPatchStoreError::InvalidMetadataField {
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

fn hash_quota_entry(hasher: &mut blake3::Hasher, e: &ModSandboxQuotaEntry) {
    hash_str(hasher, &e.mod_id);
    hasher.update(&[e.tier.digest_tag()]);
    hash_u64(hasher, e.limits.max_memory_bytes);
    hash_u64(hasher, e.limits.max_cpu_budget_us);
    hash_u64(hasher, e.limits.max_frame_slice_us);
    hash_u32(hasher, e.limits.max_file_handles);
    hash_u64(hasher, e.limits.max_asset_cache_bytes);
    hash_u64(hasher, e.limits.max_rate_ops_per_sec);
    hash_u32(hasher, e.limits.warning_threshold_bps);
    hasher.update(&[
        u8::from(e.limits.require_content_digest),
        e.lock_policy.digest_tag(),
    ]);
    hash_usize(hasher, e.allowed_mount_domains.len());
    for d in &e.allowed_mount_domains {
        hash_str(hasher, d);
    }
    hash_usize(hasher, e.denied_extensions.len());
    for ext in &e.denied_extensions {
        hash_str(hasher, ext);
    }
    hash_str(hasher, &e.notes);
}

fn hash_opt_quota_entry(hasher: &mut blake3::Hasher, entry: Option<&ModSandboxQuotaEntry>) {
    match entry {
        None => {
            hasher.update(&[0]);
        }
        Some(e) => {
            hasher.update(&[1]);
            hash_quota_entry(hasher, e);
        }
    }
}

fn hash_stats(hasher: &mut blake3::Hasher, s: &ModSandboxQuotaDeltaPatchStats) {
    hash_u64(hasher, s.entries_added);
    hash_u64(hasher, s.entries_modified);
    hash_u64(hasher, s.entries_removed);
    hash_u64(hasher, s.privilege_escalations);
    hash_u64(hasher, s.quota_tightenings);
    hash_u64(hasher, s.locked_entries_modified);
    hash_u64(hasher, s.locked_entries_removed);
    hasher.update(&[u8::from(s.profile_id_changed)]);
    hash_u64(hasher, s.base_total_memory_bytes);
    hash_u64(hasher, s.target_total_memory_bytes);
    hash_i64(hasher, s.net_memory_bytes_delta);
}

fn hash_audit(hasher: &mut blake3::Hasher, audit: &ModSandboxQuotaDeltaPreflightAudit) {
    hasher.update(&[audit.status.digest_tag()]);
    hash_usize(hasher, audit.findings.len());
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hasher.update(&[f.severity.digest_tag()]);
        hash_str(hasher, &f.target_mod_id);
        hash_str(hasher, &f.detail);
    }
}

fn read_and_validate_snapshot_file(
    path: &Path,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
    let bytes = fs::read(path).map_err(|e| io_err("read_snapshot", path, e))?;
    parse_mod_sandbox_quota_delta_patch_ron_bytes(&bytes, &path.display().to_string())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_SANDBOX_QUOTA_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn is_temp_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX))
}

fn is_history_snapshot_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION))
}

fn sorted_dir_files(dir: &Path) -> Result<Vec<PathBuf>, ModSandboxQuotaDeltaPatchStoreError> {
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
    fault: ModSandboxQuotaDeltaPatchFaultInjection,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
    let parent = target_path
        .parent()
        .ok_or_else(|| ModSandboxQuotaDeltaPatchStoreError::Io {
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

    if fault == ModSandboxQuotaDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let half = (bytes.len() / 2).max(1).min(bytes.len());
        fs::write(target_path, &bytes[..half])
            .map_err(|e| io_err("simulate_half_write", target_path, e))?;
        return Err(ModSandboxQuotaDeltaPatchStoreError::CrashSimulated {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected half-write crash"),
        });
    }

    let mut temp: NamedTempFile = Builder::new()
        .prefix(".mod_sandbox_quota_patch_")
        .suffix(MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|e| io_err("create_temp_file", parent, e))?;
    temp.write_all(bytes)
        .map_err(|e| io_err("write_temp_file", temp.path(), e))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| io_err("sync_temp_file", temp.path(), e))?;

    if fault == ModSandboxQuotaDeltaPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModSandboxQuotaDeltaPatchStoreError::RolledBack {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    if fault == ModSandboxQuotaDeltaPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        if had_existing && backup_path.exists() {
            let _ = fs::copy(&backup_path, target_path);
        }
        return Err(ModSandboxQuotaDeltaPatchStoreError::RolledBack {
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
        return Err(ModSandboxQuotaDeltaPatchStoreError::RolledBack {
            operation: "readback_verify",
            path: target_path.display().to_string(),
            reason: String::from("readback bytes mismatch; restored from .bak"),
        });
    }

    Ok(())
}

fn map_ron_safety_error(context: &str, err: PersistError) -> ModSandboxQuotaDeltaPatchStoreError {
    match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModSandboxQuotaDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModSandboxQuotaDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    }
}

fn io_err(
    operation: &'static str,
    path: &Path,
    err: std::io::Error,
) -> ModSandboxQuotaDeltaPatchStoreError {
    ModSandboxQuotaDeltaPatchStoreError::Io {
        operation,
        path: path.display().to_string(),
        message: err.to_string(),
    }
}

fn json_err(context: &str, message: impl Into<String>) -> ModSandboxQuotaDeltaPatchStoreError {
    ModSandboxQuotaDeltaPatchStoreError::JsonCodec {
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

fn write_opt_quota_entry_json(out: &mut String, entry: Option<&ModSandboxQuotaEntry>) {
    let Some(e) = entry else {
        out.push_str("null");
        return;
    };
    out.push_str("{\"mod_id\": ");
    write_json_str(out, &e.mod_id);
    out.push_str(", \"tier\": ");
    write_json_str(out, e.tier.as_str());
    let _ = write!(
        out,
        ", \"limits\": {{\"max_memory_bytes\": {}, \"max_cpu_budget_us\": {}, \"max_frame_slice_us\": {}, \"max_file_handles\": {}, \"max_asset_cache_bytes\": {}, \"max_rate_ops_per_sec\": {}, \"warning_threshold_bps\": {}, \"require_content_digest\": {}}}",
        e.limits.max_memory_bytes,
        e.limits.max_cpu_budget_us,
        e.limits.max_frame_slice_us,
        e.limits.max_file_handles,
        e.limits.max_asset_cache_bytes,
        e.limits.max_rate_ops_per_sec,
        e.limits.warning_threshold_bps,
        e.limits.require_content_digest,
    );
    out.push_str(", \"lock_policy\": ");
    write_json_str(out, e.lock_policy.as_str());
    out.push_str(", \"allowed_mount_domains\": [");
    for (idx, domain) in e.allowed_mount_domains.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, domain);
    }
    out.push_str("], \"denied_extensions\": [");
    for (idx, ext) in e.denied_extensions.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, ext);
    }
    out.push_str("], \"notes\": ");
    write_json_str(out, &e.notes);
    out.push('}');
}

fn write_snapshot_json(s: &ModSandboxQuotaDeltaPatchSnapshot, out: &mut String) {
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
    out.push_str(",\n  \"base_profile_id\": ");
    write_json_str(out, &s.base_profile_id);
    out.push_str(",\n  \"target_profile_id\": ");
    write_json_str(out, &s.target_profile_id);
    out.push_str(",\n  \"base_catalog_blake3_hex\": ");
    write_json_str(out, &s.base_catalog_blake3_hex);
    out.push_str(",\n  \"target_catalog_blake3_hex\": ");
    write_json_str(out, &s.target_catalog_blake3_hex);

    // quota_deltas
    out.push_str(",\n  \"quota_deltas\": [");
    if !s.quota_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.quota_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"mod_id\": ");
            write_json_str(out, &d.mod_id);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_entry\": ");
            write_opt_quota_entry_json(out, d.base_entry.as_ref());
            out.push_str(", \"target_entry\": ");
            write_opt_quota_entry_json(out, d.target_entry.as_ref());
            out.push('}');
            if idx + 1 < s.quota_deltas.len() {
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
    let _ = writeln!(out, "    \"entries_added\": {},", st.entries_added);
    let _ = writeln!(out, "    \"entries_modified\": {},", st.entries_modified);
    let _ = writeln!(out, "    \"entries_removed\": {},", st.entries_removed);
    let _ = writeln!(
        out,
        "    \"privilege_escalations\": {},",
        st.privilege_escalations
    );
    let _ = writeln!(out, "    \"quota_tightenings\": {},", st.quota_tightenings);
    let _ = writeln!(
        out,
        "    \"locked_entries_modified\": {},",
        st.locked_entries_modified
    );
    let _ = writeln!(
        out,
        "    \"locked_entries_removed\": {},",
        st.locked_entries_removed
    );
    let _ = writeln!(
        out,
        "    \"profile_id_changed\": {},",
        st.profile_id_changed
    );
    let _ = writeln!(
        out,
        "    \"base_total_memory_bytes\": {},",
        st.base_total_memory_bytes
    );
    let _ = writeln!(
        out,
        "    \"target_total_memory_bytes\": {},",
        st.target_total_memory_bytes
    );
    let _ = writeln!(
        out,
        "    \"net_memory_bytes_delta\": {}",
        st.net_memory_bytes_delta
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
            out.push_str(", \"target_mod_id\": ");
            write_json_str(out, &f.target_mod_id);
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

    fn expect_eof(&mut self) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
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
    ) -> Result<JsonValue, ModSandboxQuotaDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(ModSandboxQuotaDeltaPatchStoreError::NestingDepthExceeded {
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
    ) -> Result<JsonValue, ModSandboxQuotaDeltaPatchStoreError> {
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
    ) -> Result<JsonValue, ModSandboxQuotaDeltaPatchStoreError> {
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

    fn parse_string(&mut self) -> Result<String, ModSandboxQuotaDeltaPatchStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, ModSandboxQuotaDeltaPatchStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(json_err(self.context, "truncated \\uXXXX escape"));
        };
        self.pos += 4;
        let hex_str =
            std::str::from_utf8(slice).map_err(|e| json_err(self.context, e.to_string()))?;
        u16::from_str_radix(hex_str, 16)
            .map_err(|e| json_err(self.context, format!("invalid hex escape: {e}")))
    }

    fn parse_int(&mut self) -> Result<i128, ModSandboxQuotaDeltaPatchStoreError> {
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
) -> Result<&'a BTreeMap<String, JsonValue>, ModSandboxQuotaDeltaPatchStoreError> {
    match v {
        JsonValue::Object(m) => Ok(m),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn check_allowed_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ModSandboxQuotaDeltaPatchStoreError> {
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
) -> Result<&'a JsonValue, ModSandboxQuotaDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str(v: &JsonValue, context: &str) -> Result<String, ModSandboxQuotaDeltaPatchStoreError> {
    match v {
        JsonValue::Str(s) => Ok(s.clone()),
        _ => Err(json_err(context, "expected JSON string")),
    }
}

fn expect_bool(v: &JsonValue, context: &str) -> Result<bool, ModSandboxQuotaDeltaPatchStoreError> {
    match v {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(context, "expected JSON boolean")),
    }
}

fn expect_u32(v: &JsonValue, context: &str) -> Result<u32, ModSandboxQuotaDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(context, "u32 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_u64(v: &JsonValue, context: &str) -> Result<u64, ModSandboxQuotaDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(context, "u64 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_i64(v: &JsonValue, context: &str) -> Result<i64, ModSandboxQuotaDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => i64::try_from(*n).map_err(|_| json_err(context, "i64 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_array<'a>(
    v: &'a JsonValue,
    context: &str,
) -> Result<&'a [JsonValue], ModSandboxQuotaDeltaPatchStoreError> {
    match v {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(context, "expected JSON array")),
    }
}

fn decode_opt_quota_entry_json(
    v: &JsonValue,
    context: &str,
) -> Result<Option<ModSandboxQuotaEntry>, ModSandboxQuotaDeltaPatchStoreError> {
    if matches!(v, JsonValue::Null) {
        return Ok(None);
    }
    let obj = expect_obj(v, context)?;
    check_allowed_keys(
        obj,
        &[
            "mod_id",
            "tier",
            "limits",
            "lock_policy",
            "allowed_mount_domains",
            "denied_extensions",
            "notes",
        ],
        context,
    )?;
    let lim_obj = expect_obj(req_field(obj, "limits", context)?, context)?;
    check_allowed_keys(
        lim_obj,
        &[
            "max_memory_bytes",
            "max_cpu_budget_us",
            "max_frame_slice_us",
            "max_file_handles",
            "max_asset_cache_bytes",
            "max_rate_ops_per_sec",
            "warning_threshold_bps",
            "require_content_digest",
        ],
        context,
    )?;
    let limits = ModSandboxQuotaLimits {
        max_memory_bytes: expect_u64(req_field(lim_obj, "max_memory_bytes", context)?, context)?,
        max_cpu_budget_us: expect_u64(req_field(lim_obj, "max_cpu_budget_us", context)?, context)?,
        max_frame_slice_us: expect_u64(
            req_field(lim_obj, "max_frame_slice_us", context)?,
            context,
        )?,
        max_file_handles: expect_u32(req_field(lim_obj, "max_file_handles", context)?, context)?,
        max_asset_cache_bytes: expect_u64(
            req_field(lim_obj, "max_asset_cache_bytes", context)?,
            context,
        )?,
        max_rate_ops_per_sec: expect_u64(
            req_field(lim_obj, "max_rate_ops_per_sec", context)?,
            context,
        )?,
        warning_threshold_bps: expect_u32(
            req_field(lim_obj, "warning_threshold_bps", context)?,
            context,
        )?,
        require_content_digest: expect_bool(
            req_field(lim_obj, "require_content_digest", context)?,
            context,
        )?,
    };

    let mut allowed_mount_domains = BTreeSet::new();
    for item in expect_array(req_field(obj, "allowed_mount_domains", context)?, context)? {
        allowed_mount_domains.insert(expect_str(item, context)?);
    }
    let mut denied_extensions = BTreeSet::new();
    for item in expect_array(req_field(obj, "denied_extensions", context)?, context)? {
        denied_extensions.insert(expect_str(item, context)?);
    }

    Ok(Some(ModSandboxQuotaEntry {
        mod_id: expect_str(req_field(obj, "mod_id", context)?, context)?,
        tier: ModSandboxQuotaTier::from_json_str(
            &expect_str(req_field(obj, "tier", context)?, context)?,
            context,
        )?,
        limits,
        lock_policy: ModSandboxQuotaLockPolicy::from_json_str(
            &expect_str(req_field(obj, "lock_policy", context)?, context)?,
            context,
        )?,
        allowed_mount_domains,
        denied_extensions,
        notes: expect_str(req_field(obj, "notes", context)?, context)?,
    }))
}

fn decode_snapshot_json(
    root: &JsonValue,
    context: &str,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStoreError> {
    let obj = expect_obj(root, context)?;
    check_allowed_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_profile_id",
            "target_profile_id",
            "base_catalog_blake3_hex",
            "target_catalog_blake3_hex",
            "quota_deltas",
            "stats",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let mut quota_deltas = Vec::new();
    for item in expect_array(req_field(obj, "quota_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(d, &["mod_id", "op", "base_entry", "target_entry"], context)?;
        quota_deltas.push(ModSandboxQuotaEntryDelta {
            mod_id: expect_str(req_field(d, "mod_id", context)?, context)?,
            op: ModSandboxQuotaDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_entry: decode_opt_quota_entry_json(req_field(d, "base_entry", context)?, context)?,
            target_entry: decode_opt_quota_entry_json(
                req_field(d, "target_entry", context)?,
                context,
            )?,
        });
    }

    let stats_obj = expect_obj(req_field(obj, "stats", context)?, context)?;
    check_allowed_keys(
        stats_obj,
        &[
            "entries_added",
            "entries_modified",
            "entries_removed",
            "privilege_escalations",
            "quota_tightenings",
            "locked_entries_modified",
            "locked_entries_removed",
            "profile_id_changed",
            "base_total_memory_bytes",
            "target_total_memory_bytes",
            "net_memory_bytes_delta",
        ],
        context,
    )?;
    let stats = ModSandboxQuotaDeltaPatchStats {
        entries_added: expect_u64(req_field(stats_obj, "entries_added", context)?, context)?,
        entries_modified: expect_u64(req_field(stats_obj, "entries_modified", context)?, context)?,
        entries_removed: expect_u64(req_field(stats_obj, "entries_removed", context)?, context)?,
        privilege_escalations: expect_u64(
            req_field(stats_obj, "privilege_escalations", context)?,
            context,
        )?,
        quota_tightenings: expect_u64(
            req_field(stats_obj, "quota_tightenings", context)?,
            context,
        )?,
        locked_entries_modified: expect_u64(
            req_field(stats_obj, "locked_entries_modified", context)?,
            context,
        )?,
        locked_entries_removed: expect_u64(
            req_field(stats_obj, "locked_entries_removed", context)?,
            context,
        )?,
        profile_id_changed: expect_bool(
            req_field(stats_obj, "profile_id_changed", context)?,
            context,
        )?,
        base_total_memory_bytes: expect_u64(
            req_field(stats_obj, "base_total_memory_bytes", context)?,
            context,
        )?,
        target_total_memory_bytes: expect_u64(
            req_field(stats_obj, "target_total_memory_bytes", context)?,
            context,
        )?,
        net_memory_bytes_delta: expect_i64(
            req_field(stats_obj, "net_memory_bytes_delta", context)?,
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
            &["code", "severity", "target_mod_id", "detail"],
            context,
        )?;
        findings.push(ModSandboxQuotaDeltaAuditFinding {
            code: expect_str(req_field(f_obj, "code", context)?, context)?,
            severity: ModSandboxQuotaDeltaAuditStatus::from_json_str(
                &expect_str(req_field(f_obj, "severity", context)?, context)?,
                context,
            )?,
            target_mod_id: expect_str(req_field(f_obj, "target_mod_id", context)?, context)?,
            detail: expect_str(req_field(f_obj, "detail", context)?, context)?,
        });
    }
    let preflight_audit = ModSandboxQuotaDeltaPreflightAudit {
        status: ModSandboxQuotaDeltaAuditStatus::from_json_str(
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

    Ok(ModSandboxQuotaDeltaPatchSnapshot {
        schema_version: expect_u32(req_field(obj, "schema_version", context)?, context)?,
        snapshot_seq: expect_u64(req_field(obj, "snapshot_seq", context)?, context)?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", context)?,
            context,
        )?,
        patch_id: expect_str(req_field(obj, "patch_id", context)?, context)?,
        base_profile_id: expect_str(req_field(obj, "base_profile_id", context)?, context)?,
        target_profile_id: expect_str(req_field(obj, "target_profile_id", context)?, context)?,
        base_catalog_blake3_hex: expect_str(
            req_field(obj, "base_catalog_blake3_hex", context)?,
            context,
        )?,
        target_catalog_blake3_hex: expect_str(
            req_field(obj, "target_catalog_blake3_hex", context)?,
            context,
        )?,
        quota_deltas,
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

    fn sample_entry(
        mod_id: &str,
        tier: ModSandboxQuotaTier,
        limits: ModSandboxQuotaLimits,
        lock_policy: ModSandboxQuotaLockPolicy,
    ) -> ModSandboxQuotaEntry {
        ModSandboxQuotaEntry::new(
            mod_id,
            tier,
            limits,
            lock_policy,
            BTreeSet::from([String::from("assets"), String::from("scripts")]),
            BTreeSet::from([String::from("dll"), String::from("exe")]),
            "unit test quota",
        )
        .expect("valid quota entry")
    }

    fn sample_catalog_pair() -> (
        ModSandboxQuotaCatalogSnapshot,
        ModSandboxQuotaCatalogSnapshot,
    ) {
        let base = ModSandboxQuotaCatalogSnapshot::new(
            1,
            "sandbox-prod-v1",
            [
                sample_entry(
                    "core.gameplay",
                    ModSandboxQuotaTier::Standard,
                    ModSandboxQuotaLimits::standard_preset(),
                    ModSandboxQuotaLockPolicy::Unlocked,
                ),
                sample_entry(
                    "ui.theme",
                    ModSandboxQuotaTier::Standard,
                    ModSandboxQuotaLimits::standard_preset(),
                    ModSandboxQuotaLockPolicy::Unlocked,
                ),
            ],
        )
        .expect("base catalog");

        let mut tighter = ModSandboxQuotaLimits::standard_preset();
        tighter.max_memory_bytes = 128 * 1024 * 1024;
        tighter.max_file_handles = 64;

        let target = ModSandboxQuotaCatalogSnapshot::new(
            2,
            "sandbox-prod-v2",
            [
                sample_entry(
                    "core.gameplay",
                    ModSandboxQuotaTier::Standard,
                    tighter,
                    ModSandboxQuotaLockPolicy::Unlocked,
                ),
                sample_entry(
                    "ui.theme",
                    ModSandboxQuotaTier::Standard,
                    ModSandboxQuotaLimits::standard_preset(),
                    ModSandboxQuotaLockPolicy::Unlocked,
                ),
                sample_entry(
                    "audio.pack",
                    ModSandboxQuotaTier::Strict,
                    ModSandboxQuotaLimits::strict_preset(),
                    ModSandboxQuotaLockPolicy::Unlocked,
                ),
            ],
        )
        .expect("target catalog");

        (base, target)
    }

    #[test]
    fn unit_quota_limits_boundaries_and_hard_ceilings() {
        // 内存为 0 拦截
        let mut zero_mem = ModSandboxQuotaLimits::strict_preset();
        zero_mem.max_memory_bytes = 0;
        assert!(matches!(
            zero_mem.validate("bad.mod"),
            Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry { .. })
        ));

        // 帧时间片大于 CPU 预算拦截
        let mut bad_slice = ModSandboxQuotaLimits::strict_preset();
        bad_slice.max_cpu_budget_us = 1_000;
        bad_slice.max_frame_slice_us = 2_000;
        assert!(matches!(
            bad_slice.validate("bad.mod"),
            Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry { .. })
        ));

        // 超过系统硬上限拦截
        let mut huge_mem = ModSandboxQuotaLimits::standard_preset();
        huge_mem.max_memory_bytes = MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES + 1;
        assert!(matches!(
            huge_mem.validate("huge.mod"),
            Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
                field: "max_memory_bytes",
                ..
            })
        ));

        // 扩展名包含前导点号拦截
        assert!(matches!(
            ModSandboxQuotaEntry::new(
                "bad.ext",
                ModSandboxQuotaTier::Strict,
                ModSandboxQuotaLimits::strict_preset(),
                ModSandboxQuotaLockPolicy::Unlocked,
                BTreeSet::new(),
                BTreeSet::from([String::from(".wasm")]),
                "",
            ),
            Err(ModSandboxQuotaDeltaPatchStoreError::InvalidQuotaEntry { .. })
        ));
    }

    #[test]
    fn unit_plan_and_apply_tightening_quota_delta_matches_target() {
        let (base, target) = sample_catalog_pair();
        let patch = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            1,
            1,
            "quota-patch-v1",
            BTreeSet::from([String::from("spec-293")]),
            BTreeMap::from([(String::from("channel"), String::from("stable"))]),
        )
        .expect("plan patch");

        assert_eq!(patch.stats.entries_added, 1);
        assert_eq!(patch.stats.entries_modified, 1);
        assert_eq!(patch.stats.entries_removed, 0);
        assert_eq!(patch.stats.privilege_escalations, 0);
        assert_eq!(patch.stats.quota_tightenings, 1);
        assert_eq!(
            patch.preflight_audit.status,
            ModSandboxQuotaDeltaAuditStatus::Clean
        );

        let merged =
            apply_mod_sandbox_quota_delta_patch_to_catalog(&base, &patch, 2).expect("apply");
        assert_eq!(merged.catalog_blake3_hex, target.catalog_blake3_hex);
        assert_eq!(merged.entries, target.entries);
    }

    #[test]
    fn unit_privilege_escalation_and_locked_quota_approval_guards() {
        let base = ModSandboxQuotaCatalogSnapshot::new(
            1,
            "guard-v1",
            [
                sample_entry(
                    "core.locked",
                    ModSandboxQuotaTier::Strict,
                    ModSandboxQuotaLimits::strict_preset(),
                    ModSandboxQuotaLockPolicy::Immutable,
                ),
                sample_entry(
                    "mod.expand",
                    ModSandboxQuotaTier::Standard,
                    ModSandboxQuotaLimits::standard_preset(),
                    ModSandboxQuotaLockPolicy::Unlocked,
                ),
            ],
        )
        .expect("base");

        let mut expanded = ModSandboxQuotaLimits::standard_preset();
        expanded.max_memory_bytes = 512 * 1024 * 1024;

        let target = ModSandboxQuotaCatalogSnapshot::new(
            2,
            "guard-v2",
            [
                sample_entry(
                    "core.locked",
                    ModSandboxQuotaTier::Strict,
                    ModSandboxQuotaLimits::strict_preset(),
                    ModSandboxQuotaLockPolicy::LockCeiling,
                ),
                sample_entry(
                    "mod.expand",
                    ModSandboxQuotaTier::Elevated,
                    expanded,
                    ModSandboxQuotaLockPolicy::Unlocked,
                ),
            ],
        )
        .expect("target");

        let patch = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            1,
            1,
            "guard-patch-01",
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("patch");
        assert_eq!(patch.stats.locked_entries_modified, 1);
        assert_eq!(patch.stats.privilege_escalations, 1);
        assert_eq!(
            patch.preflight_audit.status,
            ModSandboxQuotaDeltaAuditStatus::Warning
        );

        // 未审批时拦截锁定条目修改
        assert!(matches!(
            apply_mod_sandbox_quota_delta_patch_to_catalog(&base, &patch, 2),
            Err(ModSandboxQuotaDeltaPatchStoreError::LockedQuotaMutationUnapproved { .. })
        ));

        // 仅审批锁定条目仍拦截提权扩容
        let locked_only =
            ModSandboxQuotaDeltaApprovalOptions::with_approved_locked_mods(["core.locked"]);
        assert!(matches!(
            apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(
                &base,
                &patch,
                2,
                &locked_only,
            ),
            Err(ModSandboxQuotaDeltaPatchStoreError::PrivilegeEscalationUnapproved { .. })
        ));

        // 同时审批但策略硬上限拦截
        let mut with_ceiling = ModSandboxQuotaDeltaApprovalOptions::approved_with_ceiling(
            ModSandboxQuotaHardCeiling {
                max_memory_bytes_ceiling: Some(384 * 1024 * 1024),
                ..ModSandboxQuotaHardCeiling::default()
            },
        );
        assert!(matches!(
            apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(
                &base,
                &patch,
                2,
                &with_ceiling,
            ),
            Err(ModSandboxQuotaDeltaPatchStoreError::HardCeilingExceeded {
                field: "max_memory_bytes",
                ..
            })
        ));

        // 放宽策略硬上限后成功应用
        with_ceiling.hard_ceiling.max_memory_bytes_ceiling = Some(1024 * 1024 * 1024);
        let applied = apply_mod_sandbox_quota_delta_patch_to_catalog_with_options(
            &base,
            &patch,
            2,
            &with_ceiling,
        )
        .expect("apply approved");
        assert_eq!(applied.catalog_blake3_hex, target.catalog_blake3_hex);
    }

    #[test]
    fn unit_ron_and_json_roundtrip_into_and_reject_unknown_or_float() {
        let (base, target) = sample_catalog_pair();
        let patch = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
            &base,
            &target,
            1,
            1,
            "roundtrip-01",
            BTreeSet::from([String::from("sandbox")]),
            BTreeMap::from([(String::from("author"), String::from("persist-track"))]),
        )
        .expect("patch");

        let ron_text = to_canonical_mod_sandbox_quota_delta_patch_ron(&patch).expect("ron");
        assert!(!ron_text.contains("\r\n"));
        assert!(ron_text.ends_with('\n'));
        let mut ron_buf = String::from("stale-buffer");
        to_canonical_mod_sandbox_quota_delta_patch_ron_into(&patch, &mut ron_buf)
            .expect("ron_into");
        assert_eq!(ron_text, ron_buf);
        let parsed_ron =
            parse_mod_sandbox_quota_delta_patch_ron_str(&ron_text, "ron").expect("parse ron");
        assert_eq!(patch, parsed_ron);

        let json_text = to_canonical_mod_sandbox_quota_delta_patch_json(&patch).expect("json");
        assert!(!json_text.contains("\r\n"));
        assert!(json_text.ends_with('\n'));
        let mut json_buf = String::from("stale-buffer");
        to_canonical_mod_sandbox_quota_delta_patch_json_into(&patch, &mut json_buf)
            .expect("json_into");
        assert_eq!(json_text, json_buf);
        let parsed_json =
            parse_mod_sandbox_quota_delta_patch_json_str(&json_text, "json").expect("parse json");
        assert_eq!(patch, parsed_json);

        // 拒绝 JSON 浮点数与未知字段
        assert!(matches!(
            parse_mod_sandbox_quota_delta_patch_json_str(r#"{"schema_version": 1.5}"#, "float"),
            Err(ModSandboxQuotaDeltaPatchStoreError::JsonCodec { .. })
        ));
        let unknown_json = json_text.replacen("{\n", "{\n  \"unknown_extra\": 1,\n", 1);
        assert!(matches!(
            parse_mod_sandbox_quota_delta_patch_json_str(&unknown_json, "unknown_json"),
            Err(ModSandboxQuotaDeltaPatchStoreError::JsonCodec { .. })
        ));
        let unknown_ron = ron_text.replacen("(\n", "(\n    unknown_extra: 1,\n", 1);
        assert!(matches!(
            parse_mod_sandbox_quota_delta_patch_ron_str(&unknown_ron, "unknown_ron"),
            Err(ModSandboxQuotaDeltaPatchStoreError::RonCodec { .. })
        ));
    }

    #[test]
    fn unit_store_atomic_fault_rollback_and_strict_backup_recovery() {
        let temp = TempDir::new().expect("tempdir");
        let store = ModSandboxQuotaDeltaPatchStore::open(temp.path()).expect("open");
        let (base, target) = sample_catalog_pair();

        let p1 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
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

        let p2 = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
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
                ModSandboxQuotaDeltaPatchFaultInjection::FailBeforeReplace,
            ),
            Err(ModSandboxQuotaDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("active"), Some(p1.clone()));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModSandboxQuotaDeltaPatchFaultInjection::SimulateHalfWriteCrash,
            ),
            Err(ModSandboxQuotaDeltaPatchStoreError::CrashSimulated { .. })
        ));
        assert!(store.load_active().is_err());

        // 严格主备恢复：隔离损坏主文件并从 .bak 恢复 p1
        let strict_rec = store.recover_from_backup_strict().expect("strict recover");
        assert_eq!(
            strict_rec.source,
            ModSandboxQuotaDeltaPatchRecoverySource::BackupRestored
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
            ModSandboxQuotaDeltaPatchStoreError::RecoveryFailed {
                quarantined_count: 2,
                ..
            }
        ));
    }
}
