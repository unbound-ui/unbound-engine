//! Mod 依赖锁文件增量补丁与安全升级审计原子存储引擎（Spec #293）。
//!
//! 本模块提供确定性、零墙钟、零浮点的 Mod 依赖锁基线、增量补丁操作、兼容性/风险等级与
//! 安全升级审计结论的原子持久化、有界历史版本环、双层域隔离 BLAKE3 校验、损坏文件隔离恢复、
//! 故障注入回滚、按序号/补丁 ID 检视与回滚、两版差异比对及规范 RON/JSON 往返编解码能力：
//! - 严格强类型数据模型（[`ModDependencyLockPatchSnapshot`]、[`ModDependencyLockEntry`]、
//!   [`ModDependencyPatchOperation`]、[`ModDependencyUpgradeAudit`]），全部采用 `BTreeMap`/`BTreeSet`
//!   与规范升序列表，强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version` 与单调逻辑序号
//!   `snapshot_seq`；
//! - 双层域隔离 BLAKE3 防篡改校验：业务载荷摘要（`payload_blake3_hex`）与存储信封完整性摘要
//!   （`content_blake3_hex`）；
//! - 原子落盘与有界历史环（[`ModDependencyLockPatchStore`]）：临时文件写入 + `sync_all` + `.bak`
//!   备份 + 原子重命名替换 + 回读校验，支持故障注入回滚与超限历史按最旧序号确定性裁剪；
//! - 损坏/篡改文件按内容哈希隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 -> 安全空状态降级自愈；
//! - 支持按逻辑序号或 `patch_id` 检视历史快照、确定性回滚及任意两版快照的补丁差异审计
//!   （[`diff_mod_dependency_lock_patch_snapshots`]）；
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
use crate::mod_fingerprint::{DIGEST_HEX_LEN, validate_mod_id, validate_mod_version};

/// Mod 依赖锁增量补丁快照当前支持的模式版本号。
pub const MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储子目录名。
pub const MOD_DEPENDENCY_LOCK_PATCH_STORE_DIR_NAME: &str = "mod_dependency_lock_patches";

/// 当前生效激活快照文件名。
pub const MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME: &str =
    "active_dependency_lock_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION: &str = ".dep_lock_patch.ron";

/// 原子替换备份文件后缀。
pub const MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 业务载荷 BLAKE3 域分离前缀（覆盖基线、补丁操作与安全升级审计结论）。
pub const MOD_DEPENDENCY_LOCK_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-dependency-lock-patch-payload:v1\0";

/// 存储信封整体完整性 BLAKE3 域分离前缀。
pub const MOD_DEPENDENCY_LOCK_PATCH_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-dependency-lock-patch-envelope:v1\0";

/// 两版快照差异审计报告 BLAKE3 域分离前缀。
pub const MOD_DEPENDENCY_LOCK_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-dependency-lock-patch-diff:v1\0";

/// 单个快照允许的最大基线依赖条目数。
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES: usize = 2048;

/// 单个补丁允许的最大增量操作条目数。
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS: usize = 2048;

/// 默认有界历史版本保留上限。
pub const MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

const PATCH_ID_MIN_LEN: usize = 2;
const PATCH_ID_MAX_LEN: usize = 64;
const MAX_AUDITOR_ID_LEN: usize = 128;
const MAX_RATIONALE_LEN: usize = 512;
const MAX_FINDINGS_COUNT: usize = 64;
const MAX_FINDING_LEN: usize = 512;
const MAX_REQUIRED_BY_COUNT: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// Mod 依赖锁增量补丁与安全升级审计原子存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModDependencyLockPatchStoreError {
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
    /// 补丁标识符格式非法。
    InvalidPatchId {
        /// 原始非法补丁 ID。
        patch_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 历史环中已存在相同 `patch_id`。
    DuplicatePatchId {
        /// 重复的补丁 ID。
        patch_id: String,
    },
    /// Mod 标识符非法。
    InvalidModId {
        /// 原始非法 Mod ID。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// SemVer 版本号格式非法。
    InvalidVersion {
        /// 字段名称。
        field: &'static str,
        /// 原始非法版本号。
        version: String,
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
    /// 基线依赖条目字段非法或键不匹配。
    InvalidBaselineEntry {
        /// 对应 Mod ID。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 增量补丁操作字段或状态转换语义非法。
    InvalidPatchOperation {
        /// 对应 Mod ID。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 同一补丁中存在针对同一 `mod_id` 的重复操作。
    DuplicatePatchOperation {
        /// 重复的 Mod ID。
        mod_id: String,
    },
    /// 增量操作列表未按 `mod_id` 严格升序排列。
    OperationsNotCanonical {
        /// 前一项 Mod ID。
        previous: String,
        /// 乱序项 Mod ID。
        out_of_order: String,
    },
    /// 安全升级审计记录字段或与操作风险等级统计不一致。
    InvalidUpgradeAudit {
        /// 校验失败原因。
        reason: String,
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
    /// 目标补丁 ID 对应的快照不存在。
    PatchIdNotFound {
        /// 目标补丁 ID。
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

impl ModDependencyLockPatchStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => "MOD_DEP_LOCK_PATCH_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "MOD_DEP_LOCK_PATCH_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "MOD_DEP_LOCK_PATCH_NON_MONOTONIC_SEQUENCE",
            Self::InvalidPatchId { .. } => "MOD_DEP_LOCK_PATCH_INVALID_PATCH_ID",
            Self::DuplicatePatchId { .. } => "MOD_DEP_LOCK_PATCH_DUPLICATE_PATCH_ID",
            Self::InvalidModId { .. } => "MOD_DEP_LOCK_PATCH_INVALID_MOD_ID",
            Self::InvalidVersion { .. } => "MOD_DEP_LOCK_PATCH_INVALID_VERSION",
            Self::InvalidDigestHex { .. } => "MOD_DEP_LOCK_PATCH_INVALID_DIGEST_HEX",
            Self::InvalidBaselineEntry { .. } => "MOD_DEP_LOCK_PATCH_INVALID_BASELINE_ENTRY",
            Self::InvalidPatchOperation { .. } => "MOD_DEP_LOCK_PATCH_INVALID_OPERATION",
            Self::DuplicatePatchOperation { .. } => "MOD_DEP_LOCK_PATCH_DUPLICATE_OPERATION",
            Self::OperationsNotCanonical { .. } => "MOD_DEP_LOCK_PATCH_OPERATIONS_NOT_CANONICAL",
            Self::InvalidUpgradeAudit { .. } => "MOD_DEP_LOCK_PATCH_INVALID_UPGRADE_AUDIT",
            Self::LimitExceeded { .. } => "MOD_DEP_LOCK_PATCH_LIMIT_EXCEEDED",
            Self::InvalidMetadataField { .. } => "MOD_DEP_LOCK_PATCH_INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "MOD_DEP_LOCK_PATCH_INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "MOD_DEP_LOCK_PATCH_SNAPSHOT_NOT_FOUND",
            Self::PatchIdNotFound { .. } => "MOD_DEP_LOCK_PATCH_ID_NOT_FOUND",
            Self::InvalidStoreConfig { .. } => "MOD_DEP_LOCK_PATCH_INVALID_STORE_CONFIG",
            Self::InvalidUtf8 { .. } => "MOD_DEP_LOCK_PATCH_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_DEP_LOCK_PATCH_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_DEP_LOCK_PATCH_RON_CODEC",
            Self::JsonCodec { .. } => "MOD_DEP_LOCK_PATCH_JSON_CODEC",
            Self::RolledBack { .. } => "MOD_DEP_LOCK_PATCH_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_DEP_LOCK_PATCH_CRASH_SIMULATED",
            Self::Io { .. } => "MOD_DEP_LOCK_PATCH_IO",
        }
    }
}

impl fmt::Display for ModDependencyLockPatchStoreError {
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
            Self::InvalidPatchId { patch_id, reason } => {
                write!(f, "invalid patch_id `{patch_id}`: {reason}")
            }
            Self::DuplicatePatchId { patch_id } => {
                write!(f, "duplicate patch_id `{patch_id}` in history ring")
            }
            Self::InvalidModId { mod_id, reason } => {
                write!(f, "invalid mod_id `{mod_id}`: {reason}")
            }
            Self::InvalidVersion {
                field,
                version,
                reason,
            } => write!(f, "invalid version `{version}` in `{field}`: {reason}"),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid lowercase 64-hex BLAKE3 digest `{value}` in `{field}`"
            ),
            Self::InvalidBaselineEntry { mod_id, reason } => {
                write!(f, "invalid baseline lock entry for `{mod_id}`: {reason}")
            }
            Self::InvalidPatchOperation { mod_id, reason } => {
                write!(f, "invalid patch operation for `{mod_id}`: {reason}")
            }
            Self::DuplicatePatchOperation { mod_id } => {
                write!(f, "duplicate patch operation for `{mod_id}`")
            }
            Self::OperationsNotCanonical {
                previous,
                out_of_order,
            } => write!(
                f,
                "operations are not in canonical ascending mod_id order: `{previous}` precedes `{out_of_order}`"
            ),
            Self::InvalidUpgradeAudit { reason } => {
                write!(f, "invalid upgrade audit record: {reason}")
            }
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
                "mod dependency lock patch snapshot sequence {sequence} not found"
            ),
            Self::PatchIdNotFound { patch_id } => write!(
                f,
                "mod dependency lock patch snapshot with patch_id `{patch_id}` not found"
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

impl std::error::Error for ModDependencyLockPatchStoreError {}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyPatchOpKind {
    /// 新增依赖项。
    Add,
    /// 升级依赖项版本。
    Upgrade,
    /// 降级依赖项版本。
    Downgrade,
    /// 锁定（固定）现有依赖项版本与产物摘要。
    Pin,
    /// 移除依赖项。
    Remove,
}

impl ModDependencyPatchOpKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Upgrade => "Upgrade",
            Self::Downgrade => "Downgrade",
            Self::Pin => "Pin",
            Self::Remove => "Remove",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Upgrade => 2,
            Self::Downgrade => 3,
            Self::Pin => 4,
            Self::Remove => 5,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModDependencyLockPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Upgrade" => Ok(Self::Upgrade),
            "Downgrade" => Ok(Self::Downgrade),
            "Pin" => Ok(Self::Pin),
            "Remove" => Ok(Self::Remove),
            other => Err(json_err(
                context,
                format!("unknown ModDependencyPatchOpKind `{other}`"),
            )),
        }
    }
}

/// 依赖变更兼容性与风险等级（按风险递增排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyRiskLevel {
    /// 完全兼容（补丁级/锁定/安全新增）。
    Compatible,
    /// 次版本升级（可能引入新特性，需常规回归）。
    MinorUpgrade,
    /// 破坏性风险（主版本变更、降级或移除依赖）。
    BreakingRisk,
    /// 安全或策略阻断（发现已知漏洞、吊销或禁止变更）。
    Blocked,
}

impl ModDependencyRiskLevel {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "Compatible",
            Self::MinorUpgrade => "MinorUpgrade",
            Self::BreakingRisk => "BreakingRisk",
            Self::Blocked => "Blocked",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Compatible => 1,
            Self::MinorUpgrade => 2,
            Self::BreakingRisk => 3,
            Self::Blocked => 4,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModDependencyLockPatchStoreError> {
        match raw {
            "Compatible" => Ok(Self::Compatible),
            "MinorUpgrade" => Ok(Self::MinorUpgrade),
            "BreakingRisk" => Ok(Self::BreakingRisk),
            "Blocked" => Ok(Self::Blocked),
            other => Err(json_err(
                context,
                format!("unknown ModDependencyRiskLevel `{other}`"),
            )),
        }
    }
}

/// 安全升级审计综合裁决结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyUpgradeVerdict {
    /// 审计通过，允许自动应用补丁。
    Approve,
    /// 存在低/中风险提示，允许带告警应用补丁。
    ApproveWithWarnings,
    /// 存在破坏性风险，需人工审阅后放行。
    RequireManualReview,
    /// 命中安全阻断规则，拒绝应用补丁。
    Reject,
}

impl ModDependencyUpgradeVerdict {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::ApproveWithWarnings => "ApproveWithWarnings",
            Self::RequireManualReview => "RequireManualReview",
            Self::Reject => "Reject",
        }
    }

    /// 返回当前裁决是否允许自动应用补丁。
    #[must_use]
    pub const fn is_auto_applicable(self) -> bool {
        matches!(self, Self::Approve | Self::ApproveWithWarnings)
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Approve => 1,
            Self::ApproveWithWarnings => 2,
            Self::RequireManualReview => 3,
            Self::Reject => 4,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModDependencyLockPatchStoreError> {
        match raw {
            "Approve" => Ok(Self::Approve),
            "ApproveWithWarnings" => Ok(Self::ApproveWithWarnings),
            "RequireManualReview" => Ok(Self::RequireManualReview),
            "Reject" => Ok(Self::Reject),
            other => Err(json_err(
                context,
                format!("unknown ModDependencyUpgradeVerdict `{other}`"),
            )),
        }
    }
}

/// 依赖锁基线中的单条 Mod 依赖锁定记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockEntry {
    /// 规范化 Mod 标识符。
    pub mod_id: String,
    /// 锁定的 SemVer 版本号。
    pub version: String,
    /// 锁定产物的 64 位小写十六进制 BLAKE3 摘要。
    pub artifact_blake3_hex: String,
    /// 是否强制锁定禁止自动升级。
    pub pinned: bool,
    /// 声明依赖该条目的上游 Mod 标识符集合（确定性升序）。
    pub required_by: BTreeSet<String>,
}

impl ModDependencyLockEntry {
    /// 构造并校验一条基线依赖锁定记录。
    pub fn new(
        mod_id: impl Into<String>,
        version: impl Into<String>,
        artifact_blake3_hex: impl Into<String>,
        pinned: bool,
        required_by: BTreeSet<String>,
    ) -> Result<Self, ModDependencyLockPatchStoreError> {
        let entry = Self {
            mod_id: mod_id.into(),
            version: version.into(),
            artifact_blake3_hex: artifact_blake3_hex.into().trim().to_ascii_lowercase(),
            pinned,
            required_by,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验基线依赖条目的字段合法性与边界约束。
    pub fn validate(&self) -> Result<(), ModDependencyLockPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModDependencyLockPatchStoreError::InvalidModId {
                mod_id: self.mod_id.clone(),
                reason: err.to_string(),
            }
        })?;
        validate_semver_field("baseline.version", &self.version)?;
        validate_digest_hex("baseline.artifact_blake3_hex", &self.artifact_blake3_hex)?;
        if self.required_by.len() > MAX_REQUIRED_BY_COUNT {
            return Err(ModDependencyLockPatchStoreError::LimitExceeded {
                field: "baseline.required_by",
                actual: self.required_by.len(),
                max_allowed: MAX_REQUIRED_BY_COUNT,
            });
        }
        for parent in &self.required_by {
            validate_mod_id(parent).map_err(|err| {
                ModDependencyLockPatchStoreError::InvalidModId {
                    mod_id: parent.clone(),
                    reason: err.to_string(),
                }
            })?;
            if parent == &self.mod_id {
                return Err(ModDependencyLockPatchStoreError::InvalidBaselineEntry {
                    mod_id: self.mod_id.clone(),
                    reason: String::from("mod cannot list itself in required_by"),
                });
            }
        }
        Ok(())
    }
}

/// 单条 Mod 依赖锁增量补丁操作记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyPatchOperation {
    /// 目标 Mod 标识符。
    pub mod_id: String,
    /// 增量操作类型（新增/升级/降级/锁定/移除）。
    pub op_kind: ModDependencyPatchOpKind,
    /// 变更前 SemVer 版本号（`Add` 为 `None`，其余为 `Some`）。
    pub from_version: Option<String>,
    /// 变更后 SemVer 版本号（`Remove` 为 `None`，其余为 `Some`）。
    pub to_version: Option<String>,
    /// 变更前产物 64 位小写十六进制 BLAKE3 摘要。
    pub from_artifact_blake3_hex: Option<String>,
    /// 变更后产物 64 位小写十六进制 BLAKE3 摘要。
    pub to_artifact_blake3_hex: Option<String>,
    /// 本条操作的兼容性与风险等级。
    pub risk_level: ModDependencyRiskLevel,
    /// 人类可读的变更理由与审计说明。
    pub rationale: String,
}

impl ModDependencyPatchOperation {
    /// 构造并校验一条 Mod 依赖锁增量补丁操作。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mod_id: impl Into<String>,
        op_kind: ModDependencyPatchOpKind,
        from_version: Option<String>,
        to_version: Option<String>,
        from_artifact_blake3_hex: Option<String>,
        to_artifact_blake3_hex: Option<String>,
        risk_level: ModDependencyRiskLevel,
        rationale: impl Into<String>,
    ) -> Result<Self, ModDependencyLockPatchStoreError> {
        let op = Self {
            mod_id: mod_id.into(),
            op_kind,
            from_version,
            to_version,
            from_artifact_blake3_hex: from_artifact_blake3_hex
                .map(|s| s.trim().to_ascii_lowercase()),
            to_artifact_blake3_hex: to_artifact_blake3_hex.map(|s| s.trim().to_ascii_lowercase()),
            risk_level,
            rationale: normalize_trimmed(&rationale.into()),
        };
        op.validate()?;
        Ok(op)
    }

    /// 校验增量补丁操作的字段约束与版本转换语义一致性。
    pub fn validate(&self) -> Result<(), ModDependencyLockPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModDependencyLockPatchStoreError::InvalidModId {
                mod_id: self.mod_id.clone(),
                reason: err.to_string(),
            }
        })?;
        if let Some(ref v) = self.from_version {
            validate_semver_field("operation.from_version", v)?;
        }
        if let Some(ref v) = self.to_version {
            validate_semver_field("operation.to_version", v)?;
        }
        if let Some(ref d) = self.from_artifact_blake3_hex {
            validate_digest_hex("operation.from_artifact_blake3_hex", d)?;
        }
        if let Some(ref d) = self.to_artifact_blake3_hex {
            validate_digest_hex("operation.to_artifact_blake3_hex", d)?;
        }

        match self.op_kind {
            ModDependencyPatchOpKind::Add => {
                if self.from_version.is_some() || self.from_artifact_blake3_hex.is_some() {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Add operation must not set from_version or from_artifact_blake3_hex",
                        ),
                    });
                }
                if self.to_version.is_none() || self.to_artifact_blake3_hex.is_none() {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Add operation requires both to_version and to_artifact_blake3_hex",
                        ),
                    });
                }
            }
            ModDependencyPatchOpKind::Upgrade => {
                let (Some(from_v), Some(to_v)) = (&self.from_version, &self.to_version) else {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Upgrade operation requires both from_version and to_version",
                        ),
                    });
                };
                if self.from_artifact_blake3_hex.is_none() || self.to_artifact_blake3_hex.is_none()
                {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Upgrade operation requires both from/to artifact digests",
                        ),
                    });
                }
                if from_v == to_v {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: format!("Upgrade operation must change version (got `{from_v}`)"),
                    });
                }
            }
            ModDependencyPatchOpKind::Downgrade => {
                let (Some(from_v), Some(to_v)) = (&self.from_version, &self.to_version) else {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Downgrade operation requires both from_version and to_version",
                        ),
                    });
                };
                if self.from_artifact_blake3_hex.is_none() || self.to_artifact_blake3_hex.is_none()
                {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Downgrade operation requires both from/to artifact digests",
                        ),
                    });
                }
                if from_v == to_v {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: format!("Downgrade operation must change version (got `{from_v}`)"),
                    });
                }
            }
            ModDependencyPatchOpKind::Pin => {
                let (Some(from_v), Some(to_v)) = (&self.from_version, &self.to_version) else {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Pin operation requires matching from_version and to_version",
                        ),
                    });
                };
                if from_v != to_v {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: format!(
                            "Pin operation requires from_version (`{from_v}`) == to_version (`{to_v}`)"
                        ),
                    });
                }
                if self.from_artifact_blake3_hex.is_none() || self.to_artifact_blake3_hex.is_none()
                {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Pin operation requires both from/to artifact digests",
                        ),
                    });
                }
            }
            ModDependencyPatchOpKind::Remove => {
                if self.from_version.is_none() || self.from_artifact_blake3_hex.is_none() {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Remove operation requires from_version and from_artifact_blake3_hex",
                        ),
                    });
                }
                if self.to_version.is_some() || self.to_artifact_blake3_hex.is_some() {
                    return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Remove operation must not set to_version or to_artifact_blake3_hex",
                        ),
                    });
                }
            }
        }

        if self.rationale.is_empty()
            || self.rationale.len() > MAX_RATIONALE_LEN
            || self.rationale.chars().any(char::is_control)
            || self.rationale.trim() != self.rationale
        {
            return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason: format!(
                    "rationale must be trimmed, non-empty, <= {MAX_RATIONALE_LEN} bytes, and contain no control characters"
                ),
            });
        }
        Ok(())
    }
}

/// 依赖锁增量补丁的安全升级审计结论。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyUpgradeAudit {
    /// 审计执行者或策略引擎标识符。
    pub auditor_id: String,
    /// 审计逻辑纪元（零墙钟）。
    pub audit_epoch: u64,
    /// 补丁整体风险等级（取所有操作的最高风险等级）。
    pub overall_risk: ModDependencyRiskLevel,
    /// 安全升级审计综合裁决。
    pub verdict: ModDependencyUpgradeVerdict,
    /// 统计：`Compatible` 操作数。
    pub compatible_count: u32,
    /// 统计：`MinorUpgrade` 操作数。
    pub minor_upgrade_count: u32,
    /// 统计：`BreakingRisk` 操作数。
    pub breaking_risk_count: u32,
    /// 统计：`Blocked` 操作数。
    pub blocked_count: u32,
    /// 结构化审计发现与安全建议列表。
    pub findings: Vec<String>,
}

impl ModDependencyUpgradeAudit {
    /// 根据补丁操作集合自动汇总风险计数并构造经过策略校验的安全升级审计记录。
    pub fn from_operations(
        auditor_id: impl Into<String>,
        audit_epoch: u64,
        verdict: ModDependencyUpgradeVerdict,
        operations: &[ModDependencyPatchOperation],
        findings: Vec<String>,
    ) -> Result<Self, ModDependencyLockPatchStoreError> {
        let mut compatible_count = 0u32;
        let mut minor_upgrade_count = 0u32;
        let mut breaking_risk_count = 0u32;
        let mut blocked_count = 0u32;
        let mut overall_risk = ModDependencyRiskLevel::Compatible;

        for op in operations {
            if op.risk_level > overall_risk {
                overall_risk = op.risk_level;
            }
            match op.risk_level {
                ModDependencyRiskLevel::Compatible => compatible_count += 1,
                ModDependencyRiskLevel::MinorUpgrade => minor_upgrade_count += 1,
                ModDependencyRiskLevel::BreakingRisk => breaking_risk_count += 1,
                ModDependencyRiskLevel::Blocked => blocked_count += 1,
            }
        }

        let normalized_findings: Vec<String> = findings
            .into_iter()
            .map(|f| normalize_trimmed(&f))
            .collect();

        let audit = Self {
            auditor_id: normalize_trimmed(&auditor_id.into()),
            audit_epoch,
            overall_risk,
            verdict,
            compatible_count,
            minor_upgrade_count,
            breaking_risk_count,
            blocked_count,
            findings: normalized_findings,
        };
        audit.validate_against_operations(operations)?;
        Ok(audit)
    }

    /// 校验审计记录自身字段以及与补丁操作集合的一致性。
    pub fn validate_against_operations(
        &self,
        operations: &[ModDependencyPatchOperation],
    ) -> Result<(), ModDependencyLockPatchStoreError> {
        if self.auditor_id.is_empty()
            || self.auditor_id.len() > MAX_AUDITOR_ID_LEN
            || self.auditor_id.chars().any(char::is_control)
            || self.auditor_id.trim() != self.auditor_id
        {
            return Err(ModDependencyLockPatchStoreError::InvalidUpgradeAudit {
                reason: format!(
                    "auditor_id must be trimmed, non-empty, <= {MAX_AUDITOR_ID_LEN} bytes, and contain no control characters"
                ),
            });
        }
        if self.findings.len() > MAX_FINDINGS_COUNT {
            return Err(ModDependencyLockPatchStoreError::LimitExceeded {
                field: "upgrade_audit.findings",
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
                return Err(ModDependencyLockPatchStoreError::InvalidUpgradeAudit {
                    reason: format!(
                        "finding must be trimmed, non-empty, <= {MAX_FINDING_LEN} bytes, and contain no control characters"
                    ),
                });
            }
        }

        let mut compatible = 0u32;
        let mut minor = 0u32;
        let mut breaking = 0u32;
        let mut blocked = 0u32;
        let mut max_risk = ModDependencyRiskLevel::Compatible;

        for op in operations {
            if op.risk_level > max_risk {
                max_risk = op.risk_level;
            }
            match op.risk_level {
                ModDependencyRiskLevel::Compatible => compatible += 1,
                ModDependencyRiskLevel::MinorUpgrade => minor += 1,
                ModDependencyRiskLevel::BreakingRisk => breaking += 1,
                ModDependencyRiskLevel::Blocked => blocked += 1,
            }
        }

        if self.compatible_count != compatible
            || self.minor_upgrade_count != minor
            || self.breaking_risk_count != breaking
            || self.blocked_count != blocked
        {
            return Err(ModDependencyLockPatchStoreError::InvalidUpgradeAudit {
                reason: format!(
                    "risk counts mismatch: expected ({compatible}, {minor}, {breaking}, {blocked}), found ({}, {}, {}, {})",
                    self.compatible_count,
                    self.minor_upgrade_count,
                    self.breaking_risk_count,
                    self.blocked_count
                ),
            });
        }

        if self.overall_risk != max_risk {
            return Err(ModDependencyLockPatchStoreError::InvalidUpgradeAudit {
                reason: format!(
                    "overall_risk `{}` does not match computed max risk `{}`",
                    self.overall_risk.as_str(),
                    max_risk.as_str()
                ),
            });
        }

        // 安全策略硬约束：
        // - 存在 Blocked 风险操作时，裁决必须为 Reject；
        // - 存在 BreakingRisk 风险操作时，禁止直接 Approve（至少 ApproveWithWarnings / RequireManualReview / Reject）。
        if self.overall_risk == ModDependencyRiskLevel::Blocked
            && self.verdict != ModDependencyUpgradeVerdict::Reject
        {
            return Err(ModDependencyLockPatchStoreError::InvalidUpgradeAudit {
                reason: format!(
                    "overall_risk `Blocked` requires verdict `Reject`, found `{}`",
                    self.verdict.as_str()
                ),
            });
        }
        if self.overall_risk == ModDependencyRiskLevel::BreakingRisk
            && self.verdict == ModDependencyUpgradeVerdict::Approve
        {
            return Err(ModDependencyLockPatchStoreError::InvalidUpgradeAudit {
                reason: String::from(
                    "overall_risk `BreakingRisk` forbids `Approve` verdict without warning or review",
                ),
            });
        }

        Ok(())
    }
}

/// Mod 依赖锁文件增量补丁与安全升级审计快照文档（零墙钟、双层域分离 BLAKE3 防篡改）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPatchSnapshot {
    /// 模式版本号（当前固定为 [`MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（>= 1，零墙钟）。
    pub snapshot_seq: u64,
    /// 确定性补丁唯一标识符（允许 `[a-z0-9._-]`，长度 2..=64）。
    pub patch_id: String,
    /// 基线依赖锁文件的 SemVer 版本号。
    pub baseline_lock_version: String,
    /// 基线依赖锁文件整体的 64 位小写十六进制 BLAKE3 摘要。
    pub baseline_lock_blake3_hex: String,
    /// 按 `mod_id` 升序映射的基线依赖锁定表。
    pub baseline_entries: BTreeMap<String, ModDependencyLockEntry>,
    /// 按 `mod_id` 严格升序排列且无重复的增量补丁操作列表。
    pub operations: Vec<ModDependencyPatchOperation>,
    /// 本次增量补丁的安全升级审计结论。
    pub upgrade_audit: ModDependencyUpgradeAudit,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 第一层域分离 BLAKE3 摘要：覆盖补丁载荷（基线 + 增量操作 + 升级审计）。
    pub payload_blake3_hex: String,
    /// 第二层域分离 BLAKE3 摘要：覆盖整份存储信封（schema + seq + patch_id + payload 摘要 + tags + metadata）。
    pub content_blake3_hex: String,
}

impl ModDependencyLockPatchSnapshot {
    /// 构造一份规范化排序并带双层域分离 BLAKE3 防篡改摘要的补丁快照。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        baseline_lock_version: impl Into<String>,
        baseline_lock_blake3_hex: impl Into<String>,
        baseline_entries: Vec<ModDependencyLockEntry>,
        operations: Vec<ModDependencyPatchOperation>,
        upgrade_audit: ModDependencyUpgradeAudit,
    ) -> Result<Self, ModDependencyLockPatchStoreError> {
        Self::with_metadata(
            snapshot_seq,
            patch_id,
            baseline_lock_version,
            baseline_lock_blake3_hex,
            baseline_entries,
            operations,
            upgrade_audit,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带标签与扩展元数据的规范化补丁快照（跨输入顺序确定性）。
    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        baseline_lock_version: impl Into<String>,
        baseline_lock_blake3_hex: impl Into<String>,
        baseline_entries: Vec<ModDependencyLockEntry>,
        mut operations: Vec<ModDependencyPatchOperation>,
        upgrade_audit: ModDependencyUpgradeAudit,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModDependencyLockPatchStoreError> {
        if snapshot_seq == 0 {
            return Err(ModDependencyLockPatchStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        if baseline_entries.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES {
            return Err(ModDependencyLockPatchStoreError::LimitExceeded {
                field: "baseline_entries",
                actual: baseline_entries.len(),
                max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES,
            });
        }
        if operations.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS {
            return Err(ModDependencyLockPatchStoreError::LimitExceeded {
                field: "operations",
                actual: operations.len(),
                max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS,
            });
        }

        let mut baseline_map = BTreeMap::new();
        for entry in baseline_entries {
            entry.validate()?;
            if baseline_map.insert(entry.mod_id.clone(), entry).is_some() {
                return Err(ModDependencyLockPatchStoreError::InvalidBaselineEntry {
                    mod_id: String::from("<duplicate>"),
                    reason: String::from("duplicate mod_id in baseline_entries"),
                });
            }
        }

        for op in &operations {
            op.validate()?;
        }
        operations.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));

        let mut snapshot = Self {
            schema_version: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            patch_id: patch_id.into(),
            baseline_lock_version: baseline_lock_version.into(),
            baseline_lock_blake3_hex: baseline_lock_blake3_hex.into().trim().to_ascii_lowercase(),
            baseline_entries: baseline_map,
            operations,
            upgrade_audit,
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
        scratch.extend_from_slice(MOD_DEPENDENCY_LOCK_PATCH_PAYLOAD_DIGEST_DOMAIN);
        encode_str(&mut scratch, &self.patch_id);
        encode_str(&mut scratch, &self.baseline_lock_version);
        encode_str(&mut scratch, &self.baseline_lock_blake3_hex);

        encode_len(&mut scratch, self.baseline_entries.len());
        for (key, entry) in &self.baseline_entries {
            encode_str(&mut scratch, key);
            encode_baseline_entry(&mut scratch, entry);
        }

        encode_len(&mut scratch, self.operations.len());
        for op in &self.operations {
            encode_patch_operation(&mut scratch, op);
        }

        encode_upgrade_audit(&mut scratch, &self.upgrade_audit);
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
        scratch.extend_from_slice(MOD_DEPENDENCY_LOCK_PATCH_ENVELOPE_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &self.patch_id);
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

    /// 完整校验快照的 schema 版本、字段约束、基线与操作一致性、审计一致性及双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), ModDependencyLockPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(ModDependencyLockPatchStoreError::IntegrityMismatch {
                context: format!(
                    "snapshot seq {} (`{}`) payload_blake3_hex",
                    self.snapshot_seq, self.patch_id
                ),
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(ModDependencyLockPatchStoreError::IntegrityMismatch {
                context: format!(
                    "snapshot seq {} (`{}`) content_blake3_hex",
                    self.snapshot_seq, self.patch_id
                ),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModDependencyLockPatchStoreError> {
        if self.schema_version != MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION {
            return Err(ModDependencyLockPatchStoreError::UnsupportedSchemaVersion {
                kind: "mod_dependency_lock_patch_snapshot",
                found: self.schema_version,
                expected: MOD_DEPENDENCY_LOCK_PATCH_SCHEMA_VERSION,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(ModDependencyLockPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        validate_patch_id(&self.patch_id)?;
        validate_semver_field("baseline_lock_version", &self.baseline_lock_version)?;
        validate_digest_hex("baseline_lock_blake3_hex", &self.baseline_lock_blake3_hex)?;

        if self.baseline_entries.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES {
            return Err(ModDependencyLockPatchStoreError::LimitExceeded {
                field: "baseline_entries",
                actual: self.baseline_entries.len(),
                max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_BASELINE_ENTRIES,
            });
        }
        for (key, entry) in &self.baseline_entries {
            entry.validate()?;
            if key != &entry.mod_id {
                return Err(ModDependencyLockPatchStoreError::InvalidBaselineEntry {
                    mod_id: key.clone(),
                    reason: format!(
                        "map key `{key}` does not match entry.mod_id `{}`",
                        entry.mod_id
                    ),
                });
            }
        }

        if self.operations.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS {
            return Err(ModDependencyLockPatchStoreError::LimitExceeded {
                field: "operations",
                actual: self.operations.len(),
                max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_OPERATIONS,
            });
        }
        for (idx, op) in self.operations.iter().enumerate() {
            op.validate()?;
            if idx > 0 {
                let prev = &self.operations[idx - 1];
                match prev.mod_id.cmp(&op.mod_id) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(ModDependencyLockPatchStoreError::DuplicatePatchOperation {
                            mod_id: op.mod_id.clone(),
                        });
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(ModDependencyLockPatchStoreError::OperationsNotCanonical {
                            previous: prev.mod_id.clone(),
                            out_of_order: op.mod_id.clone(),
                        });
                    }
                }
            }

            // 校验增量操作与基线锁定表的语义一致性。
            match op.op_kind {
                ModDependencyPatchOpKind::Add => {
                    if self.baseline_entries.contains_key(&op.mod_id) {
                        return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from(
                                "Add operation targets a mod already present in baseline_entries",
                            ),
                        });
                    }
                }
                ModDependencyPatchOpKind::Upgrade
                | ModDependencyPatchOpKind::Downgrade
                | ModDependencyPatchOpKind::Pin
                | ModDependencyPatchOpKind::Remove => {
                    let Some(base_entry) = self.baseline_entries.get(&op.mod_id) else {
                        return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: format!(
                                "{} operation requires mod `{}` to exist in baseline_entries",
                                op.op_kind.as_str(),
                                op.mod_id
                            ),
                        });
                    };
                    if op.from_version.as_deref() != Some(base_entry.version.as_str()) {
                        return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: format!(
                                "from_version `{:?}` does not match baseline version `{}`",
                                op.from_version, base_entry.version
                            ),
                        });
                    }
                    if op.from_artifact_blake3_hex.as_deref()
                        != Some(base_entry.artifact_blake3_hex.as_str())
                    {
                        return Err(ModDependencyLockPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from(
                                "from_artifact_blake3_hex does not match baseline entry digest",
                            ),
                        });
                    }
                }
            }
        }

        self.upgrade_audit
            .validate_against_operations(&self.operations)?;
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    /// 模拟将当前增量补丁应用到基线依赖表，返回应用后的确定性依赖锁视图（不修改原快照）。
    pub fn preview_resulting_lock_entries(
        &self,
    ) -> Result<BTreeMap<String, ModDependencyLockEntry>, ModDependencyLockPatchStoreError> {
        self.validate()?;
        let mut resulting = self.baseline_entries.clone();
        for op in &self.operations {
            match op.op_kind {
                ModDependencyPatchOpKind::Add => {
                    let entry = ModDependencyLockEntry::new(
                        &op.mod_id,
                        op.to_version.clone().unwrap_or_default(),
                        op.to_artifact_blake3_hex.clone().unwrap_or_default(),
                        false,
                        BTreeSet::new(),
                    )?;
                    resulting.insert(op.mod_id.clone(), entry);
                }
                ModDependencyPatchOpKind::Upgrade | ModDependencyPatchOpKind::Downgrade => {
                    if let Some(existing) = resulting.get_mut(&op.mod_id) {
                        if let Some(ref v) = op.to_version {
                            existing.version = v.clone();
                        }
                        if let Some(ref d) = op.to_artifact_blake3_hex {
                            existing.artifact_blake3_hex = d.clone();
                        }
                    }
                }
                ModDependencyPatchOpKind::Pin => {
                    if let Some(existing) = resulting.get_mut(&op.mod_id) {
                        existing.pinned = true;
                        if let Some(ref d) = op.to_artifact_blake3_hex {
                            existing.artifact_blake3_hex = d.clone();
                        }
                    }
                }
                ModDependencyPatchOpKind::Remove => {
                    resulting.remove(&op.mod_id);
                }
            }
        }
        Ok(resulting)
    }

    /// 按 `mod_id` 查找增量补丁操作。
    #[must_use]
    pub fn find_operation(&self, mod_id: &str) -> Option<&ModDependencyPatchOperation> {
        self.operations.iter().find(|op| op.mod_id == mod_id)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, ModDependencyLockPatchStoreError> {
        to_canonical_mod_dependency_lock_patch_snapshot_ron(self)
    }

    /// 将规范 LF 结尾 RON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModDependencyLockPatchStoreError> {
        to_canonical_mod_dependency_lock_patch_snapshot_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, ModDependencyLockPatchStoreError> {
        to_canonical_mod_dependency_lock_patch_snapshot_json(self)
    }

    /// 将规范 LF 结尾 JSON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModDependencyLockPatchStoreError> {
        to_canonical_mod_dependency_lock_patch_snapshot_json_into(self, out)
    }
}

/// 单条补丁操作的差异类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyLockPatchDiffKind {
    /// 新增操作。
    Added,
    /// 移除操作。
    Removed,
    /// 修改操作。
    Modified,
}

impl ModDependencyLockPatchDiffKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 两版补丁快照间单条依赖操作的差异明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyOperationDiff {
    /// Mod 标识符。
    pub mod_id: String,
    /// 差异类别。
    pub kind: ModDependencyLockPatchDiffKind,
    /// 变更前操作（`Added` 时为 `None`）。
    pub before: Option<ModDependencyPatchOperation>,
    /// 变更后操作（`Removed` 时为 `None`）。
    pub after: Option<ModDependencyPatchOperation>,
}

/// 两版 Mod 依赖锁增量补丁快照的结构化差异审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPatchDiff {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准补丁 ID。
    pub from_patch_id: String,
    /// 目标补丁 ID。
    pub to_patch_id: String,
    /// 基准载荷摘要。
    pub from_payload_blake3_hex: String,
    /// 目标载荷摘要。
    pub to_payload_blake3_hex: String,
    /// 基准整体风险等级。
    pub from_overall_risk: ModDependencyRiskLevel,
    /// 目标整体风险等级。
    pub to_overall_risk: ModDependencyRiskLevel,
    /// 基准审计裁决。
    pub from_verdict: ModDependencyUpgradeVerdict,
    /// 目标审计裁决。
    pub to_verdict: ModDependencyUpgradeVerdict,
    /// 新增操作数。
    pub added_operation_count: usize,
    /// 移除操作数。
    pub removed_operation_count: usize,
    /// 修改操作数。
    pub modified_operation_count: usize,
    /// 保持不变操作数。
    pub unchanged_operation_count: usize,
    /// 按 `mod_id` 严格升序排列的操作差异明细。
    pub operation_diffs: Vec<ModDependencyOperationDiff>,
    /// 覆盖整个差异审计报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModDependencyLockPatchDiff {
    /// 判断两版快照的操作与审计裁决是否无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.operation_diffs.is_empty()
            && self.from_overall_risk == self.to_overall_risk
            && self.from_verdict == self.to_verdict
    }
}

/// 对比任意两版 Mod 依赖锁增量补丁快照的操作与审计差异，输出确定性差异报告。
pub fn diff_mod_dependency_lock_patch_snapshots(
    before: &ModDependencyLockPatchSnapshot,
    after: &ModDependencyLockPatchSnapshot,
) -> Result<ModDependencyLockPatchDiff, ModDependencyLockPatchStoreError> {
    before.validate()?;
    after.validate()?;

    let mut before_ops: BTreeMap<&str, &ModDependencyPatchOperation> = BTreeMap::new();
    for op in &before.operations {
        before_ops.insert(op.mod_id.as_str(), op);
    }
    let mut after_ops: BTreeMap<&str, &ModDependencyPatchOperation> = BTreeMap::new();
    for op in &after.operations {
        after_ops.insert(op.mod_id.as_str(), op);
    }
    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(before_ops.keys().copied());
    all_ids.extend(after_ops.keys().copied());

    let mut operation_diffs = Vec::new();
    let mut added_operation_count = 0usize;
    let mut removed_operation_count = 0usize;
    let mut modified_operation_count = 0usize;
    let mut unchanged_operation_count = 0usize;

    for mod_id in all_ids {
        match (before_ops.get(mod_id), after_ops.get(mod_id)) {
            (None, Some(&after_op)) => {
                added_operation_count += 1;
                operation_diffs.push(ModDependencyOperationDiff {
                    mod_id: after_op.mod_id.clone(),
                    kind: ModDependencyLockPatchDiffKind::Added,
                    before: None,
                    after: Some(after_op.clone()),
                });
            }
            (Some(&before_op), None) => {
                removed_operation_count += 1;
                operation_diffs.push(ModDependencyOperationDiff {
                    mod_id: before_op.mod_id.clone(),
                    kind: ModDependencyLockPatchDiffKind::Removed,
                    before: Some(before_op.clone()),
                    after: None,
                });
            }
            (Some(&before_op), Some(&after_op)) => {
                if before_op == after_op {
                    unchanged_operation_count += 1;
                } else {
                    modified_operation_count += 1;
                    operation_diffs.push(ModDependencyOperationDiff {
                        mod_id: before_op.mod_id.clone(),
                        kind: ModDependencyLockPatchDiffKind::Modified,
                        before: Some(before_op.clone()),
                        after: Some(after_op.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = ModDependencyLockPatchDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_patch_id: before.patch_id.clone(),
        to_patch_id: after.patch_id.clone(),
        from_payload_blake3_hex: before.payload_blake3_hex.clone(),
        to_payload_blake3_hex: after.payload_blake3_hex.clone(),
        from_overall_risk: before.upgrade_audit.overall_risk,
        to_overall_risk: after.upgrade_audit.overall_risk,
        from_verdict: before.upgrade_audit.verdict,
        to_verdict: after.upgrade_audit.verdict,
        added_operation_count,
        removed_operation_count,
        modified_operation_count,
        unchanged_operation_count,
        operation_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

/// 原子存储配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPatchStoreConfig {
    /// 有界历史版本保留上限（`1..=MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
    /// 隔离区坏文件保留上限（`1..=MOD_DEPENDENCY_LOCK_PATCH_MAX_QUARANTINE_LIMIT`）。
    pub max_quarantine_files: usize,
}

impl Default for ModDependencyLockPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine_files: MOD_DEPENDENCY_LOCK_PATCH_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl ModDependencyLockPatchStoreConfig {
    /// 校验存储配置范围。
    pub const fn validate(&self) -> Result<(), ModDependencyLockPatchStoreError> {
        if self.max_history == 0 || self.max_history > MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT {
            return Err(ModDependencyLockPatchStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > MOD_DEPENDENCY_LOCK_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(ModDependencyLockPatchStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 确定性原子持久化故障注入选项（用于集成测试与崩溃恢复验证）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModDependencyLockPatchFaultInjection {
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
pub struct ModDependencyLockPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线依赖锁版本。
    pub baseline_lock_version: String,
    /// 基线依赖条目总数。
    pub baseline_entry_count: usize,
    /// 增量操作总数。
    pub operation_count: usize,
    /// 整体风险等级。
    pub overall_risk: ModDependencyRiskLevel,
    /// 安全升级审计裁决。
    pub verdict: ModDependencyUpgradeVerdict,
    /// 载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封整体 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl ModDependencyLockPatchSummary {
    fn from_snapshot(snapshot: &ModDependencyLockPatchSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            patch_id: snapshot.patch_id.clone(),
            baseline_lock_version: snapshot.baseline_lock_version.clone(),
            baseline_entry_count: snapshot.baseline_entries.len(),
            operation_count: snapshot.operations.len(),
            overall_risk: snapshot.upgrade_audit.overall_risk,
            verdict: snapshot.upgrade_audit.verdict,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

/// 原子保存快照后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchSaveReport {
    /// 新保存并生效的逻辑快照序号。
    pub saved_seq: u64,
    /// 新保存的补丁 ID。
    pub patch_id: String,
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
pub struct ModDependencyLockPatchRollbackReport {
    /// 回滚前的激活逻辑序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后生效的历史逻辑序号。
    pub restored_seq: u64,
    /// 回滚后生效的补丁 ID。
    pub restored_patch_id: String,
    /// 回滚后生效快照的载荷摘要。
    pub payload_blake3_hex: String,
    /// 回滚后生效快照的信封摘要。
    pub content_blake3_hex: String,
}

/// 损坏/篡改文件的隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchQuarantineRecord {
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
pub enum ModDependencyLockPatchRecoverySource {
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
pub struct ModDependencyLockPatchRecoveryReport {
    /// 激活快照恢复结果来源。
    pub active_recovery_source: ModDependencyLockPatchRecoverySource,
    /// 恢复后生效的逻辑序号（空库或降级为空时为 `None`）。
    pub active_seq: Option<u64>,
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表（升序）。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏/篡改文件记录。
    pub quarantined_files: Vec<ModDependencyLockPatchQuarantineRecord>,
    /// 因超出 `max_quarantine_files` 被淘汰的旧隔离文件名列表（升序）。
    pub pruned_quarantine_files: Vec<String>,
}

impl ModDependencyLockPatchRecoveryReport {
    /// 返回本次恢复是否执行了任何清理、恢复或隔离动作。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                ModDependencyLockPatchRecoverySource::BackupFile
                    | ModDependencyLockPatchRecoverySource::LatestValidHistory
                    | ModDependencyLockPatchRecoverySource::DegradedToEmpty
            )
    }
}

/// 安全加载激活快照的返回结果（含自动损坏隔离与降级恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockPatchSafeLoadOutcome {
    /// 最终可用的激活快照（空库或全部损坏降级时为 `None`）。
    pub snapshot: Option<ModDependencyLockPatchSnapshot>,
    /// 若触发自动恢复/隔离则包含详细恢复报告。
    pub recovery_report: Option<ModDependencyLockPatchRecoveryReport>,
}

/// Mod 依赖锁文件增量补丁与安全升级审计原子存储引擎。
#[derive(Debug, Clone)]
pub struct ModDependencyLockPatchStore {
    root: PathBuf,
    config: ModDependencyLockPatchStoreConfig,
}

impl ModDependencyLockPatchStore {
    /// 使用默认配置在指定根目录创建存储实例。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: ModDependencyLockPatchStoreConfig::default(),
        }
    }

    /// 使用显式配置在指定根目录创建存储实例。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: ModDependencyLockPatchStoreConfig,
    ) -> Result<Self, ModDependencyLockPatchStoreError> {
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
    pub const fn config(&self) -> ModDependencyLockPatchStoreConfig {
        self.config
    }

    /// 返回当前生效激活快照文件路径。
    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(MOD_DEPENDENCY_LOCK_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回有界历史版本目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(MOD_DEPENDENCY_LOCK_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root
            .join(MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回指定逻辑序号对应的历史快照文件路径。
    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION}"
        ))
    }

    /// 原子保存并激活新的 Mod 依赖锁增量补丁快照，校验逻辑序号严格递增与 `patch_id` 唯一性。
    pub fn save_snapshot(
        &self,
        snapshot: &ModDependencyLockPatchSnapshot,
    ) -> Result<ModDependencyLockPatchSaveReport, ModDependencyLockPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, ModDependencyLockPatchFaultInjection::None)
    }

    /// 带确定性故障注入的原子保存接口（用于崩溃与回滚测试）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModDependencyLockPatchSnapshot,
        fault: ModDependencyLockPatchFaultInjection,
    ) -> Result<ModDependencyLockPatchSaveReport, ModDependencyLockPatchStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(ModDependencyLockPatchStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                if snapshot.patch_id == current.patch_id {
                    return Err(ModDependencyLockPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        // 防止当前保留历史环中出现重复 patch_id。
        for summary in self.list_history()? {
            if summary.patch_id == snapshot.patch_id {
                return Err(ModDependencyLockPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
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
        let expected_patch_id = snapshot.patch_id.clone();
        let expected_payload = snapshot.payload_blake3_hex.clone();
        let expected_content = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_mod_dependency_lock_patch_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_mod_dependency_lock_patch_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.patch_id != expected_patch_id
                    || parsed.payload_blake3_hex != expected_payload
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModDependencyLockPatchStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={expected_seq}, patch_id={expected_patch_id}, payload={expected_payload}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, patch_id={}, payload={}, content={}",
                            parsed.snapshot_seq,
                            parsed.patch_id,
                            parsed.payload_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            if matches!(err, ModDependencyLockPatchStoreError::RolledBack { .. })
                && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        // 3. 确定性裁剪超出 max_history 的最旧历史版本
        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(ModDependencyLockPatchSaveReport {
            saved_seq: snapshot.snapshot_seq,
            patch_id: snapshot.patch_id.clone(),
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
    ) -> Result<Option<ModDependencyLockPatchSnapshot>, ModDependencyLockPatchStoreError> {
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
    ) -> Result<ModDependencyLockPatchSafeLoadOutcome, ModDependencyLockPatchStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(ModDependencyLockPatchSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(ModDependencyLockPatchSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(ModDependencyLockPatchSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(ModDependencyLockPatchSafeLoadOutcome {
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
    ) -> Result<ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreError> {
        if sequence == 0 {
            return Err(ModDependencyLockPatchStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(ModDependencyLockPatchStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    /// 按补丁 ID (`patch_id`) 在有界历史版本环中检视对应的完整快照。
    pub fn load_history_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreError> {
        validate_patch_id(patch_id)?;
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Err(ModDependencyLockPatchStoreError::PatchIdNotFound {
                patch_id: patch_id.to_owned(),
            });
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            if snapshot.patch_id == patch_id {
                return Ok(snapshot);
            }
        }
        Err(ModDependencyLockPatchStoreError::PatchIdNotFound {
            patch_id: patch_id.to_owned(),
        })
    }

    /// 列出有界历史版本环中当前保留的所有有效快照摘要（按逻辑序号严格升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<ModDependencyLockPatchSummary>, ModDependencyLockPatchStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(ModDependencyLockPatchSummary::from_snapshot(&snapshot));
        }
        Ok(summaries)
    }

    /// 按逻辑快照序号原子回滚当前生效补丁至指定历史版本。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<ModDependencyLockPatchRollbackReport, ModDependencyLockPatchStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, ModDependencyLockPatchFaultInjection::None)
    }

    /// 带确定性故障注入的按序号原子回滚接口。
    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: ModDependencyLockPatchFaultInjection,
    ) -> Result<ModDependencyLockPatchRollbackReport, ModDependencyLockPatchStoreError> {
        if target_seq == 0 {
            return Err(ModDependencyLockPatchStoreError::InvalidSequence {
                sequence: target_seq,
            });
        }
        let target_snapshot = self.load_history_sequence(target_seq)?;
        self.apply_rollback_snapshot(target_snapshot, fault)
    }

    /// 按补丁 ID (`patch_id`) 原子回滚当前生效补丁至指定历史版本。
    pub fn rollback_to_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<ModDependencyLockPatchRollbackReport, ModDependencyLockPatchStoreError> {
        self.rollback_to_patch_id_with_fault(patch_id, ModDependencyLockPatchFaultInjection::None)
    }

    /// 带确定性故障注入的按补丁 ID 原子回滚接口。
    pub fn rollback_to_patch_id_with_fault(
        &self,
        patch_id: &str,
        fault: ModDependencyLockPatchFaultInjection,
    ) -> Result<ModDependencyLockPatchRollbackReport, ModDependencyLockPatchStoreError> {
        let target_snapshot = self.load_history_by_patch_id(patch_id)?;
        self.apply_rollback_snapshot(target_snapshot, fault)
    }

    fn apply_rollback_snapshot(
        &self,
        target_snapshot: ModDependencyLockPatchSnapshot,
        fault: ModDependencyLockPatchFaultInjection,
    ) -> Result<ModDependencyLockPatchRollbackReport, ModDependencyLockPatchStoreError> {
        let previous_active_seq = self
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);

        let canonical_ron = target_snapshot.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        let target_seq = target_snapshot.snapshot_seq;
        let expected_patch_id = target_snapshot.patch_id.clone();
        let expected_payload = target_snapshot.payload_blake3_hex.clone();
        let expected_content = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_mod_dependency_lock_patch_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_mod_dependency_lock_patch_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != target_seq
                    || parsed.patch_id != expected_patch_id
                    || parsed.payload_blake3_hex != expected_payload
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModDependencyLockPatchStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={target_seq}, patch_id={expected_patch_id}, payload={expected_payload}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, patch_id={}, payload={}, content={}",
                            parsed.snapshot_seq,
                            parsed.patch_id,
                            parsed.payload_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(ModDependencyLockPatchRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            restored_patch_id: target_snapshot.patch_id,
            payload_blake3_hex: target_snapshot.payload_blake3_hex,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    /// 直接对比历史环中任意两个逻辑序号快照的补丁差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<ModDependencyLockPatchDiff, ModDependencyLockPatchStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_mod_dependency_lock_patch_snapshots(&before, &after)
    }

    /// 列出隔离区中当前留存的损坏文件名（按字典序升序）。
    pub fn list_quarantined_files(&self) -> Result<Vec<String>, ModDependencyLockPatchStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir).map_err(|err| {
            ModDependencyLockPatchStoreError::io("read_quarantine_dir", &q_dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModDependencyLockPatchStoreError::io("read_quarantine_entry", &q_dir, &err)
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
    /// 3. 校验当前激活快照，若损坏/篡改则按内容哈希隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史 -> 安全空状态降级恢复。
    pub fn recover(
        &self,
    ) -> Result<ModDependencyLockPatchRecoveryReport, ModDependencyLockPatchStoreError> {
        let mut report = ModDependencyLockPatchRecoveryReport {
            active_recovery_source: ModDependencyLockPatchRecoverySource::Empty,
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
                                ModDependencyLockPatchStoreError::io(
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
                                        ModDependencyLockPatchStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModDependencyLockPatchStoreError::io(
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
                                        ModDependencyLockPatchStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModDependencyLockPatchStoreError::io(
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
                        ModDependencyLockPatchStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = ModDependencyLockPatchRecoverySource::PrimaryIntact;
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
                    report.active_recovery_source = ModDependencyLockPatchRecoverySource::Empty;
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
        report: &mut ModDependencyLockPatchRecoveryReport,
    ) -> Result<(), ModDependencyLockPatchStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        ModDependencyLockPatchStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        ModDependencyLockPatchStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source =
                        ModDependencyLockPatchRecoverySource::BackupFile;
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
                        ModDependencyLockPatchStoreError::io(
                            "read_fallback_history",
                            &hist_path,
                            &err,
                        )
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        ModDependencyLockPatchRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = ModDependencyLockPatchRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &ModDependencyLockPatchStoreError,
    ) -> Result<ModDependencyLockPatchQuarantineRecord, ModDependencyLockPatchStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            ModDependencyLockPatchStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            ModDependencyLockPatchStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name = format!(
            "{base_name}.corrupt.{short_hash}{MOD_DEPENDENCY_LOCK_PATCH_QUARANTINE_SUFFIX}"
        );
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            ModDependencyLockPatchStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(ModDependencyLockPatchQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), ModDependencyLockPatchStoreError> {
        fs::create_dir_all(&self.root).map_err(|err| {
            ModDependencyLockPatchStoreError::io("create_store_root", &self.root, &err)
        })?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            ModDependencyLockPatchStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, ModDependencyLockPatchStoreError> {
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
                    ModDependencyLockPatchStoreError::io("prune_old_history_snapshot", &path, &err)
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

    fn prune_quarantine(&self) -> Result<Vec<String>, ModDependencyLockPatchStoreError> {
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
                    ModDependencyLockPatchStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

/// 校验补丁标识符格式（长度 2..=64，首字符为小写 ASCII 字母或数字，其余允许 `[a-z0-9._-]`）。
pub fn validate_patch_id(patch_id: &str) -> Result<(), ModDependencyLockPatchStoreError> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < PATCH_ID_MIN_LEN || bytes.len() > PATCH_ID_MAX_LEN {
        return Err(ModDependencyLockPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: format!(
                "patch_id length must be within {PATCH_ID_MIN_LEN}..={PATCH_ID_MAX_LEN}"
            ),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModDependencyLockPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModDependencyLockPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 将 Mod 依赖锁增量补丁快照序列化为规范 LF 结尾 RON 字符串。
pub fn to_canonical_mod_dependency_lock_patch_snapshot_ron(
    snapshot: &ModDependencyLockPatchSnapshot,
) -> Result<String, ModDependencyLockPatchStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_dependency_lock_patch_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将 Mod 依赖锁增量补丁快照序列化为规范 LF 结尾 RON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_mod_dependency_lock_patch_snapshot_ron_into(
    snapshot: &ModDependencyLockPatchSnapshot,
    out: &mut String,
) -> Result<(), ModDependencyLockPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        ModDependencyLockPatchStoreError::RonCodec {
            context: format!(
                "serialize dep lock patch snapshot seq {}",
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

/// 从 RON 字符串严格解析并校验 Mod 依赖锁增量补丁快照（兼容 CRLF 与 LF 输入）。
pub fn parse_mod_dependency_lock_patch_snapshot_ron_str(
    input: &str,
) -> Result<ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreError> {
    if input.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModDependencyLockPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "mod_dependency_lock_patch_snapshot")?;
    let snapshot: ModDependencyLockPatchSnapshot =
        ron::from_str(input).map_err(|err| ModDependencyLockPatchStoreError::RonCodec {
            context: String::from("mod_dependency_lock_patch_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 RON 字节流严格解析并校验 Mod 依赖锁增量补丁快照。
pub fn parse_mod_dependency_lock_patch_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreError> {
    if bytes.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModDependencyLockPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModDependencyLockPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_dependency_lock_patch_snapshot_ron_str(text)
}

/// 将 Mod 依赖锁增量补丁快照序列化为规范 LF 结尾 JSON 字符串。
pub fn to_canonical_mod_dependency_lock_patch_snapshot_json(
    snapshot: &ModDependencyLockPatchSnapshot,
) -> Result<String, ModDependencyLockPatchStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_dependency_lock_patch_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将 Mod 依赖锁增量补丁快照序列化为规范 LF 结尾 JSON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_mod_dependency_lock_patch_snapshot_json_into(
    snapshot: &ModDependencyLockPatchSnapshot,
    out: &mut String,
) -> Result<(), ModDependencyLockPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);
    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);
    write_indent(out, 2);
    out.push_str("\"patch_id\": ");
    write_json_string(out, &snapshot.patch_id);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"baseline_lock_version\": ");
    write_json_string(out, &snapshot.baseline_lock_version);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"baseline_lock_blake3_hex\": ");
    write_json_string(out, &snapshot.baseline_lock_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"baseline_entries\": ");
    write_baseline_entries_json(out, &snapshot.baseline_entries, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"operations\": ");
    write_operations_json(out, &snapshot.operations, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"upgrade_audit\": ");
    write_upgrade_audit_json(out, &snapshot.upgrade_audit, 2);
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

/// 从 JSON 字符串严格解析并校验 Mod 依赖锁增量补丁快照（兼容 CRLF 与 LF 输入）。
pub fn parse_mod_dependency_lock_patch_snapshot_json_str(
    input: &str,
) -> Result<ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreError> {
    if input.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModDependencyLockPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let context = "mod_dependency_lock_patch_snapshot";
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 JSON 字节流严格解析并校验 Mod 依赖锁增量补丁快照。
pub fn parse_mod_dependency_lock_patch_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreError> {
    if bytes.len() > MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModDependencyLockPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_DEPENDENCY_LOCK_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModDependencyLockPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_dependency_lock_patch_snapshot_json_str(text)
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

fn validate_semver_field(
    field: &'static str,
    version: &str,
) -> Result<(), ModDependencyLockPatchStoreError> {
    validate_mod_version(version).map_err(|err| ModDependencyLockPatchStoreError::InvalidVersion {
        field,
        version: version.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModDependencyLockPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ModDependencyLockPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), ModDependencyLockPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModDependencyLockPatchStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(ModDependencyLockPatchStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("tag length must be in 1..={MAX_TAG_LEN}"),
            });
        }
        if tag.chars().any(char::is_control) {
            return Err(ModDependencyLockPatchStoreError::InvalidMetadataField {
                field: "tags",
                reason: String::from("tag must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), ModDependencyLockPatchStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(ModDependencyLockPatchStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(ModDependencyLockPatchStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("key length must be in 1..={MAX_METADATA_KEY_LEN}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(ModDependencyLockPatchStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("value length must be <= {MAX_METADATA_VALUE_LEN}"),
            });
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(ModDependencyLockPatchStoreError::InvalidMetadataField {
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

fn encode_opt_str(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(text) => {
            out.push(1);
            encode_str(out, text);
        }
        None => out.push(0),
    }
}

fn encode_baseline_entry(out: &mut Vec<u8>, entry: &ModDependencyLockEntry) {
    encode_str(out, &entry.mod_id);
    encode_str(out, &entry.version);
    encode_str(out, &entry.artifact_blake3_hex);
    out.push(u8::from(entry.pinned));
    encode_len(out, entry.required_by.len());
    for parent in &entry.required_by {
        encode_str(out, parent);
    }
}

fn encode_patch_operation(out: &mut Vec<u8>, op: &ModDependencyPatchOperation) {
    encode_str(out, &op.mod_id);
    out.push(op.op_kind.digest_tag());
    encode_opt_str(out, op.from_version.as_deref());
    encode_opt_str(out, op.to_version.as_deref());
    encode_opt_str(out, op.from_artifact_blake3_hex.as_deref());
    encode_opt_str(out, op.to_artifact_blake3_hex.as_deref());
    out.push(op.risk_level.digest_tag());
    encode_str(out, &op.rationale);
}

fn encode_upgrade_audit(out: &mut Vec<u8>, audit: &ModDependencyUpgradeAudit) {
    encode_str(out, &audit.auditor_id);
    encode_u64(out, audit.audit_epoch);
    out.push(audit.overall_risk.digest_tag());
    out.push(audit.verdict.digest_tag());
    encode_u32(out, audit.compatible_count);
    encode_u32(out, audit.minor_upgrade_count);
    encode_u32(out, audit.breaking_risk_count);
    encode_u32(out, audit.blocked_count);
    encode_len(out, audit.findings.len());
    for finding in &audit.findings {
        encode_str(out, finding);
    }
}

fn compute_diff_blake3_hex(diff: &ModDependencyLockPatchDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(MOD_DEPENDENCY_LOCK_PATCH_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_patch_id);
    encode_str(&mut scratch, &diff.to_patch_id);
    encode_str(&mut scratch, &diff.from_payload_blake3_hex);
    encode_str(&mut scratch, &diff.to_payload_blake3_hex);
    scratch.push(diff.from_overall_risk.digest_tag());
    scratch.push(diff.to_overall_risk.digest_tag());
    scratch.push(diff.from_verdict.digest_tag());
    scratch.push(diff.to_verdict.digest_tag());
    encode_len(&mut scratch, diff.added_operation_count);
    encode_len(&mut scratch, diff.removed_operation_count);
    encode_len(&mut scratch, diff.modified_operation_count);
    encode_len(&mut scratch, diff.unchanged_operation_count);

    encode_len(&mut scratch, diff.operation_diffs.len());
    for item in &diff.operation_diffs {
        encode_str(&mut scratch, &item.mod_id);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(op) => {
                scratch.push(1);
                encode_patch_operation(&mut scratch, op);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(op) => {
                scratch.push(1);
                encode_patch_operation(&mut scratch, op);
            }
            None => scratch.push(0),
        }
    }

    encode_hex(blake3::hash(&scratch).as_bytes())
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreError> {
    let bytes = fs::read(path)
        .map_err(|err| ModDependencyLockPatchStoreError::io("read_snapshot", path, &err))?;
    let ctx = path.display().to_string();
    let snapshot = parse_mod_dependency_lock_patch_snapshot_ron_bytes(&bytes, &ctx)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(ModDependencyLockPatchStoreError::IntegrityMismatch {
            context: ctx,
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModDependencyLockPatchStoreError> {
    let entries = fs::read_dir(dir).map_err(|err| {
        ModDependencyLockPatchStoreError::io("read_dir_for_tmp_cleanup", dir, &err)
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModDependencyLockPatchStoreError::io("read_tmp_cleanup_entry", dir, &err)
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX)
        {
            fs::remove_file(&path).map_err(|err| {
                ModDependencyLockPatchStoreError::io("remove_stale_tmp", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, ModDependencyLockPatchStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModDependencyLockPatchStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModDependencyLockPatchStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION))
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
) -> Result<BTreeSet<u64>, ModDependencyLockPatchStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext = format!(
        "{MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION}{MOD_DEPENDENCY_LOCK_PATCH_BACKUP_SUFFIX}"
    );
    let entries = fs::read_dir(dir)
        .map_err(|err| ModDependencyLockPatchStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModDependencyLockPatchStoreError::io("scan_history_entry", dir, &err))?;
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
            .and_then(|s| s.strip_suffix(MOD_DEPENDENCY_LOCK_PATCH_FILE_EXTENSION))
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
) -> Result<NamedTempFile, ModDependencyLockPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-dep-lock-patch-")
        .suffix(MOD_DEPENDENCY_LOCK_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModDependencyLockPatchStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes).map_err(|err| {
        ModDependencyLockPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file()
        .sync_all()
        .map_err(|err| ModDependencyLockPatchStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModDependencyLockPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    ModDependencyLockPatchStoreError::io("sync_target_file", target, &err)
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
                return Err(ModDependencyLockPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModDependencyLockPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModDependencyLockPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModDependencyLockPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModDependencyLockPatchStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModDependencyLockPatchFaultInjection,
    verify_readback: F,
) -> Result<(), ModDependencyLockPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModDependencyLockPatchStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| ModDependencyLockPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModDependencyLockPatchStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModDependencyLockPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModDependencyLockPatchStoreError::RolledBack {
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
            return Err(ModDependencyLockPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModDependencyLockPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            ModDependencyLockPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModDependencyLockPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModDependencyLockPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModDependencyLockPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModDependencyLockPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModDependencyLockPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| ModDependencyLockPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModDependencyLockPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModDependencyLockPatchStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModDependencyLockPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModDependencyLockPatchStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModDependencyLockPatchStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), ModDependencyLockPatchStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModDependencyLockPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModDependencyLockPatchStoreError::RonCodec {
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

fn write_opt_json_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => write_json_string(out, v),
        None => out.push_str("null"),
    }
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

fn write_baseline_entries_json(
    out: &mut String,
    entries: &BTreeMap<String, ModDependencyLockEntry>,
    indent: usize,
) {
    if entries.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = entries.len();
    for (idx, (key, entry)) in entries.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");

        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &entry.mod_id);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"version\": ");
        write_json_string(out, &entry.version);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"artifact_blake3_hex\": ");
        write_json_string(out, &entry.artifact_blake3_hex);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"pinned\": {},", entry.pinned);

        write_indent(out, indent + 4);
        out.push_str("\"required_by\": ");
        write_string_set_json(out, &entry.required_by, indent + 4);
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

fn write_operations_json(out: &mut String, ops: &[ModDependencyPatchOperation], indent: usize) {
    if ops.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = ops.len();
    for (idx, op) in ops.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");

        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &op.mod_id);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"op_kind\": ");
        write_json_string(out, op.op_kind.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"from_version\": ");
        write_opt_json_string(out, op.from_version.as_deref());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"to_version\": ");
        write_opt_json_string(out, op.to_version.as_deref());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"from_artifact_blake3_hex\": ");
        write_opt_json_string(out, op.from_artifact_blake3_hex.as_deref());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"to_artifact_blake3_hex\": ");
        write_opt_json_string(out, op.to_artifact_blake3_hex.as_deref());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"risk_level\": ");
        write_json_string(out, op.risk_level.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"rationale\": ");
        write_json_string(out, &op.rationale);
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

fn write_upgrade_audit_json(out: &mut String, audit: &ModDependencyUpgradeAudit, indent: usize) {
    out.push_str("{\n");

    write_indent(out, indent + 2);
    out.push_str("\"auditor_id\": ");
    write_json_string(out, &audit.auditor_id);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"audit_epoch\": {},", audit.audit_epoch);

    write_indent(out, indent + 2);
    out.push_str("\"overall_risk\": ");
    write_json_string(out, audit.overall_risk.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"verdict\": ");
    write_json_string(out, audit.verdict.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"compatible_count\": {},", audit.compatible_count);

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"minor_upgrade_count\": {},",
        audit.minor_upgrade_count
    );

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"breaking_risk_count\": {},",
        audit.breaking_risk_count
    );

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocked_count\": {},", audit.blocked_count);

    write_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    write_string_slice_json(out, &audit.findings, indent + 2);
    out.push('\n');

    write_indent(out, indent);
    out.push('}');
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

    fn err(&self, message: impl Into<String>) -> ModDependencyLockPatchStoreError {
        ModDependencyLockPatchStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, ModDependencyLockPatchStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err(format!("trailing JSON bytes at offset {}", self.pos)));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ModDependencyLockPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModDependencyLockPatchStoreError::NestingDepthExceeded {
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
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(self.err(format!(
                "unexpected token `{}` at byte {}",
                ch as char, self.pos
            ))),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), ModDependencyLockPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err(format!("invalid JSON literal at byte {}", self.pos)))
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModDependencyLockPatchStoreError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ModDependencyLockPatchStoreError> {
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

    fn parse_string(&mut self) -> Result<String, ModDependencyLockPatchStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, ModDependencyLockPatchStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| self.err(format!("invalid hex escape `{slice}`")))
    }

    fn parse_int(&mut self) -> Result<JsonValue, ModDependencyLockPatchStoreError> {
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

fn json_err(context: &str, message: impl Into<String>) -> ModDependencyLockPatchStoreError {
    ModDependencyLockPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModDependencyLockPatchStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ModDependencyLockPatchStoreError> {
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
) -> Result<&'a JsonValue, ModDependencyLockPatchStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a str, ModDependencyLockPatchStoreError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(field, "expected string")),
    }
}

fn expect_opt_str(
    value: &JsonValue,
    field: &str,
) -> Result<Option<String>, ModDependencyLockPatchStoreError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(field, "expected string or null")),
    }
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, ModDependencyLockPatchStoreError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(field, "expected boolean")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, ModDependencyLockPatchStoreError> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(field, "invalid u32")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, ModDependencyLockPatchStoreError> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(field, "invalid u64")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_array<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a [JsonValue], ModDependencyLockPatchStoreError> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(field, "expected array")),
    }
}

fn decode_str_set_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeSet<String>, ModDependencyLockPatchStoreError> {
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
) -> Result<Vec<String>, ModDependencyLockPatchStoreError> {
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
) -> Result<BTreeMap<String, String>, ModDependencyLockPatchStoreError> {
    let obj = expect_object(value, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), expect_str(v, field)?.to_owned());
    }
    Ok(out)
}

fn decode_baseline_entry_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModDependencyLockEntry, ModDependencyLockPatchStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "mod_id",
            "version",
            "artifact_blake3_hex",
            "pinned",
            "required_by",
        ],
        context,
    )?;
    Ok(ModDependencyLockEntry {
        mod_id: expect_str(req_field(obj, "mod_id", context)?, "baseline.mod_id")?.to_owned(),
        version: expect_str(req_field(obj, "version", context)?, "baseline.version")?.to_owned(),
        artifact_blake3_hex: expect_str(
            req_field(obj, "artifact_blake3_hex", context)?,
            "baseline.artifact_blake3_hex",
        )?
        .to_owned(),
        pinned: expect_bool(req_field(obj, "pinned", context)?, "baseline.pinned")?,
        required_by: decode_str_set_json(
            req_field(obj, "required_by", context)?,
            "baseline.required_by",
        )?,
    })
}

fn decode_operation_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModDependencyPatchOperation, ModDependencyLockPatchStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "mod_id",
            "op_kind",
            "from_version",
            "to_version",
            "from_artifact_blake3_hex",
            "to_artifact_blake3_hex",
            "risk_level",
            "rationale",
        ],
        context,
    )?;
    Ok(ModDependencyPatchOperation {
        mod_id: expect_str(req_field(obj, "mod_id", context)?, "operation.mod_id")?.to_owned(),
        op_kind: ModDependencyPatchOpKind::from_json_str(
            expect_str(req_field(obj, "op_kind", context)?, "operation.op_kind")?,
            context,
        )?,
        from_version: expect_opt_str(
            req_field(obj, "from_version", context)?,
            "operation.from_version",
        )?,
        to_version: expect_opt_str(
            req_field(obj, "to_version", context)?,
            "operation.to_version",
        )?,
        from_artifact_blake3_hex: expect_opt_str(
            req_field(obj, "from_artifact_blake3_hex", context)?,
            "operation.from_artifact_blake3_hex",
        )?,
        to_artifact_blake3_hex: expect_opt_str(
            req_field(obj, "to_artifact_blake3_hex", context)?,
            "operation.to_artifact_blake3_hex",
        )?,
        risk_level: ModDependencyRiskLevel::from_json_str(
            expect_str(
                req_field(obj, "risk_level", context)?,
                "operation.risk_level",
            )?,
            context,
        )?,
        rationale: expect_str(req_field(obj, "rationale", context)?, "operation.rationale")?
            .to_owned(),
    })
}

fn decode_upgrade_audit_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModDependencyUpgradeAudit, ModDependencyLockPatchStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "auditor_id",
            "audit_epoch",
            "overall_risk",
            "verdict",
            "compatible_count",
            "minor_upgrade_count",
            "breaking_risk_count",
            "blocked_count",
            "findings",
        ],
        context,
    )?;
    Ok(ModDependencyUpgradeAudit {
        auditor_id: expect_str(
            req_field(obj, "auditor_id", context)?,
            "upgrade_audit.auditor_id",
        )?
        .to_owned(),
        audit_epoch: expect_u64(
            req_field(obj, "audit_epoch", context)?,
            "upgrade_audit.audit_epoch",
        )?,
        overall_risk: ModDependencyRiskLevel::from_json_str(
            expect_str(
                req_field(obj, "overall_risk", context)?,
                "upgrade_audit.overall_risk",
            )?,
            context,
        )?,
        verdict: ModDependencyUpgradeVerdict::from_json_str(
            expect_str(req_field(obj, "verdict", context)?, "upgrade_audit.verdict")?,
            context,
        )?,
        compatible_count: expect_u32(
            req_field(obj, "compatible_count", context)?,
            "upgrade_audit.compatible_count",
        )?,
        minor_upgrade_count: expect_u32(
            req_field(obj, "minor_upgrade_count", context)?,
            "upgrade_audit.minor_upgrade_count",
        )?,
        breaking_risk_count: expect_u32(
            req_field(obj, "breaking_risk_count", context)?,
            "upgrade_audit.breaking_risk_count",
        )?,
        blocked_count: expect_u32(
            req_field(obj, "blocked_count", context)?,
            "upgrade_audit.blocked_count",
        )?,
        findings: decode_str_vec_json(
            req_field(obj, "findings", context)?,
            "upgrade_audit.findings",
        )?,
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModDependencyLockPatchSnapshot, ModDependencyLockPatchStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "patch_id",
            "baseline_lock_version",
            "baseline_lock_blake3_hex",
            "baseline_entries",
            "operations",
            "upgrade_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let schema_version = expect_u32(req_field(obj, "schema_version", context)?, "schema_version")?;
    let snapshot_seq = expect_u64(req_field(obj, "snapshot_seq", context)?, "snapshot_seq")?;
    let patch_id = expect_str(req_field(obj, "patch_id", context)?, "patch_id")?.to_owned();
    let baseline_lock_version = expect_str(
        req_field(obj, "baseline_lock_version", context)?,
        "baseline_lock_version",
    )?
    .to_owned();
    let baseline_lock_blake3_hex = expect_str(
        req_field(obj, "baseline_lock_blake3_hex", context)?,
        "baseline_lock_blake3_hex",
    )?
    .to_owned();

    let baseline_obj = expect_object(
        req_field(obj, "baseline_entries", context)?,
        "baseline_entries",
    )?;
    let mut baseline_entries = BTreeMap::new();
    for (k, v) in baseline_obj {
        let entry = decode_baseline_entry_json(v, "baseline_entries{}")?;
        baseline_entries.insert(k.clone(), entry);
    }

    let ops_arr = expect_array(req_field(obj, "operations", context)?, "operations")?;
    let mut operations = Vec::with_capacity(ops_arr.len());
    for item in ops_arr {
        operations.push(decode_operation_json(item, "operations[]")?);
    }

    let upgrade_audit =
        decode_upgrade_audit_json(req_field(obj, "upgrade_audit", context)?, "upgrade_audit")?;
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

    Ok(ModDependencyLockPatchSnapshot {
        schema_version,
        snapshot_seq,
        patch_id,
        baseline_lock_version,
        baseline_lock_blake3_hex,
        baseline_entries,
        operations,
        upgrade_audit,
        tags,
        metadata,
        payload_blake3_hex,
        content_blake3_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(seed: &[u8]) -> String {
        blake3::hash(seed).to_hex().to_string()
    }

    fn sample_baseline_entry(mod_id: &str, version: &str, pinned: bool) -> ModDependencyLockEntry {
        ModDependencyLockEntry::new(
            mod_id,
            version,
            hex_of(format!("{mod_id}@{version}").as_bytes()),
            pinned,
            BTreeSet::new(),
        )
        .expect("valid baseline entry")
    }

    #[test]
    fn patch_id_and_operation_semantics_validation_reject_invalid_inputs() {
        assert!(validate_patch_id("patch-2026.01_a").is_ok());
        assert!(validate_patch_id("a").is_err());
        assert!(validate_patch_id("UpperCase").is_err());
        assert!(validate_patch_id("-bad").is_err());

        // Add 不允许带 from_version
        assert!(matches!(
            ModDependencyPatchOperation::new(
                "alpha.mod",
                ModDependencyPatchOpKind::Add,
                Some(String::from("1.0.0")),
                Some(String::from("1.1.0")),
                None,
                Some(hex_of(b"new")),
                ModDependencyRiskLevel::Compatible,
                "invalid add",
            ),
            Err(ModDependencyLockPatchStoreError::InvalidPatchOperation { .. })
        ));

        // Pin 要求 from_version == to_version
        assert!(matches!(
            ModDependencyPatchOperation::new(
                "alpha.mod",
                ModDependencyPatchOpKind::Pin,
                Some(String::from("1.0.0")),
                Some(String::from("1.0.1")),
                Some(hex_of(b"a")),
                Some(hex_of(b"a")),
                ModDependencyRiskLevel::Compatible,
                "pin mismatch",
            ),
            Err(ModDependencyLockPatchStoreError::InvalidPatchOperation { .. })
        ));

        // Remove 不允许带 to_version
        assert!(matches!(
            ModDependencyPatchOperation::new(
                "alpha.mod",
                ModDependencyPatchOpKind::Remove,
                Some(String::from("1.0.0")),
                Some(String::from("1.0.0")),
                Some(hex_of(b"a")),
                None,
                ModDependencyRiskLevel::BreakingRisk,
                "invalid remove",
            ),
            Err(ModDependencyLockPatchStoreError::InvalidPatchOperation { .. })
        ));
    }

    #[test]
    fn upgrade_audit_enforces_risk_policy_and_counts() {
        let blocked_op = ModDependencyPatchOperation::new(
            "risky.mod",
            ModDependencyPatchOpKind::Upgrade,
            Some(String::from("1.0.0")),
            Some(String::from("2.0.0")),
            Some(hex_of(b"risky@1")),
            Some(hex_of(b"risky@2")),
            ModDependencyRiskLevel::Blocked,
            "known sandbox vulnerability",
        )
        .expect("blocked op");

        assert!(matches!(
            ModDependencyUpgradeAudit::from_operations(
                "sec.auditor",
                10,
                ModDependencyUpgradeVerdict::ApproveWithWarnings,
                std::slice::from_ref(&blocked_op),
                vec![String::from("cve detected")],
            ),
            Err(ModDependencyLockPatchStoreError::InvalidUpgradeAudit { .. })
        ));

        let audit = ModDependencyUpgradeAudit::from_operations(
            "sec.auditor",
            10,
            ModDependencyUpgradeVerdict::Reject,
            &[blocked_op],
            vec![String::from("cve detected")],
        )
        .expect("valid reject audit");
        assert_eq!(audit.overall_risk, ModDependencyRiskLevel::Blocked);
        assert_eq!(audit.blocked_count, 1);
        assert!(!audit.verdict.is_auto_applicable());
    }

    #[test]
    fn snapshot_cross_order_determinism_preview_and_tamper_detection() {
        let base_a = sample_baseline_entry("alpha.core", "1.0.0", false);
        let base_b = sample_baseline_entry("beta.ui", "2.0.0", false);

        let op_upgrade = ModDependencyPatchOperation::new(
            "alpha.core",
            ModDependencyPatchOpKind::Upgrade,
            Some(String::from("1.0.0")),
            Some(String::from("1.2.0")),
            Some(base_a.artifact_blake3_hex.clone()),
            Some(hex_of(b"alpha.core@1.2.0")),
            ModDependencyRiskLevel::MinorUpgrade,
            "feature update",
        )
        .expect("upgrade op");

        let op_pin = ModDependencyPatchOperation::new(
            "beta.ui",
            ModDependencyPatchOpKind::Pin,
            Some(String::from("2.0.0")),
            Some(String::from("2.0.0")),
            Some(base_b.artifact_blake3_hex.clone()),
            Some(base_b.artifact_blake3_hex.clone()),
            ModDependencyRiskLevel::Compatible,
            "pin known good ui",
        )
        .expect("pin op");

        let op_add = ModDependencyPatchOperation::new(
            "gamma.audio",
            ModDependencyPatchOpKind::Add,
            None,
            Some(String::from("0.5.0")),
            None,
            Some(hex_of(b"gamma.audio@0.5.0")),
            ModDependencyRiskLevel::Compatible,
            "new audio pack",
        )
        .expect("add op");

        let audit = ModDependencyUpgradeAudit::from_operations(
            "upgrade.guard",
            42,
            ModDependencyUpgradeVerdict::ApproveWithWarnings,
            &[op_upgrade.clone(), op_pin.clone(), op_add.clone()],
            vec![String::from("minor upgrade verified")],
        )
        .expect("valid audit");

        let s1 = ModDependencyLockPatchSnapshot::new(
            1,
            "patch-001",
            "1.0.0",
            hex_of(b"lock-v1"),
            vec![base_b.clone(), base_a.clone()],
            vec![op_add.clone(), op_pin.clone(), op_upgrade.clone()],
            audit.clone(),
        )
        .expect("s1");

        let s2 = ModDependencyLockPatchSnapshot::new(
            1,
            "patch-001",
            "1.0.0",
            hex_of(b"lock-v1"),
            vec![base_a, base_b],
            vec![op_upgrade, op_add, op_pin],
            audit,
        )
        .expect("s2");

        assert_eq!(s1, s2);
        assert_eq!(s1.payload_blake3_hex, s2.payload_blake3_hex);
        assert_eq!(s1.content_blake3_hex, s2.content_blake3_hex);

        let preview = s1.preview_resulting_lock_entries().expect("preview");
        assert_eq!(preview.len(), 3);
        assert_eq!(preview["alpha.core"].version, "1.2.0");
        assert!(preview["beta.ui"].pinned);
        assert_eq!(preview["gamma.audio"].version, "0.5.0");

        let mut tampered_payload = s1.clone();
        tampered_payload.operations[0].rationale = String::from("tampered");
        assert!(matches!(
            tampered_payload.validate(),
            Err(ModDependencyLockPatchStoreError::IntegrityMismatch { .. })
        ));

        let mut tampered_envelope = s1;
        tampered_envelope.tags.insert(String::from("injected"));
        assert!(matches!(
            tampered_envelope.validate(),
            Err(ModDependencyLockPatchStoreError::IntegrityMismatch { .. })
        ));
    }
}
