//! Mod 加载顺序增量补丁与冲突解析原子存储引擎（Spec #293）。
//!
//! 本模块提供确定性、零墙钟、零浮点的 Mod 加载顺序基线条目、增量补丁操作、
//! 冲突审计与预检裁决、逻辑补丁版本号与结构化快照差异的原子持久化能力：
//! - 严格强类型数据模型（[`ModLoadOrderDeltaPatchSnapshot`]、[`ModLoadOrderEntry`]、
//!   [`ModLoadOrderDeltaOp`]、[`ModLoadOrderPreflightAudit`]），全程采用
//!   `BTreeMap`/`BTreeSet` 与规范升序列表，强制 `#[serde(deny_unknown_fields)]`、
//!   显式 `schema_version` 与单调逻辑序号 `snapshot_seq`；
//! - 双层域隔离 BLAKE3 防篡改校验：业务载荷摘要（`payload_blake3_hex`）与存储信封
//!   完整性摘要（`content_blake3_hex`）；
//! - 原子落盘与有界历史环（[`ModLoadOrderDeltaPatchStore`]）：临时文件写入 +
//!   `sync_all` + `.bak` 备份 + 原子重命名替换 + 回读校验，支持故障注入回滚与超限历史
//!   按最旧序号确定性裁剪；
//! - 损坏/篡改/不兼容 Schema 文件按内容哈希隔离至 `quarantine/` 并按
//!   `.bak` -> 最新有效历史 -> 安全空状态降级自愈；
//! - 支持按逻辑序号或 `patch_id` 检视历史快照、确定性回滚、确定性冲突审计预检与任意
//!   两版快照的结构化差异对比（[`diff_mod_load_order_delta_patch_snapshots`]）；
//! - 规范 LF 结尾 RON 与手写确定性 JSON 往返编解码（零 `serde_json` 依赖）及
//!   `*_into(&mut String)` 复用缓冲导出。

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

/// Mod 加载顺序增量补丁快照当前支持的模式版本号。
pub const MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储子目录名。
pub const MOD_LOAD_ORDER_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_load_order_delta_patches";

/// 当前生效激活快照文件名。
pub const MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_load_order_delta_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION: &str = ".load_order_patch.ron";

/// 原子替换备份文件后缀。
pub const MOD_LOAD_ORDER_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 业务载荷 BLAKE3 域分离前缀（覆盖基线加载顺序、增量操作与冲突审计预检结果）。
pub const MOD_LOAD_ORDER_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-load-order-delta-patch-payload:v1\0";

/// 存储信封整体完整性 BLAKE3 域分离前缀。
pub const MOD_LOAD_ORDER_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-load-order-delta-patch-envelope:v1\0";

/// 两版快照差异审计报告 BLAKE3 域分离前缀。
pub const MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-load-order-delta-patch-diff:v1\0";

/// 单个快照允许的最大基线 Mod 加载顺序条目数。
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_BASELINE_ENTRIES: usize = 2048;

/// 单个补丁允许的最大增量操作条目数。
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_OPERATIONS: usize = 2048;

/// 默认有界历史版本保留上限。
pub const MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

const PATCH_ID_MIN_LEN: usize = 2;
const PATCH_ID_MAX_LEN: usize = 64;
const MAX_AUDITOR_ID_LEN: usize = 128;
const MAX_RATIONALE_LEN: usize = 512;
const MAX_FINDINGS_COUNT: usize = 256;
const MAX_FINDING_LEN: usize = 512;
const MAX_DOMAIN_TAG_LEN: usize = 128;
const MAX_CONSTRAINTS_PER_MOD: usize = 256;
const MAX_DOMAINS_PER_MOD: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// Mod 加载顺序增量补丁原子存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModLoadOrderDeltaPatchStoreError {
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
        /// 非法补丁版本号。
        version: u64,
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
    /// 覆盖域标签格式非法。
    InvalidOverrideDomain {
        /// 原始非法覆盖域标签。
        domain: String,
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
    /// 基线加载顺序条目字段非法或键不匹配。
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
    /// 增量操作或审计发现列表未按规范升序排列。
    OperationsNotCanonical {
        /// 校验上下文。
        context: &'static str,
        /// 前一项键。
        previous: String,
        /// 乱序项键。
        out_of_order: String,
    },
    /// 冲突审计与预检记录字段或统计不一致。
    InvalidPreflightAudit {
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
    /// 输入嵌套深度超出安全上限。
    NestingDepthExceeded {
        /// 实际嵌套深度。
        depth: usize,
        /// 允许的最大深度。
        max_depth: usize,
    },
    /// RON 编解码失败。
    RonCodec {
        /// 上下文描述。
        context: String,
        /// 底层错误信息。
        message: String,
    },
    /// JSON 编解码失败。
    JsonCodec {
        /// 上下文描述。
        context: String,
        /// 底层错误信息。
        message: String,
    },
    /// 原子替换失败并已自动回滚至原状。
    RolledBack {
        /// 操作名称。
        operation: &'static str,
        /// 目标文件路径。
        path: String,
        /// 回滚原因。
        reason: String,
    },
    /// 模拟半写崩溃已触发（用于恢复测试）。
    CrashSimulated {
        /// 操作名称。
        operation: &'static str,
        /// 目标文件路径。
        path: String,
        /// 故障说明。
        reason: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// 操作名称。
        operation: &'static str,
        /// 目标路径。
        path: String,
        /// 错误信息。
        message: String,
    },
}

impl ModLoadOrderDeltaPatchStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    /// 返回用于隔离区审计记录的稳定机器可读错误码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidSequence { .. } => "INVALID_SEQUENCE",
            Self::InvalidLogicalPatchVersion { .. } => "INVALID_LOGICAL_PATCH_VERSION",
            Self::NonMonotonicSequence { .. } => "NON_MONOTONIC_SEQUENCE",
            Self::InvalidPatchId { .. } => "INVALID_PATCH_ID",
            Self::DuplicatePatchId { .. } => "DUPLICATE_PATCH_ID",
            Self::InvalidModId { .. } => "INVALID_MOD_ID",
            Self::InvalidOverrideDomain { .. } => "INVALID_OVERRIDE_DOMAIN",
            Self::InvalidDigestHex { .. } => "INVALID_DIGEST_HEX",
            Self::InvalidBaselineEntry { .. } => "INVALID_BASELINE_ENTRY",
            Self::InvalidPatchOperation { .. } => "INVALID_PATCH_OPERATION",
            Self::DuplicatePatchOperation { .. } => "DUPLICATE_PATCH_OPERATION",
            Self::OperationsNotCanonical { .. } => "OPERATIONS_NOT_CANONICAL",
            Self::InvalidPreflightAudit { .. } => "INVALID_PREFLIGHT_AUDIT",
            Self::LimitExceeded { .. } => "LIMIT_EXCEEDED",
            Self::InvalidMetadataField { .. } => "INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "SNAPSHOT_NOT_FOUND",
            Self::PatchIdNotFound { .. } => "PATCH_ID_NOT_FOUND",
            Self::InvalidStoreConfig { .. } => "INVALID_STORE_CONFIG",
            Self::InvalidUtf8 { .. } => "INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "RON_CODEC",
            Self::JsonCodec { .. } => "JSON_CODEC",
            Self::RolledBack { .. } => "ROLLED_BACK",
            Self::CrashSimulated { .. } => "CRASH_SIMULATED",
            Self::Io { .. } => "IO_ERROR",
        }
    }
}

impl fmt::Display for ModLoadOrderDeltaPatchStoreError {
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
                write!(f, "invalid snapshot_seq {sequence} (must be >= 1)")
            }
            Self::InvalidLogicalPatchVersion { version } => {
                write!(f, "invalid logical_patch_version {version} (must be >= 1)")
            }
            Self::NonMonotonicSequence { current, proposed } => write!(
                f,
                "non-monotonic snapshot_seq: current={current}, proposed={proposed}"
            ),
            Self::InvalidPatchId { patch_id, reason } => {
                write!(f, "invalid patch_id `{patch_id}`: {reason}")
            }
            Self::DuplicatePatchId { patch_id } => {
                write!(f, "duplicate patch_id `{patch_id}` already exists in store")
            }
            Self::InvalidModId { mod_id, reason } => {
                write!(f, "invalid mod_id `{mod_id}`: {reason}")
            }
            Self::InvalidOverrideDomain { domain, reason } => {
                write!(f, "invalid override domain `{domain}`: {reason}")
            }
            Self::InvalidDigestHex { field, value } => {
                write!(
                    f,
                    "invalid 64-char lowercase hex digest in `{field}`: `{value}`"
                )
            }
            Self::InvalidBaselineEntry { mod_id, reason } => {
                write!(f, "invalid baseline entry `{mod_id}`: {reason}")
            }
            Self::InvalidPatchOperation { mod_id, reason } => {
                write!(f, "invalid patch operation `{mod_id}`: {reason}")
            }
            Self::DuplicatePatchOperation { mod_id } => {
                write!(f, "duplicate patch operation for mod `{mod_id}`")
            }
            Self::OperationsNotCanonical {
                context,
                previous,
                out_of_order,
            } => write!(
                f,
                "{context} not in strict canonical order: `{previous}` followed by `{out_of_order}`"
            ),
            Self::InvalidPreflightAudit { reason } => {
                write!(f, "invalid preflight audit: {reason}")
            }
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(
                f,
                "limit exceeded for `{field}`: actual={actual}, max_allowed={max_allowed}"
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
                "integrity mismatch in {context}: expected={expected}, actual={actual}"
            ),
            Self::SnapshotNotFound { sequence } => {
                write!(f, "history snapshot seq {sequence} not found")
            }
            Self::PatchIdNotFound { patch_id } => {
                write!(f, "history snapshot with patch_id `{patch_id}` not found")
            }
            Self::InvalidStoreConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config `{field}`={value} (must be in 1..={max_allowed})"
            ),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} (valid_up_to={valid_up_to}): {message}"
            ),
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(f, "nesting depth {depth} exceeds safety limit {max_depth}")
            }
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
                "operation `{operation}` on `{path}` rolled back: {reason}"
            ),
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => write!(
                f,
                "simulated crash during `{operation}` on `{path}`: {reason}"
            ),
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during `{operation}` on `{path}`: {message}"),
        }
    }
}

impl std::error::Error for ModLoadOrderDeltaPatchStoreError {}

/// 单个 Mod 的基线加载顺序条目（优先级槽位、前后置约束、覆盖域标签与启用/锁定状态）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderEntry {
    /// Mod 唯一标识符。
    pub mod_id: String,
    /// 确定性优先级槽位（数值越小越先加载）。
    pub priority_slot: u32,
    /// 前置约束集合：本 Mod 必须在这些 Mod 之后加载。
    pub load_after: BTreeSet<String>,
    /// 后置约束集合：本 Mod 必须在这些 Mod 之前加载。
    pub load_before: BTreeSet<String>,
    /// 声明覆盖的资源或规则域标签集合（如 `assets/textures`、`gameplay/balance`）。
    pub override_domains: BTreeSet<String>,
    /// 是否启用该 Mod。
    pub enabled: bool,
    /// 是否锁定槽位（锁定后禁止未经冲突覆写审批的重排/禁用/移除）。
    pub locked: bool,
}

impl ModLoadOrderEntry {
    /// 创建带默认空约束与覆盖域集合的加载顺序条目。
    #[must_use]
    pub fn new(mod_id: impl Into<String>, priority_slot: u32, enabled: bool, locked: bool) -> Self {
        Self {
            mod_id: mod_id.into(),
            priority_slot,
            load_after: BTreeSet::new(),
            load_before: BTreeSet::new(),
            override_domains: BTreeSet::new(),
            enabled,
            locked,
        }
    }

    /// 校验该加载顺序条目的全部字段与约束（禁止自依赖与前后置自相矛盾）。
    pub fn validate(&self) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        validate_mod_id_checked(&self.mod_id)?;
        if self.load_after.len() > MAX_CONSTRAINTS_PER_MOD {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "load_after",
                actual: self.load_after.len(),
                max_allowed: MAX_CONSTRAINTS_PER_MOD,
            });
        }
        if self.load_before.len() > MAX_CONSTRAINTS_PER_MOD {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "load_before",
                actual: self.load_before.len(),
                max_allowed: MAX_CONSTRAINTS_PER_MOD,
            });
        }
        if self.override_domains.len() > MAX_DOMAINS_PER_MOD {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "override_domains",
                actual: self.override_domains.len(),
                max_allowed: MAX_DOMAINS_PER_MOD,
            });
        }
        for dep in &self.load_after {
            validate_mod_id_checked(dep)?;
            if dep == &self.mod_id {
                return Err(ModLoadOrderDeltaPatchStoreError::InvalidBaselineEntry {
                    mod_id: self.mod_id.clone(),
                    reason: String::from("load_after cannot reference self"),
                });
            }
        }
        for dep in &self.load_before {
            validate_mod_id_checked(dep)?;
            if dep == &self.mod_id {
                return Err(ModLoadOrderDeltaPatchStoreError::InvalidBaselineEntry {
                    mod_id: self.mod_id.clone(),
                    reason: String::from("load_before cannot reference self"),
                });
            }
            if self.load_after.contains(dep) {
                return Err(ModLoadOrderDeltaPatchStoreError::InvalidBaselineEntry {
                    mod_id: self.mod_id.clone(),
                    reason: format!("mod `{dep}` cannot appear in both load_after and load_before"),
                });
            }
        }
        for domain in &self.override_domains {
            validate_load_order_override_domain(domain)?;
        }
        Ok(())
    }
}

/// Mod 加载顺序增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLoadOrderDeltaOpKind {
    /// 插入新 Mod 加载顺序条目。
    Insert,
    /// 重排已有 Mod 的优先级槽位或前后置约束。
    Reorder,
    /// 置顶 Mod 到高优先级槽位（可选同步锁定）。
    PinTop,
    /// 禁用已有 Mod。
    Disable,
    /// 移除已有 Mod 条目。
    Remove,
    /// 冲突解决覆写（显式仲裁覆盖域或约束冲突）。
    ConflictOverride,
}

impl ModLoadOrderDeltaOpKind {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "Insert",
            Self::Reorder => "Reorder",
            Self::PinTop => "PinTop",
            Self::Disable => "Disable",
            Self::Remove => "Remove",
            Self::ConflictOverride => "ConflictOverride",
        }
    }

    fn parse_exact(raw: &str) -> Result<Self, ModLoadOrderDeltaPatchStoreError> {
        match raw {
            "Insert" => Ok(Self::Insert),
            "Reorder" => Ok(Self::Reorder),
            "PinTop" => Ok(Self::PinTop),
            "Disable" => Ok(Self::Disable),
            "Remove" => Ok(Self::Remove),
            "ConflictOverride" => Ok(Self::ConflictOverride),
            other => Err(ModLoadOrderDeltaPatchStoreError::JsonCodec {
                context: String::from("ModLoadOrderDeltaOpKind"),
                message: format!("unknown ModLoadOrderDeltaOpKind `{other}`"),
            }),
        }
    }
}

/// 针对单个 Mod 的加载顺序增量补丁操作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaOp {
    /// 目标 Mod 标识符。
    pub mod_id: String,
    /// 增量操作类型。
    pub op_kind: ModLoadOrderDeltaOpKind,
    /// `Insert` 操作携带的新增条目快照。
    pub inserted_entry: Option<ModLoadOrderEntry>,
    /// `Remove` 操作携带的被移除基线条目快照。
    pub removed_entry: Option<ModLoadOrderEntry>,
    /// 变更前优先级槽位。
    pub previous_priority_slot: Option<u32>,
    /// 变更后优先级槽位。
    pub next_priority_slot: Option<u32>,
    /// 新增前置约束集合。
    pub added_load_after: BTreeSet<String>,
    /// 移除前置约束集合。
    pub removed_load_after: BTreeSet<String>,
    /// 新增后置约束集合。
    pub added_load_before: BTreeSet<String>,
    /// 移除后置约束集合。
    pub removed_load_before: BTreeSet<String>,
    /// 新增覆盖域标签集合。
    pub added_override_domains: BTreeSet<String>,
    /// 移除覆盖域标签集合。
    pub removed_override_domains: BTreeSet<String>,
    /// 变更前启用状态。
    pub previous_enabled: Option<bool>,
    /// 变更后启用状态。
    pub next_enabled: Option<bool>,
    /// 变更前锁定状态。
    pub previous_locked: Option<bool>,
    /// 变更后锁定状态。
    pub next_locked: Option<bool>,
    /// `ConflictOverride` 操作针对的冲突覆盖域标签。
    pub conflict_resolution_domain: Option<String>,
    /// 人类可读的变更理由（非空，限长 512 字节）。
    pub rationale: String,
}

impl ModLoadOrderDeltaOp {
    /// 构造 `Insert` 增量操作。
    #[must_use]
    pub fn insert(entry: ModLoadOrderEntry, rationale: impl Into<String>) -> Self {
        let mod_id = entry.mod_id.clone();
        Self {
            mod_id,
            op_kind: ModLoadOrderDeltaOpKind::Insert,
            inserted_entry: Some(entry),
            removed_entry: None,
            previous_priority_slot: None,
            next_priority_slot: None,
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    /// 构造 `Remove` 增量操作。
    #[must_use]
    pub fn remove(entry: ModLoadOrderEntry, rationale: impl Into<String>) -> Self {
        let mod_id = entry.mod_id.clone();
        Self {
            mod_id,
            op_kind: ModLoadOrderDeltaOpKind::Remove,
            inserted_entry: None,
            removed_entry: Some(entry),
            previous_priority_slot: None,
            next_priority_slot: None,
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    /// 构造 `Reorder` 增量操作。
    #[must_use]
    pub fn reorder(
        mod_id: impl Into<String>,
        previous_priority_slot: u32,
        next_priority_slot: u32,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            op_kind: ModLoadOrderDeltaOpKind::Reorder,
            inserted_entry: None,
            removed_entry: None,
            previous_priority_slot: Some(previous_priority_slot),
            next_priority_slot: Some(next_priority_slot),
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    /// 构造 `PinTop` 置顶增量操作。
    #[must_use]
    pub fn pin_top(
        mod_id: impl Into<String>,
        previous_priority_slot: u32,
        next_priority_slot: u32,
        previous_locked: bool,
        next_locked: bool,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            op_kind: ModLoadOrderDeltaOpKind::PinTop,
            inserted_entry: None,
            removed_entry: None,
            previous_priority_slot: Some(previous_priority_slot),
            next_priority_slot: Some(next_priority_slot),
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: Some(previous_locked),
            next_locked: Some(next_locked),
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    /// 构造 `Disable` 禁用增量操作。
    #[must_use]
    pub fn disable(mod_id: impl Into<String>, rationale: impl Into<String>) -> Self {
        Self {
            mod_id: mod_id.into(),
            op_kind: ModLoadOrderDeltaOpKind::Disable,
            inserted_entry: None,
            removed_entry: None,
            previous_priority_slot: None,
            next_priority_slot: None,
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: Some(true),
            next_enabled: Some(false),
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: None,
            rationale: rationale.into(),
        }
    }

    /// 构造 `ConflictOverride` 冲突解决覆写增量操作。
    #[must_use]
    pub fn conflict_override(
        mod_id: impl Into<String>,
        conflict_resolution_domain: impl Into<String>,
        rationale: impl Into<String>,
    ) -> Self {
        Self {
            mod_id: mod_id.into(),
            op_kind: ModLoadOrderDeltaOpKind::ConflictOverride,
            inserted_entry: None,
            removed_entry: None,
            previous_priority_slot: None,
            next_priority_slot: None,
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_override_domains: BTreeSet::new(),
            removed_override_domains: BTreeSet::new(),
            previous_enabled: None,
            next_enabled: None,
            previous_locked: None,
            next_locked: None,
            conflict_resolution_domain: Some(conflict_resolution_domain.into()),
            rationale: rationale.into(),
        }
    }

    fn has_field_mutations(&self) -> bool {
        self.previous_priority_slot.is_some()
            || self.next_priority_slot.is_some()
            || !self.added_load_after.is_empty()
            || !self.removed_load_after.is_empty()
            || !self.added_load_before.is_empty()
            || !self.removed_load_before.is_empty()
            || !self.added_override_domains.is_empty()
            || !self.removed_override_domains.is_empty()
            || self.previous_enabled.is_some()
            || self.next_enabled.is_some()
            || self.previous_locked.is_some()
            || self.next_locked.is_some()
            || self.conflict_resolution_domain.is_some()
    }

    /// 校验该增量操作的结构完整性与状态转换约束。
    pub fn validate(&self) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        validate_mod_id_checked(&self.mod_id)?;
        validate_bounded_text(
            "operation.rationale",
            &self.rationale,
            1,
            MAX_RATIONALE_LEN,
            |reason| ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason,
            },
        )?;

        for dep in self
            .added_load_after
            .iter()
            .chain(self.removed_load_after.iter())
            .chain(self.added_load_before.iter())
            .chain(self.removed_load_before.iter())
        {
            validate_mod_id_checked(dep)?;
            if dep == &self.mod_id {
                return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                    mod_id: self.mod_id.clone(),
                    reason: String::from("constraint delta cannot reference self"),
                });
            }
        }
        if !self.added_load_after.is_disjoint(&self.removed_load_after) {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason: String::from("added_load_after and removed_load_after must be disjoint"),
            });
        }
        if !self
            .added_load_before
            .is_disjoint(&self.removed_load_before)
        {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason: String::from("added_load_before and removed_load_before must be disjoint"),
            });
        }
        for domain in self
            .added_override_domains
            .iter()
            .chain(self.removed_override_domains.iter())
        {
            validate_load_order_override_domain(domain)?;
        }
        if !self
            .added_override_domains
            .is_disjoint(&self.removed_override_domains)
        {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason: String::from(
                    "added_override_domains and removed_override_domains must be disjoint",
                ),
            });
        }
        if self.previous_priority_slot.is_some() != self.next_priority_slot.is_some() {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason: String::from(
                    "previous_priority_slot and next_priority_slot must both be set or both None",
                ),
            });
        }
        if self.previous_enabled.is_some() != self.next_enabled.is_some() {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason: String::from(
                    "previous_enabled and next_enabled must both be set or both None",
                ),
            });
        }
        if self.previous_locked.is_some() != self.next_locked.is_some() {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason: String::from(
                    "previous_locked and next_locked must both be set or both None",
                ),
            });
        }

        match self.op_kind {
            ModLoadOrderDeltaOpKind::Insert => {
                let Some(entry) = &self.inserted_entry else {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Insert operation requires inserted_entry"),
                    });
                };
                if self.removed_entry.is_some() || self.has_field_mutations() {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Insert operation cannot carry other mutation fields"),
                    });
                }
                if entry.mod_id != self.mod_id {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: format!(
                            "inserted_entry.mod_id `{}` mismatches operation mod_id `{}`",
                            entry.mod_id, self.mod_id
                        ),
                    });
                }
                entry.validate()?;
            }
            ModLoadOrderDeltaOpKind::Remove => {
                let Some(entry) = &self.removed_entry else {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Remove operation requires removed_entry"),
                    });
                };
                if self.inserted_entry.is_some() || self.has_field_mutations() {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Remove operation cannot carry other mutation fields"),
                    });
                }
                if entry.mod_id != self.mod_id {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: format!(
                            "removed_entry.mod_id `{}` mismatches operation mod_id `{}`",
                            entry.mod_id, self.mod_id
                        ),
                    });
                }
                entry.validate()?;
            }
            ModLoadOrderDeltaOpKind::Reorder => {
                if self.inserted_entry.is_some()
                    || self.removed_entry.is_some()
                    || self.conflict_resolution_domain.is_some()
                {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Reorder cannot carry inserted_entry, removed_entry, or conflict_resolution_domain",
                        ),
                    });
                }
                let has_slot_change = matches!(
                    (self.previous_priority_slot, self.next_priority_slot),
                    (Some(prev), Some(next)) if prev != next
                );
                let has_constraint_change = !self.added_load_after.is_empty()
                    || !self.removed_load_after.is_empty()
                    || !self.added_load_before.is_empty()
                    || !self.removed_load_before.is_empty();
                if !has_slot_change && !has_constraint_change {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Reorder must change priority_slot or load_after/load_before constraints",
                        ),
                    });
                }
            }
            ModLoadOrderDeltaOpKind::PinTop => {
                if self.inserted_entry.is_some()
                    || self.removed_entry.is_some()
                    || self.conflict_resolution_domain.is_some()
                {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "PinTop cannot carry inserted_entry, removed_entry, or conflict_resolution_domain",
                        ),
                    });
                }
                let (Some(prev), Some(next)) =
                    (self.previous_priority_slot, self.next_priority_slot)
                else {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "PinTop requires previous_priority_slot and next_priority_slot",
                        ),
                    });
                };
                if next > prev {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: format!(
                            "PinTop next_priority_slot ({next}) must be <= previous_priority_slot ({prev})"
                        ),
                    });
                }
            }
            ModLoadOrderDeltaOpKind::Disable => {
                if self.inserted_entry.is_some()
                    || self.removed_entry.is_some()
                    || self.conflict_resolution_domain.is_some()
                {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Disable cannot carry inserted_entry, removed_entry, or conflict_resolution_domain",
                        ),
                    });
                }
                if self.previous_enabled != Some(true) || self.next_enabled != Some(false) {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Disable requires previous_enabled=Some(true) and next_enabled=Some(false)",
                        ),
                    });
                }
            }
            ModLoadOrderDeltaOpKind::ConflictOverride => {
                if self.inserted_entry.is_some() || self.removed_entry.is_some() {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "ConflictOverride cannot carry inserted_entry or removed_entry",
                        ),
                    });
                }
                let Some(domain) = &self.conflict_resolution_domain else {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "ConflictOverride requires conflict_resolution_domain",
                        ),
                    });
                };
                validate_load_order_override_domain(domain)?;
            }
        }

        Ok(())
    }
}

/// 加载顺序预检冲突类型分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLoadOrderConflictKind {
    /// 存在循环依赖（A 依赖 B 且 B 依赖 A）。
    CircularDependency,
    /// 缺失前置依赖（前置 Mod 不存在或已被禁用）。
    MissingPrerequisite,
    /// 锁定槽位被非授权篡改。
    LockedSlotTampered,
    /// 多个启用 Mod 声明了相同的覆盖域标签。
    OverrideDomainConflict,
}

impl ModLoadOrderConflictKind {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CircularDependency => "CircularDependency",
            Self::MissingPrerequisite => "MissingPrerequisite",
            Self::LockedSlotTampered => "LockedSlotTampered",
            Self::OverrideDomainConflict => "OverrideDomainConflict",
        }
    }

    fn parse_exact(raw: &str) -> Result<Self, ModLoadOrderDeltaPatchStoreError> {
        match raw {
            "CircularDependency" => Ok(Self::CircularDependency),
            "MissingPrerequisite" => Ok(Self::MissingPrerequisite),
            "LockedSlotTampered" => Ok(Self::LockedSlotTampered),
            "OverrideDomainConflict" => Ok(Self::OverrideDomainConflict),
            other => Err(ModLoadOrderDeltaPatchStoreError::JsonCodec {
                context: String::from("ModLoadOrderConflictKind"),
                message: format!("unknown ModLoadOrderConflictKind `{other}`"),
            }),
        }
    }
}

/// 结构化加载顺序冲突审计发现记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderConflictFinding {
    /// 冲突类型分类。
    pub kind: ModLoadOrderConflictKind,
    /// 稳定机器可读诊断码（如 `LOAD_ORDER_CYCLE`、`LOCKED_SLOT_TAMPERED`）。
    pub code: String,
    /// 主关联 Mod ID。
    pub mod_id: String,
    /// 对端关联 Mod ID（如被依赖项或冲突竞争方）。
    pub related_mod_id: Option<String>,
    /// 关联覆盖域标签（覆盖域冲突时填充）。
    pub domain: Option<String>,
    /// 详细说明。
    pub detail: String,
    /// 是否属于阻断性发现。
    pub blocking: bool,
}

impl ModLoadOrderConflictFinding {
    /// 校验冲突审计发现字段合法性。
    pub fn validate(&self) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        validate_bounded_text("finding.code", &self.code, 1, 128, |reason| {
            ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit { reason }
        })?;
        validate_mod_id_checked(&self.mod_id)?;
        if let Some(related) = &self.related_mod_id {
            validate_mod_id_checked(related)?;
        }
        if let Some(domain) = &self.domain {
            validate_load_order_override_domain(domain)?;
        }
        validate_bounded_text(
            "finding.detail",
            &self.detail,
            1,
            MAX_FINDING_LEN,
            |reason| ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit { reason },
        )?;
        Ok(())
    }
}

/// 加载顺序补丁预检综合风险等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLoadOrderRiskLevel {
    /// 清洁无冲突且无覆盖域仲裁。
    Clean,
    /// 仅含非阻断告警或一般重排。
    Advisory,
    /// 含已声明的冲突解决覆写（需对应覆写审批）。
    ConflictResolved,
    /// 存在阻断性冲突（循环依赖、缺失前置或锁定槽位篡改等）。
    Blocked,
}

impl ModLoadOrderRiskLevel {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Advisory => "Advisory",
            Self::ConflictResolved => "ConflictResolved",
            Self::Blocked => "Blocked",
        }
    }

    fn parse_exact(raw: &str) -> Result<Self, ModLoadOrderDeltaPatchStoreError> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Advisory" => Ok(Self::Advisory),
            "ConflictResolved" => Ok(Self::ConflictResolved),
            "Blocked" => Ok(Self::Blocked),
            other => Err(ModLoadOrderDeltaPatchStoreError::JsonCodec {
                context: String::from("ModLoadOrderRiskLevel"),
                message: format!("unknown ModLoadOrderRiskLevel `{other}`"),
            }),
        }
    }
}

/// 加载顺序增量补丁审批裁决状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLoadOrderApprovalVerdict {
    /// 常规审批通过（无阻断发现且无冲突覆写）。
    Approved,
    /// 已显式审批冲突解决覆写并放行。
    ApprovedWithConflictOverride,
    /// 等待人工复核。
    PendingReview,
    /// 预检或冲突裁决拒绝。
    Rejected,
}

impl ModLoadOrderApprovalVerdict {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::ApprovedWithConflictOverride => "ApprovedWithConflictOverride",
            Self::PendingReview => "PendingReview",
            Self::Rejected => "Rejected",
        }
    }

    fn parse_exact(raw: &str) -> Result<Self, ModLoadOrderDeltaPatchStoreError> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "ApprovedWithConflictOverride" => Ok(Self::ApprovedWithConflictOverride),
            "PendingReview" => Ok(Self::PendingReview),
            "Rejected" => Ok(Self::Rejected),
            other => Err(ModLoadOrderDeltaPatchStoreError::JsonCodec {
                context: String::from("ModLoadOrderApprovalVerdict"),
                message: format!("unknown ModLoadOrderApprovalVerdict `{other}`"),
            }),
        }
    }
}

/// Mod 加载顺序增量补丁的冲突审计与预检结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderPreflightAudit {
    /// 审计执行者或策略管线标识。
    pub auditor_id: String,
    /// 确定性逻辑审计纪元（非墙上时钟）。
    pub audit_epoch: u64,
    /// 综合风险等级。
    pub risk_level: ModLoadOrderRiskLevel,
    /// 审批裁决状态。
    pub approval_verdict: ModLoadOrderApprovalVerdict,
    /// 显式审批放行的冲突覆盖域标签集合。
    pub approved_override_domains: BTreeSet<String>,
    /// 冲突审计发现列表（规范升序）。
    pub findings: Vec<ModLoadOrderConflictFinding>,
    /// 非阻断告警信息列表。
    pub warnings: Vec<String>,
    /// 统计：`Insert` 操作数。
    pub inserted_count: u32,
    /// 统计：`Reorder` 操作数。
    pub reordered_count: u32,
    /// 统计：`PinTop` 操作数。
    pub pinned_top_count: u32,
    /// 统计：`Disable` 操作数。
    pub disabled_count: u32,
    /// 统计：`Remove` 操作数。
    pub removed_count: u32,
    /// 统计：`ConflictOverride` 操作数。
    pub conflict_override_count: u32,
    /// 统计：阻断性发现总数。
    pub blocking_count: u32,
}

impl ModLoadOrderPreflightAudit {
    /// 根据补丁操作列表、显式审批覆盖域与冲突发现确定性派生预检审计记录。
    #[allow(clippy::too_many_arguments)]
    pub fn from_operations(
        auditor_id: impl Into<String>,
        audit_epoch: u64,
        operations: &[ModLoadOrderDeltaOp],
        approved_override_domains: BTreeSet<String>,
        mut findings: Vec<ModLoadOrderConflictFinding>,
        warnings: Vec<String>,
        approval_verdict: ModLoadOrderApprovalVerdict,
    ) -> Result<Self, ModLoadOrderDeltaPatchStoreError> {
        let mut inserted_count = 0_u32;
        let mut reordered_count = 0_u32;
        let mut pinned_top_count = 0_u32;
        let mut disabled_count = 0_u32;
        let mut removed_count = 0_u32;
        let mut conflict_override_count = 0_u32;

        for op in operations {
            match op.op_kind {
                ModLoadOrderDeltaOpKind::Insert => inserted_count += 1,
                ModLoadOrderDeltaOpKind::Reorder => reordered_count += 1,
                ModLoadOrderDeltaOpKind::PinTop => pinned_top_count += 1,
                ModLoadOrderDeltaOpKind::Disable => disabled_count += 1,
                ModLoadOrderDeltaOpKind::Remove => removed_count += 1,
                ModLoadOrderDeltaOpKind::ConflictOverride => conflict_override_count += 1,
            }
        }

        findings.sort();
        let blocking_count = findings.iter().filter(|f| f.blocking).count() as u32;
        let risk_level = if blocking_count > 0 {
            ModLoadOrderRiskLevel::Blocked
        } else if conflict_override_count > 0 {
            ModLoadOrderRiskLevel::ConflictResolved
        } else if !findings.is_empty() || !warnings.is_empty() {
            ModLoadOrderRiskLevel::Advisory
        } else {
            ModLoadOrderRiskLevel::Clean
        };

        let audit = Self {
            auditor_id: auditor_id.into(),
            audit_epoch,
            risk_level,
            approval_verdict,
            approved_override_domains,
            findings,
            warnings,
            inserted_count,
            reordered_count,
            pinned_top_count,
            disabled_count,
            removed_count,
            conflict_override_count,
            blocking_count,
        };
        audit.validate_against_operations(operations)?;
        Ok(audit)
    }

    /// 校验审计记录与操作列表的一致性及审批裁决逻辑约束。
    pub fn validate_against_operations(
        &self,
        operations: &[ModLoadOrderDeltaOp],
    ) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        validate_bounded_text(
            "preflight_audit.auditor_id",
            &self.auditor_id,
            1,
            MAX_AUDITOR_ID_LEN,
            |reason| ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit { reason },
        )?;
        if self.findings.len() > MAX_FINDINGS_COUNT {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: MAX_FINDINGS_COUNT,
            });
        }
        if self.warnings.len() > MAX_FINDINGS_COUNT {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.warnings",
                actual: self.warnings.len(),
                max_allowed: MAX_FINDINGS_COUNT,
            });
        }
        for domain in &self.approved_override_domains {
            validate_load_order_override_domain(domain)?;
        }
        let mut prev_finding: Option<&ModLoadOrderConflictFinding> = None;
        for finding in &self.findings {
            finding.validate()?;
            if let Some(prev) = prev_finding
                && prev > finding
            {
                return Err(ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit {
                    reason: String::from(
                        "preflight_audit.findings must be sorted in canonical ascending order",
                    ),
                });
            }
            prev_finding = Some(finding);
        }
        for warning in &self.warnings {
            validate_bounded_text(
                "preflight_audit.warnings",
                warning,
                1,
                MAX_FINDING_LEN,
                |reason| ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit { reason },
            )?;
        }

        let mut expected_inserted = 0_u32;
        let mut expected_reordered = 0_u32;
        let mut expected_pinned = 0_u32;
        let mut expected_disabled = 0_u32;
        let mut expected_removed = 0_u32;
        let mut expected_overrides = 0_u32;
        for op in operations {
            match op.op_kind {
                ModLoadOrderDeltaOpKind::Insert => expected_inserted += 1,
                ModLoadOrderDeltaOpKind::Reorder => expected_reordered += 1,
                ModLoadOrderDeltaOpKind::PinTop => expected_pinned += 1,
                ModLoadOrderDeltaOpKind::Disable => expected_disabled += 1,
                ModLoadOrderDeltaOpKind::Remove => expected_removed += 1,
                ModLoadOrderDeltaOpKind::ConflictOverride => expected_overrides += 1,
            }
        }
        let expected_blocking = self.findings.iter().filter(|f| f.blocking).count() as u32;

        if self.inserted_count != expected_inserted
            || self.reordered_count != expected_reordered
            || self.pinned_top_count != expected_pinned
            || self.disabled_count != expected_disabled
            || self.removed_count != expected_removed
            || self.conflict_override_count != expected_overrides
            || self.blocking_count != expected_blocking
        {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit {
                reason: format!(
                    "audit stats mismatch: expected ins={expected_inserted}, reord={expected_reordered}, pin={expected_pinned}, dis={expected_disabled}, rem={expected_removed}, ovr={expected_overrides}, blk={expected_blocking}; found ins={}, reord={}, pin={}, dis={}, rem={}, ovr={}, blk={}",
                    self.inserted_count,
                    self.reordered_count,
                    self.pinned_top_count,
                    self.disabled_count,
                    self.removed_count,
                    self.conflict_override_count,
                    self.blocking_count
                ),
            });
        }

        if self.blocking_count > 0 {
            if self.risk_level != ModLoadOrderRiskLevel::Blocked {
                return Err(ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit {
                    reason: String::from(
                        "risk_level must be Blocked when blocking findings are present",
                    ),
                });
            }
            if matches!(
                self.approval_verdict,
                ModLoadOrderApprovalVerdict::Approved
                    | ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride
            ) {
                return Err(ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit {
                    reason: String::from(
                        "patch with blocking findings cannot have an Approved verdict",
                    ),
                });
            }
        }

        if self.approval_verdict == ModLoadOrderApprovalVerdict::Approved
            && self.conflict_override_count > 0
        {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit {
                reason: String::from(
                    "patch with ConflictOverride operations requires ApprovedWithConflictOverride, PendingReview, or Rejected",
                ),
            });
        }

        if self.approval_verdict == ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride {
            for op in operations {
                if op.op_kind == ModLoadOrderDeltaOpKind::ConflictOverride
                    && let Some(domain) = &op.conflict_resolution_domain
                    && !self.approved_override_domains.contains(domain)
                {
                    return Err(ModLoadOrderDeltaPatchStoreError::InvalidPreflightAudit {
                        reason: format!(
                            "conflict override domain `{domain}` for mod `{}` is missing from approved_override_domains",
                            op.mod_id
                        ),
                    });
                }
            }
        }

        Ok(())
    }
}

/// 持久化的 Mod 加载顺序增量补丁与冲突解析审计快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaPatchSnapshot {
    /// 模式版本号。
    pub schema_version: u32,
    /// 单调递增逻辑快照序号（>= 1）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（>= 1，对应加载顺序演进代次）。
    pub logical_patch_version: u64,
    /// 唯一补丁标识符。
    pub patch_id: String,
    /// 变更前基线加载顺序的 64 位小写 BLAKE3 摘要。
    pub base_order_blake3_hex: String,
    /// 变更后目标加载顺序的 64 位小写 BLAKE3 摘要。
    pub target_order_blake3_hex: String,
    /// 变更前基线 Mod 加载顺序映射表（按 `mod_id` 升序）。
    pub baseline_entries: BTreeMap<String, ModLoadOrderEntry>,
    /// 规范升序排列（按 `mod_id`）的增量补丁操作列表。
    pub operations: Vec<ModLoadOrderDeltaOp>,
    /// 冲突审计与预检结果。
    pub preflight_audit: ModLoadOrderPreflightAudit,
    /// 规范有序标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展键值元数据（按 key 升序）。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 十六进制摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体域隔离 BLAKE3 十六进制摘要。
    pub content_blake3_hex: String,
}

impl ModLoadOrderDeltaPatchSnapshot {
    /// 构造带自动计算双层域隔离 BLAKE3 摘要的新快照（无附加标签与元数据）。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        base_order_blake3_hex: impl Into<String>,
        target_order_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModLoadOrderEntry>,
        operations: Vec<ModLoadOrderDeltaOp>,
        preflight_audit: ModLoadOrderPreflightAudit,
    ) -> Result<Self, ModLoadOrderDeltaPatchStoreError> {
        Self::with_metadata(
            snapshot_seq,
            logical_patch_version,
            patch_id,
            base_order_blake3_hex,
            target_order_blake3_hex,
            baseline_entries,
            operations,
            preflight_audit,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带自定义标签与扩展元数据的新快照，自动规范排序操作列表并计算双层域隔离 BLAKE3 摘要。
    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        base_order_blake3_hex: impl Into<String>,
        target_order_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModLoadOrderEntry>,
        mut operations: Vec<ModLoadOrderDeltaOp>,
        mut preflight_audit: ModLoadOrderPreflightAudit,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModLoadOrderDeltaPatchStoreError> {
        operations.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));
        preflight_audit.findings.sort();

        let mut snapshot = Self {
            schema_version: MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            logical_patch_version,
            patch_id: patch_id.into(),
            base_order_blake3_hex: base_order_blake3_hex.into(),
            target_order_blake3_hex: target_order_blake3_hex.into(),
            baseline_entries,
            operations,
            preflight_audit,
            tags,
            metadata,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算业务载荷域隔离 BLAKE3 摘要（32 字节）。
    #[must_use]
    pub fn compute_payload_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_LOAD_ORDER_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_order_blake3_hex);
        hash_str(&mut hasher, &self.target_order_blake3_hex);
        hash_usize(&mut hasher, self.baseline_entries.len());
        for (key, entry) in &self.baseline_entries {
            hash_str(&mut hasher, key);
            hash_load_order_entry(&mut hasher, entry);
        }
        hash_usize(&mut hasher, self.operations.len());
        for op in &self.operations {
            hash_delta_op(&mut hasher, op);
        }
        hash_preflight_audit(&mut hasher, &self.preflight_audit);
        *hasher.finalize().as_bytes()
    }

    /// 计算业务载荷域隔离 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        encode_hex(&self.compute_payload_digest())
    }

    /// 计算存储信封整体域隔离 BLAKE3 摘要（32 字节）。
    #[must_use]
    pub fn compute_content_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_LOAD_ORDER_DELTA_PATCH_ENVELOPE_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.snapshot_seq);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.patch_id);
        hash_usize(&mut hasher, self.tags.len());
        for tag in &self.tags {
            hash_str(&mut hasher, tag);
        }
        hash_usize(&mut hasher, self.metadata.len());
        for (key, value) in &self.metadata {
            hash_str(&mut hasher, key);
            hash_str(&mut hasher, value);
        }
        hash_str(&mut hasher, &self.payload_blake3_hex);
        *hasher.finalize().as_bytes()
    }

    /// 计算存储信封整体域隔离 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        encode_hex(&self.compute_content_digest())
    }

    /// 执行完整结构、规范排序、语义约束与双层域隔离 BLAKE3 摘要校验。
    pub fn validate(&self) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        if self.schema_version != MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION {
            return Err(ModLoadOrderDeltaPatchStoreError::UnsupportedSchemaVersion {
                kind: "mod_load_order_delta_patch_snapshot",
                found: self.schema_version,
                expected: MOD_LOAD_ORDER_DELTA_PATCH_SCHEMA_VERSION,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(
                ModLoadOrderDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: self.logical_patch_version,
                },
            );
        }
        validate_load_order_patch_id(&self.patch_id)?;
        validate_digest_hex("base_order_blake3_hex", &self.base_order_blake3_hex)?;
        validate_digest_hex("target_order_blake3_hex", &self.target_order_blake3_hex)?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        if self.baseline_entries.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_BASELINE_ENTRIES {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "baseline_entries",
                actual: self.baseline_entries.len(),
                max_allowed: MOD_LOAD_ORDER_DELTA_PATCH_MAX_BASELINE_ENTRIES,
            });
        }
        if self.operations.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_OPERATIONS {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "operations",
                actual: self.operations.len(),
                max_allowed: MOD_LOAD_ORDER_DELTA_PATCH_MAX_OPERATIONS,
            });
        }

        for (key, entry) in &self.baseline_entries {
            if key != &entry.mod_id {
                return Err(ModLoadOrderDeltaPatchStoreError::InvalidBaselineEntry {
                    mod_id: key.clone(),
                    reason: format!(
                        "baseline map key `{key}` does not match entry.mod_id `{}`",
                        entry.mod_id
                    ),
                });
            }
            entry.validate()?;
        }

        let mut seen_mods = BTreeSet::new();
        let mut prev_mod: Option<&str> = None;
        for op in &self.operations {
            if !seen_mods.insert(op.mod_id.as_str()) {
                return Err(ModLoadOrderDeltaPatchStoreError::DuplicatePatchOperation {
                    mod_id: op.mod_id.clone(),
                });
            }
            if let Some(prev) = prev_mod
                && prev >= op.mod_id.as_str()
            {
                return Err(ModLoadOrderDeltaPatchStoreError::OperationsNotCanonical {
                    context: "operations",
                    previous: prev.to_owned(),
                    out_of_order: op.mod_id.clone(),
                });
            }
            prev_mod = Some(op.mod_id.as_str());
            op.validate()?;
        }

        self.preflight_audit
            .validate_against_operations(&self.operations)?;

        if self.tags.len() > MAX_TAG_COUNT {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "tags",
                actual: self.tags.len(),
                max_allowed: MAX_TAG_COUNT,
            });
        }
        for tag in &self.tags {
            validate_bounded_text("tags", tag, 1, MAX_TAG_LEN, |reason| {
                ModLoadOrderDeltaPatchStoreError::InvalidMetadataField {
                    field: "tags",
                    reason,
                }
            })?;
        }
        if self.metadata.len() > MAX_METADATA_COUNT {
            return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
                field: "metadata",
                actual: self.metadata.len(),
                max_allowed: MAX_METADATA_COUNT,
            });
        }
        for (key, value) in &self.metadata {
            validate_bounded_text("metadata.key", key, 1, MAX_METADATA_KEY_LEN, |reason| {
                ModLoadOrderDeltaPatchStoreError::InvalidMetadataField {
                    field: "metadata.key",
                    reason,
                }
            })?;
            validate_bounded_text(
                "metadata.value",
                value,
                0,
                MAX_METADATA_VALUE_LEN,
                |reason| ModLoadOrderDeltaPatchStoreError::InvalidMetadataField {
                    field: "metadata.value",
                    reason,
                },
            )?;
        }

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(ModLoadOrderDeltaPatchStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} payload", self.snapshot_seq),
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(ModLoadOrderDeltaPatchStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} envelope", self.snapshot_seq),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }

        Ok(())
    }

    /// 确定性模拟将 `operations` 应用到 `baseline_entries` 后的目标加载顺序表（含锁定槽位保护）。
    pub fn preview_resulting_load_order(
        &self,
    ) -> Result<BTreeMap<String, ModLoadOrderEntry>, ModLoadOrderDeltaPatchStoreError> {
        self.validate()?;
        let mut staged = self.baseline_entries.clone();
        for op in &self.operations {
            match op.op_kind {
                ModLoadOrderDeltaOpKind::Insert => {
                    if staged.contains_key(&op.mod_id) {
                        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from("cannot Insert mod: already present in baseline"),
                        });
                    }
                    if let Some(entry) = &op.inserted_entry {
                        staged.insert(op.mod_id.clone(), entry.clone());
                    }
                }
                ModLoadOrderDeltaOpKind::Remove => {
                    let Some(existing) = staged.get(&op.mod_id) else {
                        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from("cannot Remove mod: absent in baseline"),
                        });
                    };
                    if existing.locked {
                        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from("cannot Remove locked mod without override"),
                        });
                    }
                    if op.removed_entry.as_ref() != Some(existing) {
                        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from(
                                "removed_entry snapshot does not match baseline entry",
                            ),
                        });
                    }
                    staged.remove(&op.mod_id);
                }
                ModLoadOrderDeltaOpKind::Reorder
                | ModLoadOrderDeltaOpKind::PinTop
                | ModLoadOrderDeltaOpKind::Disable
                | ModLoadOrderDeltaOpKind::ConflictOverride => {
                    let Some(entry) = staged.get_mut(&op.mod_id) else {
                        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: format!(
                                "cannot apply {} to mod `{}`: absent in baseline",
                                op.op_kind.as_str(),
                                op.mod_id
                            ),
                        });
                    };
                    if entry.locked && op.op_kind != ModLoadOrderDeltaOpKind::ConflictOverride {
                        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: format!(
                                "cannot apply {} to locked mod `{}` without ConflictOverride",
                                op.op_kind.as_str(),
                                op.mod_id
                            ),
                        });
                    }
                    if let (Some(prev), Some(next)) =
                        (op.previous_priority_slot, op.next_priority_slot)
                    {
                        if entry.priority_slot != prev {
                            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                                mod_id: op.mod_id.clone(),
                                reason: format!(
                                    "previous_priority_slot ({prev}) does not match baseline ({})",
                                    entry.priority_slot
                                ),
                            });
                        }
                        entry.priority_slot = next;
                    }
                    if let (Some(prev), Some(next)) = (op.previous_enabled, op.next_enabled) {
                        if entry.enabled != prev {
                            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                                mod_id: op.mod_id.clone(),
                                reason: format!(
                                    "previous_enabled ({prev}) does not match baseline ({})",
                                    entry.enabled
                                ),
                            });
                        }
                        entry.enabled = next;
                    }
                    if let (Some(prev), Some(next)) = (op.previous_locked, op.next_locked) {
                        if entry.locked != prev {
                            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                                mod_id: op.mod_id.clone(),
                                reason: format!(
                                    "previous_locked ({prev}) does not match baseline ({})",
                                    entry.locked
                                ),
                            });
                        }
                        entry.locked = next;
                    }
                    apply_string_set_delta(
                        &op.mod_id,
                        "load_after",
                        &op.added_load_after,
                        &op.removed_load_after,
                        &mut entry.load_after,
                    )?;
                    apply_string_set_delta(
                        &op.mod_id,
                        "load_before",
                        &op.added_load_before,
                        &op.removed_load_before,
                        &mut entry.load_before,
                    )?;
                    apply_string_set_delta(
                        &op.mod_id,
                        "override_domains",
                        &op.added_override_domains,
                        &op.removed_override_domains,
                        &mut entry.override_domains,
                    )?;
                    entry.validate()?;
                }
            }
        }
        Ok(staged)
    }

    /// 按 `mod_id` 检索本快照中的增量补丁操作。
    #[must_use]
    pub fn find_operation(&self, mod_id: &str) -> Option<&ModLoadOrderDeltaOp> {
        self.operations.iter().find(|op| op.mod_id == mod_id)
    }

    /// 序列化为规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, ModLoadOrderDeltaPatchStoreError> {
        to_canonical_mod_load_order_delta_patch_snapshot_ron(self)
    }

    /// 序列化为规范 LF 结尾 RON 并写入复用缓冲区。
    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        to_canonical_mod_load_order_delta_patch_snapshot_ron_into(self, out)
    }

    /// 序列化为规范 LF 结尾 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, ModLoadOrderDeltaPatchStoreError> {
        to_canonical_mod_load_order_delta_patch_snapshot_json(self)
    }

    /// 序列化为规范 LF 结尾 JSON 并写入复用缓冲区。
    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        to_canonical_mod_load_order_delta_patch_snapshot_json_into(self, out)
    }
}

/// 确定性审计加载顺序表中的缺失前置、循环依赖与覆盖域冲突，按规范升序返回全部发现。
#[must_use]
pub fn audit_load_order_conflicts(
    entries: &BTreeMap<String, ModLoadOrderEntry>,
) -> Vec<ModLoadOrderConflictFinding> {
    let mut findings = Vec::new();

    // 1. 缺失前置依赖检测（针对启用 Mod 的 load_after 约束）
    for (mod_id, entry) in entries {
        if !entry.enabled {
            continue;
        }
        for dep in &entry.load_after {
            match entries.get(dep) {
                None => findings.push(ModLoadOrderConflictFinding {
                    kind: ModLoadOrderConflictKind::MissingPrerequisite,
                    code: String::from("LOAD_ORDER_MISSING_PREREQUISITE"),
                    mod_id: mod_id.clone(),
                    related_mod_id: Some(dep.clone()),
                    domain: None,
                    detail: format!("mod `{mod_id}` requires missing prerequisite `{dep}`"),
                    blocking: true,
                }),
                Some(dep_entry) if !dep_entry.enabled => {
                    findings.push(ModLoadOrderConflictFinding {
                        kind: ModLoadOrderConflictKind::MissingPrerequisite,
                        code: String::from("LOAD_ORDER_DISABLED_PREREQUISITE"),
                        mod_id: mod_id.clone(),
                        related_mod_id: Some(dep.clone()),
                        domain: None,
                        detail: format!("mod `{mod_id}` requires disabled prerequisite `{dep}`"),
                        blocking: true,
                    });
                }
                Some(_) => {}
            }
        }
    }

    // 2. 循环依赖检测（确定性 Kahn 拓扑剥离）
    let mut enabled_nodes: BTreeSet<&str> = BTreeSet::new();
    for (id, entry) in entries {
        if entry.enabled {
            enabled_nodes.insert(id.as_str());
        }
    }
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    for &node in &enabled_nodes {
        adj.insert(node, BTreeSet::new());
        indegree.insert(node, 0);
    }
    for (&node, entry) in enabled_nodes
        .iter()
        .filter_map(|id| entries.get(*id).map(|e| (id, e)))
    {
        for dep in &entry.load_after {
            if enabled_nodes.contains(dep.as_str())
                && let Some(targets) = adj.get_mut(dep.as_str())
                && targets.insert(node)
                && let Some(deg) = indegree.get_mut(node)
            {
                *deg += 1;
            }
        }
        for target in &entry.load_before {
            if enabled_nodes.contains(target.as_str())
                && let Some(targets) = adj.get_mut(node)
                && targets.insert(target.as_str())
                && let Some(deg) = indegree.get_mut(target.as_str())
            {
                *deg += 1;
            }
        }
    }

    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(&node, &deg)| (deg == 0).then_some(node))
        .collect();
    let mut visited = 0_usize;
    while let Some(node) = ready.pop_first() {
        visited += 1;
        if let Some(targets) = adj.get(node) {
            for &next in targets {
                if let Some(deg) = indegree.get_mut(next) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(next);
                    }
                }
            }
        }
    }
    if visited < enabled_nodes.len() {
        for (&node, &deg) in &indegree {
            if deg > 0 {
                findings.push(ModLoadOrderConflictFinding {
                    kind: ModLoadOrderConflictKind::CircularDependency,
                    code: String::from("LOAD_ORDER_CIRCULAR_DEPENDENCY"),
                    mod_id: node.to_owned(),
                    related_mod_id: None,
                    domain: None,
                    detail: format!("mod `{node}` participates in a load-order dependency cycle"),
                    blocking: true,
                });
            }
        }
    }

    // 3. 覆盖域冲突检测（多个启用 Mod 声明同一覆盖域标签）
    let mut domain_owners: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (mod_id, entry) in entries {
        if !entry.enabled {
            continue;
        }
        for domain in &entry.override_domains {
            domain_owners
                .entry(domain.as_str())
                .or_default()
                .push(mod_id.as_str());
        }
    }
    for (domain, owners) in domain_owners {
        if owners.len() > 1 {
            let primary = owners[0];
            for &contender in &owners[1..] {
                findings.push(ModLoadOrderConflictFinding {
                    kind: ModLoadOrderConflictKind::OverrideDomainConflict,
                    code: String::from("LOAD_ORDER_OVERRIDE_DOMAIN_CONFLICT"),
                    mod_id: primary.to_owned(),
                    related_mod_id: Some(contender.to_owned()),
                    domain: Some(domain.to_owned()),
                    detail: format!(
                        "override domain `{domain}` is contested by `{primary}` and `{contender}`"
                    ),
                    blocking: false,
                });
            }
        }
    }

    findings.sort();
    findings
}

/// 两版快照之间单项 Mod 补丁操作的差异类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLoadOrderDeltaPatchDiffKind {
    /// 目标版本新增该 Mod 的补丁操作。
    Added,
    /// 目标版本移除了该 Mod 的补丁操作。
    Removed,
    /// 两版均存在该 Mod 的补丁操作但内容发生变化。
    Modified,
}

impl ModLoadOrderDeltaPatchDiffKind {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

/// 单个 Mod 增量操作在两版快照间的结构化差异条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderOpDiff {
    /// 对应 Mod ID。
    pub mod_id: String,
    /// 差异类型。
    pub kind: ModLoadOrderDeltaPatchDiffKind,
    /// 变更前操作类型。
    pub before_op: Option<ModLoadOrderDeltaOpKind>,
    /// 变更后操作类型。
    pub after_op: Option<ModLoadOrderDeltaOpKind>,
    /// 变更前目标优先级槽位。
    pub before_next_slot: Option<u32>,
    /// 变更后目标优先级槽位。
    pub after_next_slot: Option<u32>,
    /// 冲突覆盖域是否发生变化。
    pub conflict_domain_changed: bool,
}

/// 两版 Mod 加载顺序增量补丁快照的结构化差异审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLoadOrderDeltaPatchDiff {
    /// 源快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 源快照逻辑补丁版本号。
    pub from_logical_patch_version: u64,
    /// 目标快照逻辑补丁版本号。
    pub to_logical_patch_version: u64,
    /// 源补丁 ID。
    pub from_patch_id: String,
    /// 目标补丁 ID。
    pub to_patch_id: String,
    /// 源快照信封摘要。
    pub from_content_blake3_hex: String,
    /// 目标快照信封摘要。
    pub to_content_blake3_hex: String,
    /// 审批裁决状态是否发生变化。
    pub approval_verdict_changed: bool,
    /// 变更前审批裁决。
    pub before_verdict: ModLoadOrderApprovalVerdict,
    /// 变更后审批裁决。
    pub after_verdict: ModLoadOrderApprovalVerdict,
    /// 综合风险等级是否发生变化。
    pub risk_level_changed: bool,
    /// 变更前综合风险等级。
    pub before_risk: ModLoadOrderRiskLevel,
    /// 变更后综合风险等级。
    pub after_risk: ModLoadOrderRiskLevel,
    /// 阻断项数量增量（`after - before`）。
    pub blocking_count_delta: i64,
    /// 冲突覆写操作数增量（`after - before`）。
    pub conflict_override_delta: i64,
    /// 按 `mod_id` 严格升序排列的操作级差异条目。
    pub operation_diffs: Vec<ModLoadOrderOpDiff>,
    /// 新增标签集合。
    pub added_tags: BTreeSet<String>,
    /// 移除标签集合。
    pub removed_tags: BTreeSet<String>,
    /// 发生变化的元数据键集合。
    pub changed_metadata_keys: BTreeSet<String>,
    /// 差异审计报告自身域隔离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModLoadOrderDeltaPatchDiff {
    /// 判断两版快照在补丁操作、审批裁决、风险等级、标签与元数据上是否存在实质差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.approval_verdict_changed
            && !self.risk_level_changed
            && self.blocking_count_delta == 0
            && self.conflict_override_delta == 0
            && self.operation_diffs.is_empty()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
            && self.changed_metadata_keys.is_empty()
    }
}

/// 确定性计算两版 Mod 加载顺序增量补丁快照之间的结构化差异审计报告。
pub fn diff_mod_load_order_delta_patch_snapshots(
    before: &ModLoadOrderDeltaPatchSnapshot,
    after: &ModLoadOrderDeltaPatchSnapshot,
) -> Result<ModLoadOrderDeltaPatchDiff, ModLoadOrderDeltaPatchStoreError> {
    before.validate()?;
    after.validate()?;

    let before_ops: BTreeMap<&str, &ModLoadOrderDeltaOp> = before
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();
    let after_ops: BTreeMap<&str, &ModLoadOrderDeltaOp> = after
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();

    let mut all_mods = BTreeSet::new();
    for &mod_id in before_ops.keys() {
        all_mods.insert(mod_id);
    }
    for &mod_id in after_ops.keys() {
        all_mods.insert(mod_id);
    }

    let mut operation_diffs = Vec::new();
    for mod_id in all_mods {
        match (before_ops.get(mod_id), after_ops.get(mod_id)) {
            (None, Some(after_op)) => {
                operation_diffs.push(ModLoadOrderOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModLoadOrderDeltaPatchDiffKind::Added,
                    before_op: None,
                    after_op: Some(after_op.op_kind),
                    before_next_slot: None,
                    after_next_slot: after_op.next_priority_slot,
                    conflict_domain_changed: after_op.conflict_resolution_domain.is_some(),
                });
            }
            (Some(before_op), None) => {
                operation_diffs.push(ModLoadOrderOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModLoadOrderDeltaPatchDiffKind::Removed,
                    before_op: Some(before_op.op_kind),
                    after_op: None,
                    before_next_slot: before_op.next_priority_slot,
                    after_next_slot: None,
                    conflict_domain_changed: before_op.conflict_resolution_domain.is_some(),
                });
            }
            (Some(before_op), Some(after_op)) if before_op != after_op => {
                operation_diffs.push(ModLoadOrderOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModLoadOrderDeltaPatchDiffKind::Modified,
                    before_op: Some(before_op.op_kind),
                    after_op: Some(after_op.op_kind),
                    before_next_slot: before_op.next_priority_slot,
                    after_next_slot: after_op.next_priority_slot,
                    conflict_domain_changed: before_op.conflict_resolution_domain
                        != after_op.conflict_resolution_domain,
                });
            }
            _ => {}
        }
    }

    let added_tags: BTreeSet<String> = after.tags.difference(&before.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = before.tags.difference(&after.tags).cloned().collect();

    let mut all_meta_keys: BTreeSet<&str> = BTreeSet::new();
    all_meta_keys.extend(before.metadata.keys().map(String::as_str));
    all_meta_keys.extend(after.metadata.keys().map(String::as_str));
    let mut changed_metadata_keys = BTreeSet::new();
    for key in all_meta_keys {
        if before.metadata.get(key) != after.metadata.get(key) {
            changed_metadata_keys.insert(key.to_owned());
        }
    }

    let approval_verdict_changed =
        before.preflight_audit.approval_verdict != after.preflight_audit.approval_verdict;
    let risk_level_changed = before.preflight_audit.risk_level != after.preflight_audit.risk_level;
    let blocking_count_delta = i64::from(after.preflight_audit.blocking_count)
        - i64::from(before.preflight_audit.blocking_count);
    let conflict_override_delta = i64::from(after.preflight_audit.conflict_override_count)
        - i64::from(before.preflight_audit.conflict_override_count);

    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, before.snapshot_seq);
    hash_u64(&mut hasher, after.snapshot_seq);
    hash_u64(&mut hasher, before.logical_patch_version);
    hash_u64(&mut hasher, after.logical_patch_version);
    hash_str(&mut hasher, &before.patch_id);
    hash_str(&mut hasher, &after.patch_id);
    hash_str(&mut hasher, &before.content_blake3_hex);
    hash_str(&mut hasher, &after.content_blake3_hex);
    hasher.update(&[u8::from(approval_verdict_changed)]);
    hash_str(
        &mut hasher,
        before.preflight_audit.approval_verdict.as_str(),
    );
    hash_str(&mut hasher, after.preflight_audit.approval_verdict.as_str());
    hasher.update(&[u8::from(risk_level_changed)]);
    hash_str(&mut hasher, before.preflight_audit.risk_level.as_str());
    hash_str(&mut hasher, after.preflight_audit.risk_level.as_str());
    hasher.update(&blocking_count_delta.to_le_bytes());
    hasher.update(&conflict_override_delta.to_le_bytes());
    hash_usize(&mut hasher, operation_diffs.len());
    for item in &operation_diffs {
        hash_str(&mut hasher, &item.mod_id);
        hash_str(&mut hasher, item.kind.as_str());
        hash_opt_str(
            &mut hasher,
            item.before_op.map(ModLoadOrderDeltaOpKind::as_str),
        );
        hash_opt_str(
            &mut hasher,
            item.after_op.map(ModLoadOrderDeltaOpKind::as_str),
        );
        hash_opt_u32(&mut hasher, item.before_next_slot);
        hash_opt_u32(&mut hasher, item.after_next_slot);
        hasher.update(&[u8::from(item.conflict_domain_changed)]);
    }
    hash_usize(&mut hasher, added_tags.len());
    for tag in &added_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, removed_tags.len());
    for tag in &removed_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, changed_metadata_keys.len());
    for key in &changed_metadata_keys {
        hash_str(&mut hasher, key);
    }
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

    Ok(ModLoadOrderDeltaPatchDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_logical_patch_version: before.logical_patch_version,
        to_logical_patch_version: after.logical_patch_version,
        from_patch_id: before.patch_id.clone(),
        to_patch_id: after.patch_id.clone(),
        from_content_blake3_hex: before.content_blake3_hex.clone(),
        to_content_blake3_hex: after.content_blake3_hex.clone(),
        approval_verdict_changed,
        before_verdict: before.preflight_audit.approval_verdict,
        after_verdict: after.preflight_audit.approval_verdict,
        risk_level_changed,
        before_risk: before.preflight_audit.risk_level,
        after_risk: after.preflight_audit.risk_level,
        blocking_count_delta,
        conflict_override_delta,
        operation_diffs,
        added_tags,
        removed_tags,
        changed_metadata_keys,
        diff_blake3_hex,
    })
}

/// 原子存储配置（有界历史版本环与隔离区容量上限）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchStoreConfig {
    /// 历史目录最多保留的快照版本数（`1..=256`）。
    pub max_history: usize,
    /// 隔离区最多保留的损坏文件数（`1..=256`）。
    pub max_quarantine_files: usize,
}

impl Default for ModLoadOrderDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine_files: MOD_LOAD_ORDER_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl ModLoadOrderDeltaPatchStoreConfig {
    /// 校验配置边界合法性。
    pub fn validate(&self) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        if self.max_history == 0 || self.max_history > MOD_LOAD_ORDER_DELTA_PATCH_MAX_HISTORY_LIMIT
        {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_LOAD_ORDER_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > MOD_LOAD_ORDER_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: MOD_LOAD_ORDER_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 确定性原子持久化故障注入钩子。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModLoadOrderDeltaPatchFaultInjection {
    /// 正常执行，不注入故障。
    None,
    /// 临时文件同步完成后、原子替换前注入失败（原文件完好）。
    FailBeforeReplace,
    /// `.bak` 备份落盘后、原子替换期间注入失败并触发自动回滚。
    FailDuringReplaceRollback,
    /// 模拟半写崩溃：保留 `.bak` 与残留 `.tmp`，并截断覆盖激活主文件。
    SimulateHalfWriteCrash,
}

/// 历史快照轻量摘要条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁 ID。
    pub patch_id: String,
    /// 综合风险等级。
    pub risk_level: ModLoadOrderRiskLevel,
    /// 审批裁决状态。
    pub approval_verdict: ModLoadOrderApprovalVerdict,
    /// 增量操作总数。
    pub operation_count: usize,
    /// 冲突覆写操作数。
    pub conflict_override_count: u32,
    /// 阻断性冲突发现数。
    pub blocking_count: u32,
    /// 载荷域隔离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封域隔离 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl ModLoadOrderDeltaPatchSummary {
    /// 从完整快照提取轻量摘要。
    #[must_use]
    pub fn from_snapshot(snapshot: &ModLoadOrderDeltaPatchSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            logical_patch_version: snapshot.logical_patch_version,
            patch_id: snapshot.patch_id.clone(),
            risk_level: snapshot.preflight_audit.risk_level,
            approval_verdict: snapshot.preflight_audit.approval_verdict,
            operation_count: snapshot.operations.len(),
            conflict_override_count: snapshot.preflight_audit.conflict_override_count,
            blocking_count: snapshot.preflight_audit.blocking_count,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

/// 原子保存操作完成报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchSaveReport {
    /// 本次保存并激活的逻辑序号。
    pub saved_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 本次保存的补丁 ID。
    pub patch_id: String,
    /// 替换前已激活的逻辑序号（首次保存为 `None`）。
    pub previous_active_seq: Option<u64>,
    /// 载荷域隔离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封域隔离 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 因超出 `max_history` 被确定性裁剪的历史序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
    /// 裁剪后历史目录当前保留的快照总数。
    pub retained_history_count: usize,
}

/// 确定性回滚操作完成报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchRollbackReport {
    /// 回滚前处于激活状态的逻辑序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后恢复激活的逻辑序号。
    pub restored_seq: u64,
    /// 回滚后恢复激活的逻辑补丁版本号。
    pub restored_logical_patch_version: u64,
    /// 回滚后恢复激活的补丁 ID。
    pub restored_patch_id: String,
    /// 恢复后的载荷域隔离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 恢复后的信封域隔离 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 单个被隔离损坏文件的审计记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchQuarantineRecord {
    /// 原始文件路径。
    pub original_path: String,
    /// 隔离区目标路径。
    pub quarantined_path: String,
    /// 损坏文件原始字节的 BLAKE3 十六进制摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离的结构化错误码。
    pub error_code: &'static str,
    /// 人类可读的错误详情。
    pub reason: String,
}

/// 激活快照恢复来源分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModLoadOrderDeltaPatchRecoverySource {
    /// 目录为空或从未保存过任何快照。
    Empty,
    /// 激活主文件完整有效，无需降级恢复。
    PrimaryIntact,
    /// 激活主文件损坏/缺失，已从 `.bak` 备份文件恢复。
    BackupFile,
    /// 主文件与 `.bak` 均不可用，已从历史环中最新有效快照恢复。
    LatestValidHistory,
    /// 所有候选文件均不可用，已安全降级为空状态。
    DegradedToEmpty,
}

/// 幂等启动恢复与损坏隔离报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchRecoveryReport {
    /// 激活快照最终恢复来源。
    pub active_recovery_source: ModLoadOrderDeltaPatchRecoverySource,
    /// 恢复后当前生效的逻辑序号（降级为空时为 `None`）。
    pub active_seq: Option<u64>,
    /// 被清理的残留 `.tmp` 临时文件路径列表。
    pub removed_temp_files: Vec<String>,
    /// 被清理的冗余 `.bak` 备份文件路径列表。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 成功修复的历史快照序号列表。
    pub restored_history_sequences: Vec<u64>,
    /// 被移入 `quarantine/` 的损坏文件审计记录列表。
    pub quarantined_files: Vec<ModLoadOrderDeltaPatchQuarantineRecord>,
    /// 因超出隔离区上限被裁剪的旧隔离文件名列表。
    pub pruned_quarantine_files: Vec<String>,
}

impl ModLoadOrderDeltaPatchRecoveryReport {
    /// 是否执行了任意清理、隔离或恢复动作。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.active_recovery_source,
                ModLoadOrderDeltaPatchRecoverySource::BackupFile
                    | ModLoadOrderDeltaPatchRecoverySource::LatestValidHistory
                    | ModLoadOrderDeltaPatchRecoverySource::DegradedToEmpty
            )
    }
}

/// 安全加载结果（附带可选的自愈恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchSafeLoadOutcome {
    /// 成功加载或自愈后的激活快照（若为空状态则为 `None`）。
    pub snapshot: Option<ModLoadOrderDeltaPatchSnapshot>,
    /// 若触发了损坏隔离或备份自愈，附带完整恢复报告。
    pub recovery_report: Option<ModLoadOrderDeltaPatchRecoveryReport>,
}

/// Mod 加载顺序增量补丁与冲突解析原子存储引擎。
#[derive(Debug, Clone)]
pub struct ModLoadOrderDeltaPatchStore {
    root: PathBuf,
    config: ModLoadOrderDeltaPatchStoreConfig,
}

impl ModLoadOrderDeltaPatchStore {
    /// 使用默认配置在指定根目录创建存储实例。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: ModLoadOrderDeltaPatchStoreConfig::default(),
        }
    }

    /// 使用显式配置在指定根目录创建存储实例。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: ModLoadOrderDeltaPatchStoreConfig,
    ) -> Result<Self, ModLoadOrderDeltaPatchStoreError> {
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
    pub const fn config(&self) -> ModLoadOrderDeltaPatchStoreConfig {
        self.config
    }

    /// 返回当前生效激活快照文件路径。
    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(MOD_LOAD_ORDER_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回有界历史版本目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(MOD_LOAD_ORDER_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root
            .join(MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回指定逻辑序号对应的历史快照文件路径。
    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    /// 原子保存并激活新的加载顺序增量补丁快照，校验逻辑序号严格递增与 `patch_id` 唯一性。
    pub fn save_snapshot(
        &self,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
    ) -> Result<ModLoadOrderDeltaPatchSaveReport, ModLoadOrderDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, ModLoadOrderDeltaPatchFaultInjection::None)
    }

    /// 带确定性故障注入的原子保存接口（用于崩溃与回滚测试）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
        fault: ModLoadOrderDeltaPatchFaultInjection,
    ) -> Result<ModLoadOrderDeltaPatchSaveReport, ModLoadOrderDeltaPatchStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(ModLoadOrderDeltaPatchStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                if snapshot.patch_id == current.patch_id {
                    return Err(ModLoadOrderDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        for summary in self.list_history()? {
            if summary.patch_id == snapshot.patch_id {
                return Err(ModLoadOrderDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let canonical_ron = snapshot.to_canonical_ron()?;
        let new_bytes = canonical_ron.as_bytes();

        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_new_file(&history_path, new_bytes)?;
        read_and_validate_snapshot(&history_path, Some(snapshot.snapshot_seq))?;

        let active_path = self.active_snapshot_path();
        let expected_seq = snapshot.snapshot_seq;
        let expected_logical_version = snapshot.logical_patch_version;
        let expected_patch_id = snapshot.patch_id.clone();
        let expected_payload = snapshot.payload_blake3_hex.clone();
        let expected_content = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_mod_load_order_delta_patch_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_mod_load_order_delta_patch_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.logical_patch_version != expected_logical_version
                    || parsed.patch_id != expected_patch_id
                    || parsed.payload_blake3_hex != expected_payload
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModLoadOrderDeltaPatchStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={expected_seq}, ver={expected_logical_version}, patch_id={expected_patch_id}, payload={expected_payload}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, ver={}, patch_id={}, payload={}, content={}",
                            parsed.snapshot_seq,
                            parsed.logical_patch_version,
                            parsed.patch_id,
                            parsed.payload_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            if matches!(err, ModLoadOrderDeltaPatchStoreError::RolledBack { .. })
                && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(ModLoadOrderDeltaPatchSaveReport {
            saved_seq: snapshot.snapshot_seq,
            logical_patch_version: snapshot.logical_patch_version,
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
    ) -> Result<Option<ModLoadOrderDeltaPatchSnapshot>, ModLoadOrderDeltaPatchStoreError> {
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
    ) -> Result<ModLoadOrderDeltaPatchSafeLoadOutcome, ModLoadOrderDeltaPatchStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(ModLoadOrderDeltaPatchSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(ModLoadOrderDeltaPatchSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(ModLoadOrderDeltaPatchSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(ModLoadOrderDeltaPatchSafeLoadOutcome {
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
    ) -> Result<ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(ModLoadOrderDeltaPatchStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    /// 按补丁 ID (`patch_id`) 在有界历史版本环中检视对应的完整快照。
    pub fn load_history_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreError> {
        validate_load_order_patch_id(patch_id)?;
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Err(ModLoadOrderDeltaPatchStoreError::PatchIdNotFound {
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
        Err(ModLoadOrderDeltaPatchStoreError::PatchIdNotFound {
            patch_id: patch_id.to_owned(),
        })
    }

    /// 列出有界历史版本环中当前保留的所有有效快照摘要（按逻辑序号严格升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<ModLoadOrderDeltaPatchSummary>, ModLoadOrderDeltaPatchStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(ModLoadOrderDeltaPatchSummary::from_snapshot(&snapshot));
        }
        Ok(summaries)
    }

    /// 按逻辑快照序号原子回滚当前生效补丁至指定历史版本。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<ModLoadOrderDeltaPatchRollbackReport, ModLoadOrderDeltaPatchStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, ModLoadOrderDeltaPatchFaultInjection::None)
    }

    /// 带确定性故障注入的按序号原子回滚接口。
    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: ModLoadOrderDeltaPatchFaultInjection,
    ) -> Result<ModLoadOrderDeltaPatchRollbackReport, ModLoadOrderDeltaPatchStoreError> {
        if target_seq == 0 {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidSequence {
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
    ) -> Result<ModLoadOrderDeltaPatchRollbackReport, ModLoadOrderDeltaPatchStoreError> {
        self.rollback_to_patch_id_with_fault(patch_id, ModLoadOrderDeltaPatchFaultInjection::None)
    }

    /// 带确定性故障注入的按补丁 ID 原子回滚接口。
    pub fn rollback_to_patch_id_with_fault(
        &self,
        patch_id: &str,
        fault: ModLoadOrderDeltaPatchFaultInjection,
    ) -> Result<ModLoadOrderDeltaPatchRollbackReport, ModLoadOrderDeltaPatchStoreError> {
        let target_snapshot = self.load_history_by_patch_id(patch_id)?;
        self.apply_rollback_snapshot(target_snapshot, fault)
    }

    fn apply_rollback_snapshot(
        &self,
        target_snapshot: ModLoadOrderDeltaPatchSnapshot,
        fault: ModLoadOrderDeltaPatchFaultInjection,
    ) -> Result<ModLoadOrderDeltaPatchRollbackReport, ModLoadOrderDeltaPatchStoreError> {
        let previous_active_seq = self
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);

        let canonical_ron = target_snapshot.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        let target_seq = target_snapshot.snapshot_seq;
        let expected_logical_version = target_snapshot.logical_patch_version;
        let expected_patch_id = target_snapshot.patch_id.clone();
        let expected_payload = target_snapshot.payload_blake3_hex.clone();
        let expected_content = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_mod_load_order_delta_patch_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_mod_load_order_delta_patch_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != target_seq
                    || parsed.logical_patch_version != expected_logical_version
                    || parsed.patch_id != expected_patch_id
                    || parsed.payload_blake3_hex != expected_payload
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModLoadOrderDeltaPatchStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={target_seq}, ver={expected_logical_version}, patch_id={expected_patch_id}, payload={expected_payload}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, ver={}, patch_id={}, payload={}, content={}",
                            parsed.snapshot_seq,
                            parsed.logical_patch_version,
                            parsed.patch_id,
                            parsed.payload_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(ModLoadOrderDeltaPatchRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            restored_logical_patch_version: target_snapshot.logical_patch_version,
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
    ) -> Result<ModLoadOrderDeltaPatchDiff, ModLoadOrderDeltaPatchStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_mod_load_order_delta_patch_snapshots(&before, &after)
    }

    /// 列出隔离区中当前留存的损坏文件名（按字典序升序）。
    pub fn list_quarantined_files(&self) -> Result<Vec<String>, ModLoadOrderDeltaPatchStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir).map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("read_quarantine_dir", &q_dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModLoadOrderDeltaPatchStoreError::io("read_quarantine_entry", &q_dir, &err)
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
    /// 3. 校验当前激活快照，若损坏/篡改/不兼容 Schema 则按内容哈希隔离至 `quarantine/`
    ///    并按 `.bak` -> 最新有效历史 -> 安全空状态降级恢复。
    pub fn recover(
        &self,
    ) -> Result<ModLoadOrderDeltaPatchRecoveryReport, ModLoadOrderDeltaPatchStoreError> {
        let mut report = ModLoadOrderDeltaPatchRecoveryReport {
            active_recovery_source: ModLoadOrderDeltaPatchRecoverySource::Empty,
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
                                ModLoadOrderDeltaPatchStoreError::io(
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
                                        ModLoadOrderDeltaPatchStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModLoadOrderDeltaPatchStoreError::io(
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
                                        ModLoadOrderDeltaPatchStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModLoadOrderDeltaPatchStoreError::io(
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
                        ModLoadOrderDeltaPatchStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = ModLoadOrderDeltaPatchRecoverySource::PrimaryIntact;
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
                    report.active_recovery_source = ModLoadOrderDeltaPatchRecoverySource::Empty;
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
        report: &mut ModLoadOrderDeltaPatchRecoveryReport,
    ) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        ModLoadOrderDeltaPatchStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        ModLoadOrderDeltaPatchStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source =
                        ModLoadOrderDeltaPatchRecoverySource::BackupFile;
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
                        ModLoadOrderDeltaPatchStoreError::io(
                            "read_fallback_history",
                            &hist_path,
                            &err,
                        )
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        ModLoadOrderDeltaPatchRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = ModLoadOrderDeltaPatchRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &ModLoadOrderDeltaPatchStoreError,
    ) -> Result<ModLoadOrderDeltaPatchQuarantineRecord, ModLoadOrderDeltaPatchStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            ModLoadOrderDeltaPatchStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            ModLoadOrderDeltaPatchStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name = format!(
            "{base_name}.corrupt.{short_hash}{MOD_LOAD_ORDER_DELTA_PATCH_QUARANTINE_SUFFIX}"
        );
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            ModLoadOrderDeltaPatchStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(ModLoadOrderDeltaPatchQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
        fs::create_dir_all(&self.root).map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("create_store_root", &self.root, &err)
        })?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, ModLoadOrderDeltaPatchStoreError> {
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
                    ModLoadOrderDeltaPatchStoreError::io("prune_old_history_snapshot", &path, &err)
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

    fn prune_quarantine(&self) -> Result<Vec<String>, ModLoadOrderDeltaPatchStoreError> {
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
                    ModLoadOrderDeltaPatchStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

/// 校验加载顺序补丁标识符格式（长度 2..=64，首字符为小写 ASCII 字母或数字，其余允许 `[a-z0-9._-]`）。
pub fn validate_load_order_patch_id(
    patch_id: &str,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < PATCH_ID_MIN_LEN || bytes.len() > PATCH_ID_MAX_LEN {
        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: format!(
                "patch_id length must be within {PATCH_ID_MIN_LEN}..={PATCH_ID_MAX_LEN}"
            ),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 校验覆盖域标签（规范小写分段路径，如 `assets/textures`、`gameplay/balance`，禁止通配符、逃逸与保留前缀）。
pub fn validate_load_order_override_domain(
    domain: &str,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    if domain.is_empty() || domain.trim() != domain || domain.len() > MAX_DOMAIN_TAG_LEN {
        return Err(ModLoadOrderDeltaPatchStoreError::InvalidOverrideDomain {
            domain: domain.to_owned(),
            reason: format!(
                "override domain must be 1..={MAX_DOMAIN_TAG_LEN} bytes without surrounding whitespace"
            ),
        });
    }
    if domain.contains('\\')
        || domain.starts_with('/')
        || domain.ends_with('/')
        || domain.contains("//")
        || domain.contains('*')
        || domain.contains('?')
        || domain.contains(':')
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b.is_ascii_uppercase())
    {
        return Err(ModLoadOrderDeltaPatchStoreError::InvalidOverrideDomain {
            domain: domain.to_owned(),
            reason: String::from(
                "override domain must be canonical lowercase slash-separated segments without wildcards or whitespace",
            ),
        });
    }
    for segment in domain.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidOverrideDomain {
                domain: domain.to_owned(),
                reason: format!("prohibited override domain segment `{segment}`"),
            });
        }
        if !segment
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidOverrideDomain {
                domain: domain.to_owned(),
                reason: format!("override domain segment `{segment}` contains invalid characters"),
            });
        }
    }
    if domain == "engine/internal" || domain.starts_with("engine/internal/") {
        return Err(ModLoadOrderDeltaPatchStoreError::InvalidOverrideDomain {
            domain: domain.to_owned(),
            reason: String::from("override domain targets reserved engine/internal namespace"),
        });
    }
    Ok(())
}

/// 将快照序列化为规范 LF 结尾 RON 字符串。
pub fn to_canonical_mod_load_order_delta_patch_snapshot_ron(
    snapshot: &ModLoadOrderDeltaPatchSnapshot,
) -> Result<String, ModLoadOrderDeltaPatchStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_load_order_delta_patch_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将快照序列化为规范 LF 结尾 RON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_mod_load_order_delta_patch_snapshot_ron_into(
    snapshot: &ModLoadOrderDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        ModLoadOrderDeltaPatchStoreError::RonCodec {
            context: format!(
                "serialize load order delta patch snapshot seq {}",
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

/// 从 RON 字符串严格解析并校验快照（兼容 CRLF 与 LF 输入）。
pub fn parse_mod_load_order_delta_patch_snapshot_ron_str(
    input: &str,
) -> Result<ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreError> {
    if input.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "mod_load_order_delta_patch_snapshot")?;
    let snapshot: ModLoadOrderDeltaPatchSnapshot =
        ron::from_str(input).map_err(|err| ModLoadOrderDeltaPatchStoreError::RonCodec {
            context: String::from("mod_load_order_delta_patch_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 RON 字节流严格解析并校验快照。
pub fn parse_mod_load_order_delta_patch_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreError> {
    if bytes.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModLoadOrderDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_load_order_delta_patch_snapshot_ron_str(text)
}

/// 将快照序列化为规范 LF 结尾 JSON 字符串（零 `serde_json` 依赖）。
pub fn to_canonical_mod_load_order_delta_patch_snapshot_json(
    snapshot: &ModLoadOrderDeltaPatchSnapshot,
) -> Result<String, ModLoadOrderDeltaPatchStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_load_order_delta_patch_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将快照序列化为规范 LF 结尾 JSON 并写入可复用缓冲区（零 `serde_json` 依赖，逐字节一致）。
pub fn to_canonical_mod_load_order_delta_patch_snapshot_json_into(
    snapshot: &ModLoadOrderDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");

    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);

    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);

    write_indent(out, 2);
    let _ = writeln!(
        out,
        "\"logical_patch_version\": {},",
        snapshot.logical_patch_version
    );

    write_indent(out, 2);
    out.push_str("\"patch_id\": ");
    write_json_string(out, &snapshot.patch_id);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"base_order_blake3_hex\": ");
    write_json_string(out, &snapshot.base_order_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"target_order_blake3_hex\": ");
    write_json_string(out, &snapshot.target_order_blake3_hex);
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
    out.push_str("\"preflight_audit\": ");
    write_preflight_audit_json(out, &snapshot.preflight_audit, 2);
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

/// 从 JSON 字符串严格解析并校验快照（拒绝未知字段、重复键、浮点数与超深嵌套，兼容 CRLF/LF）。
pub fn parse_mod_load_order_delta_patch_snapshot_json_str(
    input: &str,
) -> Result<ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreError> {
    if input.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let mut parser = JsonParser::new(
        input,
        "mod_load_order_delta_patch_snapshot",
        DEFAULT_MAX_NESTING_DEPTH,
    );
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 JSON 字节流严格解析并校验快照。
pub fn parse_mod_load_order_delta_patch_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreError> {
    if bytes.len() > MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModLoadOrderDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_LOAD_ORDER_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModLoadOrderDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_load_order_delta_patch_snapshot_json_str(text)
}

// ============================================================================
// 内部校验、摘要与原子文件 I/O 辅助函数
// ============================================================================

fn validate_mod_id_checked(mod_id: &str) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    validate_mod_id(mod_id).map_err(|err| ModLoadOrderDeltaPatchStoreError::InvalidModId {
        mod_id: mod_id.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ModLoadOrderDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_bounded_text<F>(
    field: &'static str,
    value: &str,
    min_len: usize,
    max_len: usize,
    map_err: F,
) -> Result<(), ModLoadOrderDeltaPatchStoreError>
where
    F: FnOnce(String) -> ModLoadOrderDeltaPatchStoreError,
{
    if value.len() < min_len || value.len() > max_len {
        return Err(map_err(format!(
            "{field} length {} must be within {min_len}..={max_len}",
            value.len()
        )));
    }
    if value
        .bytes()
        .any(|b| b == 0 || (b.is_ascii_control() && b != b'\n' && b != b'\t'))
    {
        return Err(map_err(format!(
            "{field} contains prohibited control characters"
        )));
    }
    if min_len > 0 && value.trim().is_empty() {
        return Err(map_err(format!("{field} must not be blank")));
    }
    Ok(())
}

fn apply_string_set_delta(
    mod_id: &str,
    field: &str,
    added: &BTreeSet<String>,
    removed: &BTreeSet<String>,
    target: &mut BTreeSet<String>,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    for item in removed {
        if !target.remove(item) {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: mod_id.to_owned(),
                reason: format!("cannot remove `{item}` from {field}: absent in baseline"),
            });
        }
    }
    for item in added {
        if !target.insert(item.clone()) {
            return Err(ModLoadOrderDeltaPatchStoreError::InvalidPatchOperation {
                mod_id: mod_id.to_owned(),
                reason: format!("cannot add `{item}` to {field}: already present in baseline"),
            });
        }
    }
    Ok(())
}

fn hash_u32(hasher: &mut blake3::Hasher, value: u32) {
    hasher.update(&value.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn hash_usize(hasher: &mut blake3::Hasher, value: usize) {
    hash_u64(hasher, value as u64);
}

fn hash_bool(hasher: &mut blake3::Hasher, value: bool) {
    hasher.update(&[u8::from(value)]);
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hash_usize(hasher, value.len());
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hash_str(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_u32(hasher: &mut blake3::Hasher, value: Option<u32>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hash_u32(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_bool(hasher: &mut blake3::Hasher, value: Option<bool>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hash_bool(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_string_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hash_usize(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_load_order_entry(hasher: &mut blake3::Hasher, entry: &ModLoadOrderEntry) {
    hash_str(hasher, &entry.mod_id);
    hash_u32(hasher, entry.priority_slot);
    hash_string_set(hasher, &entry.load_after);
    hash_string_set(hasher, &entry.load_before);
    hash_string_set(hasher, &entry.override_domains);
    hash_bool(hasher, entry.enabled);
    hash_bool(hasher, entry.locked);
}

fn hash_delta_op(hasher: &mut blake3::Hasher, op: &ModLoadOrderDeltaOp) {
    hash_str(hasher, &op.mod_id);
    hash_str(hasher, op.op_kind.as_str());
    match &op.inserted_entry {
        Some(entry) => {
            hasher.update(&[1]);
            hash_load_order_entry(hasher, entry);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &op.removed_entry {
        Some(entry) => {
            hasher.update(&[1]);
            hash_load_order_entry(hasher, entry);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_opt_u32(hasher, op.previous_priority_slot);
    hash_opt_u32(hasher, op.next_priority_slot);
    hash_string_set(hasher, &op.added_load_after);
    hash_string_set(hasher, &op.removed_load_after);
    hash_string_set(hasher, &op.added_load_before);
    hash_string_set(hasher, &op.removed_load_before);
    hash_string_set(hasher, &op.added_override_domains);
    hash_string_set(hasher, &op.removed_override_domains);
    hash_opt_bool(hasher, op.previous_enabled);
    hash_opt_bool(hasher, op.next_enabled);
    hash_opt_bool(hasher, op.previous_locked);
    hash_opt_bool(hasher, op.next_locked);
    hash_opt_str(hasher, op.conflict_resolution_domain.as_deref());
    hash_str(hasher, &op.rationale);
}

fn hash_preflight_audit(hasher: &mut blake3::Hasher, audit: &ModLoadOrderPreflightAudit) {
    hash_str(hasher, &audit.auditor_id);
    hash_u64(hasher, audit.audit_epoch);
    hash_str(hasher, audit.risk_level.as_str());
    hash_str(hasher, audit.approval_verdict.as_str());
    hash_string_set(hasher, &audit.approved_override_domains);
    hash_usize(hasher, audit.findings.len());
    for finding in &audit.findings {
        hash_str(hasher, finding.kind.as_str());
        hash_str(hasher, &finding.code);
        hash_str(hasher, &finding.mod_id);
        hash_opt_str(hasher, finding.related_mod_id.as_deref());
        hash_opt_str(hasher, finding.domain.as_deref());
        hash_str(hasher, &finding.detail);
        hash_bool(hasher, finding.blocking);
    }
    hash_usize(hasher, audit.warnings.len());
    for warning in &audit.warnings {
        hash_str(hasher, warning);
    }
    hash_u32(hasher, audit.inserted_count);
    hash_u32(hasher, audit.reordered_count);
    hash_u32(hasher, audit.pinned_top_count);
    hash_u32(hasher, audit.disabled_count);
    hash_u32(hasher, audit.removed_count);
    hash_u32(hasher, audit.conflict_override_count);
    hash_u32(hasher, audit.blocking_count);
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_LOAD_ORDER_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreError> {
    let bytes = fs::read(path)
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("read_snapshot", path, &err))?;
    let snapshot =
        parse_mod_load_order_delta_patch_snapshot_ron_bytes(&bytes, &path.display().to_string())?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(ModLoadOrderDeltaPatchStoreError::IntegrityMismatch {
            context: path.display().to_string(),
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("read_tmp_cleanup_dir", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("read_tmp_cleanup_entry", dir, &err)
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX)
        {
            fs::remove_file(&path).map_err(|err| {
                ModLoadOrderDeltaPatchStoreError::io("remove_stale_tmp", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, ModLoadOrderDeltaPatchStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION))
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
) -> Result<BTreeSet<u64>, ModLoadOrderDeltaPatchStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext = format!(
        "{MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION}{MOD_LOAD_ORDER_DELTA_PATCH_BACKUP_SUFFIX}"
    );
    let entries = fs::read_dir(dir)
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("scan_history_entry", dir, &err))?;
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
            .and_then(|s| s.strip_suffix(MOD_LOAD_ORDER_DELTA_PATCH_FILE_EXTENSION))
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
) -> Result<NamedTempFile, ModLoadOrderDeltaPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-load-order-patch-")
        .suffix(MOD_LOAD_ORDER_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes).map_err(|err| {
        ModLoadOrderDeltaPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file()
        .sync_all()
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    ModLoadOrderDeltaPatchStoreError::io("sync_target_file", target, &err)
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
                return Err(ModLoadOrderDeltaPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModLoadOrderDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModLoadOrderDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModLoadOrderDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), ModLoadOrderDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModLoadOrderDeltaPatchStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| ModLoadOrderDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModLoadOrderDeltaPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModLoadOrderDeltaPatchStoreError::RolledBack {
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
            return Err(ModLoadOrderDeltaPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModLoadOrderDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModLoadOrderDeltaPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModLoadOrderDeltaPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModLoadOrderDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModLoadOrderDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| ModLoadOrderDeltaPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModLoadOrderDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModLoadOrderDeltaPatchStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModLoadOrderDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModLoadOrderDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

// ============================================================================
// 手写确定性 JSON 序列化器与严格解析器（零 serde_json 依赖）
// ============================================================================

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

fn write_opt_u32(out: &mut String, value: Option<u32>) {
    match value {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_opt_bool(out: &mut String, value: Option<bool>) {
    match value {
        Some(true) => out.push_str("true"),
        Some(false) => out.push_str("false"),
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

fn write_load_order_entry_json(out: &mut String, entry: &ModLoadOrderEntry, indent: usize) {
    out.push_str("{\n");

    write_indent(out, indent + 2);
    out.push_str("\"mod_id\": ");
    write_json_string(out, &entry.mod_id);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"priority_slot\": {},", entry.priority_slot);

    write_indent(out, indent + 2);
    out.push_str("\"load_after\": ");
    write_string_set_json(out, &entry.load_after, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"load_before\": ");
    write_string_set_json(out, &entry.load_before, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"override_domains\": ");
    write_string_set_json(out, &entry.override_domains, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"enabled\": {},", entry.enabled);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"locked\": {}", entry.locked);

    write_indent(out, indent);
    out.push('}');
}

fn write_baseline_entries_json(
    out: &mut String,
    entries: &BTreeMap<String, ModLoadOrderEntry>,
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
        out.push_str(": ");
        write_load_order_entry_json(out, entry, indent + 2);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_operations_json(out: &mut String, ops: &[ModLoadOrderDeltaOp], indent: usize) {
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
        out.push_str("\"inserted_entry\": ");
        match &op.inserted_entry {
            Some(entry) => write_load_order_entry_json(out, entry, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"removed_entry\": ");
        match &op.removed_entry {
            Some(entry) => write_load_order_entry_json(out, entry, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"previous_priority_slot\": ");
        write_opt_u32(out, op.previous_priority_slot);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"next_priority_slot\": ");
        write_opt_u32(out, op.next_priority_slot);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"added_load_after\": ");
        write_string_set_json(out, &op.added_load_after, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"removed_load_after\": ");
        write_string_set_json(out, &op.removed_load_after, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"added_load_before\": ");
        write_string_set_json(out, &op.added_load_before, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"removed_load_before\": ");
        write_string_set_json(out, &op.removed_load_before, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"added_override_domains\": ");
        write_string_set_json(out, &op.added_override_domains, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"removed_override_domains\": ");
        write_string_set_json(out, &op.removed_override_domains, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"previous_enabled\": ");
        write_opt_bool(out, op.previous_enabled);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"next_enabled\": ");
        write_opt_bool(out, op.next_enabled);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"previous_locked\": ");
        write_opt_bool(out, op.previous_locked);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"next_locked\": ");
        write_opt_bool(out, op.next_locked);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"conflict_resolution_domain\": ");
        write_opt_json_string(out, op.conflict_resolution_domain.as_deref());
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

fn write_preflight_audit_json(out: &mut String, audit: &ModLoadOrderPreflightAudit, indent: usize) {
    out.push_str("{\n");

    write_indent(out, indent + 2);
    out.push_str("\"auditor_id\": ");
    write_json_string(out, &audit.auditor_id);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"audit_epoch\": {},", audit.audit_epoch);

    write_indent(out, indent + 2);
    out.push_str("\"risk_level\": ");
    write_json_string(out, audit.risk_level.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"approval_verdict\": ");
    write_json_string(out, audit.approval_verdict.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"approved_override_domains\": ");
    write_string_set_json(out, &audit.approved_override_domains, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    if audit.findings.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        let len = audit.findings.len();
        for (idx, finding) in audit.findings.iter().enumerate() {
            write_indent(out, indent + 4);
            out.push_str("{\n");
            write_indent(out, indent + 6);
            out.push_str("\"kind\": ");
            write_json_string(out, finding.kind.as_str());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"code\": ");
            write_json_string(out, &finding.code);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"mod_id\": ");
            write_json_string(out, &finding.mod_id);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"related_mod_id\": ");
            write_opt_json_string(out, finding.related_mod_id.as_deref());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"domain\": ");
            write_opt_json_string(out, finding.domain.as_deref());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"detail\": ");
            write_json_string(out, &finding.detail);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            let _ = writeln!(out, "\"blocking\": {}", finding.blocking);
            write_indent(out, indent + 4);
            out.push('}');
            if idx + 1 < len {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"warnings\": ");
    write_string_slice_json(out, &audit.warnings, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"inserted_count\": {},", audit.inserted_count);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"reordered_count\": {},", audit.reordered_count);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"pinned_top_count\": {},", audit.pinned_top_count);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"disabled_count\": {},", audit.disabled_count);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"removed_count\": {},", audit.removed_count);

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"conflict_override_count\": {},",
        audit.conflict_override_count
    );

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocking_count\": {}", audit.blocking_count);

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

    fn err(&self, message: impl Into<String>) -> ModLoadOrderDeltaPatchStoreError {
        ModLoadOrderDeltaPatchStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, ModLoadOrderDeltaPatchStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err(format!("trailing JSON bytes at offset {}", self.pos)));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ModLoadOrderDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModLoadOrderDeltaPatchStoreError::NestingDepthExceeded {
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

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), ModLoadOrderDeltaPatchStoreError> {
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
    ) -> Result<JsonValue, ModLoadOrderDeltaPatchStoreError> {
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
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err(format!("expected `,` or `}}` at byte {}", self.pos))),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ModLoadOrderDeltaPatchStoreError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err(format!("expected `,` or `]` at byte {}", self.pos))),
            }
        }
    }

    fn parse_int(&mut self) -> Result<JsonValue, ModLoadOrderDeltaPatchStoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    return Err(self.err(format!("leading zeros invalid at byte {start}")));
                }
            }
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err(format!("invalid JSON integer at byte {start}"))),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err(format!(
                "floating-point numbers are not permitted at byte {}",
                self.pos
            )));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| self.err(err.to_string()))?;
        let parsed = slice
            .parse::<i128>()
            .map_err(|err| self.err(format!("invalid integer `{slice}`: {err}")))?;
        Ok(JsonValue::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, ModLoadOrderDeltaPatchStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err(format!("expected `\"` at byte {}", self.pos)));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| self.err("unterminated JSON escape"))?;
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
                0x00..=0x1f => {
                    return Err(self.err(format!(
                        "unescaped control character in JSON string at byte {}",
                        self.pos - 1
                    )));
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len() {
                        let next = self.bytes[self.pos];
                        if next == b'"' || next == b'\\' || next < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|err| self.err(err.to_string()))?;
                    out.push_str(chunk);
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ModLoadOrderDeltaPatchStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let mut val = 0_u16;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(
                        self.err(format!("invalid hex digit `{}` in \\u escape", b as char))
                    );
                }
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }
}

fn json_err(context: &str, message: impl Into<String>) -> ModLoadOrderDeltaPatchStoreError {
    ModLoadOrderDeltaPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn as_object_strict<'a>(
    value: &'a JsonValue,
    context: &str,
    allowed_keys: &[&str],
) -> Result<&'a BTreeMap<String, JsonValue>, ModLoadOrderDeltaPatchStoreError> {
    let JsonValue::Object(map) = value else {
        return Err(json_err(context, "expected JSON object"));
    };
    for key in map.keys() {
        if !allowed_keys.contains(&key.as_str()) {
            return Err(json_err(context, format!("unknown field `{key}`")));
        }
    }
    Ok(map)
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    context: &str,
    key: &str,
) -> Result<&'a JsonValue, ModLoadOrderDeltaPatchStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn as_str<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a str, ModLoadOrderDeltaPatchStoreError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(context, "expected JSON string")),
    }
}

fn as_opt_str(
    value: &JsonValue,
    context: &str,
) -> Result<Option<String>, ModLoadOrderDeltaPatchStoreError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(context, "expected JSON string or null")),
    }
}

fn as_bool(value: &JsonValue, context: &str) -> Result<bool, ModLoadOrderDeltaPatchStoreError> {
    match value {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(context, "expected JSON boolean")),
    }
}

fn as_opt_bool(
    value: &JsonValue,
    context: &str,
) -> Result<Option<bool>, ModLoadOrderDeltaPatchStoreError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Bool(b) => Ok(Some(*b)),
        _ => Err(json_err(context, "expected JSON boolean or null")),
    }
}

fn as_u64(value: &JsonValue, context: &str) -> Result<u64, ModLoadOrderDeltaPatchStoreError> {
    match value {
        JsonValue::Int(v) => u64::try_from(*v)
            .map_err(|_| json_err(context, format!("integer {v} out of u64 range"))),
        _ => Err(json_err(context, "expected JSON unsigned integer")),
    }
}

fn as_u32(value: &JsonValue, context: &str) -> Result<u32, ModLoadOrderDeltaPatchStoreError> {
    match value {
        JsonValue::Int(v) => u32::try_from(*v)
            .map_err(|_| json_err(context, format!("integer {v} out of u32 range"))),
        _ => Err(json_err(context, "expected JSON u32 integer")),
    }
}

fn as_opt_u32(
    value: &JsonValue,
    context: &str,
) -> Result<Option<u32>, ModLoadOrderDeltaPatchStoreError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Int(v) => u32::try_from(*v)
            .map(Some)
            .map_err(|_| json_err(context, format!("integer {v} out of u32 range"))),
        _ => Err(json_err(context, "expected JSON u32 integer or null")),
    }
}

fn as_array<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a [JsonValue], ModLoadOrderDeltaPatchStoreError> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(context, "expected JSON array")),
    }
}

fn decode_string_set(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeSet<String>, ModLoadOrderDeltaPatchStoreError> {
    let items = as_array(value, context)?;
    let mut set = BTreeSet::new();
    for item in items {
        let s = as_str(item, context)?.to_owned();
        if !set.insert(s.clone()) {
            return Err(json_err(context, format!("duplicate set element `{s}`")));
        }
    }
    Ok(set)
}

fn decode_string_vec(
    value: &JsonValue,
    context: &str,
) -> Result<Vec<String>, ModLoadOrderDeltaPatchStoreError> {
    let items = as_array(value, context)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(as_str(item, context)?.to_owned());
    }
    Ok(out)
}

fn decode_string_map(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeMap<String, String>, ModLoadOrderDeltaPatchStoreError> {
    let JsonValue::Object(obj) = value else {
        return Err(json_err(context, "expected JSON object"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), as_str(v, context)?.to_owned());
    }
    Ok(out)
}

fn decode_load_order_entry_json(
    value: &JsonValue,
) -> Result<ModLoadOrderEntry, ModLoadOrderDeltaPatchStoreError> {
    let ctx = "ModLoadOrderEntry";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "mod_id",
            "priority_slot",
            "load_after",
            "load_before",
            "override_domains",
            "enabled",
            "locked",
        ],
    )?;
    Ok(ModLoadOrderEntry {
        mod_id: as_str(req_field(map, ctx, "mod_id")?, ctx)?.to_owned(),
        priority_slot: as_u32(req_field(map, ctx, "priority_slot")?, ctx)?,
        load_after: decode_string_set(req_field(map, ctx, "load_after")?, ctx)?,
        load_before: decode_string_set(req_field(map, ctx, "load_before")?, ctx)?,
        override_domains: decode_string_set(req_field(map, ctx, "override_domains")?, ctx)?,
        enabled: as_bool(req_field(map, ctx, "enabled")?, ctx)?,
        locked: as_bool(req_field(map, ctx, "locked")?, ctx)?,
    })
}

fn decode_operation_json(
    value: &JsonValue,
) -> Result<ModLoadOrderDeltaOp, ModLoadOrderDeltaPatchStoreError> {
    let ctx = "ModLoadOrderDeltaOp";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "mod_id",
            "op_kind",
            "inserted_entry",
            "removed_entry",
            "previous_priority_slot",
            "next_priority_slot",
            "added_load_after",
            "removed_load_after",
            "added_load_before",
            "removed_load_before",
            "added_override_domains",
            "removed_override_domains",
            "previous_enabled",
            "next_enabled",
            "previous_locked",
            "next_locked",
            "conflict_resolution_domain",
            "rationale",
        ],
    )?;
    let inserted_entry = match req_field(map, ctx, "inserted_entry")? {
        JsonValue::Null => None,
        other => Some(decode_load_order_entry_json(other)?),
    };
    let removed_entry = match req_field(map, ctx, "removed_entry")? {
        JsonValue::Null => None,
        other => Some(decode_load_order_entry_json(other)?),
    };
    Ok(ModLoadOrderDeltaOp {
        mod_id: as_str(req_field(map, ctx, "mod_id")?, ctx)?.to_owned(),
        op_kind: ModLoadOrderDeltaOpKind::parse_exact(as_str(
            req_field(map, ctx, "op_kind")?,
            ctx,
        )?)?,
        inserted_entry,
        removed_entry,
        previous_priority_slot: as_opt_u32(req_field(map, ctx, "previous_priority_slot")?, ctx)?,
        next_priority_slot: as_opt_u32(req_field(map, ctx, "next_priority_slot")?, ctx)?,
        added_load_after: decode_string_set(req_field(map, ctx, "added_load_after")?, ctx)?,
        removed_load_after: decode_string_set(req_field(map, ctx, "removed_load_after")?, ctx)?,
        added_load_before: decode_string_set(req_field(map, ctx, "added_load_before")?, ctx)?,
        removed_load_before: decode_string_set(req_field(map, ctx, "removed_load_before")?, ctx)?,
        added_override_domains: decode_string_set(
            req_field(map, ctx, "added_override_domains")?,
            ctx,
        )?,
        removed_override_domains: decode_string_set(
            req_field(map, ctx, "removed_override_domains")?,
            ctx,
        )?,
        previous_enabled: as_opt_bool(req_field(map, ctx, "previous_enabled")?, ctx)?,
        next_enabled: as_opt_bool(req_field(map, ctx, "next_enabled")?, ctx)?,
        previous_locked: as_opt_bool(req_field(map, ctx, "previous_locked")?, ctx)?,
        next_locked: as_opt_bool(req_field(map, ctx, "next_locked")?, ctx)?,
        conflict_resolution_domain: as_opt_str(
            req_field(map, ctx, "conflict_resolution_domain")?,
            ctx,
        )?,
        rationale: as_str(req_field(map, ctx, "rationale")?, ctx)?.to_owned(),
    })
}

fn decode_preflight_audit_json(
    value: &JsonValue,
) -> Result<ModLoadOrderPreflightAudit, ModLoadOrderDeltaPatchStoreError> {
    let ctx = "ModLoadOrderPreflightAudit";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "auditor_id",
            "audit_epoch",
            "risk_level",
            "approval_verdict",
            "approved_override_domains",
            "findings",
            "warnings",
            "inserted_count",
            "reordered_count",
            "pinned_top_count",
            "disabled_count",
            "removed_count",
            "conflict_override_count",
            "blocking_count",
        ],
    )?;

    let mut findings = Vec::new();
    for item in as_array(req_field(map, ctx, "findings")?, ctx)? {
        let f_ctx = "ModLoadOrderConflictFinding";
        let fm = as_object_strict(
            item,
            f_ctx,
            &[
                "kind",
                "code",
                "mod_id",
                "related_mod_id",
                "domain",
                "detail",
                "blocking",
            ],
        )?;
        findings.push(ModLoadOrderConflictFinding {
            kind: ModLoadOrderConflictKind::parse_exact(as_str(
                req_field(fm, f_ctx, "kind")?,
                f_ctx,
            )?)?,
            code: as_str(req_field(fm, f_ctx, "code")?, f_ctx)?.to_owned(),
            mod_id: as_str(req_field(fm, f_ctx, "mod_id")?, f_ctx)?.to_owned(),
            related_mod_id: as_opt_str(req_field(fm, f_ctx, "related_mod_id")?, f_ctx)?,
            domain: as_opt_str(req_field(fm, f_ctx, "domain")?, f_ctx)?,
            detail: as_str(req_field(fm, f_ctx, "detail")?, f_ctx)?.to_owned(),
            blocking: as_bool(req_field(fm, f_ctx, "blocking")?, f_ctx)?,
        });
    }

    Ok(ModLoadOrderPreflightAudit {
        auditor_id: as_str(req_field(map, ctx, "auditor_id")?, ctx)?.to_owned(),
        audit_epoch: as_u64(req_field(map, ctx, "audit_epoch")?, ctx)?,
        risk_level: ModLoadOrderRiskLevel::parse_exact(as_str(
            req_field(map, ctx, "risk_level")?,
            ctx,
        )?)?,
        approval_verdict: ModLoadOrderApprovalVerdict::parse_exact(as_str(
            req_field(map, ctx, "approval_verdict")?,
            ctx,
        )?)?,
        approved_override_domains: decode_string_set(
            req_field(map, ctx, "approved_override_domains")?,
            ctx,
        )?,
        findings,
        warnings: decode_string_vec(req_field(map, ctx, "warnings")?, ctx)?,
        inserted_count: as_u32(req_field(map, ctx, "inserted_count")?, ctx)?,
        reordered_count: as_u32(req_field(map, ctx, "reordered_count")?, ctx)?,
        pinned_top_count: as_u32(req_field(map, ctx, "pinned_top_count")?, ctx)?,
        disabled_count: as_u32(req_field(map, ctx, "disabled_count")?, ctx)?,
        removed_count: as_u32(req_field(map, ctx, "removed_count")?, ctx)?,
        conflict_override_count: as_u32(req_field(map, ctx, "conflict_override_count")?, ctx)?,
        blocking_count: as_u32(req_field(map, ctx, "blocking_count")?, ctx)?,
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
) -> Result<ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStoreError> {
    let ctx = "ModLoadOrderDeltaPatchSnapshot";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_order_blake3_hex",
            "target_order_blake3_hex",
            "baseline_entries",
            "operations",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
    )?;

    let JsonValue::Object(entries_obj) = req_field(map, ctx, "baseline_entries")? else {
        return Err(json_err(ctx, "baseline_entries must be a JSON object"));
    };
    let mut baseline_entries = BTreeMap::new();
    for (key, entry_val) in entries_obj {
        baseline_entries.insert(key.clone(), decode_load_order_entry_json(entry_val)?);
    }

    let operations = as_array(req_field(map, ctx, "operations")?, ctx)?
        .iter()
        .map(decode_operation_json)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ModLoadOrderDeltaPatchSnapshot {
        schema_version: as_u32(req_field(map, ctx, "schema_version")?, ctx)?,
        snapshot_seq: as_u64(req_field(map, ctx, "snapshot_seq")?, ctx)?,
        logical_patch_version: as_u64(req_field(map, ctx, "logical_patch_version")?, ctx)?,
        patch_id: as_str(req_field(map, ctx, "patch_id")?, ctx)?.to_owned(),
        base_order_blake3_hex: as_str(req_field(map, ctx, "base_order_blake3_hex")?, ctx)?
            .to_owned(),
        target_order_blake3_hex: as_str(req_field(map, ctx, "target_order_blake3_hex")?, ctx)?
            .to_owned(),
        baseline_entries,
        operations,
        preflight_audit: decode_preflight_audit_json(req_field(map, ctx, "preflight_audit")?)?,
        tags: decode_string_set(req_field(map, ctx, "tags")?, ctx)?,
        metadata: decode_string_map(req_field(map, ctx, "metadata")?, ctx)?,
        payload_blake3_hex: as_str(req_field(map, ctx, "payload_blake3_hex")?, ctx)?.to_owned(),
        content_blake3_hex: as_str(req_field(map, ctx, "content_blake3_hex")?, ctx)?.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_for(seed: &[u8]) -> String {
        encode_hex(blake3::hash(seed).as_bytes())
    }

    fn make_entry(mod_id: &str, slot: u32, enabled: bool, locked: bool) -> ModLoadOrderEntry {
        let mut entry = ModLoadOrderEntry::new(mod_id, slot, enabled, locked);
        entry
            .override_domains
            .insert(String::from("gameplay/balance"));
        entry
    }

    fn make_sample_snapshot(seq: u64) -> ModLoadOrderDeltaPatchSnapshot {
        let mut baseline = BTreeMap::new();
        let mut core = make_entry("mod.core", 10, true, true);
        core.override_domains.clear();
        core.override_domains.insert(String::from("engine/rules"));
        let alpha = make_entry("mod.alpha", 20, true, false);
        let beta = make_entry("mod.beta", 30, true, false);
        baseline.insert(core.mod_id.clone(), core);
        baseline.insert(alpha.mod_id.clone(), alpha);
        baseline.insert(beta.mod_id.clone(), beta);

        let mut reorder_alpha =
            ModLoadOrderDeltaOp::reorder("mod.alpha", 20, 15, format!("promote alpha seq {seq}"));
        reorder_alpha
            .added_load_after
            .insert(String::from("mod.core"));
        let disable_beta = ModLoadOrderDeltaOp::disable("mod.beta", "temporarily disable beta");

        let ops = vec![disable_beta, reorder_alpha];
        let audit = ModLoadOrderPreflightAudit::from_operations(
            "load-order-auditor",
            seq * 10,
            &ops,
            BTreeSet::new(),
            Vec::new(),
            Vec::new(),
            ModLoadOrderApprovalVerdict::Approved,
        )
        .expect("valid preflight audit");

        let mut tags = BTreeSet::new();
        tags.insert(String::from("load-order"));
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("profile"), format!("p-{seq}"));

        ModLoadOrderDeltaPatchSnapshot::with_metadata(
            seq,
            seq + 10,
            format!("lo-patch-r{seq}"),
            hex_for(b"base-order"),
            hex_for(format!("target-order-{seq}").as_bytes()),
            baseline,
            ops,
            audit,
            tags,
            metadata,
        )
        .expect("valid snapshot")
    }

    #[test]
    fn unit_validators_and_conflict_auditor() {
        assert!(validate_load_order_patch_id("lo-patch_v1.2").is_ok());
        assert!(validate_load_order_patch_id("a").is_err());
        assert!(validate_load_order_patch_id("BadUpper").is_err());

        assert!(validate_load_order_override_domain("assets/textures").is_ok());
        assert!(validate_load_order_override_domain("assets/*/textures").is_err());
        assert!(validate_load_order_override_domain("../escape").is_err());
        assert!(validate_load_order_override_domain("engine/internal/core").is_err());
        assert!(validate_load_order_override_domain("Assets/Textures").is_err());

        let mut entries = BTreeMap::new();
        let mut a = make_entry("mod.a", 10, true, false);
        a.load_after.insert(String::from("mod.b"));
        a.load_after.insert(String::from("mod.missing"));
        let mut b = make_entry("mod.b", 20, true, false);
        b.load_after.insert(String::from("mod.a"));
        entries.insert(a.mod_id.clone(), a);
        entries.insert(b.mod_id.clone(), b);

        let findings = audit_load_order_conflicts(&entries);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == ModLoadOrderConflictKind::MissingPrerequisite)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == ModLoadOrderConflictKind::CircularDependency)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == ModLoadOrderConflictKind::OverrideDomainConflict)
        );
    }

    #[test]
    fn unit_dual_layer_digest_and_ron_json_roundtrip() {
        let snap = make_sample_snapshot(1);
        assert!(snap.validate().is_ok());

        let ron = snap.to_canonical_ron().expect("ron encode");
        assert!(ron.ends_with('\n'));
        assert!(!ron.contains('\r'));
        assert_eq!(
            parse_mod_load_order_delta_patch_snapshot_ron_str(&ron).expect("ron decode"),
            snap
        );

        let json = snap.to_canonical_json().expect("json encode");
        assert!(json.ends_with('\n'));
        assert!(!json.contains('\r'));
        assert_eq!(
            parse_mod_load_order_delta_patch_snapshot_json_str(&json).expect("json decode"),
            snap
        );

        let mut tampered_payload = snap.clone();
        tampered_payload.operations[0].rationale = String::from("tampered");
        assert!(matches!(
            tampered_payload.validate(),
            Err(ModLoadOrderDeltaPatchStoreError::IntegrityMismatch { .. })
        ));

        let mut tampered_envelope = snap.clone();
        tampered_envelope.tags.insert(String::from("tampered"));
        assert!(matches!(
            tampered_envelope.validate(),
            Err(ModLoadOrderDeltaPatchStoreError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn unit_json_rejects_floats_unknown_fields_and_duplicate_keys() {
        let snap = make_sample_snapshot(2);
        let json = snap.to_canonical_json().expect("json");

        let with_float = json.replacen("\"schema_version\": 1,", "\"schema_version\": 1.0,", 1);
        assert!(matches!(
            parse_mod_load_order_delta_patch_snapshot_json_str(&with_float),
            Err(ModLoadOrderDeltaPatchStoreError::JsonCodec { .. })
        ));

        let with_dup = json.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1, \"schema_version\": 1,",
            1,
        );
        assert!(matches!(
            parse_mod_load_order_delta_patch_snapshot_json_str(&with_dup),
            Err(ModLoadOrderDeltaPatchStoreError::JsonCodec { .. })
        ));

        let with_unknown = json.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1, \"extra_field\": true,",
            1,
        );
        assert!(matches!(
            parse_mod_load_order_delta_patch_snapshot_json_str(&with_unknown),
            Err(ModLoadOrderDeltaPatchStoreError::JsonCodec { .. })
        ));
    }
}
