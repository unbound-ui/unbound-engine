//! Mod 沙箱能力权限策略增量补丁与安全合并审计原子存储引擎（Spec #293）。
//!
//! 本模块提供确定性、零墙钟、零浮点的 Mod 沙箱能力权限策略基线、增量补丁操作、
//! 预检/风险审计结论与审批状态的原子持久化、有界历史版本环、双层域隔离 BLAKE3 校验、
//! 损坏文件隔离恢复、故障注入回滚、按序号/补丁 ID 检视与回滚、两版差异比对及规范
//! RON/JSON 往返编解码能力：
//! - 严格强类型数据模型（[`ModCapabilityPolicyPatchSnapshot`]、
//!   [`ModCapabilityPolicyBaselineEntry`]、[`ModCapabilityPolicyPatchOp`]、
//!   [`ModCapabilityPreflightAudit`]），全程采用 `BTreeMap`/`BTreeSet` 与规范升序列表，
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version` 与单调逻辑序号
//!   `snapshot_seq`；
//! - 双层域隔离 BLAKE3 防篡改校验：业务载荷摘要（`payload_blake3_hex`）与存储信封
//!   完整性摘要（`content_blake3_hex`）；
//! - 原子落盘与有界历史环（[`ModCapabilityPolicyPatchStore`]）：临时文件写入 +
//!   `sync_all` + `.bak` 备份 + 原子重命名替换 + 回读校验，支持故障注入回滚与超限历史
//!   按最旧序号确定性裁剪；
//! - 损坏/篡改/不兼容 Schema 文件按内容哈希隔离至 `quarantine/` 并按
//!   `.bak` -> 最新有效历史 -> 安全空状态降级自愈；
//! - 支持按逻辑序号或 `patch_id` 检视历史快照、确定性回滚及任意两版快照的补丁差异审计
//!   （[`diff_mod_capability_policy_patch_snapshots`]）；
//! - 规范 LF 结尾 RON / 手写确定性 JSON 往返编解码与 `*_into(&mut String)` 复用缓冲导出。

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

/// Mod 沙箱能力权限策略增量补丁快照当前支持的模式版本号。
pub const MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储子目录名。
pub const MOD_CAPABILITY_POLICY_PATCH_STORE_DIR_NAME: &str = "mod_capability_policy_patches";

/// 当前生效激活快照文件名。
pub const MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME: &str =
    "active_capability_policy_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION: &str = ".cap_policy_patch.ron";

/// 原子替换备份文件后缀。
pub const MOD_CAPABILITY_POLICY_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 业务载荷 BLAKE3 域分离前缀（覆盖基线策略、增量补丁与预检风险审计记录）。
pub const MOD_CAPABILITY_POLICY_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-capability-policy-patch-payload:v1\0";

/// 存储信封整体完整性 BLAKE3 域分离前缀。
pub const MOD_CAPABILITY_POLICY_PATCH_ENVELOPE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-capability-policy-patch-envelope:v1\0";

/// 两版快照差异审计报告 BLAKE3 域分离前缀。
pub const MOD_CAPABILITY_POLICY_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-capability-policy-patch-diff:v1\0";

/// 单个快照允许的最大基线 Mod 策略条目数。
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_BASELINE_ENTRIES: usize = 2048;

/// 单个补丁允许的最大增量操作条目数。
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_OPERATIONS: usize = 2048;

/// 默认有界历史版本保留上限。
pub const MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 默认脚本单 Tick 最大指令预算。
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK: u64 = 100_000;

/// 默认脚本最大堆内存预算（16 MiB）。
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES: u64 = 16 * 1024 * 1024;

/// 默认脚本单帧时间预算（微秒）。
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US: u64 = 4_000;

/// 默认脚本最大调用栈深度。
pub const MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH: u32 = 64;

const PATCH_ID_MIN_LEN: usize = 2;
const PATCH_ID_MAX_LEN: usize = 64;
const MAX_AUDITOR_ID_LEN: usize = 128;
const MAX_RATIONALE_LEN: usize = 512;
const MAX_FINDINGS_COUNT: usize = 128;
const MAX_FINDING_LEN: usize = 512;
const MAX_SCOPE_LEN: usize = 256;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_SCOPES_PER_MOD: usize = 256;
const MAX_DOMAINS_PER_MOD: usize = 256;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// Mod 沙箱能力权限策略增量补丁原子存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModCapabilityPolicyPatchStoreError {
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
    /// 十六进制 BLAKE3 摘要格式非法。
    InvalidDigestHex {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        value: String,
    },
    /// 文件系统作用域路径非法或越权。
    InvalidFsScope {
        /// 原始作用域路径。
        scope: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 网络域名白名单条目非法。
    InvalidNetworkDomain {
        /// 原始域名。
        domain: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 脚本资源预算参数非法。
    InvalidScriptBudget {
        /// 校验失败原因。
        reason: String,
    },
    /// 基线策略条目字段非法或键不匹配。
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
    /// 增量操作或子变更列表未按规范升序排列。
    OperationsNotCanonical {
        /// 校验上下文。
        context: &'static str,
        /// 前一项键。
        previous: String,
        /// 乱序项键。
        out_of_order: String,
    },
    /// 预检与风险审计记录字段或统计不一致。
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

impl ModCapabilityPolicyPatchStoreError {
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
            Self::InvalidDigestHex { .. } => "INVALID_DIGEST_HEX",
            Self::InvalidFsScope { .. } => "INVALID_FS_SCOPE",
            Self::InvalidNetworkDomain { .. } => "INVALID_NETWORK_DOMAIN",
            Self::InvalidScriptBudget { .. } => "INVALID_SCRIPT_BUDGET",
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

impl fmt::Display for ModCapabilityPolicyPatchStoreError {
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
            Self::InvalidDigestHex { field, value } => {
                write!(
                    f,
                    "invalid 64-char lowercase hex digest in `{field}`: `{value}`"
                )
            }
            Self::InvalidFsScope { scope, reason } => {
                write!(f, "invalid filesystem scope `{scope}`: {reason}")
            }
            Self::InvalidNetworkDomain { domain, reason } => {
                write!(f, "invalid network domain `{domain}`: {reason}")
            }
            Self::InvalidScriptBudget { reason } => {
                write!(f, "invalid script budget: {reason}")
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

impl std::error::Error for ModCapabilityPolicyPatchStoreError {}

/// 宿主 API 能力枚举（与 `unbound-engine-assets::ModHostApiCapability` 一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityHostApi {
    /// 只读访问虚拟文件系统资产。
    ReadVfsAssets,
    /// 只读访问配置覆盖层。
    ReadConfigOverlay,
    /// 发出玩法事件。
    EmitGameplayEvents,
    /// 查询确定性逻辑时间。
    QueryDeterministicTime,
    /// 查询只读世界快照。
    QueryWorldSnapshot,
    /// 持久化 Mod 专属存档数据。
    PersistModSaveData,
    /// 派发音频提示事件。
    DispatchAudioCue,
    /// 注册沙箱 UI 控件。
    RegisterUiWidget,
    /// 写入虚拟文件系统工作区（高危能力）。
    WriteVfsWorkspace,
    /// 发起外网 HTTP 请求（高危能力）。
    OutboundNetworkHttp,
    /// 加载 WASM 模块（高危能力）。
    LoadWasmModule,
    /// 加载原生动态插件（高危能力）。
    LoadNativePlugin,
    /// 跨 Mod 进程/沙箱通信（高危能力）。
    CrossModIpc,
    /// 检视引擎内部遥测（高危能力）。
    InspectEngineTelemetry,
}

impl ModCapabilityHostApi {
    /// 判断该宿主 API 能力是否属于需要显式审批的高危提权能力。
    #[must_use]
    pub const fn is_dangerous(self) -> bool {
        matches!(
            self,
            Self::WriteVfsWorkspace
                | Self::OutboundNetworkHttp
                | Self::LoadWasmModule
                | Self::LoadNativePlugin
                | Self::CrossModIpc
                | Self::InspectEngineTelemetry
        )
    }

    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadVfsAssets => "ReadVfsAssets",
            Self::ReadConfigOverlay => "ReadConfigOverlay",
            Self::EmitGameplayEvents => "EmitGameplayEvents",
            Self::QueryDeterministicTime => "QueryDeterministicTime",
            Self::QueryWorldSnapshot => "QueryWorldSnapshot",
            Self::PersistModSaveData => "PersistModSaveData",
            Self::DispatchAudioCue => "DispatchAudioCue",
            Self::RegisterUiWidget => "RegisterUiWidget",
            Self::WriteVfsWorkspace => "WriteVfsWorkspace",
            Self::OutboundNetworkHttp => "OutboundNetworkHttp",
            Self::LoadWasmModule => "LoadWasmModule",
            Self::LoadNativePlugin => "LoadNativePlugin",
            Self::CrossModIpc => "CrossModIpc",
            Self::InspectEngineTelemetry => "InspectEngineTelemetry",
        }
    }

    /// 从精确字符串解析宿主 API 能力枚举。
    pub fn parse_exact(raw: &str) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
        match raw {
            "ReadVfsAssets" => Ok(Self::ReadVfsAssets),
            "ReadConfigOverlay" => Ok(Self::ReadConfigOverlay),
            "EmitGameplayEvents" => Ok(Self::EmitGameplayEvents),
            "QueryDeterministicTime" => Ok(Self::QueryDeterministicTime),
            "QueryWorldSnapshot" => Ok(Self::QueryWorldSnapshot),
            "PersistModSaveData" => Ok(Self::PersistModSaveData),
            "DispatchAudioCue" => Ok(Self::DispatchAudioCue),
            "RegisterUiWidget" => Ok(Self::RegisterUiWidget),
            "WriteVfsWorkspace" => Ok(Self::WriteVfsWorkspace),
            "OutboundNetworkHttp" => Ok(Self::OutboundNetworkHttp),
            "LoadWasmModule" => Ok(Self::LoadWasmModule),
            "LoadNativePlugin" => Ok(Self::LoadNativePlugin),
            "CrossModIpc" => Ok(Self::CrossModIpc),
            "InspectEngineTelemetry" => Ok(Self::InspectEngineTelemetry),
            other => Err(ModCapabilityPolicyPatchStoreError::JsonCodec {
                context: String::from("ModCapabilityHostApi"),
                message: format!("unknown ModCapabilityHostApi `{other}`"),
            }),
        }
    }
}

/// Mod 脚本确定性资源预算（纯整数，零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityScriptBudget {
    /// 每 Tick 最大脚本指令数。
    pub max_ops_per_tick: u64,
    /// 最大脚本堆内存字节数。
    pub max_heap_bytes: u64,
    /// 每帧最大脚本时间预算（微秒）。
    pub max_frame_budget_us: u64,
    /// 最大脚本调用栈深度。
    pub max_call_depth: u32,
}

impl Default for ModCapabilityScriptBudget {
    fn default() -> Self {
        Self {
            max_ops_per_tick: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_OPS_PER_TICK,
            max_heap_bytes: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_HEAP_BYTES,
            max_frame_budget_us: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_FRAME_BUDGET_US,
            max_call_depth: MOD_CAPABILITY_DEFAULT_MAX_SCRIPT_CALL_DEPTH,
        }
    }
}

impl ModCapabilityScriptBudget {
    /// 校验所有脚本预算字段均严格大于 0。
    pub fn validate(&self) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        if self.max_ops_per_tick == 0 {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidScriptBudget {
                reason: String::from("max_ops_per_tick must be >= 1"),
            });
        }
        if self.max_heap_bytes == 0 {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidScriptBudget {
                reason: String::from("max_heap_bytes must be >= 1"),
            });
        }
        if self.max_frame_budget_us == 0 {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidScriptBudget {
                reason: String::from("max_frame_budget_us must be >= 1"),
            });
        }
        if self.max_call_depth == 0 {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidScriptBudget {
                reason: String::from("max_call_depth must be >= 1"),
            });
        }
        Ok(())
    }
}

/// 单个 Mod 的基线沙箱能力权限策略条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyBaselineEntry {
    /// Mod 标识符。
    pub mod_id: String,
    /// 文件系统只读虚拟路径作用域集合（规范有序）。
    pub fs_read_scopes: BTreeSet<String>,
    /// 文件系统读写虚拟路径作用域集合（规范有序）。
    pub fs_write_scopes: BTreeSet<String>,
    /// 允许访问的网络域名白名单（规范小写有序）。
    pub network_domain_allowlist: BTreeSet<String>,
    /// 脚本执行指令/内存/帧时间/调用栈预算。
    pub script_budget: ModCapabilityScriptBudget,
    /// 已授予的宿主 API 能力集合。
    pub host_capabilities: BTreeSet<ModCapabilityHostApi>,
}

impl ModCapabilityPolicyBaselineEntry {
    /// 创建带默认空权限集合的基线策略条目。
    #[must_use]
    pub fn new(mod_id: impl Into<String>, script_budget: ModCapabilityScriptBudget) -> Self {
        Self {
            mod_id: mod_id.into(),
            fs_read_scopes: BTreeSet::new(),
            fs_write_scopes: BTreeSet::new(),
            network_domain_allowlist: BTreeSet::new(),
            script_budget,
            host_capabilities: BTreeSet::new(),
        }
    }

    /// 校验该基线策略条目的全部约束（Mod ID、路径作用域、网络域名、脚本预算与数量上限）。
    pub fn validate(&self) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        validate_mod_id_checked(&self.mod_id)?;
        self.script_budget.validate()?;
        if self.fs_read_scopes.len() > MAX_SCOPES_PER_MOD {
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "fs_read_scopes",
                actual: self.fs_read_scopes.len(),
                max_allowed: MAX_SCOPES_PER_MOD,
            });
        }
        if self.fs_write_scopes.len() > MAX_SCOPES_PER_MOD {
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "fs_write_scopes",
                actual: self.fs_write_scopes.len(),
                max_allowed: MAX_SCOPES_PER_MOD,
            });
        }
        if self.network_domain_allowlist.len() > MAX_DOMAINS_PER_MOD {
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "network_domain_allowlist",
                actual: self.network_domain_allowlist.len(),
                max_allowed: MAX_DOMAINS_PER_MOD,
            });
        }
        for scope in &self.fs_read_scopes {
            validate_capability_fs_scope(scope)?;
        }
        for scope in &self.fs_write_scopes {
            validate_capability_fs_scope(scope)?;
        }
        for domain in &self.network_domain_allowlist {
            validate_capability_network_domain(domain)?;
        }
        Ok(())
    }
}

/// 针对单个 Mod 策略条目的增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPatchOpKind {
    /// 新增 Mod 策略条目。
    Add,
    /// 移除已有 Mod 策略条目。
    Remove,
    /// 增量修改已有 Mod 策略条目。
    Modify,
}

impl ModCapabilityPatchOpKind {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
            Self::Modify => "Modify",
        }
    }

    fn parse_exact(raw: &str) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            "Modify" => Ok(Self::Modify),
            other => Err(ModCapabilityPolicyPatchStoreError::JsonCodec {
                context: String::from("ModCapabilityPatchOpKind"),
                message: format!("unknown ModCapabilityPatchOpKind `{other}`"),
            }),
        }
    }
}

/// 集合型权限字段的授予/撤销操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilitySetOpKind {
    /// 授予权限/作用域/域名。
    Grant,
    /// 撤销权限/作用域/域名。
    Revoke,
}

impl ModCapabilitySetOpKind {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grant => "Grant",
            Self::Revoke => "Revoke",
        }
    }

    fn parse_exact(raw: &str) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
        match raw {
            "Grant" => Ok(Self::Grant),
            "Revoke" => Ok(Self::Revoke),
            other => Err(ModCapabilityPolicyPatchStoreError::JsonCodec {
                context: String::from("ModCapabilitySetOpKind"),
                message: format!("unknown ModCapabilitySetOpKind `{other}`"),
            }),
        }
    }
}

/// 文件系统作用域单项授予/撤销变更。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityScopeDelta {
    /// 授予或撤销。
    pub op: ModCapabilitySetOpKind,
    /// 规范虚拟路径作用域。
    pub scope: String,
}

/// 网络域名白名单单项授予/撤销变更。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityDomainDelta {
    /// 授予或撤销。
    pub op: ModCapabilitySetOpKind,
    /// 规范小写域名。
    pub domain: String,
}

/// 宿主 API 能力单项授予/撤销变更。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityHostApiDelta {
    /// 授予或撤销。
    pub op: ModCapabilitySetOpKind,
    /// 目标宿主 API 能力。
    pub capability: ModCapabilityHostApi,
}

/// 脚本资源预算变更前后对比。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityBudgetDelta {
    /// 变更前基线预算。
    pub previous: ModCapabilityScriptBudget,
    /// 变更后目标预算。
    pub next: ModCapabilityScriptBudget,
}

/// 针对单个 Mod 的能力权限策略增量补丁操作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPatchOp {
    /// 目标 Mod 标识符。
    pub mod_id: String,
    /// 变更操作类型（Add / Remove / Modify）。
    pub op_kind: ModCapabilityPatchOpKind,
    /// `Add` 操作携带的新增策略条目。
    pub added_entry: Option<ModCapabilityPolicyBaselineEntry>,
    /// `Remove` 操作携带的被移除基线条目快照。
    pub removed_entry: Option<ModCapabilityPolicyBaselineEntry>,
    /// `Modify` 操作的文件系统只读作用域变更列表（按 `scope` 严格升序）。
    pub fs_read_deltas: Vec<ModCapabilityScopeDelta>,
    /// `Modify` 操作的文件系统读写作用域变更列表（按 `scope` 严格升序）。
    pub fs_write_deltas: Vec<ModCapabilityScopeDelta>,
    /// `Modify` 操作的网络域名白名单变更列表（按 `domain` 严格升序）。
    pub network_domain_deltas: Vec<ModCapabilityDomainDelta>,
    /// `Modify` 操作的脚本资源预算变更。
    pub script_budget_delta: Option<ModCapabilityBudgetDelta>,
    /// `Modify` 操作的宿主 API 能力授予/撤销列表（按枚举序严格升序）。
    pub host_capability_deltas: Vec<ModCapabilityHostApiDelta>,
    /// 人类可读的变更理由（非空，限长 512 字节）。
    pub rationale: String,
}

impl ModCapabilityPolicyPatchOp {
    /// 构造 `Add` 增量操作。
    #[must_use]
    pub fn add(entry: ModCapabilityPolicyBaselineEntry, rationale: impl Into<String>) -> Self {
        let mod_id = entry.mod_id.clone();
        Self {
            mod_id,
            op_kind: ModCapabilityPatchOpKind::Add,
            added_entry: Some(entry),
            removed_entry: None,
            fs_read_deltas: Vec::new(),
            fs_write_deltas: Vec::new(),
            network_domain_deltas: Vec::new(),
            script_budget_delta: None,
            host_capability_deltas: Vec::new(),
            rationale: rationale.into(),
        }
    }

    /// 构造 `Remove` 增量操作。
    #[must_use]
    pub fn remove(entry: ModCapabilityPolicyBaselineEntry, rationale: impl Into<String>) -> Self {
        let mod_id = entry.mod_id.clone();
        Self {
            mod_id,
            op_kind: ModCapabilityPatchOpKind::Remove,
            added_entry: None,
            removed_entry: Some(entry),
            fs_read_deltas: Vec::new(),
            fs_write_deltas: Vec::new(),
            network_domain_deltas: Vec::new(),
            script_budget_delta: None,
            host_capability_deltas: Vec::new(),
            rationale: rationale.into(),
        }
    }

    /// 统计本操作引入的高危宿主 API 能力授予数。
    #[must_use]
    pub fn dangerous_grant_count(&self) -> u32 {
        match self.op_kind {
            ModCapabilityPatchOpKind::Add => self
                .added_entry
                .as_ref()
                .map(|entry| {
                    entry
                        .host_capabilities
                        .iter()
                        .filter(|cap| cap.is_dangerous())
                        .count() as u32
                })
                .unwrap_or(0),
            ModCapabilityPatchOpKind::Remove => 0,
            ModCapabilityPatchOpKind::Modify => self
                .host_capability_deltas
                .iter()
                .filter(|d| d.op == ModCapabilitySetOpKind::Grant && d.capability.is_dangerous())
                .count() as u32,
        }
    }

    /// 收集本操作授予的高危宿主 API 能力集合。
    #[must_use]
    pub fn dangerous_grants(&self) -> BTreeSet<ModCapabilityHostApi> {
        let mut out = BTreeSet::new();
        match self.op_kind {
            ModCapabilityPatchOpKind::Add => {
                if let Some(entry) = &self.added_entry {
                    for &cap in &entry.host_capabilities {
                        if cap.is_dangerous() {
                            out.insert(cap);
                        }
                    }
                }
            }
            ModCapabilityPatchOpKind::Remove => {}
            ModCapabilityPatchOpKind::Modify => {
                for delta in &self.host_capability_deltas {
                    if delta.op == ModCapabilitySetOpKind::Grant && delta.capability.is_dangerous()
                    {
                        out.insert(delta.capability);
                    }
                }
            }
        }
        out
    }

    /// 校验该增量操作的结构、规范排序与合法性。
    pub fn validate(&self) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        validate_mod_id_checked(&self.mod_id)?;
        validate_bounded_text(
            "operation.rationale",
            &self.rationale,
            1,
            MAX_RATIONALE_LEN,
            |reason| ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                mod_id: self.mod_id.clone(),
                reason,
            },
        )?;

        match self.op_kind {
            ModCapabilityPatchOpKind::Add => {
                let Some(entry) = &self.added_entry else {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Add operation requires added_entry"),
                    });
                };
                if self.removed_entry.is_some()
                    || !self.fs_read_deltas.is_empty()
                    || !self.fs_write_deltas.is_empty()
                    || !self.network_domain_deltas.is_empty()
                    || self.script_budget_delta.is_some()
                    || !self.host_capability_deltas.is_empty()
                {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Add operation cannot carry Remove/Modify fields"),
                    });
                }
                if entry.mod_id != self.mod_id {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: format!(
                            "added_entry.mod_id `{}` mismatches operation mod_id `{}`",
                            entry.mod_id, self.mod_id
                        ),
                    });
                }
                entry.validate()?;
            }
            ModCapabilityPatchOpKind::Remove => {
                let Some(entry) = &self.removed_entry else {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Remove operation requires removed_entry"),
                    });
                };
                if self.added_entry.is_some()
                    || !self.fs_read_deltas.is_empty()
                    || !self.fs_write_deltas.is_empty()
                    || !self.network_domain_deltas.is_empty()
                    || self.script_budget_delta.is_some()
                    || !self.host_capability_deltas.is_empty()
                {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Remove operation cannot carry Add/Modify fields"),
                    });
                }
                if entry.mod_id != self.mod_id {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: format!(
                            "removed_entry.mod_id `{}` mismatches operation mod_id `{}`",
                            entry.mod_id, self.mod_id
                        ),
                    });
                }
                entry.validate()?;
            }
            ModCapabilityPatchOpKind::Modify => {
                if self.added_entry.is_some() || self.removed_entry.is_some() {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Modify operation cannot carry added_entry or removed_entry",
                        ),
                    });
                }
                if self.fs_read_deltas.is_empty()
                    && self.fs_write_deltas.is_empty()
                    && self.network_domain_deltas.is_empty()
                    && self.script_budget_delta.is_none()
                    && self.host_capability_deltas.is_empty()
                {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Modify operation must contain at least one change"),
                    });
                }
                validate_scope_delta_slice("fs_read_deltas", &self.fs_read_deltas)?;
                validate_scope_delta_slice("fs_write_deltas", &self.fs_write_deltas)?;
                validate_domain_delta_slice(&self.network_domain_deltas)?;
                validate_host_api_delta_slice(&self.host_capability_deltas)?;
                if let Some(budget_delta) = self.script_budget_delta {
                    budget_delta.previous.validate()?;
                    budget_delta.next.validate()?;
                    if budget_delta.previous == budget_delta.next {
                        return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                            mod_id: self.mod_id.clone(),
                            reason: String::from(
                                "script_budget_delta must change at least one field",
                            ),
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

/// 策略补丁预检综合风险等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityRiskLevel {
    /// 低风险（无高危提权且无阻断项）。
    Low,
    /// 中等风险（涉及脚本预算或网络域名扩展，无高危宿主能力）。
    Elevated,
    /// 高风险（涉及高危宿主 API 能力授予，需显式审批）。
    High,
    /// 阻断级风险（存在未解决的预检阻断项）。
    Blocked,
}

impl ModCapabilityRiskLevel {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Elevated => "Elevated",
            Self::High => "High",
            Self::Blocked => "Blocked",
        }
    }

    fn parse_exact(raw: &str) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
        match raw {
            "Low" => Ok(Self::Low),
            "Elevated" => Ok(Self::Elevated),
            "High" => Ok(Self::High),
            "Blocked" => Ok(Self::Blocked),
            other => Err(ModCapabilityPolicyPatchStoreError::JsonCodec {
                context: String::from("ModCapabilityRiskLevel"),
                message: format!("unknown ModCapabilityRiskLevel `{other}`"),
            }),
        }
    }
}

/// 策略补丁安全合并审批状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityApprovalStatus {
    /// 常规审批通过（无高危能力授予与阻断项）。
    Approved,
    /// 已附带高危能力显式审批通过。
    ApprovedWithDangerousGrant,
    /// 等待人工复核。
    PendingReview,
    /// 预检或安全审核拒绝。
    Rejected,
}

impl ModCapabilityApprovalStatus {
    /// 返回稳定枚举名称字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::ApprovedWithDangerousGrant => "ApprovedWithDangerousGrant",
            Self::PendingReview => "PendingReview",
            Self::Rejected => "Rejected",
        }
    }

    fn parse_exact(raw: &str) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "ApprovedWithDangerousGrant" => Ok(Self::ApprovedWithDangerousGrant),
            "PendingReview" => Ok(Self::PendingReview),
            "Rejected" => Ok(Self::Rejected),
            other => Err(ModCapabilityPolicyPatchStoreError::JsonCodec {
                context: String::from("ModCapabilityApprovalStatus"),
                message: format!("unknown ModCapabilityApprovalStatus `{other}`"),
            }),
        }
    }
}

/// 预检阻断项结构化记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityBlockingFinding {
    /// 稳定诊断码（如 `UnapprovedDangerousCapabilityElevation`）。
    pub code: String,
    /// 关联的 Mod ID（全局性错误为 `None`）。
    pub mod_id: Option<String>,
    /// 触发字段路径。
    pub field: String,
    /// 详细说明。
    pub detail: String,
}

impl ModCapabilityBlockingFinding {
    /// 校验阻断项字段合法性。
    pub fn validate(&self) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        validate_bounded_text("blocking_finding.code", &self.code, 1, 128, |reason| {
            ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit { reason }
        })?;
        if let Some(mod_id) = &self.mod_id {
            validate_mod_id_checked(mod_id)?;
        }
        validate_bounded_text("blocking_finding.field", &self.field, 1, 128, |reason| {
            ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit { reason }
        })?;
        validate_bounded_text(
            "blocking_finding.detail",
            &self.detail,
            1,
            MAX_FINDING_LEN,
            |reason| ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit { reason },
        )?;
        Ok(())
    }
}

/// 策略增量补丁的预检与安全风险审计记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPreflightAudit {
    /// 审计执行者或策略管线标识。
    pub auditor_id: String,
    /// 逻辑审计纪元（确定性逻辑计数，非墙上时钟）。
    pub audit_epoch: u64,
    /// 综合风险等级。
    pub overall_risk: ModCapabilityRiskLevel,
    /// 审批状态。
    pub approval_status: ModCapabilityApprovalStatus,
    /// 显式审批放行的高危宿主能力集合（按 `mod_id` 有序）。
    pub approved_dangerous_grants: BTreeMap<String, BTreeSet<ModCapabilityHostApi>>,
    /// 预检阻断项列表（按规范序升序）。
    pub blocking_findings: Vec<ModCapabilityBlockingFinding>,
    /// 非阻断风险提示列表。
    pub warnings: Vec<String>,
    /// 统计：新增 Mod 数。
    pub mods_added: u32,
    /// 统计：移除 Mod 数。
    pub mods_removed: u32,
    /// 统计：修改 Mod 数。
    pub mods_modified: u32,
    /// 统计：高危宿主能力授予总数。
    pub dangerous_grant_count: u32,
    /// 统计：阻断项总数。
    pub blocking_count: u32,
}

impl ModCapabilityPreflightAudit {
    /// 根据补丁操作列表、显式高危审批与阻断项确定性派生预检审计记录。
    pub fn from_operations(
        auditor_id: impl Into<String>,
        audit_epoch: u64,
        operations: &[ModCapabilityPolicyPatchOp],
        approved_dangerous_grants: BTreeMap<String, BTreeSet<ModCapabilityHostApi>>,
        mut blocking_findings: Vec<ModCapabilityBlockingFinding>,
        warnings: Vec<String>,
        approval_status: ModCapabilityApprovalStatus,
    ) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
        let mut mods_added = 0_u32;
        let mut mods_removed = 0_u32;
        let mut mods_modified = 0_u32;
        let mut dangerous_grant_count = 0_u32;
        let mut has_elevated_change = false;

        for op in operations {
            match op.op_kind {
                ModCapabilityPatchOpKind::Add => {
                    mods_added += 1;
                    if let Some(entry) = &op.added_entry
                        && (!entry.network_domain_allowlist.is_empty()
                            || !entry.fs_write_scopes.is_empty())
                    {
                        has_elevated_change = true;
                    }
                }
                ModCapabilityPatchOpKind::Remove => {
                    mods_removed += 1;
                }
                ModCapabilityPatchOpKind::Modify => {
                    mods_modified += 1;
                    if !op.fs_write_deltas.is_empty()
                        || !op.network_domain_deltas.is_empty()
                        || op.script_budget_delta.is_some()
                    {
                        has_elevated_change = true;
                    }
                }
            }
            dangerous_grant_count += op.dangerous_grant_count();
        }

        blocking_findings.sort();
        let blocking_count = blocking_findings.len() as u32;
        let overall_risk = if blocking_count > 0 {
            ModCapabilityRiskLevel::Blocked
        } else if dangerous_grant_count > 0 {
            ModCapabilityRiskLevel::High
        } else if has_elevated_change {
            ModCapabilityRiskLevel::Elevated
        } else {
            ModCapabilityRiskLevel::Low
        };

        let audit = Self {
            auditor_id: auditor_id.into(),
            audit_epoch,
            overall_risk,
            approval_status,
            approved_dangerous_grants,
            blocking_findings,
            warnings,
            mods_added,
            mods_removed,
            mods_modified,
            dangerous_grant_count,
            blocking_count,
        };
        audit.validate_against_operations(operations)?;
        Ok(audit)
    }

    /// 校验审计记录与操作列表的一致性及审批逻辑约束。
    pub fn validate_against_operations(
        &self,
        operations: &[ModCapabilityPolicyPatchOp],
    ) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        validate_bounded_text(
            "preflight_audit.auditor_id",
            &self.auditor_id,
            1,
            MAX_AUDITOR_ID_LEN,
            |reason| ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit { reason },
        )?;
        if self.blocking_findings.len() > MAX_FINDINGS_COUNT {
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "preflight_audit.blocking_findings",
                actual: self.blocking_findings.len(),
                max_allowed: MAX_FINDINGS_COUNT,
            });
        }
        if self.warnings.len() > MAX_FINDINGS_COUNT {
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "preflight_audit.warnings",
                actual: self.warnings.len(),
                max_allowed: MAX_FINDINGS_COUNT,
            });
        }
        for (mod_id, caps) in &self.approved_dangerous_grants {
            validate_mod_id_checked(mod_id)?;
            if caps.is_empty() {
                return Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit {
                    reason: format!(
                        "approved_dangerous_grants for `{mod_id}` must not be an empty set"
                    ),
                });
            }
            for &cap in caps {
                if !cap.is_dangerous() {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit {
                        reason: format!(
                            "capability `{}` in approved_dangerous_grants is not a dangerous capability",
                            cap.as_str()
                        ),
                    });
                }
            }
        }
        let mut prev_finding: Option<&ModCapabilityBlockingFinding> = None;
        for finding in &self.blocking_findings {
            finding.validate()?;
            if let Some(prev) = prev_finding
                && prev > finding
            {
                return Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit {
                    reason: String::from(
                        "blocking_findings must be sorted in canonical ascending order",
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
                |reason| ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit { reason },
            )?;
        }

        let mut expected_added = 0_u32;
        let mut expected_removed = 0_u32;
        let mut expected_modified = 0_u32;
        let mut expected_dangerous = 0_u32;
        for op in operations {
            match op.op_kind {
                ModCapabilityPatchOpKind::Add => expected_added += 1,
                ModCapabilityPatchOpKind::Remove => expected_removed += 1,
                ModCapabilityPatchOpKind::Modify => expected_modified += 1,
            }
            expected_dangerous += op.dangerous_grant_count();
        }
        let expected_blocking = self.blocking_findings.len() as u32;

        if self.mods_added != expected_added
            || self.mods_removed != expected_removed
            || self.mods_modified != expected_modified
            || self.dangerous_grant_count != expected_dangerous
            || self.blocking_count != expected_blocking
        {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit {
                reason: format!(
                    "audit stats mismatch: expected added={expected_added}, removed={expected_removed}, modified={expected_modified}, dangerous={expected_dangerous}, blocking={expected_blocking}; found added={}, removed={}, modified={}, dangerous={}, blocking={}",
                    self.mods_added,
                    self.mods_removed,
                    self.mods_modified,
                    self.dangerous_grant_count,
                    self.blocking_count
                ),
            });
        }

        if self.blocking_count > 0 {
            if self.overall_risk != ModCapabilityRiskLevel::Blocked {
                return Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit {
                    reason: String::from(
                        "overall_risk must be Blocked when blocking_findings is non-empty",
                    ),
                });
            }
            if matches!(
                self.approval_status,
                ModCapabilityApprovalStatus::Approved
                    | ModCapabilityApprovalStatus::ApprovedWithDangerousGrant
            ) {
                return Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit {
                    reason: String::from(
                        "patch with blocking findings cannot have Approved approval_status",
                    ),
                });
            }
        }

        if self.approval_status == ModCapabilityApprovalStatus::Approved
            && self.dangerous_grant_count > 0
        {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit {
                reason: String::from(
                    "patch with dangerous capability grants requires ApprovedWithDangerousGrant, PendingReview, or Rejected",
                ),
            });
        }

        if self.approval_status == ModCapabilityApprovalStatus::ApprovedWithDangerousGrant {
            for op in operations {
                for cap in op.dangerous_grants() {
                    let approved = self
                        .approved_dangerous_grants
                        .get(&op.mod_id)
                        .is_some_and(|set| set.contains(&cap));
                    if !approved {
                        return Err(ModCapabilityPolicyPatchStoreError::InvalidPreflightAudit {
                            reason: format!(
                                "dangerous grant `{}` for mod `{}` is missing from approved_dangerous_grants",
                                cap.as_str(),
                                op.mod_id
                            ),
                        });
                    }
                }
            }
        }

        Ok(())
    }
}

/// 持久化的 Mod 沙箱能力权限策略增量补丁与安全合并审计快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPatchSnapshot {
    /// 模式版本号。
    pub schema_version: u32,
    /// 单调递增逻辑快照序号（>= 1）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（>= 1，对应策略演进代次）。
    pub logical_patch_version: u64,
    /// 唯一补丁标识符。
    pub patch_id: String,
    /// 变更前基线策略清单的 64 位小写 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 变更后目标策略清单的 64 位小写 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// 变更前基线 Mod 策略映射表（按 `mod_id` 升序）。
    pub baseline_entries: BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
    /// 规范升序排列的增量补丁操作列表。
    pub operations: Vec<ModCapabilityPolicyPatchOp>,
    /// 预检与安全风险审计记录。
    pub preflight_audit: ModCapabilityPreflightAudit,
    /// 规范有序标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展键值元数据（按 key 升序）。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 十六进制摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体域隔离 BLAKE3 十六进制摘要。
    pub content_blake3_hex: String,
}

impl ModCapabilityPolicyPatchSnapshot {
    /// 构造带自动计算双层域隔离 BLAKE3 摘要的新快照（无附加标签与元数据）。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        base_manifest_blake3_hex: impl Into<String>,
        target_manifest_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
        operations: Vec<ModCapabilityPolicyPatchOp>,
        preflight_audit: ModCapabilityPreflightAudit,
    ) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
        Self::with_metadata(
            snapshot_seq,
            logical_patch_version,
            patch_id,
            base_manifest_blake3_hex,
            target_manifest_blake3_hex,
            baseline_entries,
            operations,
            preflight_audit,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带自定义标签与扩展元数据的新快照，自动校验并计算双层域隔离 BLAKE3 摘要。
    #[allow(clippy::too_many_arguments)]
    pub fn with_metadata(
        snapshot_seq: u64,
        logical_patch_version: u64,
        patch_id: impl Into<String>,
        base_manifest_blake3_hex: impl Into<String>,
        target_manifest_blake3_hex: impl Into<String>,
        baseline_entries: BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
        operations: Vec<ModCapabilityPolicyPatchOp>,
        preflight_audit: ModCapabilityPreflightAudit,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
        let mut snapshot = Self {
            schema_version: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
            snapshot_seq,
            logical_patch_version,
            patch_id: patch_id.into(),
            base_manifest_blake3_hex: base_manifest_blake3_hex.into(),
            target_manifest_blake3_hex: target_manifest_blake3_hex.into(),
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
        hasher.update(MOD_CAPABILITY_POLICY_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_manifest_blake3_hex);
        hash_str(&mut hasher, &self.target_manifest_blake3_hex);
        hash_usize(&mut hasher, self.baseline_entries.len());
        for (key, entry) in &self.baseline_entries {
            hash_str(&mut hasher, key);
            hash_baseline_entry(&mut hasher, entry);
        }
        hash_usize(&mut hasher, self.operations.len());
        for op in &self.operations {
            hash_patch_operation(&mut hasher, op);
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
        hasher.update(MOD_CAPABILITY_POLICY_PATCH_ENVELOPE_DIGEST_DOMAIN);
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

    /// 执行完整结构、语义前置条件与双层域隔离 BLAKE3 摘要校验。
    pub fn validate(&self) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        if self.schema_version != MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION {
            return Err(
                ModCapabilityPolicyPatchStoreError::UnsupportedSchemaVersion {
                    kind: "mod_capability_policy_patch_snapshot",
                    found: self.schema_version,
                    expected: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
                },
            );
        }
        if self.snapshot_seq == 0 {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(
                ModCapabilityPolicyPatchStoreError::InvalidLogicalPatchVersion {
                    version: self.logical_patch_version,
                },
            );
        }
        validate_capability_policy_patch_id(&self.patch_id)?;
        validate_digest_hex("base_manifest_blake3_hex", &self.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &self.target_manifest_blake3_hex,
        )?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        if self.baseline_entries.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_BASELINE_ENTRIES {
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "baseline_entries",
                actual: self.baseline_entries.len(),
                max_allowed: MOD_CAPABILITY_POLICY_PATCH_MAX_BASELINE_ENTRIES,
            });
        }
        if self.operations.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_OPERATIONS {
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "operations",
                actual: self.operations.len(),
                max_allowed: MOD_CAPABILITY_POLICY_PATCH_MAX_OPERATIONS,
            });
        }

        for (key, entry) in &self.baseline_entries {
            if key != &entry.mod_id {
                return Err(ModCapabilityPolicyPatchStoreError::InvalidBaselineEntry {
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
                return Err(
                    ModCapabilityPolicyPatchStoreError::DuplicatePatchOperation {
                        mod_id: op.mod_id.clone(),
                    },
                );
            }
            if let Some(prev) = prev_mod
                && prev >= op.mod_id.as_str()
            {
                return Err(ModCapabilityPolicyPatchStoreError::OperationsNotCanonical {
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
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "tags",
                actual: self.tags.len(),
                max_allowed: MAX_TAG_COUNT,
            });
        }
        for tag in &self.tags {
            validate_bounded_text("tags", tag, 1, MAX_TAG_LEN, |reason| {
                ModCapabilityPolicyPatchStoreError::InvalidMetadataField {
                    field: "tags",
                    reason,
                }
            })?;
        }
        if self.metadata.len() > MAX_METADATA_COUNT {
            return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
                field: "metadata",
                actual: self.metadata.len(),
                max_allowed: MAX_METADATA_COUNT,
            });
        }
        for (key, value) in &self.metadata {
            validate_bounded_text("metadata.key", key, 1, MAX_METADATA_KEY_LEN, |reason| {
                ModCapabilityPolicyPatchStoreError::InvalidMetadataField {
                    field: "metadata.key",
                    reason,
                }
            })?;
            validate_bounded_text(
                "metadata.value",
                value,
                0,
                MAX_METADATA_VALUE_LEN,
                |reason| ModCapabilityPolicyPatchStoreError::InvalidMetadataField {
                    field: "metadata.value",
                    reason,
                },
            )?;
        }

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(ModCapabilityPolicyPatchStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} payload", self.snapshot_seq),
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(ModCapabilityPolicyPatchStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} envelope", self.snapshot_seq),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }

        Ok(())
    }

    /// 在不修改原快照的前提下，确定性模拟将 `operations` 应用到 `baseline_entries` 后的目标策略表。
    pub fn preview_resulting_policy(
        &self,
    ) -> Result<
        BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
        ModCapabilityPolicyPatchStoreError,
    > {
        self.validate()?;
        let mut staged = self.baseline_entries.clone();
        for op in &self.operations {
            match op.op_kind {
                ModCapabilityPatchOpKind::Add => {
                    if staged.contains_key(&op.mod_id) {
                        return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from("cannot Add mod: already present in baseline"),
                        });
                    }
                    if let Some(entry) = &op.added_entry {
                        staged.insert(op.mod_id.clone(), entry.clone());
                    }
                }
                ModCapabilityPatchOpKind::Remove => {
                    let Some(existing) = staged.get(&op.mod_id) else {
                        return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from("cannot Remove mod: absent in baseline"),
                        });
                    };
                    if op.removed_entry.as_ref() != Some(existing) {
                        return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from(
                                "removed_entry snapshot does not match baseline entry",
                            ),
                        });
                    }
                    staged.remove(&op.mod_id);
                }
                ModCapabilityPatchOpKind::Modify => {
                    let Some(entry) = staged.get_mut(&op.mod_id) else {
                        return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                            mod_id: op.mod_id.clone(),
                            reason: String::from("cannot Modify mod: absent in baseline"),
                        });
                    };
                    apply_scope_deltas_preview(
                        &op.mod_id,
                        "fs_read_scopes",
                        &op.fs_read_deltas,
                        &mut entry.fs_read_scopes,
                    )?;
                    apply_scope_deltas_preview(
                        &op.mod_id,
                        "fs_write_scopes",
                        &op.fs_write_deltas,
                        &mut entry.fs_write_scopes,
                    )?;
                    apply_domain_deltas_preview(
                        &op.mod_id,
                        &op.network_domain_deltas,
                        &mut entry.network_domain_allowlist,
                    )?;
                    if let Some(budget_delta) = op.script_budget_delta {
                        if entry.script_budget != budget_delta.previous {
                            return Err(
                                ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                                    mod_id: op.mod_id.clone(),
                                    reason: String::from(
                                        "script_budget_delta.previous does not match baseline script_budget",
                                    ),
                                },
                            );
                        }
                        entry.script_budget = budget_delta.next;
                    }
                    apply_host_api_deltas_preview(
                        &op.mod_id,
                        &op.host_capability_deltas,
                        &mut entry.host_capabilities,
                    )?;
                }
            }
        }
        Ok(staged)
    }

    /// 按 `mod_id` 检索本快照中的增量补丁操作。
    #[must_use]
    pub fn find_operation(&self, mod_id: &str) -> Option<&ModCapabilityPolicyPatchOp> {
        self.operations.iter().find(|op| op.mod_id == mod_id)
    }

    /// 序列化为规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, ModCapabilityPolicyPatchStoreError> {
        to_canonical_mod_capability_policy_patch_snapshot_ron(self)
    }

    /// 序列化为规范 LF 结尾 RON 并写入复用缓冲区。
    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        to_canonical_mod_capability_policy_patch_snapshot_ron_into(self, out)
    }

    /// 序列化为规范 LF 结尾 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, ModCapabilityPolicyPatchStoreError> {
        to_canonical_mod_capability_policy_patch_snapshot_json(self)
    }

    /// 序列化为规范 LF 结尾 JSON 并写入复用缓冲区。
    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        to_canonical_mod_capability_policy_patch_snapshot_json_into(self, out)
    }
}

/// 两版快照之间单项 Mod 补丁操作的差异类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPolicyPatchDiffKind {
    /// 目标版本新增该 Mod 的补丁操作。
    Added,
    /// 目标版本移除了该 Mod 的补丁操作。
    Removed,
    /// 两版均存在该 Mod 的补丁操作但内容发生变化。
    Modified,
}

impl ModCapabilityPolicyPatchDiffKind {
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

/// 单个 Mod 补丁操作在两版快照间的结构化差异条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyOpDiff {
    /// 对应 Mod ID。
    pub mod_id: String,
    /// 差异类型。
    pub kind: ModCapabilityPolicyPatchDiffKind,
    /// 变更前操作类型。
    pub before_op: Option<ModCapabilityPatchOpKind>,
    /// 变更后操作类型。
    pub after_op: Option<ModCapabilityPatchOpKind>,
    /// 变更前高危宿主能力授予数。
    pub before_dangerous_grants: u32,
    /// 变更后高危宿主能力授予数。
    pub after_dangerous_grants: u32,
    /// 是否涉及脚本预算变更差异。
    pub budget_changed: bool,
}

/// 两版 Mod 沙箱能力权限策略增量补丁快照的结构化差异审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPatchDiff {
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
    /// 审批状态是否发生变化。
    pub approval_status_changed: bool,
    /// 变更前审批状态。
    pub before_approval_status: ModCapabilityApprovalStatus,
    /// 变更后审批状态。
    pub after_approval_status: ModCapabilityApprovalStatus,
    /// 综合风险等级是否发生变化。
    pub overall_risk_changed: bool,
    /// 变更前综合风险等级。
    pub before_risk: ModCapabilityRiskLevel,
    /// 变更后综合风险等级。
    pub after_risk: ModCapabilityRiskLevel,
    /// 阻断项数量增量（`after - before`）。
    pub blocking_count_delta: i64,
    /// 高危宿主能力授予数增量（`after - before`）。
    pub dangerous_grant_delta: i64,
    /// 按 `mod_id` 严格升序排列的操作级差异条目。
    pub operation_diffs: Vec<ModCapabilityPolicyOpDiff>,
    /// 新增标签集合。
    pub added_tags: BTreeSet<String>,
    /// 移除标签集合。
    pub removed_tags: BTreeSet<String>,
    /// 差异审计报告自身域隔离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModCapabilityPolicyPatchDiff {
    /// 判断两版快照在补丁操作、审批状态、风险等级与标签上是否存在实质差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.approval_status_changed
            && !self.overall_risk_changed
            && self.blocking_count_delta == 0
            && self.dangerous_grant_delta == 0
            && self.operation_diffs.is_empty()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
    }
}

/// 确定性计算两版 Mod 沙箱能力权限策略增量补丁快照之间的结构化差异审计报告。
pub fn diff_mod_capability_policy_patch_snapshots(
    before: &ModCapabilityPolicyPatchSnapshot,
    after: &ModCapabilityPolicyPatchSnapshot,
) -> Result<ModCapabilityPolicyPatchDiff, ModCapabilityPolicyPatchStoreError> {
    before.validate()?;
    after.validate()?;

    let before_ops: BTreeMap<&str, &ModCapabilityPolicyPatchOp> = before
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();
    let after_ops: BTreeMap<&str, &ModCapabilityPolicyPatchOp> = after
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
                operation_diffs.push(ModCapabilityPolicyOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModCapabilityPolicyPatchDiffKind::Added,
                    before_op: None,
                    after_op: Some(after_op.op_kind),
                    before_dangerous_grants: 0,
                    after_dangerous_grants: after_op.dangerous_grant_count(),
                    budget_changed: after_op.script_budget_delta.is_some(),
                });
            }
            (Some(before_op), None) => {
                operation_diffs.push(ModCapabilityPolicyOpDiff {
                    mod_id: mod_id.to_owned(),
                    kind: ModCapabilityPolicyPatchDiffKind::Removed,
                    before_op: Some(before_op.op_kind),
                    after_op: None,
                    before_dangerous_grants: before_op.dangerous_grant_count(),
                    after_dangerous_grants: 0,
                    budget_changed: before_op.script_budget_delta.is_some(),
                });
            }
            (Some(before_op), Some(after_op)) => {
                if before_op != after_op {
                    operation_diffs.push(ModCapabilityPolicyOpDiff {
                        mod_id: mod_id.to_owned(),
                        kind: ModCapabilityPolicyPatchDiffKind::Modified,
                        before_op: Some(before_op.op_kind),
                        after_op: Some(after_op.op_kind),
                        before_dangerous_grants: before_op.dangerous_grant_count(),
                        after_dangerous_grants: after_op.dangerous_grant_count(),
                        budget_changed: before_op.script_budget_delta
                            != after_op.script_budget_delta,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let added_tags: BTreeSet<String> = after.tags.difference(&before.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = before.tags.difference(&after.tags).cloned().collect();

    let approval_status_changed =
        before.preflight_audit.approval_status != after.preflight_audit.approval_status;
    let overall_risk_changed =
        before.preflight_audit.overall_risk != after.preflight_audit.overall_risk;
    let blocking_count_delta = i64::from(after.preflight_audit.blocking_count)
        - i64::from(before.preflight_audit.blocking_count);
    let dangerous_grant_delta = i64::from(after.preflight_audit.dangerous_grant_count)
        - i64::from(before.preflight_audit.dangerous_grant_count);

    let mut hasher = blake3::Hasher::new();
    hasher.update(MOD_CAPABILITY_POLICY_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, before.snapshot_seq);
    hash_u64(&mut hasher, after.snapshot_seq);
    hash_u64(&mut hasher, before.logical_patch_version);
    hash_u64(&mut hasher, after.logical_patch_version);
    hash_str(&mut hasher, &before.patch_id);
    hash_str(&mut hasher, &after.patch_id);
    hash_str(&mut hasher, &before.content_blake3_hex);
    hash_str(&mut hasher, &after.content_blake3_hex);
    hasher.update(&[u8::from(approval_status_changed)]);
    hash_str(&mut hasher, before.preflight_audit.approval_status.as_str());
    hash_str(&mut hasher, after.preflight_audit.approval_status.as_str());
    hasher.update(&[u8::from(overall_risk_changed)]);
    hash_str(&mut hasher, before.preflight_audit.overall_risk.as_str());
    hash_str(&mut hasher, after.preflight_audit.overall_risk.as_str());
    hasher.update(&blocking_count_delta.to_le_bytes());
    hasher.update(&dangerous_grant_delta.to_le_bytes());
    hash_usize(&mut hasher, operation_diffs.len());
    for item in &operation_diffs {
        hash_str(&mut hasher, &item.mod_id);
        hash_str(&mut hasher, item.kind.as_str());
        hash_opt_str(
            &mut hasher,
            item.before_op.map(ModCapabilityPatchOpKind::as_str),
        );
        hash_opt_str(
            &mut hasher,
            item.after_op.map(ModCapabilityPatchOpKind::as_str),
        );
        hash_u32(&mut hasher, item.before_dangerous_grants);
        hash_u32(&mut hasher, item.after_dangerous_grants);
        hasher.update(&[u8::from(item.budget_changed)]);
    }
    hash_usize(&mut hasher, added_tags.len());
    for tag in &added_tags {
        hash_str(&mut hasher, tag);
    }
    hash_usize(&mut hasher, removed_tags.len());
    for tag in &removed_tags {
        hash_str(&mut hasher, tag);
    }
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

    Ok(ModCapabilityPolicyPatchDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_logical_patch_version: before.logical_patch_version,
        to_logical_patch_version: after.logical_patch_version,
        from_patch_id: before.patch_id.clone(),
        to_patch_id: after.patch_id.clone(),
        from_content_blake3_hex: before.content_blake3_hex.clone(),
        to_content_blake3_hex: after.content_blake3_hex.clone(),
        approval_status_changed,
        before_approval_status: before.preflight_audit.approval_status,
        after_approval_status: after.preflight_audit.approval_status,
        overall_risk_changed,
        before_risk: before.preflight_audit.overall_risk,
        after_risk: after.preflight_audit.overall_risk,
        blocking_count_delta,
        dangerous_grant_delta,
        operation_diffs,
        added_tags,
        removed_tags,
        diff_blake3_hex,
    })
}

/// 原子存储配置（有界历史版本环与隔离区容量上限）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModCapabilityPolicyPatchStoreConfig {
    /// 历史目录最多保留的快照版本数（`1..=256`）。
    pub max_history: usize,
    /// 隔离区最多保留的损坏文件数（`1..=256`）。
    pub max_quarantine_files: usize,
}

impl Default for ModCapabilityPolicyPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine_files: MOD_CAPABILITY_POLICY_PATCH_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl ModCapabilityPolicyPatchStoreConfig {
    /// 校验配置边界合法性。
    pub fn validate(&self) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        if self.max_history == 0 || self.max_history > MOD_CAPABILITY_POLICY_PATCH_MAX_HISTORY_LIMIT
        {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_CAPABILITY_POLICY_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > MOD_CAPABILITY_POLICY_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: MOD_CAPABILITY_POLICY_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 确定性原子持久化故障注入钩子。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModCapabilityPolicyPatchFaultInjection {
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
pub struct ModCapabilityPolicyPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁 ID。
    pub patch_id: String,
    /// 综合风险等级。
    pub overall_risk: ModCapabilityRiskLevel,
    /// 审批状态。
    pub approval_status: ModCapabilityApprovalStatus,
    /// 增量操作总数。
    pub operation_count: usize,
    /// 高危宿主能力授予数。
    pub dangerous_grant_count: u32,
    /// 预检阻断项数。
    pub blocking_count: u32,
    /// 载荷域隔离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封域隔离 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl ModCapabilityPolicyPatchSummary {
    /// 从完整快照提取轻量摘要。
    #[must_use]
    pub fn from_snapshot(snapshot: &ModCapabilityPolicyPatchSnapshot) -> Self {
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            logical_patch_version: snapshot.logical_patch_version,
            patch_id: snapshot.patch_id.clone(),
            overall_risk: snapshot.preflight_audit.overall_risk,
            approval_status: snapshot.preflight_audit.approval_status,
            operation_count: snapshot.operations.len(),
            dangerous_grant_count: snapshot.preflight_audit.dangerous_grant_count,
            blocking_count: snapshot.preflight_audit.blocking_count,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

/// 原子保存操作完成报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyPatchSaveReport {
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
pub struct ModCapabilityPolicyPatchRollbackReport {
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
pub struct ModCapabilityPolicyPatchQuarantineRecord {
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
pub enum ModCapabilityPolicyPatchRecoverySource {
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
pub struct ModCapabilityPolicyPatchRecoveryReport {
    /// 激活快照最终恢复来源。
    pub active_recovery_source: ModCapabilityPolicyPatchRecoverySource,
    /// 恢复后当前生效的逻辑序号（降级为空时为 `None`）。
    pub active_seq: Option<u64>,
    /// 被清理的残留 `.tmp` 临时文件路径列表。
    pub removed_temp_files: Vec<String>,
    /// 被清理的冗余 `.bak` 备份文件路径列表。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 成功修复的历史快照序号列表。
    pub restored_history_sequences: Vec<u64>,
    /// 被移入 `quarantine/` 的损坏文件审计记录列表。
    pub quarantined_files: Vec<ModCapabilityPolicyPatchQuarantineRecord>,
    /// 因超出隔离区上限被裁剪的旧隔离文件名列表。
    pub pruned_quarantine_files: Vec<String>,
}

impl ModCapabilityPolicyPatchRecoveryReport {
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
                ModCapabilityPolicyPatchRecoverySource::BackupFile
                    | ModCapabilityPolicyPatchRecoverySource::LatestValidHistory
                    | ModCapabilityPolicyPatchRecoverySource::DegradedToEmpty
            )
    }
}

/// 安全加载结果（附带可选的自愈恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyPatchSafeLoadOutcome {
    /// 成功加载或自愈后的激活快照（若为空状态则为 `None`）。
    pub snapshot: Option<ModCapabilityPolicyPatchSnapshot>,
    /// 若触发了损坏隔离或备份自愈，附带完整恢复报告。
    pub recovery_report: Option<ModCapabilityPolicyPatchRecoveryReport>,
}

/// Mod 沙箱能力权限策略增量补丁与安全合并审计原子存储引擎。
#[derive(Debug, Clone)]
pub struct ModCapabilityPolicyPatchStore {
    root: PathBuf,
    config: ModCapabilityPolicyPatchStoreConfig,
}

impl ModCapabilityPolicyPatchStore {
    /// 使用默认配置在指定根目录创建存储实例。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: ModCapabilityPolicyPatchStoreConfig::default(),
        }
    }

    /// 使用显式配置在指定根目录创建存储实例。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: ModCapabilityPolicyPatchStoreConfig,
    ) -> Result<Self, ModCapabilityPolicyPatchStoreError> {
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
    pub const fn config(&self) -> ModCapabilityPolicyPatchStoreConfig {
        self.config
    }

    /// 返回当前生效激活快照文件路径。
    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(MOD_CAPABILITY_POLICY_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回有界历史版本目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(MOD_CAPABILITY_POLICY_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root
            .join(MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回指定逻辑序号对应的历史快照文件路径。
    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION}"
        ))
    }

    /// 原子保存并激活新的策略增量补丁快照，校验逻辑序号严格递增与 `patch_id` 唯一性。
    pub fn save_snapshot(
        &self,
        snapshot: &ModCapabilityPolicyPatchSnapshot,
    ) -> Result<ModCapabilityPolicyPatchSaveReport, ModCapabilityPolicyPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, ModCapabilityPolicyPatchFaultInjection::None)
    }

    /// 带确定性故障注入的原子保存接口（用于崩溃与回滚测试）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModCapabilityPolicyPatchSnapshot,
        fault: ModCapabilityPolicyPatchFaultInjection,
    ) -> Result<ModCapabilityPolicyPatchSaveReport, ModCapabilityPolicyPatchStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(ModCapabilityPolicyPatchStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                if snapshot.patch_id == current.patch_id {
                    return Err(ModCapabilityPolicyPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        for summary in self.list_history()? {
            if summary.patch_id == snapshot.patch_id {
                return Err(ModCapabilityPolicyPatchStoreError::DuplicatePatchId {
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
            "save_active_mod_capability_policy_patch_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_mod_capability_policy_patch_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.logical_patch_version != expected_logical_version
                    || parsed.patch_id != expected_patch_id
                    || parsed.payload_blake3_hex != expected_payload
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModCapabilityPolicyPatchStoreError::IntegrityMismatch {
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
            if matches!(err, ModCapabilityPolicyPatchStoreError::RolledBack { .. })
                && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(ModCapabilityPolicyPatchSaveReport {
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
    ) -> Result<Option<ModCapabilityPolicyPatchSnapshot>, ModCapabilityPolicyPatchStoreError> {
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
    ) -> Result<ModCapabilityPolicyPatchSafeLoadOutcome, ModCapabilityPolicyPatchStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(ModCapabilityPolicyPatchSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(ModCapabilityPolicyPatchSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(ModCapabilityPolicyPatchSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(ModCapabilityPolicyPatchSafeLoadOutcome {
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
    ) -> Result<ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStoreError> {
        if sequence == 0 {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(ModCapabilityPolicyPatchStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    /// 按补丁 ID (`patch_id`) 在有界历史版本环中检视对应的完整快照。
    pub fn load_history_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStoreError> {
        validate_capability_policy_patch_id(patch_id)?;
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Err(ModCapabilityPolicyPatchStoreError::PatchIdNotFound {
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
        Err(ModCapabilityPolicyPatchStoreError::PatchIdNotFound {
            patch_id: patch_id.to_owned(),
        })
    }

    /// 列出有界历史版本环中当前保留的所有有效快照摘要（按逻辑序号严格升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<ModCapabilityPolicyPatchSummary>, ModCapabilityPolicyPatchStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(ModCapabilityPolicyPatchSummary::from_snapshot(&snapshot));
        }
        Ok(summaries)
    }

    /// 按逻辑快照序号原子回滚当前生效补丁至指定历史版本。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<ModCapabilityPolicyPatchRollbackReport, ModCapabilityPolicyPatchStoreError> {
        self.rollback_to_sequence_with_fault(
            target_seq,
            ModCapabilityPolicyPatchFaultInjection::None,
        )
    }

    /// 带确定性故障注入的按序号原子回滚接口。
    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: ModCapabilityPolicyPatchFaultInjection,
    ) -> Result<ModCapabilityPolicyPatchRollbackReport, ModCapabilityPolicyPatchStoreError> {
        if target_seq == 0 {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidSequence {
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
    ) -> Result<ModCapabilityPolicyPatchRollbackReport, ModCapabilityPolicyPatchStoreError> {
        self.rollback_to_patch_id_with_fault(patch_id, ModCapabilityPolicyPatchFaultInjection::None)
    }

    /// 带确定性故障注入的按补丁 ID 原子回滚接口。
    pub fn rollback_to_patch_id_with_fault(
        &self,
        patch_id: &str,
        fault: ModCapabilityPolicyPatchFaultInjection,
    ) -> Result<ModCapabilityPolicyPatchRollbackReport, ModCapabilityPolicyPatchStoreError> {
        let target_snapshot = self.load_history_by_patch_id(patch_id)?;
        self.apply_rollback_snapshot(target_snapshot, fault)
    }

    fn apply_rollback_snapshot(
        &self,
        target_snapshot: ModCapabilityPolicyPatchSnapshot,
        fault: ModCapabilityPolicyPatchFaultInjection,
    ) -> Result<ModCapabilityPolicyPatchRollbackReport, ModCapabilityPolicyPatchStoreError> {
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
            "rollback_mod_capability_policy_patch_snapshot",
            fault,
            |bytes, path| {
                let parsed = parse_mod_capability_policy_patch_snapshot_ron_bytes(
                    bytes,
                    &path.display().to_string(),
                )?;
                if parsed.snapshot_seq != target_seq
                    || parsed.logical_patch_version != expected_logical_version
                    || parsed.patch_id != expected_patch_id
                    || parsed.payload_blake3_hex != expected_payload
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModCapabilityPolicyPatchStoreError::IntegrityMismatch {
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

        Ok(ModCapabilityPolicyPatchRollbackReport {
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
    ) -> Result<ModCapabilityPolicyPatchDiff, ModCapabilityPolicyPatchStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_mod_capability_policy_patch_snapshots(&before, &after)
    }

    /// 列出隔离区中当前留存的损坏文件名（按字典序升序）。
    pub fn list_quarantined_files(
        &self,
    ) -> Result<Vec<String>, ModCapabilityPolicyPatchStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir).map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("read_quarantine_dir", &q_dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModCapabilityPolicyPatchStoreError::io("read_quarantine_entry", &q_dir, &err)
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
    ) -> Result<ModCapabilityPolicyPatchRecoveryReport, ModCapabilityPolicyPatchStoreError> {
        let mut report = ModCapabilityPolicyPatchRecoveryReport {
            active_recovery_source: ModCapabilityPolicyPatchRecoverySource::Empty,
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
                                ModCapabilityPolicyPatchStoreError::io(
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
                                        ModCapabilityPolicyPatchStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModCapabilityPolicyPatchStoreError::io(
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
                                        ModCapabilityPolicyPatchStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModCapabilityPolicyPatchStoreError::io(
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
                        ModCapabilityPolicyPatchStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source =
                    ModCapabilityPolicyPatchRecoverySource::PrimaryIntact;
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
                    report.active_recovery_source = ModCapabilityPolicyPatchRecoverySource::Empty;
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
        report: &mut ModCapabilityPolicyPatchRecoveryReport,
    ) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        ModCapabilityPolicyPatchStoreError::io(
                            "read_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        ModCapabilityPolicyPatchStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source =
                        ModCapabilityPolicyPatchRecoverySource::BackupFile;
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
                        ModCapabilityPolicyPatchStoreError::io(
                            "read_fallback_history",
                            &hist_path,
                            &err,
                        )
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        ModCapabilityPolicyPatchRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = ModCapabilityPolicyPatchRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &ModCapabilityPolicyPatchStoreError,
    ) -> Result<ModCapabilityPolicyPatchQuarantineRecord, ModCapabilityPolicyPatchStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            ModCapabilityPolicyPatchStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            ModCapabilityPolicyPatchStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name = format!(
            "{base_name}.corrupt.{short_hash}{MOD_CAPABILITY_POLICY_PATCH_QUARANTINE_SUFFIX}"
        );
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            ModCapabilityPolicyPatchStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(ModCapabilityPolicyPatchQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), ModCapabilityPolicyPatchStoreError> {
        fs::create_dir_all(&self.root).map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("create_store_root", &self.root, &err)
        })?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, ModCapabilityPolicyPatchStoreError> {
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
                    ModCapabilityPolicyPatchStoreError::io(
                        "prune_old_history_snapshot",
                        &path,
                        &err,
                    )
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

    fn prune_quarantine(&self) -> Result<Vec<String>, ModCapabilityPolicyPatchStoreError> {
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
                    ModCapabilityPolicyPatchStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

/// 校验补丁标识符格式（长度 2..=64，首字符为小写 ASCII 字母或数字，其余允许 `[a-z0-9._-]`）。
pub fn validate_capability_policy_patch_id(
    patch_id: &str,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < PATCH_ID_MIN_LEN || bytes.len() > PATCH_ID_MAX_LEN {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: format!(
                "patch_id length must be within {PATCH_ID_MIN_LEN}..={PATCH_ID_MAX_LEN}"
            ),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id must start with lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchId {
            patch_id: patch_id.to_owned(),
            reason: String::from("patch_id contains unsupported character (allowed: [a-z0-9._-])"),
        });
    }
    Ok(())
}

/// 校验文件系统虚拟路径作用域（禁止通配符、路径逃逸、绝对路径、反斜杠与保留引擎命名空间）。
pub fn validate_capability_fs_scope(scope: &str) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    if scope.is_empty() || scope.trim() != scope || scope.len() > MAX_SCOPE_LEN {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidFsScope {
            scope: scope.to_owned(),
            reason: format!(
                "scope must be 1..={MAX_SCOPE_LEN} bytes without surrounding whitespace"
            ),
        });
    }
    if scope.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidFsScope {
            scope: scope.to_owned(),
            reason: String::from("scope contains NUL or control characters"),
        });
    }
    if scope.contains('*') || scope.contains('?') || scope.contains('[') || scope.contains(']') {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidFsScope {
            scope: scope.to_owned(),
            reason: String::from("wildcard glob syntax is prohibited in filesystem scopes"),
        });
    }
    if scope.contains('\\')
        || scope.starts_with('/')
        || scope.ends_with('/')
        || scope.contains("//")
        || scope.contains(':')
    {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidFsScope {
            scope: scope.to_owned(),
            reason: String::from(
                "absolute paths, backslashes, drive prefixes, and empty segments are prohibited",
            ),
        });
    }
    for segment in scope.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidFsScope {
                scope: scope.to_owned(),
                reason: format!("prohibited path segment `{segment}`"),
            });
        }
    }
    if scope == "engine/internal"
        || scope.starts_with("engine/internal/")
        || scope == "crash-bundle"
        || scope.starts_with("crash-bundle/")
    {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidFsScope {
            scope: scope.to_owned(),
            reason: format!("scope `{scope}` targets a reserved engine namespace"),
        });
    }
    Ok(())
}

/// 校验网络域名白名单条目（规范小写裸域名，禁止通配符、协议头、端口、IPv4 与本地保留域）。
pub fn validate_capability_network_domain(
    domain: &str,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    if domain.is_empty() || domain.trim() != domain || domain.len() > MAX_DOMAIN_LEN {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: format!(
                "domain must be 1..={MAX_DOMAIN_LEN} bytes without surrounding whitespace"
            ),
        });
    }
    if domain.contains('*') || domain.contains('?') {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("wildcard domains are prohibited in network allowlist"),
        });
    }
    if domain.contains("://")
        || domain.contains('/')
        || domain.contains('\\')
        || domain.contains(':')
        || domain.contains('@')
        || domain.contains('#')
        || domain
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from(
                "domain must be a bare hostname without scheme, port, path, or whitespace",
            ),
        });
    }
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("domain must be canonical lowercase"),
        });
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("domain must contain at least two DNS labels"),
        });
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
                domain: domain.to_owned(),
                reason: String::from("each DNS label must be 1..=63 characters"),
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
                domain: domain.to_owned(),
                reason: format!("DNS label `{label}` cannot start or end with `-`"),
            });
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
                domain: domain.to_owned(),
                reason: format!("DNS label `{label}` contains non-hostname characters"),
            });
        }
    }
    if labels
        .iter()
        .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("numeric IPv4 literals are prohibited in network allowlist"),
        });
    }
    if domain == "localhost"
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain.ends_with(".internal")
    {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain {
            domain: domain.to_owned(),
            reason: String::from("loopback and local/internal domains are prohibited"),
        });
    }
    Ok(())
}

/// 将快照序列化为规范 LF 结尾 RON 字符串。
pub fn to_canonical_mod_capability_policy_patch_snapshot_ron(
    snapshot: &ModCapabilityPolicyPatchSnapshot,
) -> Result<String, ModCapabilityPolicyPatchStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_capability_policy_patch_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将快照序列化为规范 LF 结尾 RON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_mod_capability_policy_patch_snapshot_ron_into(
    snapshot: &ModCapabilityPolicyPatchSnapshot,
    out: &mut String,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        ModCapabilityPolicyPatchStoreError::RonCodec {
            context: format!(
                "serialize capability policy patch snapshot seq {}",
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
pub fn parse_mod_capability_policy_patch_snapshot_ron_str(
    input: &str,
) -> Result<ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStoreError> {
    if input.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "mod_capability_policy_patch_snapshot")?;
    let snapshot: ModCapabilityPolicyPatchSnapshot =
        ron::from_str(input).map_err(|err| ModCapabilityPolicyPatchStoreError::RonCodec {
            context: String::from("mod_capability_policy_patch_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 RON 字节流严格解析并校验快照。
pub fn parse_mod_capability_policy_patch_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStoreError> {
    if bytes.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModCapabilityPolicyPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_capability_policy_patch_snapshot_ron_str(text)
}

/// 将快照序列化为规范 LF 结尾 JSON 字符串。
pub fn to_canonical_mod_capability_policy_patch_snapshot_json(
    snapshot: &ModCapabilityPolicyPatchSnapshot,
) -> Result<String, ModCapabilityPolicyPatchStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_capability_policy_patch_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将快照序列化为规范 LF 结尾 JSON 并写入可复用缓冲区（零 `serde_json` 依赖，逐字节一致）。
pub fn to_canonical_mod_capability_policy_patch_snapshot_json_into(
    snapshot: &ModCapabilityPolicyPatchSnapshot,
    out: &mut String,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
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
    out.push_str("\"base_manifest_blake3_hex\": ");
    write_json_string(out, &snapshot.base_manifest_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"target_manifest_blake3_hex\": ");
    write_json_string(out, &snapshot.target_manifest_blake3_hex);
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

/// 从 JSON 字符串严格解析并校验快照（拒绝未知字段、重复键与超深嵌套，兼容 CRLF/LF）。
pub fn parse_mod_capability_policy_patch_snapshot_json_str(
    input: &str,
) -> Result<ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStoreError> {
    if input.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let mut parser = JsonParser::new(
        input,
        "mod_capability_policy_patch_snapshot",
        DEFAULT_MAX_NESTING_DEPTH,
    );
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 JSON 字节流严格解析并校验快照。
pub fn parse_mod_capability_policy_patch_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStoreError> {
    if bytes.len() > MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModCapabilityPolicyPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_CAPABILITY_POLICY_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModCapabilityPolicyPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_capability_policy_patch_snapshot_json_str(text)
}

fn validate_mod_id_checked(mod_id: &str) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    validate_mod_id(mod_id).map_err(|err| ModCapabilityPolicyPatchStoreError::InvalidModId {
        mod_id: mod_id.to_owned(),
        reason: err.to_string(),
    })
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ModCapabilityPolicyPatchStoreError::InvalidDigestHex {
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
) -> Result<(), ModCapabilityPolicyPatchStoreError>
where
    F: FnOnce(String) -> ModCapabilityPolicyPatchStoreError,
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

fn validate_scope_delta_slice(
    context: &'static str,
    deltas: &[ModCapabilityScopeDelta],
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    let mut prev: Option<&str> = None;
    for item in deltas {
        if let Some(prev_scope) = prev
            && prev_scope >= item.scope.as_str()
        {
            return Err(ModCapabilityPolicyPatchStoreError::OperationsNotCanonical {
                context,
                previous: prev_scope.to_owned(),
                out_of_order: item.scope.clone(),
            });
        }
        prev = Some(item.scope.as_str());
        validate_capability_fs_scope(&item.scope)?;
    }
    Ok(())
}

fn validate_domain_delta_slice(
    deltas: &[ModCapabilityDomainDelta],
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    let mut prev: Option<&str> = None;
    for item in deltas {
        if let Some(prev_domain) = prev
            && prev_domain >= item.domain.as_str()
        {
            return Err(ModCapabilityPolicyPatchStoreError::OperationsNotCanonical {
                context: "network_domain_deltas",
                previous: prev_domain.to_owned(),
                out_of_order: item.domain.clone(),
            });
        }
        prev = Some(item.domain.as_str());
        validate_capability_network_domain(&item.domain)?;
    }
    Ok(())
}

fn validate_host_api_delta_slice(
    deltas: &[ModCapabilityHostApiDelta],
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    let mut prev: Option<ModCapabilityHostApi> = None;
    for item in deltas {
        if let Some(prev_cap) = prev
            && prev_cap >= item.capability
        {
            return Err(ModCapabilityPolicyPatchStoreError::OperationsNotCanonical {
                context: "host_capability_deltas",
                previous: prev_cap.as_str().to_owned(),
                out_of_order: item.capability.as_str().to_owned(),
            });
        }
        prev = Some(item.capability);
    }
    Ok(())
}

fn apply_scope_deltas_preview(
    mod_id: &str,
    field: &str,
    deltas: &[ModCapabilityScopeDelta],
    target: &mut BTreeSet<String>,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    for delta in deltas {
        match delta.op {
            ModCapabilitySetOpKind::Grant => {
                if !target.insert(delta.scope.clone()) {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: mod_id.to_owned(),
                        reason: format!(
                            "cannot Grant {field} `{}`: already present in baseline",
                            delta.scope
                        ),
                    });
                }
            }
            ModCapabilitySetOpKind::Revoke => {
                if !target.remove(&delta.scope) {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: mod_id.to_owned(),
                        reason: format!(
                            "cannot Revoke {field} `{}`: absent in baseline",
                            delta.scope
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn apply_domain_deltas_preview(
    mod_id: &str,
    deltas: &[ModCapabilityDomainDelta],
    target: &mut BTreeSet<String>,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    for delta in deltas {
        match delta.op {
            ModCapabilitySetOpKind::Grant => {
                if !target.insert(delta.domain.clone()) {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: mod_id.to_owned(),
                        reason: format!(
                            "cannot Grant network domain `{}`: already present in baseline",
                            delta.domain
                        ),
                    });
                }
            }
            ModCapabilitySetOpKind::Revoke => {
                if !target.remove(&delta.domain) {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: mod_id.to_owned(),
                        reason: format!(
                            "cannot Revoke network domain `{}`: absent in baseline",
                            delta.domain
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn apply_host_api_deltas_preview(
    mod_id: &str,
    deltas: &[ModCapabilityHostApiDelta],
    target: &mut BTreeSet<ModCapabilityHostApi>,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    for delta in deltas {
        match delta.op {
            ModCapabilitySetOpKind::Grant => {
                if !target.insert(delta.capability) {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: mod_id.to_owned(),
                        reason: format!(
                            "cannot Grant capability `{}`: already held in baseline",
                            delta.capability.as_str()
                        ),
                    });
                }
            }
            ModCapabilitySetOpKind::Revoke => {
                if !target.remove(&delta.capability) {
                    return Err(ModCapabilityPolicyPatchStoreError::InvalidPatchOperation {
                        mod_id: mod_id.to_owned(),
                        reason: format!(
                            "cannot Revoke capability `{}`: absent in baseline",
                            delta.capability.as_str()
                        ),
                    });
                }
            }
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

fn hash_script_budget(hasher: &mut blake3::Hasher, budget: &ModCapabilityScriptBudget) {
    hash_u64(hasher, budget.max_ops_per_tick);
    hash_u64(hasher, budget.max_heap_bytes);
    hash_u64(hasher, budget.max_frame_budget_us);
    hash_u32(hasher, budget.max_call_depth);
}

fn hash_baseline_entry(hasher: &mut blake3::Hasher, entry: &ModCapabilityPolicyBaselineEntry) {
    hash_str(hasher, &entry.mod_id);
    hash_usize(hasher, entry.fs_read_scopes.len());
    for scope in &entry.fs_read_scopes {
        hash_str(hasher, scope);
    }
    hash_usize(hasher, entry.fs_write_scopes.len());
    for scope in &entry.fs_write_scopes {
        hash_str(hasher, scope);
    }
    hash_usize(hasher, entry.network_domain_allowlist.len());
    for domain in &entry.network_domain_allowlist {
        hash_str(hasher, domain);
    }
    hash_script_budget(hasher, &entry.script_budget);
    hash_usize(hasher, entry.host_capabilities.len());
    for cap in &entry.host_capabilities {
        hash_str(hasher, cap.as_str());
    }
}

fn hash_patch_operation(hasher: &mut blake3::Hasher, op: &ModCapabilityPolicyPatchOp) {
    hash_str(hasher, &op.mod_id);
    hash_str(hasher, op.op_kind.as_str());
    match &op.added_entry {
        Some(entry) => {
            hasher.update(&[1]);
            hash_baseline_entry(hasher, entry);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    match &op.removed_entry {
        Some(entry) => {
            hasher.update(&[1]);
            hash_baseline_entry(hasher, entry);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_usize(hasher, op.fs_read_deltas.len());
    for delta in &op.fs_read_deltas {
        hash_str(hasher, delta.op.as_str());
        hash_str(hasher, &delta.scope);
    }
    hash_usize(hasher, op.fs_write_deltas.len());
    for delta in &op.fs_write_deltas {
        hash_str(hasher, delta.op.as_str());
        hash_str(hasher, &delta.scope);
    }
    hash_usize(hasher, op.network_domain_deltas.len());
    for delta in &op.network_domain_deltas {
        hash_str(hasher, delta.op.as_str());
        hash_str(hasher, &delta.domain);
    }
    match &op.script_budget_delta {
        Some(bd) => {
            hasher.update(&[1]);
            hash_script_budget(hasher, &bd.previous);
            hash_script_budget(hasher, &bd.next);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_usize(hasher, op.host_capability_deltas.len());
    for delta in &op.host_capability_deltas {
        hash_str(hasher, delta.op.as_str());
        hash_str(hasher, delta.capability.as_str());
    }
    hash_str(hasher, &op.rationale);
}

fn hash_preflight_audit(hasher: &mut blake3::Hasher, audit: &ModCapabilityPreflightAudit) {
    hash_str(hasher, &audit.auditor_id);
    hash_u64(hasher, audit.audit_epoch);
    hash_str(hasher, audit.overall_risk.as_str());
    hash_str(hasher, audit.approval_status.as_str());
    hash_usize(hasher, audit.approved_dangerous_grants.len());
    for (mod_id, caps) in &audit.approved_dangerous_grants {
        hash_str(hasher, mod_id);
        hash_usize(hasher, caps.len());
        for cap in caps {
            hash_str(hasher, cap.as_str());
        }
    }
    hash_usize(hasher, audit.blocking_findings.len());
    for finding in &audit.blocking_findings {
        hash_str(hasher, &finding.code);
        hash_opt_str(hasher, finding.mod_id.as_deref());
        hash_str(hasher, &finding.field);
        hash_str(hasher, &finding.detail);
    }
    hash_usize(hasher, audit.warnings.len());
    for warning in &audit.warnings {
        hash_str(hasher, warning);
    }
    hash_u32(hasher, audit.mods_added);
    hash_u32(hasher, audit.mods_removed);
    hash_u32(hasher, audit.mods_modified);
    hash_u32(hasher, audit.dangerous_grant_count);
    hash_u32(hasher, audit.blocking_count);
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_CAPABILITY_POLICY_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStoreError> {
    let bytes = fs::read(path)
        .map_err(|err| ModCapabilityPolicyPatchStoreError::io("read_snapshot", path, &err))?;
    let snapshot =
        parse_mod_capability_policy_patch_snapshot_ron_bytes(&bytes, &path.display().to_string())?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(ModCapabilityPolicyPatchStoreError::IntegrityMismatch {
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
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| ModCapabilityPolicyPatchStoreError::io("read_tmp_cleanup_dir", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("read_tmp_cleanup_entry", dir, &err)
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX)
        {
            fs::remove_file(&path).map_err(|err| {
                ModCapabilityPolicyPatchStoreError::io("remove_stale_tmp", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(
    dir: &Path,
) -> Result<Vec<u64>, ModCapabilityPolicyPatchStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModCapabilityPolicyPatchStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("read_history_entry", dir, &err)
        })?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION))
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
) -> Result<BTreeSet<u64>, ModCapabilityPolicyPatchStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext = format!(
        "{MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION}{MOD_CAPABILITY_POLICY_PATCH_BACKUP_SUFFIX}"
    );
    let entries = fs::read_dir(dir)
        .map_err(|err| ModCapabilityPolicyPatchStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("scan_history_entry", dir, &err)
        })?;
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
            .and_then(|s| s.strip_suffix(MOD_CAPABILITY_POLICY_PATCH_FILE_EXTENSION))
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
) -> Result<NamedTempFile, ModCapabilityPolicyPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-cap-policy-patch-")
        .suffix(MOD_CAPABILITY_POLICY_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModCapabilityPolicyPatchStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes).map_err(|err| {
        ModCapabilityPolicyPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file().sync_all().map_err(|err| {
        ModCapabilityPolicyPatchStoreError::io("sync_temp_file", temp.path(), &err)
    })?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    ModCapabilityPolicyPatchStoreError::io("sync_target_file", target, &err)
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
                return Err(ModCapabilityPolicyPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModCapabilityPolicyPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModCapabilityPolicyPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModCapabilityPolicyPatchStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModCapabilityPolicyPatchFaultInjection,
    verify_readback: F,
) -> Result<(), ModCapabilityPolicyPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModCapabilityPolicyPatchStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| ModCapabilityPolicyPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModCapabilityPolicyPatchStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModCapabilityPolicyPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModCapabilityPolicyPatchStoreError::RolledBack {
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
            return Err(ModCapabilityPolicyPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModCapabilityPolicyPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModCapabilityPolicyPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModCapabilityPolicyPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModCapabilityPolicyPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModCapabilityPolicyPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| ModCapabilityPolicyPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModCapabilityPolicyPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModCapabilityPolicyPatchStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(
    input: &str,
    context: &str,
) -> Result<(), ModCapabilityPolicyPatchStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModCapabilityPolicyPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModCapabilityPolicyPatchStoreError::RonCodec {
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

fn write_host_api_set_json(out: &mut String, caps: &BTreeSet<ModCapabilityHostApi>, indent: usize) {
    if caps.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = caps.len();
    for (idx, cap) in caps.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, cap.as_str());
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_script_budget_json(out: &mut String, budget: &ModCapabilityScriptBudget, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"max_ops_per_tick\": {},", budget.max_ops_per_tick);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"max_heap_bytes\": {},", budget.max_heap_bytes);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"max_frame_budget_us\": {},",
        budget.max_frame_budget_us
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"max_call_depth\": {}", budget.max_call_depth);
    write_indent(out, indent);
    out.push('}');
}

fn write_baseline_entry_json(
    out: &mut String,
    entry: &ModCapabilityPolicyBaselineEntry,
    indent: usize,
) {
    out.push_str("{\n");

    write_indent(out, indent + 2);
    out.push_str("\"mod_id\": ");
    write_json_string(out, &entry.mod_id);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"fs_read_scopes\": ");
    write_string_set_json(out, &entry.fs_read_scopes, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"fs_write_scopes\": ");
    write_string_set_json(out, &entry.fs_write_scopes, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"network_domain_allowlist\": ");
    write_string_set_json(out, &entry.network_domain_allowlist, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"script_budget\": ");
    write_script_budget_json(out, &entry.script_budget, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"host_capabilities\": ");
    write_host_api_set_json(out, &entry.host_capabilities, indent + 2);
    out.push('\n');

    write_indent(out, indent);
    out.push('}');
}

fn write_baseline_entries_json(
    out: &mut String,
    entries: &BTreeMap<String, ModCapabilityPolicyBaselineEntry>,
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
        write_baseline_entry_json(out, entry, indent + 2);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_scope_deltas_json(out: &mut String, deltas: &[ModCapabilityScopeDelta], indent: usize) {
    if deltas.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = deltas.len();
    for (idx, delta) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        out.push_str("\"op\": ");
        write_json_string(out, delta.op.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"scope\": ");
        write_json_string(out, &delta.scope);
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

fn write_domain_deltas_json(out: &mut String, deltas: &[ModCapabilityDomainDelta], indent: usize) {
    if deltas.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = deltas.len();
    for (idx, delta) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        out.push_str("\"op\": ");
        write_json_string(out, delta.op.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"domain\": ");
        write_json_string(out, &delta.domain);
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

fn write_host_api_deltas_json(
    out: &mut String,
    deltas: &[ModCapabilityHostApiDelta],
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = deltas.len();
    for (idx, delta) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        out.push_str("\"op\": ");
        write_json_string(out, delta.op.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"capability\": ");
        write_json_string(out, delta.capability.as_str());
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

fn write_operations_json(out: &mut String, ops: &[ModCapabilityPolicyPatchOp], indent: usize) {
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
        out.push_str("\"added_entry\": ");
        match &op.added_entry {
            Some(entry) => write_baseline_entry_json(out, entry, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"removed_entry\": ");
        match &op.removed_entry {
            Some(entry) => write_baseline_entry_json(out, entry, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"fs_read_deltas\": ");
        write_scope_deltas_json(out, &op.fs_read_deltas, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"fs_write_deltas\": ");
        write_scope_deltas_json(out, &op.fs_write_deltas, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"network_domain_deltas\": ");
        write_domain_deltas_json(out, &op.network_domain_deltas, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"script_budget_delta\": ");
        match &op.script_budget_delta {
            Some(bd) => {
                out.push_str("{\n");
                write_indent(out, indent + 6);
                out.push_str("\"previous\": ");
                write_script_budget_json(out, &bd.previous, indent + 6);
                out.push_str(",\n");
                write_indent(out, indent + 6);
                out.push_str("\"next\": ");
                write_script_budget_json(out, &bd.next, indent + 6);
                out.push('\n');
                write_indent(out, indent + 4);
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"host_capability_deltas\": ");
        write_host_api_deltas_json(out, &op.host_capability_deltas, indent + 4);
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

fn write_preflight_audit_json(
    out: &mut String,
    audit: &ModCapabilityPreflightAudit,
    indent: usize,
) {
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
    out.push_str("\"approval_status\": ");
    write_json_string(out, audit.approval_status.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"approved_dangerous_grants\": ");
    if audit.approved_dangerous_grants.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        let len = audit.approved_dangerous_grants.len();
        for (idx, (mod_id, caps)) in audit.approved_dangerous_grants.iter().enumerate() {
            write_indent(out, indent + 4);
            write_json_string(out, mod_id);
            out.push_str(": ");
            write_host_api_set_json(out, caps, indent + 4);
            if idx + 1 < len {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push('}');
    }
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"blocking_findings\": ");
    if audit.blocking_findings.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        let len = audit.blocking_findings.len();
        for (idx, finding) in audit.blocking_findings.iter().enumerate() {
            write_indent(out, indent + 4);
            out.push_str("{\n");
            write_indent(out, indent + 6);
            out.push_str("\"code\": ");
            write_json_string(out, &finding.code);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"mod_id\": ");
            write_opt_json_string(out, finding.mod_id.as_deref());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"field\": ");
            write_json_string(out, &finding.field);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"detail\": ");
            write_json_string(out, &finding.detail);
            out.push('\n');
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
    let _ = writeln!(out, "\"mods_added\": {},", audit.mods_added);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"mods_removed\": {},", audit.mods_removed);

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"mods_modified\": {},", audit.mods_modified);

    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"dangerous_grant_count\": {},",
        audit.dangerous_grant_count
    );

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"blocking_count\": {}", audit.blocking_count);

    write_indent(out, indent);
    out.push('}');
}

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool,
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

    fn err(&self, message: impl Into<String>) -> ModCapabilityPolicyPatchStoreError {
        ModCapabilityPolicyPatchStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, ModCapabilityPolicyPatchStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err(format!("trailing JSON bytes at offset {}", self.pos)));
        }
        Ok(value)
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModCapabilityPolicyPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModCapabilityPolicyPatchStoreError::NestingDepthExceeded {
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
                Ok(JsonValue::Bool)
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool)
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

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), ModCapabilityPolicyPatchStoreError> {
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
    ) -> Result<JsonValue, ModCapabilityPolicyPatchStoreError> {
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

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModCapabilityPolicyPatchStoreError> {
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

    fn parse_int(&mut self) -> Result<JsonValue, ModCapabilityPolicyPatchStoreError> {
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

    fn parse_string(&mut self) -> Result<String, ModCapabilityPolicyPatchStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, ModCapabilityPolicyPatchStoreError> {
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

fn json_err(context: &str, message: impl Into<String>) -> ModCapabilityPolicyPatchStoreError {
    ModCapabilityPolicyPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn as_object_strict<'a>(
    value: &'a JsonValue,
    context: &str,
    allowed_keys: &[&str],
) -> Result<&'a BTreeMap<String, JsonValue>, ModCapabilityPolicyPatchStoreError> {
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
) -> Result<&'a JsonValue, ModCapabilityPolicyPatchStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn as_str<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a str, ModCapabilityPolicyPatchStoreError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(context, "expected JSON string")),
    }
}

fn as_opt_str(
    value: &JsonValue,
    context: &str,
) -> Result<Option<String>, ModCapabilityPolicyPatchStoreError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(context, "expected JSON string or null")),
    }
}

fn as_u64(value: &JsonValue, context: &str) -> Result<u64, ModCapabilityPolicyPatchStoreError> {
    match value {
        JsonValue::Int(v) => u64::try_from(*v)
            .map_err(|_| json_err(context, format!("integer {v} out of u64 range"))),
        _ => Err(json_err(context, "expected JSON unsigned integer")),
    }
}

fn as_u32(value: &JsonValue, context: &str) -> Result<u32, ModCapabilityPolicyPatchStoreError> {
    match value {
        JsonValue::Int(v) => u32::try_from(*v)
            .map_err(|_| json_err(context, format!("integer {v} out of u32 range"))),
        _ => Err(json_err(context, "expected JSON u32 integer")),
    }
}

fn as_array<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a [JsonValue], ModCapabilityPolicyPatchStoreError> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(context, "expected JSON array")),
    }
}

fn decode_string_set(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeSet<String>, ModCapabilityPolicyPatchStoreError> {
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
) -> Result<Vec<String>, ModCapabilityPolicyPatchStoreError> {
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
) -> Result<BTreeMap<String, String>, ModCapabilityPolicyPatchStoreError> {
    let JsonValue::Object(obj) = value else {
        return Err(json_err(context, "expected JSON object"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), as_str(v, context)?.to_owned());
    }
    Ok(out)
}

fn decode_host_api_set(
    value: &JsonValue,
    context: &str,
) -> Result<BTreeSet<ModCapabilityHostApi>, ModCapabilityPolicyPatchStoreError> {
    let items = as_array(value, context)?;
    let mut set = BTreeSet::new();
    for item in items {
        let cap = ModCapabilityHostApi::parse_exact(as_str(item, context)?)?;
        if !set.insert(cap) {
            return Err(json_err(
                context,
                format!("duplicate capability `{}`", cap.as_str()),
            ));
        }
    }
    Ok(set)
}

fn decode_script_budget_json(
    value: &JsonValue,
) -> Result<ModCapabilityScriptBudget, ModCapabilityPolicyPatchStoreError> {
    let ctx = "ModCapabilityScriptBudget";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "max_ops_per_tick",
            "max_heap_bytes",
            "max_frame_budget_us",
            "max_call_depth",
        ],
    )?;
    Ok(ModCapabilityScriptBudget {
        max_ops_per_tick: as_u64(req_field(map, ctx, "max_ops_per_tick")?, ctx)?,
        max_heap_bytes: as_u64(req_field(map, ctx, "max_heap_bytes")?, ctx)?,
        max_frame_budget_us: as_u64(req_field(map, ctx, "max_frame_budget_us")?, ctx)?,
        max_call_depth: as_u32(req_field(map, ctx, "max_call_depth")?, ctx)?,
    })
}

fn decode_baseline_entry_json(
    value: &JsonValue,
) -> Result<ModCapabilityPolicyBaselineEntry, ModCapabilityPolicyPatchStoreError> {
    let ctx = "ModCapabilityPolicyBaselineEntry";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "mod_id",
            "fs_read_scopes",
            "fs_write_scopes",
            "network_domain_allowlist",
            "script_budget",
            "host_capabilities",
        ],
    )?;
    Ok(ModCapabilityPolicyBaselineEntry {
        mod_id: as_str(req_field(map, ctx, "mod_id")?, ctx)?.to_owned(),
        fs_read_scopes: decode_string_set(req_field(map, ctx, "fs_read_scopes")?, ctx)?,
        fs_write_scopes: decode_string_set(req_field(map, ctx, "fs_write_scopes")?, ctx)?,
        network_domain_allowlist: decode_string_set(
            req_field(map, ctx, "network_domain_allowlist")?,
            ctx,
        )?,
        script_budget: decode_script_budget_json(req_field(map, ctx, "script_budget")?)?,
        host_capabilities: decode_host_api_set(req_field(map, ctx, "host_capabilities")?, ctx)?,
    })
}

fn decode_scope_delta_json(
    value: &JsonValue,
) -> Result<ModCapabilityScopeDelta, ModCapabilityPolicyPatchStoreError> {
    let ctx = "ModCapabilityScopeDelta";
    let map = as_object_strict(value, ctx, &["op", "scope"])?;
    Ok(ModCapabilityScopeDelta {
        op: ModCapabilitySetOpKind::parse_exact(as_str(req_field(map, ctx, "op")?, ctx)?)?,
        scope: as_str(req_field(map, ctx, "scope")?, ctx)?.to_owned(),
    })
}

fn decode_domain_delta_json(
    value: &JsonValue,
) -> Result<ModCapabilityDomainDelta, ModCapabilityPolicyPatchStoreError> {
    let ctx = "ModCapabilityDomainDelta";
    let map = as_object_strict(value, ctx, &["op", "domain"])?;
    Ok(ModCapabilityDomainDelta {
        op: ModCapabilitySetOpKind::parse_exact(as_str(req_field(map, ctx, "op")?, ctx)?)?,
        domain: as_str(req_field(map, ctx, "domain")?, ctx)?.to_owned(),
    })
}

fn decode_host_api_delta_json(
    value: &JsonValue,
) -> Result<ModCapabilityHostApiDelta, ModCapabilityPolicyPatchStoreError> {
    let ctx = "ModCapabilityHostApiDelta";
    let map = as_object_strict(value, ctx, &["op", "capability"])?;
    Ok(ModCapabilityHostApiDelta {
        op: ModCapabilitySetOpKind::parse_exact(as_str(req_field(map, ctx, "op")?, ctx)?)?,
        capability: ModCapabilityHostApi::parse_exact(as_str(
            req_field(map, ctx, "capability")?,
            ctx,
        )?)?,
    })
}

fn decode_operation_json(
    value: &JsonValue,
) -> Result<ModCapabilityPolicyPatchOp, ModCapabilityPolicyPatchStoreError> {
    let ctx = "ModCapabilityPolicyPatchOp";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "mod_id",
            "op_kind",
            "added_entry",
            "removed_entry",
            "fs_read_deltas",
            "fs_write_deltas",
            "network_domain_deltas",
            "script_budget_delta",
            "host_capability_deltas",
            "rationale",
        ],
    )?;
    let added_entry = match req_field(map, ctx, "added_entry")? {
        JsonValue::Null => None,
        other => Some(decode_baseline_entry_json(other)?),
    };
    let removed_entry = match req_field(map, ctx, "removed_entry")? {
        JsonValue::Null => None,
        other => Some(decode_baseline_entry_json(other)?),
    };
    let script_budget_delta = match req_field(map, ctx, "script_budget_delta")? {
        JsonValue::Null => None,
        other => {
            let bd = as_object_strict(other, "ModCapabilityBudgetDelta", &["previous", "next"])?;
            Some(ModCapabilityBudgetDelta {
                previous: decode_script_budget_json(req_field(
                    bd,
                    "ModCapabilityBudgetDelta",
                    "previous",
                )?)?,
                next: decode_script_budget_json(req_field(
                    bd,
                    "ModCapabilityBudgetDelta",
                    "next",
                )?)?,
            })
        }
    };

    Ok(ModCapabilityPolicyPatchOp {
        mod_id: as_str(req_field(map, ctx, "mod_id")?, ctx)?.to_owned(),
        op_kind: ModCapabilityPatchOpKind::parse_exact(as_str(
            req_field(map, ctx, "op_kind")?,
            ctx,
        )?)?,
        added_entry,
        removed_entry,
        fs_read_deltas: as_array(req_field(map, ctx, "fs_read_deltas")?, ctx)?
            .iter()
            .map(decode_scope_delta_json)
            .collect::<Result<Vec<_>, _>>()?,
        fs_write_deltas: as_array(req_field(map, ctx, "fs_write_deltas")?, ctx)?
            .iter()
            .map(decode_scope_delta_json)
            .collect::<Result<Vec<_>, _>>()?,
        network_domain_deltas: as_array(req_field(map, ctx, "network_domain_deltas")?, ctx)?
            .iter()
            .map(decode_domain_delta_json)
            .collect::<Result<Vec<_>, _>>()?,
        script_budget_delta,
        host_capability_deltas: as_array(req_field(map, ctx, "host_capability_deltas")?, ctx)?
            .iter()
            .map(decode_host_api_delta_json)
            .collect::<Result<Vec<_>, _>>()?,
        rationale: as_str(req_field(map, ctx, "rationale")?, ctx)?.to_owned(),
    })
}

fn decode_preflight_audit_json(
    value: &JsonValue,
) -> Result<ModCapabilityPreflightAudit, ModCapabilityPolicyPatchStoreError> {
    let ctx = "ModCapabilityPreflightAudit";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "auditor_id",
            "audit_epoch",
            "overall_risk",
            "approval_status",
            "approved_dangerous_grants",
            "blocking_findings",
            "warnings",
            "mods_added",
            "mods_removed",
            "mods_modified",
            "dangerous_grant_count",
            "blocking_count",
        ],
    )?;

    let JsonValue::Object(approved_obj) = req_field(map, ctx, "approved_dangerous_grants")? else {
        return Err(json_err(
            ctx,
            "approved_dangerous_grants must be a JSON object",
        ));
    };
    let mut approved_dangerous_grants = BTreeMap::new();
    for (mod_id, caps_val) in approved_obj {
        approved_dangerous_grants.insert(
            mod_id.clone(),
            decode_host_api_set(caps_val, "approved_dangerous_grants")?,
        );
    }

    let mut blocking_findings = Vec::new();
    for item in as_array(req_field(map, ctx, "blocking_findings")?, ctx)? {
        let fm = as_object_strict(
            item,
            "ModCapabilityBlockingFinding",
            &["code", "mod_id", "field", "detail"],
        )?;
        blocking_findings.push(ModCapabilityBlockingFinding {
            code: as_str(req_field(fm, "ModCapabilityBlockingFinding", "code")?, ctx)?.to_owned(),
            mod_id: as_opt_str(
                req_field(fm, "ModCapabilityBlockingFinding", "mod_id")?,
                ctx,
            )?,
            field: as_str(req_field(fm, "ModCapabilityBlockingFinding", "field")?, ctx)?.to_owned(),
            detail: as_str(
                req_field(fm, "ModCapabilityBlockingFinding", "detail")?,
                ctx,
            )?
            .to_owned(),
        });
    }

    Ok(ModCapabilityPreflightAudit {
        auditor_id: as_str(req_field(map, ctx, "auditor_id")?, ctx)?.to_owned(),
        audit_epoch: as_u64(req_field(map, ctx, "audit_epoch")?, ctx)?,
        overall_risk: ModCapabilityRiskLevel::parse_exact(as_str(
            req_field(map, ctx, "overall_risk")?,
            ctx,
        )?)?,
        approval_status: ModCapabilityApprovalStatus::parse_exact(as_str(
            req_field(map, ctx, "approval_status")?,
            ctx,
        )?)?,
        approved_dangerous_grants,
        blocking_findings,
        warnings: decode_string_vec(req_field(map, ctx, "warnings")?, ctx)?,
        mods_added: as_u32(req_field(map, ctx, "mods_added")?, ctx)?,
        mods_removed: as_u32(req_field(map, ctx, "mods_removed")?, ctx)?,
        mods_modified: as_u32(req_field(map, ctx, "mods_modified")?, ctx)?,
        dangerous_grant_count: as_u32(req_field(map, ctx, "dangerous_grant_count")?, ctx)?,
        blocking_count: as_u32(req_field(map, ctx, "blocking_count")?, ctx)?,
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
) -> Result<ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStoreError> {
    let ctx = "ModCapabilityPolicyPatchSnapshot";
    let map = as_object_strict(
        value,
        ctx,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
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
        baseline_entries.insert(key.clone(), decode_baseline_entry_json(entry_val)?);
    }

    let operations = as_array(req_field(map, ctx, "operations")?, ctx)?
        .iter()
        .map(decode_operation_json)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ModCapabilityPolicyPatchSnapshot {
        schema_version: as_u32(req_field(map, ctx, "schema_version")?, ctx)?,
        snapshot_seq: as_u64(req_field(map, ctx, "snapshot_seq")?, ctx)?,
        logical_patch_version: as_u64(req_field(map, ctx, "logical_patch_version")?, ctx)?,
        patch_id: as_str(req_field(map, ctx, "patch_id")?, ctx)?.to_owned(),
        base_manifest_blake3_hex: as_str(req_field(map, ctx, "base_manifest_blake3_hex")?, ctx)?
            .to_owned(),
        target_manifest_blake3_hex: as_str(
            req_field(map, ctx, "target_manifest_blake3_hex")?,
            ctx,
        )?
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
