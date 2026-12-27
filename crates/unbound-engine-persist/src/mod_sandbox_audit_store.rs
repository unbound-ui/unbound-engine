//! Mod 沙箱配额策略与审计账本快照原子存储引擎（Spec #293）。
//!
//! 本模块提供确定性、零墙钟、抗崩溃的 Mod 沙箱配额策略与审计账本快照持久化、两版差异对比
//! 与损坏隔离恢复能力，字段与摘要语义与 `unbound_engine_assets::mod_sandbox_quota` 对齐：
//! - 严格快照模式（[`ModSandboxAuditSnapshot`]、[`ModSandboxPolicyRecord`]、[`ModSandboxAuditLedgerEntry`]），
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version` 与显式单调逻辑序号 `snapshot_seq`（零墙钟）、
//!   域分离 BLAKE3 策略/账本内容摘要（`policy_blake3_hex`、`ledger_blake3_hex`）与整档封装摘要
//!   （`content_blake3_hex`）校验；
//! - 原子保存与有界历史版本环（[`ModSandboxAuditStore`]），采用临时文件写入 + `sync_all` + `.bak` 备份 +
//!   原子替换 + 回读校验机制，超出 `max_history` 容量上限时按最旧逻辑序号确定性淘汰；
//! - 支持按逻辑序号回滚至历史版本（[`ModSandboxAuditStore::rollback_to_sequence`]）与任意两版快照的
//!   策略变更、新增/解除阻断与告警 Mod 集合及纯整数配额占用变化差异对比（[`diff_mod_sandbox_audit_snapshots`]）；
//! - 损坏/篡改或半写残留自动按内容哈希隔离至 `quarantine/`，并按 `.bak` -> 最新有效历史 -> 安全空状态降级恢复；
//! - 规范 LF 结尾 RON / JSON 往返编解码及零重分配 `*_into(&mut String)` 缓冲复用接口。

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

/// Mod 沙箱配额策略与审计账本快照当前支持的模式版本号。
pub const MOD_SANDBOX_AUDIT_SCHEMA_VERSION: u32 = 1;

/// 默认存储子目录名。
pub const MOD_SANDBOX_AUDIT_STORE_DIR_NAME: &str = "mod_sandbox_audit_snapshots";

/// 当前生效激活快照文件名。
pub const MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME: &str = "active_sandbox_audit_snapshot.ron";

/// 有界历史快照子目录名。
pub const MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const MOD_SANDBOX_AUDIT_FILE_EXTENSION: &str = ".sandbox_audit.ron";

/// 原子替换备份文件后缀。
pub const MOD_SANDBOX_AUDIT_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const MOD_SANDBOX_AUDIT_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const MOD_SANDBOX_AUDIT_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 沙箱配额策略内容 BLAKE3 域分离前缀（与 `unbound_engine_assets::mod_sandbox_quota` 对齐）。
pub const MOD_SANDBOX_AUDIT_POLICY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-policy:v1\0";

/// 策略与审计账本内容 BLAKE3 域分离前缀（与序号和外层元数据解耦）。
pub const MOD_SANDBOX_AUDIT_LEDGER_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-audit-ledger:v1\0";

/// 快照文档整体封装完整性 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_AUDIT_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-audit-snapshot:v1\0";

/// 两版快照差异报告 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_AUDIT_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-audit-diff:v1\0";

/// 纯整数配额占比基点满值（100.00% = 10_000 bps）。
pub const MOD_SANDBOX_AUDIT_BPS_SCALE: u32 = 10_000;

/// 单份快照允许的最大 Mod 审计条目数。
pub const MOD_SANDBOX_AUDIT_MAX_ENTRIES: usize = 4096;

/// 默认有界历史版本保留上限。
pub const MOD_SANDBOX_AUDIT_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const MOD_SANDBOX_AUDIT_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const MOD_SANDBOX_AUDIT_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

const MAX_POLICY_RULES_PER_SET: usize = 512;
const MAX_POLICY_RULE_LEN: usize = 128;
const MAX_VIOLATION_KINDS_PER_MOD: usize = 64;
const MAX_VIOLATION_KIND_LEN: usize = 64;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// Mod 沙箱配额策略与审计账本快照存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAuditStoreError {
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
    /// Mod 标识符非法。
    InvalidModId {
        /// 原始非法 Mod ID。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 沙箱配额策略参数非法。
    InvalidPolicy {
        /// 校验失败原因。
        reason: String,
    },
    /// 审计条目字段非法。
    InvalidLedgerEntry {
        /// 对应 Mod ID。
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
    /// 同一 `mod_id` 审计条目重复。
    DuplicateModEntry {
        /// 重复的 Mod ID。
        mod_id: String,
    },
    /// 审计条目未按 `mod_id` 严格升序排列。
    EntriesNotCanonical {
        /// 前一项 Mod ID。
        previous_mod_id: String,
        /// 乱序项 Mod ID。
        out_of_order_mod_id: String,
    },
    /// 条目数、集合规模或载荷大小超出上限。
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
    /// 域分离 BLAKE3 双摘要或结构完整性校验失败。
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

impl ModSandboxAuditStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => "MOD_SANDBOX_AUDIT_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "MOD_SANDBOX_AUDIT_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "MOD_SANDBOX_AUDIT_NON_MONOTONIC_SEQUENCE",
            Self::InvalidModId { .. } => "MOD_SANDBOX_AUDIT_INVALID_MOD_ID",
            Self::InvalidPolicy { .. } => "MOD_SANDBOX_AUDIT_INVALID_POLICY",
            Self::InvalidLedgerEntry { .. } => "MOD_SANDBOX_AUDIT_INVALID_LEDGER_ENTRY",
            Self::InvalidDigestHex { .. } => "MOD_SANDBOX_AUDIT_INVALID_DIGEST_HEX",
            Self::DuplicateModEntry { .. } => "MOD_SANDBOX_AUDIT_DUPLICATE_MOD_ENTRY",
            Self::EntriesNotCanonical { .. } => "MOD_SANDBOX_AUDIT_ENTRIES_NOT_CANONICAL",
            Self::LimitExceeded { .. } => "MOD_SANDBOX_AUDIT_LIMIT_EXCEEDED",
            Self::InvalidMetadataField { .. } => "MOD_SANDBOX_AUDIT_INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "MOD_SANDBOX_AUDIT_INTEGRITY_MISMATCH",
            Self::SnapshotNotFound { .. } => "MOD_SANDBOX_AUDIT_SNAPSHOT_NOT_FOUND",
            Self::InvalidStoreConfig { .. } => "MOD_SANDBOX_AUDIT_INVALID_STORE_CONFIG",
            Self::InvalidUtf8 { .. } => "MOD_SANDBOX_AUDIT_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_SANDBOX_AUDIT_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_SANDBOX_AUDIT_RON_CODEC",
            Self::JsonCodec { .. } => "MOD_SANDBOX_AUDIT_JSON_CODEC",
            Self::RolledBack { .. } => "MOD_SANDBOX_AUDIT_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_SANDBOX_AUDIT_CRASH_SIMULATED",
            Self::Io { .. } => "MOD_SANDBOX_AUDIT_IO",
        }
    }
}

impl fmt::Display for ModSandboxAuditStoreError {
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
            Self::InvalidModId { mod_id, reason } => {
                write!(f, "invalid mod_id `{mod_id}`: {reason}")
            }
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid mod sandbox quota policy: {reason}")
            }
            Self::InvalidLedgerEntry { mod_id, reason } => {
                write!(f, "invalid audit ledger entry for `{mod_id}`: {reason}")
            }
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid lowercase 64-hex BLAKE3 digest `{value}` in `{field}`"
            ),
            Self::DuplicateModEntry { mod_id } => {
                write!(f, "duplicate mod sandbox audit entry for `{mod_id}`")
            }
            Self::EntriesNotCanonical {
                previous_mod_id,
                out_of_order_mod_id,
            } => write!(
                f,
                "audit entries are not in canonical ascending order: `{previous_mod_id}` precedes `{out_of_order_mod_id}`"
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
            Self::SnapshotNotFound { sequence } => {
                write!(
                    f,
                    "mod sandbox audit snapshot sequence {sequence} not found"
                )
            }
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

impl std::error::Error for ModSandboxAuditStoreError {}

/// Mod 沙箱配额策略预设档位（与 `unbound_engine_assets::mod_sandbox_quota::ModSandboxQuotaPreset` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxPolicyPreset {
    /// 严格沙箱档位。
    Strict,
    /// 标准默认档位。
    Standard,
    /// 宽松兼容档位。
    Permissive,
    /// 自定义策略档位。
    Custom,
}

impl ModSandboxPolicyPreset {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Standard => "Standard",
            Self::Permissive => "Permissive",
            Self::Custom => "Custom",
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModSandboxAuditStoreError> {
        match raw {
            "Strict" => Ok(Self::Strict),
            "Standard" => Ok(Self::Standard),
            "Permissive" => Ok(Self::Permissive),
            "Custom" => Ok(Self::Custom),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxPolicyPreset `{other}`"),
            )),
        }
    }
}

/// Mod 资产包交付形态（与 `unbound_engine_assets::mod_sandbox_quota::ModPackageKind` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxPackageKind {
    /// 全量 Mod 资产包。
    FullBundle,
    /// 增量差异补丁包。
    DeltaPatch,
}

impl ModSandboxPackageKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullBundle => "FullBundle",
            Self::DeltaPatch => "DeltaPatch",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::FullBundle => 1,
            Self::DeltaPatch => 2,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModSandboxAuditStoreError> {
        match raw {
            "FullBundle" => Ok(Self::FullBundle),
            "DeltaPatch" => Ok(Self::DeltaPatch),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxPackageKind `{other}`"),
            )),
        }
    }
}

/// Mod 沙箱配额审计裁决状态（与 `unbound_engine_assets::mod_sandbox_quota::ModSandboxAuditVerdict` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxVerdict {
    /// 完全通过。
    Pass,
    /// 触发配额预警但允许加载。
    Warn,
    /// 触发安全或配额硬阻断。
    Block,
}

impl ModSandboxVerdict {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Warn => "Warn",
            Self::Block => "Block",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Pass => 1,
            Self::Warn => 2,
            Self::Block => 3,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, ModSandboxAuditStoreError> {
        match raw {
            "Pass" => Ok(Self::Pass),
            "Warn" => Ok(Self::Warn),
            "Block" => Ok(Self::Block),
            other => Err(json_err(
                context,
                format!("unknown ModSandboxVerdict `{other}`"),
            )),
        }
    }
}

/// 持久化 Mod 沙箱配额策略记录（与 `unbound_engine_assets::mod_sandbox_quota::ModSandboxQuotaPolicy` 字段与摘要算法对齐）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxPolicyRecord {
    /// 策略预设档位。
    pub preset: ModSandboxPolicyPreset,
    /// 单 Mod 最大允许文件数。
    pub max_file_count: u64,
    /// 单 Mod 最大允许总字节数。
    pub max_total_bytes: u64,
    /// 单文件最大允许字节数。
    pub max_single_file_bytes: u64,
    /// 最大虚拟路径段深度。
    pub max_path_depth: u32,
    /// 允许覆写基线资产的最大比例（纯整数基点 `0..=10_000`）。
    pub max_override_ratio_bps: u32,
    /// 触发告警的资源占用阈值（纯整数基点 `0..=10_000`）。
    pub warning_threshold_bps: u32,
    /// 是否强制要求每个资产条目提供合法内容 BLAKE3 摘要。
    pub require_content_digest: bool,
    /// 允许的扩展名白名单（空集合表示不限白名单）。
    pub allowed_extensions: BTreeSet<String>,
    /// 禁止的扩展名黑名单。
    pub denied_extensions: BTreeSet<String>,
    /// 允许的虚拟路径前缀白名单（空集合表示不限白名单）。
    pub allowed_mount_prefixes: BTreeSet<String>,
    /// 禁止的虚拟路径前缀黑名单。
    pub denied_mount_prefixes: BTreeSet<String>,
    /// 允许的挂载域白名单（空集合表示不限白名单）。
    pub allowed_mount_domains: BTreeSet<String>,
    /// 禁止的挂载域黑名单。
    pub denied_mount_domains: BTreeSet<String>,
}

impl Default for ModSandboxPolicyRecord {
    fn default() -> Self {
        Self::standard()
    }
}

impl ModSandboxPolicyRecord {
    /// 按预设档位构建默认策略记录。
    #[must_use]
    pub fn from_preset(preset: ModSandboxPolicyPreset) -> Self {
        match preset {
            ModSandboxPolicyPreset::Strict => Self::strict(),
            ModSandboxPolicyPreset::Standard | ModSandboxPolicyPreset::Custom => Self::standard(),
            ModSandboxPolicyPreset::Permissive => Self::permissive(),
        }
    }

    /// 严格档位默认策略（与 `ModSandboxQuotaPolicy::strict()` 对齐）。
    #[must_use]
    pub fn strict() -> Self {
        Self {
            preset: ModSandboxPolicyPreset::Strict,
            max_file_count: 512,
            max_total_bytes: 64 * 1024 * 1024,
            max_single_file_bytes: 8 * 1024 * 1024,
            max_path_depth: 6,
            max_override_ratio_bps: 2_500,
            warning_threshold_bps: 8_000,
            require_content_digest: true,
            allowed_extensions: string_set(&[
                "csv", "glb", "gltf", "jpeg", "jpg", "json", "ktx2", "ogg", "otf", "png", "ron",
                "ttf", "txt", "wav", "webp",
            ]),
            denied_extensions: string_set(&[
                "bat", "cha", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh",
                "slang", "so", "vbs", "wasm",
            ]),
            allowed_mount_prefixes: string_set(&[
                "assets/",
                "audio/",
                "config/",
                "data/",
                "i18n/",
                "meshes/",
                "narrative/",
                "prefabs/",
                "scenes/",
                "textures/",
                "ui/",
            ]),
            denied_mount_prefixes: string_set(&[
                "crash-bundle/",
                "engine/internal/",
                "meta/",
                "system/",
            ]),
            allowed_mount_domains: string_set(&["mod", "mod_patch"]),
            denied_mount_domains: string_set(&["engine_internal", "host", "system"]),
        }
    }

    /// 标准档位默认策略（与 `ModSandboxQuotaPolicy::standard()` 对齐）。
    #[must_use]
    pub fn standard() -> Self {
        Self {
            preset: ModSandboxPolicyPreset::Standard,
            max_file_count: 4_096,
            max_total_bytes: 256 * 1024 * 1024,
            max_single_file_bytes: 32 * 1024 * 1024,
            max_path_depth: 10,
            max_override_ratio_bps: 5_000,
            warning_threshold_bps: 8_500,
            require_content_digest: false,
            allowed_extensions: string_set(&[
                "cha", "csv", "glb", "gltf", "jpeg", "jpg", "json", "ktx2", "ogg", "otf", "png",
                "ron", "slang", "ttf", "txt", "wav", "webp",
            ]),
            denied_extensions: string_set(&[
                "bat", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh", "so", "vbs",
            ]),
            allowed_mount_prefixes: BTreeSet::new(),
            denied_mount_prefixes: string_set(&[
                "crash-bundle/",
                "engine/internal/",
                "meta/",
                "system/",
            ]),
            allowed_mount_domains: BTreeSet::new(),
            denied_mount_domains: string_set(&["engine_internal", "host", "system"]),
        }
    }

    /// 宽松档位默认策略（与 `ModSandboxQuotaPolicy::permissive()` 对齐）。
    #[must_use]
    pub fn permissive() -> Self {
        Self {
            preset: ModSandboxPolicyPreset::Permissive,
            max_file_count: 32_768,
            max_total_bytes: 1024 * 1024 * 1024,
            max_single_file_bytes: 128 * 1024 * 1024,
            max_path_depth: 16,
            max_override_ratio_bps: MOD_SANDBOX_AUDIT_BPS_SCALE,
            warning_threshold_bps: 9_000,
            require_content_digest: false,
            allowed_extensions: BTreeSet::new(),
            denied_extensions: string_set(&[
                "bat", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh", "so", "vbs",
            ]),
            allowed_mount_prefixes: BTreeSet::new(),
            denied_mount_prefixes: string_set(&["crash-bundle/", "engine/internal/"]),
            allowed_mount_domains: BTreeSet::new(),
            denied_mount_domains: string_set(&["engine_internal"]),
        }
    }

    /// 返回规范化后的策略副本（小写扩展名/前缀/域并去除空项）。
    #[must_use]
    pub fn canonicalized(&self) -> Self {
        Self {
            preset: self.preset,
            max_file_count: self.max_file_count,
            max_total_bytes: self.max_total_bytes,
            max_single_file_bytes: self.max_single_file_bytes,
            max_path_depth: self.max_path_depth,
            max_override_ratio_bps: self.max_override_ratio_bps,
            warning_threshold_bps: self.warning_threshold_bps,
            require_content_digest: self.require_content_digest,
            allowed_extensions: self
                .allowed_extensions
                .iter()
                .map(|ext| normalize_extension(ext))
                .filter(|ext| !ext.is_empty())
                .collect(),
            denied_extensions: self
                .denied_extensions
                .iter()
                .map(|ext| normalize_extension(ext))
                .filter(|ext| !ext.is_empty())
                .collect(),
            allowed_mount_prefixes: self
                .allowed_mount_prefixes
                .iter()
                .map(|prefix| normalize_prefix(prefix))
                .filter(|prefix| !prefix.is_empty())
                .collect(),
            denied_mount_prefixes: self
                .denied_mount_prefixes
                .iter()
                .map(|prefix| normalize_prefix(prefix))
                .filter(|prefix| !prefix.is_empty())
                .collect(),
            allowed_mount_domains: self
                .allowed_mount_domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .filter(|domain| !domain.is_empty())
                .collect(),
            denied_mount_domains: self
                .denied_mount_domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .filter(|domain| !domain.is_empty())
                .collect(),
        }
    }

    /// 校验策略数值边界与规则集合合法性。
    pub fn validate(&self) -> Result<(), ModSandboxAuditStoreError> {
        if self.max_file_count == 0 {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: String::from("max_file_count must be greater than 0"),
            });
        }
        if self.max_total_bytes == 0 {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: String::from("max_total_bytes must be greater than 0"),
            });
        }
        if self.max_single_file_bytes == 0 {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: String::from("max_single_file_bytes must be greater than 0"),
            });
        }
        if self.max_single_file_bytes > self.max_total_bytes {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: format!(
                    "max_single_file_bytes ({}) must not exceed max_total_bytes ({})",
                    self.max_single_file_bytes, self.max_total_bytes
                ),
            });
        }
        if self.max_path_depth == 0 {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: String::from("max_path_depth must be greater than 0"),
            });
        }
        if self.max_override_ratio_bps > MOD_SANDBOX_AUDIT_BPS_SCALE {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: format!(
                    "max_override_ratio_bps ({}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}",
                    self.max_override_ratio_bps
                ),
            });
        }
        if self.warning_threshold_bps > MOD_SANDBOX_AUDIT_BPS_SCALE {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: format!(
                    "warning_threshold_bps ({}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}",
                    self.warning_threshold_bps
                ),
            });
        }

        validate_policy_rule_set(
            "allowed_extensions",
            &self.allowed_extensions,
            normalize_extension,
        )?;
        validate_policy_rule_set(
            "denied_extensions",
            &self.denied_extensions,
            normalize_extension,
        )?;
        validate_policy_rule_set(
            "allowed_mount_prefixes",
            &self.allowed_mount_prefixes,
            normalize_prefix,
        )?;
        validate_policy_rule_set(
            "denied_mount_prefixes",
            &self.denied_mount_prefixes,
            normalize_prefix,
        )?;
        validate_policy_rule_set(
            "allowed_mount_domains",
            &self.allowed_mount_domains,
            normalize_domain,
        )?;
        validate_policy_rule_set(
            "denied_mount_domains",
            &self.denied_mount_domains,
            normalize_domain,
        )?;
        Ok(())
    }

    /// 计算与 `unbound_engine_assets::mod_sandbox_quota::ModSandboxQuotaPolicy` 逐字节一致的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_policy_digest(&self) -> [u8; 32] {
        let canonical = self.canonicalized();
        let mut scratch = Vec::with_capacity(512);
        encode_policy_canonical_bytes(&mut scratch, &canonical);
        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算策略 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_policy_blake3_hex(&self) -> String {
        encode_hex(&self.compute_policy_digest())
    }
}

/// 单个 Mod 的纯整数配额占用指标（零浮点，与 `ModSandboxUtilization` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaMetrics {
    /// 审计文件总数。
    pub file_count: u64,
    /// 文件数配额占比（基点 bps，10_000 = 100.00%）。
    pub file_count_bps: u32,
    /// 审计文件总字节数。
    pub total_bytes: u64,
    /// 总字节配额占比（基点 bps）。
    pub total_bytes_bps: u32,
    /// 最大单文件字节数。
    pub largest_file_bytes: u64,
    /// 最大单文件配额占比（基点 bps）。
    pub largest_file_bps: u32,
    /// 观测到的最大路径深度。
    pub max_observed_path_depth: u32,
    /// 覆写基线资产的条目数。
    pub override_entry_count: u64,
    /// 覆写基线比例（基点 `0..=10_000`）。
    pub override_ratio_bps: u32,
}

impl ModSandboxQuotaMetrics {
    /// 基于原始占用计数与策略上限确定性计算纯整数基点占比。
    #[must_use]
    pub fn from_counts(
        policy: &ModSandboxPolicyRecord,
        file_count: u64,
        total_bytes: u64,
        largest_file_bytes: u64,
        max_observed_path_depth: u32,
        override_entry_count: u64,
    ) -> Self {
        let file_count_bps = compute_ratio_bps(file_count, policy.max_file_count);
        let total_bytes_bps = compute_ratio_bps(total_bytes, policy.max_total_bytes);
        let largest_file_bps = compute_ratio_bps(largest_file_bytes, policy.max_single_file_bytes);
        let override_ratio_bps = if file_count == 0 {
            0
        } else {
            compute_ratio_bps(override_entry_count, file_count)
        };
        Self {
            file_count,
            file_count_bps,
            total_bytes,
            total_bytes_bps,
            largest_file_bytes,
            largest_file_bps,
            max_observed_path_depth,
            override_entry_count,
            override_ratio_bps,
        }
    }

    fn validate(&self, mod_id: &str) -> Result<(), ModSandboxAuditStoreError> {
        if self.largest_file_bytes > self.total_bytes {
            return Err(ModSandboxAuditStoreError::InvalidLedgerEntry {
                mod_id: mod_id.to_owned(),
                reason: format!(
                    "largest_file_bytes ({}) must not exceed total_bytes ({})",
                    self.largest_file_bytes, self.total_bytes
                ),
            });
        }
        if self.override_entry_count > self.file_count {
            return Err(ModSandboxAuditStoreError::InvalidLedgerEntry {
                mod_id: mod_id.to_owned(),
                reason: format!(
                    "override_entry_count ({}) must not exceed file_count ({})",
                    self.override_entry_count, self.file_count
                ),
            });
        }
        if self.override_ratio_bps > MOD_SANDBOX_AUDIT_BPS_SCALE {
            return Err(ModSandboxAuditStoreError::InvalidLedgerEntry {
                mod_id: mod_id.to_owned(),
                reason: format!(
                    "override_ratio_bps ({}) must not exceed {MOD_SANDBOX_AUDIT_BPS_SCALE}",
                    self.override_ratio_bps
                ),
            });
        }
        Ok(())
    }
}

/// 单条 Mod 沙箱审计账本记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAuditLedgerEntry {
    /// 合法规范 Mod 标识符。
    pub mod_id: String,
    /// 资产包形态。
    pub package_kind: ModSandboxPackageKind,
    /// 审计最终裁决。
    pub verdict: ModSandboxVerdict,
    /// 纯整数配额占用统计。
    pub utilization: ModSandboxQuotaMetrics,
    /// 告警级违规条数。
    pub warning_count: u64,
    /// 阻断级违规条数。
    pub block_count: u64,
    /// 按违规类别名称有序统计的违规计数。
    pub violation_counts: BTreeMap<String, u64>,
    /// 对应 `ModSandboxAuditReport` 的 64 位小写十六进制 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

impl ModSandboxAuditLedgerEntry {
    /// 构造并校验一条 Mod 沙箱审计账本记录。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        mod_id: impl Into<String>,
        package_kind: ModSandboxPackageKind,
        verdict: ModSandboxVerdict,
        utilization: ModSandboxQuotaMetrics,
        warning_count: u64,
        block_count: u64,
        violation_counts: BTreeMap<String, u64>,
        report_blake3_hex: impl Into<String>,
    ) -> Result<Self, ModSandboxAuditStoreError> {
        let entry = Self {
            mod_id: mod_id.into(),
            package_kind,
            verdict,
            utilization,
            warning_count,
            block_count,
            violation_counts,
            report_blake3_hex: report_blake3_hex.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验账本条目字段一致性与摘要合法性。
    pub fn validate(&self) -> Result<(), ModSandboxAuditStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| ModSandboxAuditStoreError::InvalidModId {
            mod_id: self.mod_id.clone(),
            reason: err.to_string(),
        })?;
        self.utilization.validate(&self.mod_id)?;
        validate_digest_hex("report_blake3_hex", &self.report_blake3_hex)?;

        match self.verdict {
            ModSandboxVerdict::Pass => {
                if self.warning_count != 0 || self.block_count != 0 {
                    return Err(ModSandboxAuditStoreError::InvalidLedgerEntry {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Pass verdict must have warning_count == 0 and block_count == 0",
                        ),
                    });
                }
            }
            ModSandboxVerdict::Warn => {
                if self.block_count != 0 || self.warning_count == 0 {
                    return Err(ModSandboxAuditStoreError::InvalidLedgerEntry {
                        mod_id: self.mod_id.clone(),
                        reason: String::from(
                            "Warn verdict must have block_count == 0 and warning_count > 0",
                        ),
                    });
                }
            }
            ModSandboxVerdict::Block => {
                if self.block_count == 0 {
                    return Err(ModSandboxAuditStoreError::InvalidLedgerEntry {
                        mod_id: self.mod_id.clone(),
                        reason: String::from("Block verdict must have block_count > 0"),
                    });
                }
            }
        }

        if self.violation_counts.len() > MAX_VIOLATION_KINDS_PER_MOD {
            return Err(ModSandboxAuditStoreError::LimitExceeded {
                field: "violation_counts",
                actual: self.violation_counts.len(),
                max_allowed: MAX_VIOLATION_KINDS_PER_MOD,
            });
        }
        for (kind, &count) in &self.violation_counts {
            if kind.is_empty()
                || kind.len() > MAX_VIOLATION_KIND_LEN
                || kind.chars().any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(ModSandboxAuditStoreError::InvalidLedgerEntry {
                    mod_id: self.mod_id.clone(),
                    reason: format!("invalid violation kind `{kind}`"),
                });
            }
            if count == 0 {
                return Err(ModSandboxAuditStoreError::InvalidLedgerEntry {
                    mod_id: self.mod_id.clone(),
                    reason: format!("violation_counts[`{kind}`] must be greater than 0"),
                });
            }
        }
        Ok(())
    }
}

/// Mod 沙箱配额策略与审计账本持久化快照文档（零墙钟、域分离 BLAKE3 双摘要防篡改）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAuditSnapshot {
    /// 模式版本号（当前固定为 [`MOD_SANDBOX_AUDIT_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（>= 1，零墙钟）。
    pub snapshot_seq: u64,
    /// 当前生效的 Mod 沙箱配额策略。
    pub policy: ModSandboxPolicyRecord,
    /// 策略内容的域分离 BLAKE3 64 位小写十六进制摘要。
    pub policy_blake3_hex: String,
    /// 已审计 Mod 账本条目（按 `mod_id` 严格升序排列且无重复）。
    pub entries: Vec<ModSandboxAuditLedgerEntry>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 覆盖策略与审计账本内容（`policy_blake3_hex` + `policy` + `entries`）的域分离 BLAKE3 摘要。
    pub ledger_blake3_hex: String,
    /// 覆盖整份快照封装文档的域分离 BLAKE3 完整性摘要。
    pub content_blake3_hex: String,
}

impl ModSandboxAuditSnapshot {
    /// 构造一份规范化排序并带完整双摘要的 Mod 沙箱策略与审计账本快照。
    pub fn new(
        snapshot_seq: u64,
        policy: ModSandboxPolicyRecord,
        entries: Vec<ModSandboxAuditLedgerEntry>,
    ) -> Result<Self, ModSandboxAuditStoreError> {
        Self::with_metadata(
            snapshot_seq,
            policy,
            entries,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 构造带标签与扩展元数据的规范化快照（跨输入顺序确定性）。
    pub fn with_metadata(
        snapshot_seq: u64,
        policy: ModSandboxPolicyRecord,
        mut entries: Vec<ModSandboxAuditLedgerEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModSandboxAuditStoreError> {
        if snapshot_seq == 0 {
            return Err(ModSandboxAuditStoreError::InvalidSequence {
                sequence: snapshot_seq,
            });
        }
        let canonical_policy = policy.canonicalized();
        canonical_policy.validate()?;

        if entries.len() > MOD_SANDBOX_AUDIT_MAX_ENTRIES {
            return Err(ModSandboxAuditStoreError::LimitExceeded {
                field: "entries",
                actual: entries.len(),
                max_allowed: MOD_SANDBOX_AUDIT_MAX_ENTRIES,
            });
        }
        for entry in &entries {
            entry.validate()?;
        }
        entries.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));

        let policy_blake3_hex = canonical_policy.compute_policy_blake3_hex();
        let mut snapshot = Self {
            schema_version: MOD_SANDBOX_AUDIT_SCHEMA_VERSION,
            snapshot_seq,
            policy: canonical_policy,
            policy_blake3_hex,
            entries,
            tags,
            metadata,
            ledger_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.ledger_blake3_hex = snapshot.compute_ledger_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        Ok(snapshot)
    }

    /// 计算域分离策略与审计账本内容 BLAKE3 32 字节摘要。
    #[must_use]
    pub fn compute_ledger_digest(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(MOD_SANDBOX_AUDIT_LEDGER_DIGEST_DOMAIN);
        let policy_hex = self.policy.compute_policy_blake3_hex();
        encode_str(&mut scratch, &policy_hex);
        encode_len(&mut scratch, self.entries.len());
        for entry in &self.entries {
            encode_ledger_entry(&mut scratch, entry);
        }
        *blake3::hash(&scratch).as_bytes()
    }

    /// 计算域分离策略与审计账本内容 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_ledger_blake3_hex(&self) -> String {
        encode_hex(&self.compute_ledger_digest())
    }

    /// 计算域分离整档封装完整性 BLAKE3 32 字节摘要。
    #[must_use]
    pub fn compute_content_digest(&self) -> [u8; 32] {
        let policy_hex = self.policy.compute_policy_blake3_hex();
        let ledger_hex = self.compute_ledger_blake3_hex();
        let mut scratch = Vec::with_capacity(512);
        scratch.extend_from_slice(MOD_SANDBOX_AUDIT_SNAPSHOT_DIGEST_DOMAIN);
        encode_u32(&mut scratch, self.schema_version);
        encode_u64(&mut scratch, self.snapshot_seq);
        encode_str(&mut scratch, &policy_hex);
        encode_str(&mut scratch, &ledger_hex);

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

    /// 计算域分离整档封装完整性 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        encode_hex(&self.compute_content_digest())
    }

    /// 完整校验快照的 schema 版本、字段合法性、规范排序与策略/账本/封装摘要。
    pub fn validate(&self) -> Result<(), ModSandboxAuditStoreError> {
        self.validate_fields()?;
        validate_digest_hex("policy_blake3_hex", &self.policy_blake3_hex)?;
        validate_digest_hex("ledger_blake3_hex", &self.ledger_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_policy = self.policy.compute_policy_blake3_hex();
        if self.policy_blake3_hex != expected_policy {
            return Err(ModSandboxAuditStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} policy_blake3_hex", self.snapshot_seq),
                expected: expected_policy,
                actual: self.policy_blake3_hex.clone(),
            });
        }

        let expected_ledger = self.compute_ledger_blake3_hex();
        if self.ledger_blake3_hex != expected_ledger {
            return Err(ModSandboxAuditStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} ledger_blake3_hex", self.snapshot_seq),
                expected: expected_ledger,
                actual: self.ledger_blake3_hex.clone(),
            });
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(ModSandboxAuditStoreError::IntegrityMismatch {
                context: format!("snapshot seq {} content_blake3_hex", self.snapshot_seq),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModSandboxAuditStoreError> {
        if self.schema_version != MOD_SANDBOX_AUDIT_SCHEMA_VERSION {
            return Err(ModSandboxAuditStoreError::UnsupportedSchemaVersion {
                kind: "mod_sandbox_audit_snapshot",
                found: self.schema_version,
                expected: MOD_SANDBOX_AUDIT_SCHEMA_VERSION,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(ModSandboxAuditStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        self.policy.validate()?;

        if self.entries.len() > MOD_SANDBOX_AUDIT_MAX_ENTRIES {
            return Err(ModSandboxAuditStoreError::LimitExceeded {
                field: "entries",
                actual: self.entries.len(),
                max_allowed: MOD_SANDBOX_AUDIT_MAX_ENTRIES,
            });
        }

        for (idx, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            if idx > 0 {
                let prev = &self.entries[idx - 1];
                match prev.mod_id.cmp(&entry.mod_id) {
                    std::cmp::Ordering::Less => {}
                    std::cmp::Ordering::Equal => {
                        return Err(ModSandboxAuditStoreError::DuplicateModEntry {
                            mod_id: entry.mod_id.clone(),
                        });
                    }
                    std::cmp::Ordering::Greater => {
                        return Err(ModSandboxAuditStoreError::EntriesNotCanonical {
                            previous_mod_id: prev.mod_id.clone(),
                            out_of_order_mod_id: entry.mod_id.clone(),
                        });
                    }
                }
            }
        }

        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    /// 返回当前快照中所有被阻断的 Mod ID 集合。
    #[must_use]
    pub fn blocked_mods(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|e| e.verdict == ModSandboxVerdict::Block)
            .map(|e| e.mod_id.clone())
            .collect()
    }

    /// 返回当前快照中所有触发告警的 Mod ID 集合。
    #[must_use]
    pub fn warned_mods(&self) -> BTreeSet<String> {
        self.entries
            .iter()
            .filter(|e| e.verdict == ModSandboxVerdict::Warn)
            .map(|e| e.mod_id.clone())
            .collect()
    }

    /// 计算当前快照的聚合纯整数配额占用汇总。
    #[must_use]
    pub fn aggregate_metrics(&self) -> ModSandboxAggregateQuotaMetrics {
        compute_aggregate_metrics(&self.entries)
    }

    /// 导出规范 LF 结尾 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, ModSandboxAuditStoreError> {
        to_canonical_mod_sandbox_audit_snapshot_ron(self)
    }

    /// 将规范 LF 结尾 RON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModSandboxAuditStoreError> {
        to_canonical_mod_sandbox_audit_snapshot_ron_into(self, out)
    }

    /// 导出规范 LF 结尾 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, ModSandboxAuditStoreError> {
        to_canonical_mod_sandbox_audit_snapshot_json(self)
    }

    /// 将规范 LF 结尾 JSON 写入可复用缓冲区（先清空缓冲，与新建导出逐字节一致）。
    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModSandboxAuditStoreError> {
        to_canonical_mod_sandbox_audit_snapshot_json_into(self, out)
    }
}

/// 策略规则集合变更明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxStringSetDiff {
    /// 新增项集合。
    pub added: BTreeSet<String>,
    /// 移除项集合。
    pub removed: BTreeSet<String>,
}

impl ModSandboxStringSetDiff {
    fn compute(before: &BTreeSet<String>, after: &BTreeSet<String>) -> Self {
        Self {
            added: after.difference(before).cloned().collect(),
            removed: before.difference(after).cloned().collect(),
        }
    }

    /// 判断集合是否无变化。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty()
    }
}

/// 两版快照之间沙箱配额策略的纯整数结构化差异。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxPolicyDiff {
    /// 基准预设档位。
    pub preset_before: ModSandboxPolicyPreset,
    /// 目标预设档位。
    pub preset_after: ModSandboxPolicyPreset,
    /// 最大文件数净变化（`after - before`）。
    pub max_file_count_delta: i64,
    /// 最大总字节数净变化（`after - before`）。
    pub max_total_bytes_delta: i64,
    /// 最大单文件字节数净变化（`after - before`）。
    pub max_single_file_bytes_delta: i64,
    /// 最大路径深度净变化（`after - before`）。
    pub max_path_depth_delta: i32,
    /// 最大基线覆写比例净变化（纯整数 bps）。
    pub max_override_ratio_bps_delta: i32,
    /// 告警阈值净变化（纯整数 bps）。
    pub warning_threshold_bps_delta: i32,
    /// 强制内容摘要开关变更前值。
    pub require_content_digest_before: bool,
    /// 强制内容摘要开关变更后值。
    pub require_content_digest_after: bool,
    /// 允许扩展名白名单差异。
    pub allowed_extensions: ModSandboxStringSetDiff,
    /// 禁止扩展名黑名单差异。
    pub denied_extensions: ModSandboxStringSetDiff,
    /// 允许路径前缀白名单差异。
    pub allowed_mount_prefixes: ModSandboxStringSetDiff,
    /// 禁止路径前缀黑名单差异。
    pub denied_mount_prefixes: ModSandboxStringSetDiff,
    /// 允许挂载域白名单差异。
    pub allowed_mount_domains: ModSandboxStringSetDiff,
    /// 禁止挂载域黑名单差异。
    pub denied_mount_domains: ModSandboxStringSetDiff,
}

impl ModSandboxPolicyDiff {
    fn compute(before: &ModSandboxPolicyRecord, after: &ModSandboxPolicyRecord) -> Self {
        Self {
            preset_before: before.preset,
            preset_after: after.preset,
            max_file_count_delta: saturating_u64_diff(after.max_file_count, before.max_file_count),
            max_total_bytes_delta: saturating_u64_diff(
                after.max_total_bytes,
                before.max_total_bytes,
            ),
            max_single_file_bytes_delta: saturating_u64_diff(
                after.max_single_file_bytes,
                before.max_single_file_bytes,
            ),
            max_path_depth_delta: saturating_u32_diff(after.max_path_depth, before.max_path_depth),
            max_override_ratio_bps_delta: saturating_u32_diff(
                after.max_override_ratio_bps,
                before.max_override_ratio_bps,
            ),
            warning_threshold_bps_delta: saturating_u32_diff(
                after.warning_threshold_bps,
                before.warning_threshold_bps,
            ),
            require_content_digest_before: before.require_content_digest,
            require_content_digest_after: after.require_content_digest,
            allowed_extensions: ModSandboxStringSetDiff::compute(
                &before.allowed_extensions,
                &after.allowed_extensions,
            ),
            denied_extensions: ModSandboxStringSetDiff::compute(
                &before.denied_extensions,
                &after.denied_extensions,
            ),
            allowed_mount_prefixes: ModSandboxStringSetDiff::compute(
                &before.allowed_mount_prefixes,
                &after.allowed_mount_prefixes,
            ),
            denied_mount_prefixes: ModSandboxStringSetDiff::compute(
                &before.denied_mount_prefixes,
                &after.denied_mount_prefixes,
            ),
            allowed_mount_domains: ModSandboxStringSetDiff::compute(
                &before.allowed_mount_domains,
                &after.allowed_mount_domains,
            ),
            denied_mount_domains: ModSandboxStringSetDiff::compute(
                &before.denied_mount_domains,
                &after.denied_mount_domains,
            ),
        }
    }

    /// 判断策略是否存在任何变化。
    #[must_use]
    pub fn has_changes(&self) -> bool {
        self.preset_before != self.preset_after
            || self.max_file_count_delta != 0
            || self.max_total_bytes_delta != 0
            || self.max_single_file_bytes_delta != 0
            || self.max_path_depth_delta != 0
            || self.max_override_ratio_bps_delta != 0
            || self.warning_threshold_bps_delta != 0
            || self.require_content_digest_before != self.require_content_digest_after
            || !self.allowed_extensions.is_empty()
            || !self.denied_extensions.is_empty()
            || !self.allowed_mount_prefixes.is_empty()
            || !self.denied_mount_prefixes.is_empty()
            || !self.allowed_mount_domains.is_empty()
            || !self.denied_mount_domains.is_empty()
    }
}

/// 单个 Mod 在两版快照间的纯整数配额占用变化量（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxUtilizationDelta {
    /// 文件数净变化。
    pub file_count_delta: i64,
    /// 文件数配额占比净变化（bps）。
    pub file_count_bps_delta: i32,
    /// 总字节数净变化。
    pub total_bytes_delta: i64,
    /// 总字节配额占比净变化（bps）。
    pub total_bytes_bps_delta: i32,
    /// 最大单文件字节数净变化。
    pub largest_file_bytes_delta: i64,
    /// 最大单文件占比净变化（bps）。
    pub largest_file_bps_delta: i32,
    /// 最大路径深度净变化。
    pub max_observed_path_depth_delta: i32,
    /// 覆写基线条目数净变化。
    pub override_entry_count_delta: i64,
    /// 覆写基线比例净变化（bps）。
    pub override_ratio_bps_delta: i32,
}

impl ModSandboxUtilizationDelta {
    fn compute(
        before: Option<&ModSandboxQuotaMetrics>,
        after: Option<&ModSandboxQuotaMetrics>,
    ) -> Self {
        let zero = ModSandboxQuotaMetrics {
            file_count: 0,
            file_count_bps: 0,
            total_bytes: 0,
            total_bytes_bps: 0,
            largest_file_bytes: 0,
            largest_file_bps: 0,
            max_observed_path_depth: 0,
            override_entry_count: 0,
            override_ratio_bps: 0,
        };
        let b = before.unwrap_or(&zero);
        let a = after.unwrap_or(&zero);
        Self {
            file_count_delta: saturating_u64_diff(a.file_count, b.file_count),
            file_count_bps_delta: saturating_u32_diff(a.file_count_bps, b.file_count_bps),
            total_bytes_delta: saturating_u64_diff(a.total_bytes, b.total_bytes),
            total_bytes_bps_delta: saturating_u32_diff(a.total_bytes_bps, b.total_bytes_bps),
            largest_file_bytes_delta: saturating_u64_diff(
                a.largest_file_bytes,
                b.largest_file_bytes,
            ),
            largest_file_bps_delta: saturating_u32_diff(a.largest_file_bps, b.largest_file_bps),
            max_observed_path_depth_delta: saturating_u32_diff(
                a.max_observed_path_depth,
                b.max_observed_path_depth,
            ),
            override_entry_count_delta: saturating_u64_diff(
                a.override_entry_count,
                b.override_entry_count,
            ),
            override_ratio_bps_delta: saturating_u32_diff(
                a.override_ratio_bps,
                b.override_ratio_bps,
            ),
        }
    }
}

/// 单条 Mod 审计账本差异类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAuditDiffKind {
    /// 新增 Mod 审计条目。
    Added,
    /// 移除 Mod 审计条目。
    Removed,
    /// 修改 Mod 审计条目（裁决、配额占用、违规计数或报告摘要变更）。
    Modified,
}

impl ModSandboxAuditDiffKind {
    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 单个 Mod 在两版快照间的审计账本差异记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAuditEntryDiff {
    /// Mod 标识符。
    pub mod_id: String,
    /// 差异类型。
    pub kind: ModSandboxAuditDiffKind,
    /// 变更前账本条目（`Added` 时为 `None`）。
    pub before: Option<ModSandboxAuditLedgerEntry>,
    /// 变更后账本条目（`Removed` 时为 `None`）。
    pub after: Option<ModSandboxAuditLedgerEntry>,
    /// 纯整数配额占用变化量。
    pub utilization_delta: ModSandboxUtilizationDelta,
}

/// 整份快照的聚合配额占用纯整数指标（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAggregateQuotaMetrics {
    /// 审计 Mod 总数。
    pub total_mod_count: usize,
    /// 通过 Mod 数量。
    pub passed_mod_count: usize,
    /// 告警 Mod 数量。
    pub warned_mod_count: usize,
    /// 阻断 Mod 数量。
    pub blocked_mod_count: usize,
    /// 所有 Mod 累计文件总数。
    pub total_file_count: u64,
    /// 所有 Mod 累计总字节数。
    pub total_bytes: u64,
    /// 单个 Mod 观测到的最高文件数配额占比（bps）。
    pub peak_file_count_bps: u32,
    /// 单个 Mod 观测到的最高总字节配额占比（bps）。
    pub peak_total_bytes_bps: u32,
    /// 单个 Mod 观测到的最高覆写基线比例（bps）。
    pub peak_override_ratio_bps: u32,
}

/// 两版快照之间聚合配额占用的纯整数净变化量（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAggregateQuotaDelta {
    /// 审计 Mod 总数净变化。
    pub total_mod_count_delta: i64,
    /// 通过 Mod 数量净变化。
    pub passed_mod_count_delta: i64,
    /// 告警 Mod 数量净变化。
    pub warned_mod_count_delta: i64,
    /// 阻断 Mod 数量净变化。
    pub blocked_mod_count_delta: i64,
    /// 累计文件总数净变化。
    pub total_file_count_delta: i64,
    /// 累计总字节数净变化。
    pub total_bytes_delta: i64,
    /// 最高文件数配额占比净变化（bps）。
    pub peak_file_count_bps_delta: i32,
    /// 最高总字节配额占比净变化（bps）。
    pub peak_total_bytes_bps_delta: i32,
    /// 最高覆写基线比例净变化（bps）。
    pub peak_override_ratio_bps_delta: i32,
}

/// 两版 Mod 沙箱配额策略与审计账本快照的结构化差异报告（纯整数、确定性摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAuditDiff {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准快照策略摘要。
    pub from_policy_blake3_hex: String,
    /// 目标快照策略摘要。
    pub to_policy_blake3_hex: String,
    /// 基准快照账本内容摘要。
    pub from_ledger_blake3_hex: String,
    /// 目标快照账本内容摘要。
    pub to_ledger_blake3_hex: String,
    /// 配额策略是否发生变化。
    pub policy_changed: bool,
    /// 策略字段级差异明细。
    pub policy_diff: ModSandboxPolicyDiff,
    /// 新增进入 `Block` 状态的 Mod 集合。
    pub newly_blocked_mods: BTreeSet<String>,
    /// 从 `Block` 状态解除（变为 `Pass`/`Warn` 或移除）的 Mod 集合。
    pub unblocked_mods: BTreeSet<String>,
    /// 新增进入 `Warn` 状态的 Mod 集合。
    pub newly_warned_mods: BTreeSet<String>,
    /// 从 `Warn` 状态解除的 Mod 集合。
    pub resolved_warned_mods: BTreeSet<String>,
    /// 新增 Mod 审计条目数。
    pub added_count: usize,
    /// 移除 Mod 审计条目数。
    pub removed_count: usize,
    /// 修改 Mod 审计条目数。
    pub modified_count: usize,
    /// 保持不变的 Mod 审计条目数。
    pub unchanged_count: usize,
    /// 按 `mod_id` 严格升序排列的逐条差异列表。
    pub entry_diffs: Vec<ModSandboxAuditEntryDiff>,
    /// 基准快照聚合配额统计。
    pub aggregate_before: ModSandboxAggregateQuotaMetrics,
    /// 目标快照聚合配额统计。
    pub aggregate_after: ModSandboxAggregateQuotaMetrics,
    /// 两版聚合配额净变化量。
    pub aggregate_delta: ModSandboxAggregateQuotaDelta,
    /// 覆盖整个差异报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModSandboxAuditDiff {
    /// 判断两版策略与审计账本是否完全无变化。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.policy_changed && self.entry_diffs.is_empty()
    }
}

/// 对比任意两版 Mod 沙箱配额策略与审计账本快照的策略变更、阻断/告警集合与纯整数配额变化（零浮点）。
pub fn diff_mod_sandbox_audit_snapshots(
    before: &ModSandboxAuditSnapshot,
    after: &ModSandboxAuditSnapshot,
) -> Result<ModSandboxAuditDiff, ModSandboxAuditStoreError> {
    before.validate()?;
    after.validate()?;

    let policy_diff = ModSandboxPolicyDiff::compute(&before.policy, &after.policy);
    let policy_changed = policy_diff.has_changes();

    let before_blocked = before.blocked_mods();
    let after_blocked = after.blocked_mods();
    let newly_blocked_mods: BTreeSet<String> =
        after_blocked.difference(&before_blocked).cloned().collect();
    let unblocked_mods: BTreeSet<String> =
        before_blocked.difference(&after_blocked).cloned().collect();

    let before_warned = before.warned_mods();
    let after_warned = after.warned_mods();
    let newly_warned_mods: BTreeSet<String> =
        after_warned.difference(&before_warned).cloned().collect();
    let resolved_warned_mods: BTreeSet<String> =
        before_warned.difference(&after_warned).cloned().collect();

    let mut before_map: BTreeMap<&str, &ModSandboxAuditLedgerEntry> = BTreeMap::new();
    for entry in &before.entries {
        before_map.insert(entry.mod_id.as_str(), entry);
    }

    let mut after_map: BTreeMap<&str, &ModSandboxAuditLedgerEntry> = BTreeMap::new();
    for entry in &after.entries {
        after_map.insert(entry.mod_id.as_str(), entry);
    }

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(before_map.keys().copied());
    all_ids.extend(after_map.keys().copied());

    let mut entry_diffs = Vec::new();
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut modified_count = 0usize;
    let mut unchanged_count = 0usize;

    for mod_id in all_ids {
        match (before_map.get(mod_id), after_map.get(mod_id)) {
            (None, Some(&after_entry)) => {
                added_count += 1;
                entry_diffs.push(ModSandboxAuditEntryDiff {
                    mod_id: after_entry.mod_id.clone(),
                    kind: ModSandboxAuditDiffKind::Added,
                    before: None,
                    after: Some(after_entry.clone()),
                    utilization_delta: ModSandboxUtilizationDelta::compute(
                        None,
                        Some(&after_entry.utilization),
                    ),
                });
            }
            (Some(&before_entry), None) => {
                removed_count += 1;
                entry_diffs.push(ModSandboxAuditEntryDiff {
                    mod_id: before_entry.mod_id.clone(),
                    kind: ModSandboxAuditDiffKind::Removed,
                    before: Some(before_entry.clone()),
                    after: None,
                    utilization_delta: ModSandboxUtilizationDelta::compute(
                        Some(&before_entry.utilization),
                        None,
                    ),
                });
            }
            (Some(&before_entry), Some(&after_entry)) => {
                if before_entry == after_entry {
                    unchanged_count += 1;
                } else {
                    modified_count += 1;
                    entry_diffs.push(ModSandboxAuditEntryDiff {
                        mod_id: before_entry.mod_id.clone(),
                        kind: ModSandboxAuditDiffKind::Modified,
                        before: Some(before_entry.clone()),
                        after: Some(after_entry.clone()),
                        utilization_delta: ModSandboxUtilizationDelta::compute(
                            Some(&before_entry.utilization),
                            Some(&after_entry.utilization),
                        ),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let aggregate_before = before.aggregate_metrics();
    let aggregate_after = after.aggregate_metrics();
    let aggregate_delta = ModSandboxAggregateQuotaDelta {
        total_mod_count_delta: saturating_usize_diff(
            aggregate_after.total_mod_count,
            aggregate_before.total_mod_count,
        ),
        passed_mod_count_delta: saturating_usize_diff(
            aggregate_after.passed_mod_count,
            aggregate_before.passed_mod_count,
        ),
        warned_mod_count_delta: saturating_usize_diff(
            aggregate_after.warned_mod_count,
            aggregate_before.warned_mod_count,
        ),
        blocked_mod_count_delta: saturating_usize_diff(
            aggregate_after.blocked_mod_count,
            aggregate_before.blocked_mod_count,
        ),
        total_file_count_delta: saturating_u64_diff(
            aggregate_after.total_file_count,
            aggregate_before.total_file_count,
        ),
        total_bytes_delta: saturating_u64_diff(
            aggregate_after.total_bytes,
            aggregate_before.total_bytes,
        ),
        peak_file_count_bps_delta: saturating_u32_diff(
            aggregate_after.peak_file_count_bps,
            aggregate_before.peak_file_count_bps,
        ),
        peak_total_bytes_bps_delta: saturating_u32_diff(
            aggregate_after.peak_total_bytes_bps,
            aggregate_before.peak_total_bytes_bps,
        ),
        peak_override_ratio_bps_delta: saturating_u32_diff(
            aggregate_after.peak_override_ratio_bps,
            aggregate_before.peak_override_ratio_bps,
        ),
    };

    let mut diff = ModSandboxAuditDiff {
        from_seq: before.snapshot_seq,
        to_seq: after.snapshot_seq,
        from_policy_blake3_hex: before.policy_blake3_hex.clone(),
        to_policy_blake3_hex: after.policy_blake3_hex.clone(),
        from_ledger_blake3_hex: before.ledger_blake3_hex.clone(),
        to_ledger_blake3_hex: after.ledger_blake3_hex.clone(),
        policy_changed,
        policy_diff,
        newly_blocked_mods,
        unblocked_mods,
        newly_warned_mods,
        resolved_warned_mods,
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        entry_diffs,
        aggregate_before,
        aggregate_after,
        aggregate_delta,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_diff_blake3_hex(&diff);
    Ok(diff)
}

/// 原子存储配置参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAuditStoreConfig {
    /// 有界历史版本保留上限（`1..=MOD_SANDBOX_AUDIT_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
    /// 隔离区坏文件保留上限（`1..=MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT`）。
    pub max_quarantine_files: usize,
}

impl Default for ModSandboxAuditStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_SANDBOX_AUDIT_DEFAULT_MAX_HISTORY,
            max_quarantine_files: MOD_SANDBOX_AUDIT_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl ModSandboxAuditStoreConfig {
    /// 校验存储配置范围。
    pub const fn validate(&self) -> Result<(), ModSandboxAuditStoreError> {
        if self.max_history == 0 || self.max_history > MOD_SANDBOX_AUDIT_MAX_HISTORY_LIMIT {
            return Err(ModSandboxAuditStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_SANDBOX_AUDIT_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT
        {
            return Err(ModSandboxAuditStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: MOD_SANDBOX_AUDIT_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 确定性原子持久化故障注入选项（用于集成测试与崩溃恢复验证）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModSandboxAuditFaultInjection {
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

/// 历史快照摘要条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAuditSnapshotSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 生效策略预设档位。
    pub policy_preset: ModSandboxPolicyPreset,
    /// 审计 Mod 总数。
    pub total_mod_count: usize,
    /// 告警 Mod 数量。
    pub warned_mod_count: usize,
    /// 阻断 Mod 数量。
    pub blocked_mod_count: usize,
    /// 策略 BLAKE3 摘要。
    pub policy_blake3_hex: String,
    /// 策略与审计账本内容摘要。
    pub ledger_blake3_hex: String,
    /// 整档封装摘要。
    pub content_blake3_hex: String,
}

impl ModSandboxAuditSnapshotSummary {
    fn from_snapshot(snapshot: &ModSandboxAuditSnapshot) -> Self {
        let agg = snapshot.aggregate_metrics();
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            policy_preset: snapshot.policy.preset,
            total_mod_count: agg.total_mod_count,
            warned_mod_count: agg.warned_mod_count,
            blocked_mod_count: agg.blocked_mod_count,
            policy_blake3_hex: snapshot.policy_blake3_hex.clone(),
            ledger_blake3_hex: snapshot.ledger_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        }
    }
}

/// 原子保存快照后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditSaveReport {
    /// 新保存并生效的逻辑快照序号。
    pub saved_seq: u64,
    /// 保存前处于激活状态的逻辑序号（首次保存为 `None`）。
    pub previous_active_seq: Option<u64>,
    /// 策略 BLAKE3 摘要。
    pub policy_blake3_hex: String,
    /// 策略与审计账本内容 BLAKE3 摘要。
    pub ledger_blake3_hex: String,
    /// 整档封装 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 本次因超出 `max_history` 被确定性淘汰的最旧历史序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
    /// 保存后磁盘保留的历史版本总数。
    pub retained_history_count: usize,
}

/// 回滚至历史版本后的结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditRollbackReport {
    /// 回滚前的激活逻辑序号。
    pub previous_active_seq: Option<u64>,
    /// 回滚后生效的历史逻辑序号。
    pub restored_seq: u64,
    /// 回滚后生效快照的策略摘要。
    pub policy_blake3_hex: String,
    /// 回滚后生效快照的账本内容摘要。
    pub ledger_blake3_hex: String,
    /// 回滚后生效快照的整档封装摘要。
    pub content_blake3_hex: String,
}

/// 损坏/篡改文件的隔离记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditQuarantineRecord {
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
pub enum ModSandboxAuditRecoverySource {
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
pub struct ModSandboxAuditRecoveryReport {
    /// 激活快照恢复结果来源。
    pub active_recovery_source: ModSandboxAuditRecoverySource,
    /// 恢复后生效的逻辑序号（空库或降级为空时为 `None`）。
    pub active_seq: Option<u64>,
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表（升序）。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏/篡改文件记录。
    pub quarantined_files: Vec<ModSandboxAuditQuarantineRecord>,
    /// 因超出 `max_quarantine_files` 被淘汰的旧隔离文件名列表（升序）。
    pub pruned_quarantine_files: Vec<String>,
}

impl ModSandboxAuditRecoveryReport {
    /// 返回本次恢复是否执行了任何清理、恢复或隔离动作。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.restored_history_sequences.is_empty()
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                ModSandboxAuditRecoverySource::BackupFile
                    | ModSandboxAuditRecoverySource::LatestValidHistory
                    | ModSandboxAuditRecoverySource::DegradedToEmpty
            )
    }
}

/// 安全加载激活快照的返回结果（含自动损坏隔离与降级恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditSafeLoadOutcome {
    /// 最终可用的激活快照（空库或全部损坏降级时为 `None`）。
    pub snapshot: Option<ModSandboxAuditSnapshot>,
    /// 若触发自动恢复/隔离则包含详细恢复报告。
    pub recovery_report: Option<ModSandboxAuditRecoveryReport>,
}

/// Mod 沙箱配额策略与审计账本快照原子存储引擎。
#[derive(Debug, Clone)]
pub struct ModSandboxAuditStore {
    root: PathBuf,
    config: ModSandboxAuditStoreConfig,
}

impl ModSandboxAuditStore {
    /// 使用默认配置在指定根目录创建存储实例。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: ModSandboxAuditStoreConfig::default(),
        }
    }

    /// 使用显式配置在指定根目录创建存储实例。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: ModSandboxAuditStoreConfig,
    ) -> Result<Self, ModSandboxAuditStoreError> {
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
    pub const fn config(&self) -> ModSandboxAuditStoreConfig {
        self.config
    }

    /// 返回当前生效激活快照文件路径。
    #[must_use]
    pub fn active_snapshot_path(&self) -> PathBuf {
        self.root.join(MOD_SANDBOX_AUDIT_ACTIVE_FILE_NAME)
    }

    /// 返回激活快照备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_snapshot_path())
    }

    /// 返回有界历史版本目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root.join(MOD_SANDBOX_AUDIT_HISTORY_DIR_NAME)
    }

    /// 返回损坏/篡改文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root.join(MOD_SANDBOX_AUDIT_QUARANTINE_DIR_NAME)
    }

    /// 返回指定逻辑序号对应的历史快照文件路径。
    #[must_use]
    pub fn history_snapshot_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}{MOD_SANDBOX_AUDIT_FILE_EXTENSION}"
        ))
    }

    /// 原子保存并激活新的 Mod 沙箱策略与审计账本快照，并维护有界历史版本环。
    pub fn save_snapshot(
        &self,
        snapshot: &ModSandboxAuditSnapshot,
    ) -> Result<ModSandboxAuditSaveReport, ModSandboxAuditStoreError> {
        self.save_snapshot_with_fault(snapshot, ModSandboxAuditFaultInjection::None)
    }

    /// 带确定性故障注入的原子保存接口（用于崩溃与回滚测试）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModSandboxAuditSnapshot,
        fault: ModSandboxAuditFaultInjection,
    ) -> Result<ModSandboxAuditSaveReport, ModSandboxAuditStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let previous_active_seq = match self.load_active()? {
            Some(current) => {
                if snapshot.snapshot_seq <= current.snapshot_seq {
                    return Err(ModSandboxAuditStoreError::NonMonotonicSequence {
                        current: current.snapshot_seq,
                        proposed: snapshot.snapshot_seq,
                    });
                }
                Some(current.snapshot_seq)
            }
            None => None,
        };

        let canonical_ron = snapshot.to_canonical_ron()?;
        let new_bytes = canonical_ron.as_bytes();

        let history_path = self.history_snapshot_path(snapshot.snapshot_seq);
        atomic_write_new_file(&history_path, new_bytes)?;
        read_and_validate_snapshot(&history_path, Some(snapshot.snapshot_seq))?;

        let active_path = self.active_snapshot_path();
        let expected_seq = snapshot.snapshot_seq;
        let expected_ledger = snapshot.ledger_blake3_hex.clone();
        let expected_content = snapshot.content_blake3_hex.clone();
        if let Err(err) = atomic_replace_with_backup(
            &active_path,
            new_bytes,
            "save_active_mod_sandbox_audit_snapshot",
            fault,
            |bytes, path| {
                let parsed =
                    parse_mod_sandbox_audit_snapshot_ron_bytes(bytes, &path.display().to_string())?;
                if parsed.snapshot_seq != expected_seq
                    || parsed.ledger_blake3_hex != expected_ledger
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModSandboxAuditStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={expected_seq}, ledger={expected_ledger}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, ledger={}, content={}",
                            parsed.snapshot_seq,
                            parsed.ledger_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        ) {
            if matches!(err, ModSandboxAuditStoreError::RolledBack { .. }) && history_path.exists()
            {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history(Some(snapshot.snapshot_seq))?;
        let retained_history_count = list_history_sequences_in_dir(&self.history_dir())?.len();

        Ok(ModSandboxAuditSaveReport {
            saved_seq: snapshot.snapshot_seq,
            previous_active_seq,
            policy_blake3_hex: snapshot.policy_blake3_hex.clone(),
            ledger_blake3_hex: snapshot.ledger_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pruned_sequences,
            retained_history_count,
        })
    }

    /// 严格加载当前生效的激活快照（若文件损坏或被篡改直接返回错误，不修改磁盘）。
    pub fn load_active(
        &self,
    ) -> Result<Option<ModSandboxAuditSnapshot>, ModSandboxAuditStoreError> {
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
    ) -> Result<ModSandboxAuditSafeLoadOutcome, ModSandboxAuditStoreError> {
        match self.load_active() {
            Ok(Some(snapshot)) => Ok(ModSandboxAuditSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovery_report: None,
            }),
            Ok(None) => {
                if self.active_backup_path().exists() {
                    let report = self.recover()?;
                    let snapshot = self.load_active()?;
                    Ok(ModSandboxAuditSafeLoadOutcome {
                        snapshot,
                        recovery_report: Some(report),
                    })
                } else {
                    Ok(ModSandboxAuditSafeLoadOutcome {
                        snapshot: None,
                        recovery_report: None,
                    })
                }
            }
            Err(_) => {
                let report = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(ModSandboxAuditSafeLoadOutcome {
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
    ) -> Result<ModSandboxAuditSnapshot, ModSandboxAuditStoreError> {
        if sequence == 0 {
            return Err(ModSandboxAuditStoreError::InvalidSequence { sequence });
        }
        let path = self.history_snapshot_path(sequence);
        if !path.exists() {
            return Err(ModSandboxAuditStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot(&path, Some(sequence))
    }

    /// 列出有界历史版本环中当前保留的所有有效快照摘要（按逻辑序号严格升序）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<ModSandboxAuditSnapshotSummary>, ModSandboxAuditStoreError> {
        let history_dir = self.history_dir();
        if !history_dir.exists() {
            return Ok(Vec::new());
        }
        let seqs = list_history_sequences_in_dir(&history_dir)?;
        let mut summaries = Vec::with_capacity(seqs.len());
        for seq in seqs {
            let snapshot = self.load_history_sequence(seq)?;
            summaries.push(ModSandboxAuditSnapshotSummary::from_snapshot(&snapshot));
        }
        Ok(summaries)
    }

    /// 按逻辑快照序号原子回滚当前生效策略与审计账本至指定历史版本。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
    ) -> Result<ModSandboxAuditRollbackReport, ModSandboxAuditStoreError> {
        self.rollback_to_sequence_with_fault(target_seq, ModSandboxAuditFaultInjection::None)
    }

    /// 带确定性故障注入的原子回滚接口。
    pub fn rollback_to_sequence_with_fault(
        &self,
        target_seq: u64,
        fault: ModSandboxAuditFaultInjection,
    ) -> Result<ModSandboxAuditRollbackReport, ModSandboxAuditStoreError> {
        if target_seq == 0 {
            return Err(ModSandboxAuditStoreError::InvalidSequence {
                sequence: target_seq,
            });
        }
        let target_snapshot = self.load_history_sequence(target_seq)?;
        let previous_active_seq = self
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);

        let canonical_ron = target_snapshot.to_canonical_ron()?;
        let active_path = self.active_snapshot_path();
        let expected_ledger = target_snapshot.ledger_blake3_hex.clone();
        let expected_content = target_snapshot.content_blake3_hex.clone();

        atomic_replace_with_backup(
            &active_path,
            canonical_ron.as_bytes(),
            "rollback_mod_sandbox_audit_snapshot",
            fault,
            |bytes, path| {
                let parsed =
                    parse_mod_sandbox_audit_snapshot_ron_bytes(bytes, &path.display().to_string())?;
                if parsed.snapshot_seq != target_seq
                    || parsed.ledger_blake3_hex != expected_ledger
                    || parsed.content_blake3_hex != expected_content
                {
                    return Err(ModSandboxAuditStoreError::IntegrityMismatch {
                        context: path.display().to_string(),
                        expected: format!(
                            "seq={target_seq}, ledger={expected_ledger}, content={expected_content}"
                        ),
                        actual: format!(
                            "seq={}, ledger={}, content={}",
                            parsed.snapshot_seq,
                            parsed.ledger_blake3_hex,
                            parsed.content_blake3_hex
                        ),
                    });
                }
                Ok(())
            },
        )?;

        Ok(ModSandboxAuditRollbackReport {
            previous_active_seq,
            restored_seq: target_snapshot.snapshot_seq,
            policy_blake3_hex: target_snapshot.policy_blake3_hex,
            ledger_blake3_hex: target_snapshot.ledger_blake3_hex,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    /// 直接对比历史环中任意两个逻辑序号快照的策略变更、阻断/告警集合与纯整数配额变化。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<ModSandboxAuditDiff, ModSandboxAuditStoreError> {
        let before = self.load_history_sequence(from_seq)?;
        let after = self.load_history_sequence(to_seq)?;
        diff_mod_sandbox_audit_snapshots(&before, &after)
    }

    /// 列出隔离区中当前留存的损坏文件名（按字典序升序）。
    pub fn list_quarantined_files(&self) -> Result<Vec<String>, ModSandboxAuditStoreError> {
        let q_dir = self.quarantine_dir();
        if !q_dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&q_dir)
            .map_err(|err| ModSandboxAuditStoreError::io("read_quarantine_dir", &q_dir, &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModSandboxAuditStoreError::io("read_quarantine_entry", &q_dir, &err)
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
    pub fn recover(&self) -> Result<ModSandboxAuditRecoveryReport, ModSandboxAuditStoreError> {
        let mut report = ModSandboxAuditRecoveryReport {
            active_recovery_source: ModSandboxAuditRecoverySource::Empty,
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
                                ModSandboxAuditStoreError::io(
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
                                        ModSandboxAuditStoreError::io(
                                            "read_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModSandboxAuditStoreError::io(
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
                                        ModSandboxAuditStoreError::io(
                                            "read_orphan_history_backup",
                                            &bak_path,
                                            &err,
                                        )
                                    })?;
                                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                                    fs::remove_file(&bak_path).map_err(|err| {
                                        ModSandboxAuditStoreError::io(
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
                        ModSandboxAuditStoreError::io(
                            "remove_stale_active_backup",
                            &active_bak,
                            &err,
                        )
                    })?;
                    report
                        .cleaned_backups
                        .push(active_bak.display().to_string());
                }
                report.active_recovery_source = ModSandboxAuditRecoverySource::PrimaryIntact;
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
                    report.active_recovery_source = ModSandboxAuditRecoverySource::Empty;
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
        report: &mut ModSandboxAuditRecoveryReport,
    ) -> Result<(), ModSandboxAuditStoreError> {
        if active_bak.exists() {
            match read_and_validate_snapshot(active_bak, None) {
                Ok(valid_bak) => {
                    let bak_bytes = fs::read(active_bak).map_err(|err| {
                        ModSandboxAuditStoreError::io("read_active_backup", active_bak, &err)
                    })?;
                    atomic_write_new_file(active_path, &bak_bytes)?;
                    fs::remove_file(active_bak).map_err(|err| {
                        ModSandboxAuditStoreError::io(
                            "remove_restored_active_backup",
                            active_bak,
                            &err,
                        )
                    })?;
                    report.active_recovery_source = ModSandboxAuditRecoverySource::BackupFile;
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
                        ModSandboxAuditStoreError::io("read_fallback_history", &hist_path, &err)
                    })?;
                    atomic_write_new_file(active_path, &hist_bytes)?;
                    report.active_recovery_source =
                        ModSandboxAuditRecoverySource::LatestValidHistory;
                    report.active_seq = Some(valid_hist.snapshot_seq);
                    return Ok(());
                }
            }
        }

        report.active_recovery_source = ModSandboxAuditRecoverySource::DegradedToEmpty;
        report.active_seq = None;
        Ok(())
    }

    fn quarantine_corrupted_file(
        &self,
        bad_path: &Path,
        err: &ModSandboxAuditStoreError,
    ) -> Result<ModSandboxAuditQuarantineRecord, ModSandboxAuditStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|io_err| {
            ModSandboxAuditStoreError::io("create_quarantine_dir", &q_dir, &io_err)
        })?;

        let raw_bytes = fs::read(bad_path).map_err(|io_err| {
            ModSandboxAuditStoreError::io("read_corrupted_file", bad_path, &io_err)
        })?;
        let raw_digest = blake3::hash(&raw_bytes);
        let raw_blake3_hex = encode_hex(raw_digest.as_bytes());
        let short_hash = &raw_blake3_hex[..16];

        let base_name = bad_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name =
            format!("{base_name}.corrupt.{short_hash}{MOD_SANDBOX_AUDIT_QUARANTINE_SUFFIX}");
        let quarantined_path = q_dir.join(target_name);

        atomic_write_new_file(&quarantined_path, &raw_bytes)?;
        fs::remove_file(bad_path).map_err(|io_err| {
            ModSandboxAuditStoreError::io("remove_quarantined_source", bad_path, &io_err)
        })?;

        Ok(ModSandboxAuditQuarantineRecord {
            original_path: bad_path.display().to_string(),
            quarantined_path: quarantined_path.display().to_string(),
            raw_blake3_hex,
            error_code: err.error_code(),
            reason: err.to_string(),
        })
    }

    fn ensure_layout(&self) -> Result<(), ModSandboxAuditStoreError> {
        fs::create_dir_all(&self.root)
            .map_err(|err| ModSandboxAuditStoreError::io("create_store_root", &self.root, &err))?;
        let history_dir = self.history_dir();
        fs::create_dir_all(&history_dir).map_err(|err| {
            ModSandboxAuditStoreError::io("create_history_dir", &history_dir, &err)
        })?;
        Ok(())
    }

    fn prune_history(
        &self,
        protected_seq: Option<u64>,
    ) -> Result<Vec<u64>, ModSandboxAuditStoreError> {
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
                    ModSandboxAuditStoreError::io("prune_old_history_snapshot", &path, &err)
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

    fn prune_quarantine(&self) -> Result<Vec<String>, ModSandboxAuditStoreError> {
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
                    ModSandboxAuditStoreError::io("prune_old_quarantine_file", &path, &err)
                })?;
            }
            pruned.push(name);
        }
        Ok(pruned)
    }
}

/// 将 Mod 沙箱策略与审计账本快照序列化为规范 LF 结尾 RON 字符串。
pub fn to_canonical_mod_sandbox_audit_snapshot_ron(
    snapshot: &ModSandboxAuditSnapshot,
) -> Result<String, ModSandboxAuditStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_sandbox_audit_snapshot_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将 Mod 沙箱策略与审计账本快照序列化为规范 LF 结尾 RON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_mod_sandbox_audit_snapshot_ron_into(
    snapshot: &ModSandboxAuditSnapshot,
    out: &mut String,
) -> Result<(), ModSandboxAuditStoreError> {
    snapshot.validate()?;
    out.clear();
    let raw = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
        ModSandboxAuditStoreError::RonCodec {
            context: format!("serialize snapshot seq {}", snapshot.snapshot_seq),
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

/// 从 RON 字符串严格解析并校验 Mod 沙箱策略与审计账本快照（兼容 CRLF 与 LF 输入）。
pub fn parse_mod_sandbox_audit_snapshot_ron_str(
    input: &str,
) -> Result<ModSandboxAuditSnapshot, ModSandboxAuditStoreError> {
    if input.len() > MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAuditStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_safety(input, "mod_sandbox_audit_snapshot")?;
    let snapshot: ModSandboxAuditSnapshot =
        ron::from_str(input).map_err(|err| ModSandboxAuditStoreError::RonCodec {
            context: String::from("mod_sandbox_audit_snapshot"),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 RON 字节流严格解析并校验 Mod 沙箱策略与审计账本快照。
pub fn parse_mod_sandbox_audit_snapshot_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModSandboxAuditSnapshot, ModSandboxAuditStoreError> {
    if bytes.len() > MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAuditStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| ModSandboxAuditStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_mod_sandbox_audit_snapshot_ron_str(text)
}

/// 将 Mod 沙箱策略与审计账本快照序列化为规范 LF 结尾 JSON 字符串。
pub fn to_canonical_mod_sandbox_audit_snapshot_json(
    snapshot: &ModSandboxAuditSnapshot,
) -> Result<String, ModSandboxAuditStoreError> {
    let mut out = String::with_capacity(1024);
    to_canonical_mod_sandbox_audit_snapshot_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将 Mod 沙箱策略与审计账本快照序列化为规范 LF 结尾 JSON 并写入可复用缓冲区（逐字节一致）。
pub fn to_canonical_mod_sandbox_audit_snapshot_json_into(
    snapshot: &ModSandboxAuditSnapshot,
    out: &mut String,
) -> Result<(), ModSandboxAuditStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    write_indent(out, 2);
    let _ = writeln!(out, "\"schema_version\": {},", snapshot.schema_version);
    write_indent(out, 2);
    let _ = writeln!(out, "\"snapshot_seq\": {},", snapshot.snapshot_seq);

    write_indent(out, 2);
    out.push_str("\"policy\": ");
    write_policy_json(out, &snapshot.policy, 2);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"policy_blake3_hex\": ");
    write_json_string(out, &snapshot.policy_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"entries\": ");
    write_entries_json(out, &snapshot.entries, 2);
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
    out.push_str("\"ledger_blake3_hex\": ");
    write_json_string(out, &snapshot.ledger_blake3_hex);
    out.push_str(",\n");

    write_indent(out, 2);
    out.push_str("\"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push('\n');
    out.push_str("}\n");
    Ok(())
}

/// 从 JSON 字符串严格解析并校验 Mod 沙箱策略与审计账本快照（兼容 CRLF 与 LF 输入）。
pub fn parse_mod_sandbox_audit_snapshot_json_str(
    input: &str,
) -> Result<ModSandboxAuditSnapshot, ModSandboxAuditStoreError> {
    if input.len() > MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAuditStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES,
        });
    }
    let context = "mod_sandbox_audit_snapshot";
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = decode_snapshot_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 从 UTF-8 JSON 字节流严格解析并校验 Mod 沙箱策略与审计账本快照。
pub fn parse_mod_sandbox_audit_snapshot_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModSandboxAuditSnapshot, ModSandboxAuditStoreError> {
    if bytes.len() > MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES {
        return Err(ModSandboxAuditStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_SANDBOX_AUDIT_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|err| ModSandboxAuditStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_mod_sandbox_audit_snapshot_json_str(text)
}

fn string_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn normalize_extension(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.trim_start_matches("./").trim_start_matches('/');
    stripped.to_ascii_lowercase()
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn validate_policy_rule_set<F>(
    field: &'static str,
    values: &BTreeSet<String>,
    normalize: F,
) -> Result<(), ModSandboxAuditStoreError>
where
    F: Fn(&str) -> String,
{
    if values.len() > MAX_POLICY_RULES_PER_SET {
        return Err(ModSandboxAuditStoreError::LimitExceeded {
            field,
            actual: values.len(),
            max_allowed: MAX_POLICY_RULES_PER_SET,
        });
    }
    for value in values {
        if value.is_empty() || value.len() > MAX_POLICY_RULE_LEN {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: format!("rule length in `{field}` must be in 1..={MAX_POLICY_RULE_LEN}"),
            });
        }
        if value.chars().any(char::is_control) {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: format!("rule `{value}` in `{field}` must not contain control characters"),
            });
        }
        let normalized = normalize(value);
        if normalized != *value {
            return Err(ModSandboxAuditStoreError::InvalidPolicy {
                reason: format!(
                    "rule `{value}` in `{field}` is not canonical (expected `{normalized}`)"
                ),
            });
        }
    }
    Ok(())
}

fn compute_ratio_bps(used: u64, limit: u64) -> u32 {
    if used == 0 {
        return 0;
    }
    if limit == 0 {
        return u32::MAX;
    }
    let scaled = u128::from(used).saturating_mul(u128::from(MOD_SANDBOX_AUDIT_BPS_SCALE));
    let bps = scaled / u128::from(limit);
    u32::try_from(bps).unwrap_or(u32::MAX)
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), ModSandboxAuditStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ModSandboxAuditStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), ModSandboxAuditStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModSandboxAuditStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(ModSandboxAuditStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("tag length must be in 1..={MAX_TAG_LEN}"),
            });
        }
        if tag.chars().any(char::is_control) {
            return Err(ModSandboxAuditStoreError::InvalidMetadataField {
                field: "tags",
                reason: String::from("tag must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), ModSandboxAuditStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(ModSandboxAuditStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(ModSandboxAuditStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("key length must be in 1..={MAX_METADATA_KEY_LEN}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(ModSandboxAuditStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("value length must be <= {MAX_METADATA_VALUE_LEN}"),
            });
        }
        if key.chars().any(char::is_control) || value.chars().any(char::is_control) {
            return Err(ModSandboxAuditStoreError::InvalidMetadataField {
                field: "metadata",
                reason: String::from("metadata key/value must not contain control characters"),
            });
        }
    }
    Ok(())
}

fn compute_aggregate_metrics(
    entries: &[ModSandboxAuditLedgerEntry],
) -> ModSandboxAggregateQuotaMetrics {
    let mut passed_mod_count = 0usize;
    let mut warned_mod_count = 0usize;
    let mut blocked_mod_count = 0usize;
    let mut total_file_count = 0u64;
    let mut total_bytes = 0u64;
    let mut peak_file_count_bps = 0u32;
    let mut peak_total_bytes_bps = 0u32;
    let mut peak_override_ratio_bps = 0u32;

    for entry in entries {
        match entry.verdict {
            ModSandboxVerdict::Pass => passed_mod_count += 1,
            ModSandboxVerdict::Warn => warned_mod_count += 1,
            ModSandboxVerdict::Block => blocked_mod_count += 1,
        }
        total_file_count = total_file_count.saturating_add(entry.utilization.file_count);
        total_bytes = total_bytes.saturating_add(entry.utilization.total_bytes);
        if entry.utilization.file_count_bps > peak_file_count_bps {
            peak_file_count_bps = entry.utilization.file_count_bps;
        }
        if entry.utilization.total_bytes_bps > peak_total_bytes_bps {
            peak_total_bytes_bps = entry.utilization.total_bytes_bps;
        }
        if entry.utilization.override_ratio_bps > peak_override_ratio_bps {
            peak_override_ratio_bps = entry.utilization.override_ratio_bps;
        }
    }

    ModSandboxAggregateQuotaMetrics {
        total_mod_count: entries.len(),
        passed_mod_count,
        warned_mod_count,
        blocked_mod_count,
        total_file_count,
        total_bytes,
        peak_file_count_bps,
        peak_total_bytes_bps,
        peak_override_ratio_bps,
    }
}

fn saturating_usize_diff(after: usize, before: usize) -> i64 {
    let diff = (after as i128) - (before as i128);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn saturating_u64_diff(after: u64, before: u64) -> i64 {
    let diff = i128::from(after) - i128::from(before);
    i64::try_from(diff).unwrap_or(if diff.is_negative() {
        i64::MIN
    } else {
        i64::MAX
    })
}

fn saturating_u32_diff(after: u32, before: u32) -> i32 {
    let diff = i64::from(after) - i64::from(before);
    i32::try_from(diff).unwrap_or(if diff.is_negative() {
        i32::MIN
    } else {
        i32::MAX
    })
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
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

fn encode_policy_canonical_bytes(out: &mut Vec<u8>, policy: &ModSandboxPolicyRecord) {
    out.clear();
    out.extend_from_slice(MOD_SANDBOX_AUDIT_POLICY_DIGEST_DOMAIN);
    encode_u32(out, MOD_SANDBOX_AUDIT_SCHEMA_VERSION);
    encode_str(out, policy.preset.as_str());
    encode_u64(out, policy.max_file_count);
    encode_u64(out, policy.max_total_bytes);
    encode_u64(out, policy.max_single_file_bytes);
    encode_u32(out, policy.max_path_depth);
    encode_u32(out, policy.max_override_ratio_bps);
    encode_u32(out, policy.warning_threshold_bps);
    out.push(u8::from(policy.require_content_digest));
    encode_str_set(out, &policy.allowed_extensions);
    encode_str_set(out, &policy.denied_extensions);
    encode_str_set(out, &policy.allowed_mount_prefixes);
    encode_str_set(out, &policy.denied_mount_prefixes);
    encode_str_set(out, &policy.allowed_mount_domains);
    encode_str_set(out, &policy.denied_mount_domains);
}

fn encode_quota_metrics(out: &mut Vec<u8>, metrics: &ModSandboxQuotaMetrics) {
    encode_u64(out, metrics.file_count);
    encode_u32(out, metrics.file_count_bps);
    encode_u64(out, metrics.total_bytes);
    encode_u32(out, metrics.total_bytes_bps);
    encode_u64(out, metrics.largest_file_bytes);
    encode_u32(out, metrics.largest_file_bps);
    encode_u32(out, metrics.max_observed_path_depth);
    encode_u64(out, metrics.override_entry_count);
    encode_u32(out, metrics.override_ratio_bps);
}

fn encode_ledger_entry(out: &mut Vec<u8>, entry: &ModSandboxAuditLedgerEntry) {
    encode_str(out, &entry.mod_id);
    out.push(entry.package_kind.digest_tag());
    out.push(entry.verdict.digest_tag());
    encode_quota_metrics(out, &entry.utilization);
    encode_u64(out, entry.warning_count);
    encode_u64(out, entry.block_count);
    encode_len(out, entry.violation_counts.len());
    for (kind, count) in &entry.violation_counts {
        encode_str(out, kind);
        encode_u64(out, *count);
    }
    encode_str(out, &entry.report_blake3_hex);
}

fn encode_string_set_diff(out: &mut Vec<u8>, diff: &ModSandboxStringSetDiff) {
    encode_str_set(out, &diff.added);
    encode_str_set(out, &diff.removed);
}

fn encode_utilization_delta(out: &mut Vec<u8>, delta: &ModSandboxUtilizationDelta) {
    encode_i64(out, delta.file_count_delta);
    encode_i32(out, delta.file_count_bps_delta);
    encode_i64(out, delta.total_bytes_delta);
    encode_i32(out, delta.total_bytes_bps_delta);
    encode_i64(out, delta.largest_file_bytes_delta);
    encode_i32(out, delta.largest_file_bps_delta);
    encode_i32(out, delta.max_observed_path_depth_delta);
    encode_i64(out, delta.override_entry_count_delta);
    encode_i32(out, delta.override_ratio_bps_delta);
}

fn encode_aggregate_metrics(out: &mut Vec<u8>, metrics: &ModSandboxAggregateQuotaMetrics) {
    encode_len(out, metrics.total_mod_count);
    encode_len(out, metrics.passed_mod_count);
    encode_len(out, metrics.warned_mod_count);
    encode_len(out, metrics.blocked_mod_count);
    encode_u64(out, metrics.total_file_count);
    encode_u64(out, metrics.total_bytes);
    encode_u32(out, metrics.peak_file_count_bps);
    encode_u32(out, metrics.peak_total_bytes_bps);
    encode_u32(out, metrics.peak_override_ratio_bps);
}

fn compute_diff_blake3_hex(diff: &ModSandboxAuditDiff) -> String {
    let mut scratch = Vec::with_capacity(512);
    scratch.extend_from_slice(MOD_SANDBOX_AUDIT_DIFF_DIGEST_DOMAIN);
    encode_u64(&mut scratch, diff.from_seq);
    encode_u64(&mut scratch, diff.to_seq);
    encode_str(&mut scratch, &diff.from_policy_blake3_hex);
    encode_str(&mut scratch, &diff.to_policy_blake3_hex);
    encode_str(&mut scratch, &diff.from_ledger_blake3_hex);
    encode_str(&mut scratch, &diff.to_ledger_blake3_hex);
    scratch.push(u8::from(diff.policy_changed));

    encode_str(&mut scratch, diff.policy_diff.preset_before.as_str());
    encode_str(&mut scratch, diff.policy_diff.preset_after.as_str());
    encode_i64(&mut scratch, diff.policy_diff.max_file_count_delta);
    encode_i64(&mut scratch, diff.policy_diff.max_total_bytes_delta);
    encode_i64(&mut scratch, diff.policy_diff.max_single_file_bytes_delta);
    encode_i32(&mut scratch, diff.policy_diff.max_path_depth_delta);
    encode_i32(&mut scratch, diff.policy_diff.max_override_ratio_bps_delta);
    encode_i32(&mut scratch, diff.policy_diff.warning_threshold_bps_delta);
    scratch.push(u8::from(diff.policy_diff.require_content_digest_before));
    scratch.push(u8::from(diff.policy_diff.require_content_digest_after));
    encode_string_set_diff(&mut scratch, &diff.policy_diff.allowed_extensions);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.denied_extensions);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.allowed_mount_prefixes);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.denied_mount_prefixes);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.allowed_mount_domains);
    encode_string_set_diff(&mut scratch, &diff.policy_diff.denied_mount_domains);

    encode_str_set(&mut scratch, &diff.newly_blocked_mods);
    encode_str_set(&mut scratch, &diff.unblocked_mods);
    encode_str_set(&mut scratch, &diff.newly_warned_mods);
    encode_str_set(&mut scratch, &diff.resolved_warned_mods);
    encode_len(&mut scratch, diff.added_count);
    encode_len(&mut scratch, diff.removed_count);
    encode_len(&mut scratch, diff.modified_count);
    encode_len(&mut scratch, diff.unchanged_count);

    encode_len(&mut scratch, diff.entry_diffs.len());
    for item in &diff.entry_diffs {
        encode_str(&mut scratch, &item.mod_id);
        scratch.push(item.kind.digest_tag());
        match &item.before {
            Some(entry) => {
                scratch.push(1);
                encode_ledger_entry(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
        match &item.after {
            Some(entry) => {
                scratch.push(1);
                encode_ledger_entry(&mut scratch, entry);
            }
            None => scratch.push(0),
        }
        encode_utilization_delta(&mut scratch, &item.utilization_delta);
    }

    encode_aggregate_metrics(&mut scratch, &diff.aggregate_before);
    encode_aggregate_metrics(&mut scratch, &diff.aggregate_after);
    encode_i64(&mut scratch, diff.aggregate_delta.total_mod_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.passed_mod_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.warned_mod_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.blocked_mod_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.total_file_count_delta);
    encode_i64(&mut scratch, diff.aggregate_delta.total_bytes_delta);
    encode_i32(&mut scratch, diff.aggregate_delta.peak_file_count_bps_delta);
    encode_i32(
        &mut scratch,
        diff.aggregate_delta.peak_total_bytes_bps_delta,
    );
    encode_i32(
        &mut scratch,
        diff.aggregate_delta.peak_override_ratio_bps_delta,
    );

    encode_hex(blake3::hash(&scratch).as_bytes())
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_seq: Option<u64>,
) -> Result<ModSandboxAuditSnapshot, ModSandboxAuditStoreError> {
    let bytes =
        fs::read(path).map_err(|err| ModSandboxAuditStoreError::io("read_snapshot", path, &err))?;
    let ctx = path.display().to_string();
    let snapshot = parse_mod_sandbox_audit_snapshot_ron_bytes(&bytes, &ctx)?;
    if let Some(seq) = expected_seq
        && snapshot.snapshot_seq != seq
    {
        return Err(ModSandboxAuditStoreError::IntegrityMismatch {
            context: ctx,
            expected: format!("snapshot_seq={seq}"),
            actual: format!("snapshot_seq={}", snapshot.snapshot_seq),
        });
    }
    Ok(snapshot)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_SANDBOX_AUDIT_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModSandboxAuditStoreError> {
    let entries = fs::read_dir(dir)
        .map_err(|err| ModSandboxAuditStoreError::io("read_dir_for_tmp_cleanup", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModSandboxAuditStoreError::io("read_tmp_cleanup_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(MOD_SANDBOX_AUDIT_TEMP_SUFFIX)
        {
            fs::remove_file(&path)
                .map_err(|err| ModSandboxAuditStoreError::io("remove_stale_tmp", &path, &err))?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, ModSandboxAuditStoreError> {
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModSandboxAuditStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| ModSandboxAuditStoreError::io("read_history_entry", dir, &err))?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(stem) = name
                .strip_prefix("seq_")
                .and_then(|s| s.strip_suffix(MOD_SANDBOX_AUDIT_FILE_EXTENSION))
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
) -> Result<BTreeSet<u64>, ModSandboxAuditStoreError> {
    let mut seqs = BTreeSet::new();
    let bak_ext = format!("{MOD_SANDBOX_AUDIT_FILE_EXTENSION}{MOD_SANDBOX_AUDIT_BACKUP_SUFFIX}");
    let entries = fs::read_dir(dir)
        .map_err(|err| ModSandboxAuditStoreError::io("scan_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| ModSandboxAuditStoreError::io("scan_history_entry", dir, &err))?;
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
            .and_then(|s| s.strip_suffix(MOD_SANDBOX_AUDIT_FILE_EXTENSION))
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
) -> Result<NamedTempFile, ModSandboxAuditStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-sandbox-audit-")
        .suffix(MOD_SANDBOX_AUDIT_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModSandboxAuditStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| ModSandboxAuditStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| ModSandboxAuditStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModSandboxAuditStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    ModSandboxAuditStoreError::io("sync_target_file", target, &err)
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
                return Err(ModSandboxAuditStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModSandboxAuditStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(target: &Path, bytes: &[u8]) -> Result<(), ModSandboxAuditStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModSandboxAuditStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModSandboxAuditStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModSandboxAuditFaultInjection,
    verify_readback: F,
) -> Result<(), ModSandboxAuditStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModSandboxAuditStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| ModSandboxAuditStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModSandboxAuditStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModSandboxAuditFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModSandboxAuditStoreError::RolledBack {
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
            return Err(ModSandboxAuditStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModSandboxAuditFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp.keep().map_err(|err| {
            ModSandboxAuditStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModSandboxAuditStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModSandboxAuditStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModSandboxAuditFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModSandboxAuditStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModSandboxAuditStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| ModSandboxAuditStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModSandboxAuditStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModSandboxAuditStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModSandboxAuditStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModSandboxAuditStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModSandboxAuditStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), ModSandboxAuditStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModSandboxAuditStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModSandboxAuditStoreError::RonCodec {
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

fn write_u64_map_json(out: &mut String, map: &BTreeMap<String, u64>, indent: usize) {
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
        let _ = write!(out, "{value}");
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_policy_json(out: &mut String, policy: &ModSandboxPolicyRecord, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"preset\": ");
    write_json_string(out, policy.preset.as_str());
    out.push_str(",\n");

    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"max_file_count\": {},", policy.max_file_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"max_total_bytes\": {},", policy.max_total_bytes);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"max_single_file_bytes\": {},",
        policy.max_single_file_bytes
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"max_path_depth\": {},", policy.max_path_depth);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"max_override_ratio_bps\": {},",
        policy.max_override_ratio_bps
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"warning_threshold_bps\": {},",
        policy.warning_threshold_bps
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"require_content_digest\": {},",
        if policy.require_content_digest {
            "true"
        } else {
            "false"
        }
    );

    write_indent(out, indent + 2);
    out.push_str("\"allowed_extensions\": ");
    write_string_set_json(out, &policy.allowed_extensions, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"denied_extensions\": ");
    write_string_set_json(out, &policy.denied_extensions, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"allowed_mount_prefixes\": ");
    write_string_set_json(out, &policy.allowed_mount_prefixes, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"denied_mount_prefixes\": ");
    write_string_set_json(out, &policy.denied_mount_prefixes, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"allowed_mount_domains\": ");
    write_string_set_json(out, &policy.allowed_mount_domains, indent + 2);
    out.push_str(",\n");

    write_indent(out, indent + 2);
    out.push_str("\"denied_mount_domains\": ");
    write_string_set_json(out, &policy.denied_mount_domains, indent + 2);
    out.push('\n');

    write_indent(out, indent);
    out.push('}');
}

fn write_utilization_json(out: &mut String, util: &ModSandboxQuotaMetrics, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"file_count\": {},", util.file_count);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"file_count_bps\": {},", util.file_count_bps);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"total_bytes\": {},", util.total_bytes);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"total_bytes_bps\": {},", util.total_bytes_bps);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"largest_file_bytes\": {},", util.largest_file_bytes);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"largest_file_bps\": {},", util.largest_file_bps);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"max_observed_path_depth\": {},",
        util.max_observed_path_depth
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"override_entry_count\": {},",
        util.override_entry_count
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"override_ratio_bps\": {}", util.override_ratio_bps);
    write_indent(out, indent);
    out.push('}');
}

fn write_entries_json(out: &mut String, entries: &[ModSandboxAuditLedgerEntry], indent: usize) {
    if entries.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = entries.len();
    for (idx, entry) in entries.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");

        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &entry.mod_id);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"package_kind\": ");
        write_json_string(out, entry.package_kind.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"verdict\": ");
        write_json_string(out, entry.verdict.as_str());
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"utilization\": ");
        write_utilization_json(out, &entry.utilization, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"warning_count\": {},", entry.warning_count);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"block_count\": {},", entry.block_count);

        write_indent(out, indent + 4);
        out.push_str("\"violation_counts\": ");
        write_u64_map_json(out, &entry.violation_counts, indent + 4);
        out.push_str(",\n");

        write_indent(out, indent + 4);
        out.push_str("\"report_blake3_hex\": ");
        write_json_string(out, &entry.report_blake3_hex);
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

    fn err(&self, message: impl Into<String>) -> ModSandboxAuditStoreError {
        ModSandboxAuditStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, ModSandboxAuditStoreError> {
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err(format!("trailing JSON bytes at offset {}", self.pos)));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ModSandboxAuditStoreError> {
        if depth > self.max_depth {
            return Err(ModSandboxAuditStoreError::NestingDepthExceeded {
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

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), ModSandboxAuditStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err(format!("invalid JSON literal at byte {}", self.pos)))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ModSandboxAuditStoreError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ModSandboxAuditStoreError> {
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

    fn parse_string(&mut self) -> Result<String, ModSandboxAuditStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, ModSandboxAuditStoreError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16)
            .map_err(|_| self.err(format!("invalid hex escape `{slice}`")))
    }

    fn parse_int(&mut self) -> Result<JsonValue, ModSandboxAuditStoreError> {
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

fn json_err(context: &str, message: impl Into<String>) -> ModSandboxAuditStoreError {
    ModSandboxAuditStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModSandboxAuditStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ModSandboxAuditStoreError> {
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
) -> Result<&'a JsonValue, ModSandboxAuditStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str<'a>(value: &'a JsonValue, field: &str) -> Result<&'a str, ModSandboxAuditStoreError> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(field, "expected string")),
    }
}

fn expect_bool(value: &JsonValue, field: &str) -> Result<bool, ModSandboxAuditStoreError> {
    match value {
        JsonValue::Bool(flag) => Ok(*flag),
        _ => Err(json_err(field, "expected boolean")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, ModSandboxAuditStoreError> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(field, "invalid u32")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, ModSandboxAuditStoreError> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(field, "invalid u64")),
        _ => Err(json_err(field, "expected integer")),
    }
}

fn expect_array<'a>(
    value: &'a JsonValue,
    field: &str,
) -> Result<&'a [JsonValue], ModSandboxAuditStoreError> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(field, "expected array")),
    }
}

fn decode_str_set_json(
    value: &JsonValue,
    field: &str,
) -> Result<BTreeSet<String>, ModSandboxAuditStoreError> {
    let items = expect_array(value, field)?;
    let mut out = BTreeSet::new();
    for item in items {
        out.insert(expect_str(item, field)?.to_owned());
    }
    Ok(out)
}

fn decode_policy_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModSandboxPolicyRecord, ModSandboxAuditStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "preset",
            "max_file_count",
            "max_total_bytes",
            "max_single_file_bytes",
            "max_path_depth",
            "max_override_ratio_bps",
            "warning_threshold_bps",
            "require_content_digest",
            "allowed_extensions",
            "denied_extensions",
            "allowed_mount_prefixes",
            "denied_mount_prefixes",
            "allowed_mount_domains",
            "denied_mount_domains",
        ],
        context,
    )?;

    Ok(ModSandboxPolicyRecord {
        preset: ModSandboxPolicyPreset::from_json_str(
            expect_str(req_field(obj, "preset", context)?, "policy.preset")?,
            context,
        )?,
        max_file_count: expect_u64(
            req_field(obj, "max_file_count", context)?,
            "policy.max_file_count",
        )?,
        max_total_bytes: expect_u64(
            req_field(obj, "max_total_bytes", context)?,
            "policy.max_total_bytes",
        )?,
        max_single_file_bytes: expect_u64(
            req_field(obj, "max_single_file_bytes", context)?,
            "policy.max_single_file_bytes",
        )?,
        max_path_depth: expect_u32(
            req_field(obj, "max_path_depth", context)?,
            "policy.max_path_depth",
        )?,
        max_override_ratio_bps: expect_u32(
            req_field(obj, "max_override_ratio_bps", context)?,
            "policy.max_override_ratio_bps",
        )?,
        warning_threshold_bps: expect_u32(
            req_field(obj, "warning_threshold_bps", context)?,
            "policy.warning_threshold_bps",
        )?,
        require_content_digest: expect_bool(
            req_field(obj, "require_content_digest", context)?,
            "policy.require_content_digest",
        )?,
        allowed_extensions: decode_str_set_json(
            req_field(obj, "allowed_extensions", context)?,
            "policy.allowed_extensions",
        )?,
        denied_extensions: decode_str_set_json(
            req_field(obj, "denied_extensions", context)?,
            "policy.denied_extensions",
        )?,
        allowed_mount_prefixes: decode_str_set_json(
            req_field(obj, "allowed_mount_prefixes", context)?,
            "policy.allowed_mount_prefixes",
        )?,
        denied_mount_prefixes: decode_str_set_json(
            req_field(obj, "denied_mount_prefixes", context)?,
            "policy.denied_mount_prefixes",
        )?,
        allowed_mount_domains: decode_str_set_json(
            req_field(obj, "allowed_mount_domains", context)?,
            "policy.allowed_mount_domains",
        )?,
        denied_mount_domains: decode_str_set_json(
            req_field(obj, "denied_mount_domains", context)?,
            "policy.denied_mount_domains",
        )?,
    })
}

fn decode_utilization_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModSandboxQuotaMetrics, ModSandboxAuditStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "file_count",
            "file_count_bps",
            "total_bytes",
            "total_bytes_bps",
            "largest_file_bytes",
            "largest_file_bps",
            "max_observed_path_depth",
            "override_entry_count",
            "override_ratio_bps",
        ],
        context,
    )?;

    Ok(ModSandboxQuotaMetrics {
        file_count: expect_u64(req_field(obj, "file_count", context)?, "file_count")?,
        file_count_bps: expect_u32(req_field(obj, "file_count_bps", context)?, "file_count_bps")?,
        total_bytes: expect_u64(req_field(obj, "total_bytes", context)?, "total_bytes")?,
        total_bytes_bps: expect_u32(
            req_field(obj, "total_bytes_bps", context)?,
            "total_bytes_bps",
        )?,
        largest_file_bytes: expect_u64(
            req_field(obj, "largest_file_bytes", context)?,
            "largest_file_bytes",
        )?,
        largest_file_bps: expect_u32(
            req_field(obj, "largest_file_bps", context)?,
            "largest_file_bps",
        )?,
        max_observed_path_depth: expect_u32(
            req_field(obj, "max_observed_path_depth", context)?,
            "max_observed_path_depth",
        )?,
        override_entry_count: expect_u64(
            req_field(obj, "override_entry_count", context)?,
            "override_entry_count",
        )?,
        override_ratio_bps: expect_u32(
            req_field(obj, "override_ratio_bps", context)?,
            "override_ratio_bps",
        )?,
    })
}

fn decode_entry_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModSandboxAuditLedgerEntry, ModSandboxAuditStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "mod_id",
            "package_kind",
            "verdict",
            "utilization",
            "warning_count",
            "block_count",
            "violation_counts",
            "report_blake3_hex",
        ],
        context,
    )?;

    let vc_obj = expect_object(
        req_field(obj, "violation_counts", context)?,
        "entry.violation_counts",
    )?;
    let mut violation_counts = BTreeMap::new();
    for (k, v) in vc_obj {
        violation_counts.insert(k.clone(), expect_u64(v, "entry.violation_counts.value")?);
    }

    Ok(ModSandboxAuditLedgerEntry {
        mod_id: expect_str(req_field(obj, "mod_id", context)?, "entry.mod_id")?.to_owned(),
        package_kind: ModSandboxPackageKind::from_json_str(
            expect_str(
                req_field(obj, "package_kind", context)?,
                "entry.package_kind",
            )?,
            context,
        )?,
        verdict: ModSandboxVerdict::from_json_str(
            expect_str(req_field(obj, "verdict", context)?, "entry.verdict")?,
            context,
        )?,
        utilization: decode_utilization_json(
            req_field(obj, "utilization", context)?,
            "entry.utilization",
        )?,
        warning_count: expect_u64(
            req_field(obj, "warning_count", context)?,
            "entry.warning_count",
        )?,
        block_count: expect_u64(req_field(obj, "block_count", context)?, "entry.block_count")?,
        violation_counts,
        report_blake3_hex: expect_str(
            req_field(obj, "report_blake3_hex", context)?,
            "entry.report_blake3_hex",
        )?
        .to_owned(),
    })
}

fn decode_snapshot_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModSandboxAuditSnapshot, ModSandboxAuditStoreError> {
    let obj = expect_object(value, context)?;
    reject_unknown_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "policy",
            "policy_blake3_hex",
            "entries",
            "tags",
            "metadata",
            "ledger_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let schema_version = expect_u32(req_field(obj, "schema_version", context)?, "schema_version")?;
    let snapshot_seq = expect_u64(req_field(obj, "snapshot_seq", context)?, "snapshot_seq")?;
    let policy = decode_policy_json(req_field(obj, "policy", context)?, "policy")?;
    let policy_blake3_hex = expect_str(
        req_field(obj, "policy_blake3_hex", context)?,
        "policy_blake3_hex",
    )?
    .to_owned();

    let entries_arr = expect_array(req_field(obj, "entries", context)?, "entries")?;
    let mut entries = Vec::with_capacity(entries_arr.len());
    for item in entries_arr {
        entries.push(decode_entry_json(item, "entries[]")?);
    }

    let tags = decode_str_set_json(req_field(obj, "tags", context)?, "tags")?;

    let meta_obj = expect_object(req_field(obj, "metadata", context)?, "metadata")?;
    let mut metadata = BTreeMap::new();
    for (k, v) in meta_obj {
        metadata.insert(k.clone(), expect_str(v, "metadata.value")?.to_owned());
    }

    let ledger_blake3_hex = expect_str(
        req_field(obj, "ledger_blake3_hex", context)?,
        "ledger_blake3_hex",
    )?
    .to_owned();
    let content_blake3_hex = expect_str(
        req_field(obj, "content_blake3_hex", context)?,
        "content_blake3_hex",
    )?
    .to_owned();

    Ok(ModSandboxAuditSnapshot {
        schema_version,
        snapshot_seq,
        policy,
        policy_blake3_hex,
        entries,
        tags,
        metadata,
        ledger_blake3_hex,
        content_blake3_hex,
    })
}
