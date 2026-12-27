//! 多语言资产变体增量补丁原子存储引擎（Spec #297）。
//!
//! 本模块提供确定性、零墙钟、零浮点、抗崩溃的多语言资产变体增量补丁持久化、
//! 增量合并预演、冲突校验、有界历史回滚、两版补丁差异对比与损坏隔离自愈能力：
//! - 严格强类型数据模型（[`I18nVariantDeltaPatchSnapshot`]、[`I18nRegisteredAssetDelta`]、
//!   [`I18nVariantEntryDelta`]、[`I18nFallbackChainDelta`]、[`I18nVariantConstraintDelta`]、
//!   [`I18nVariantDeltaPreflightAudit`]），与 [`crate::i18n_variant_store`] 变体清单模型无缝配对，
//!   全程采用 `BTreeMap`/`BTreeSet` 与规范升序列表，强制 `#[serde(deny_unknown_fields)]`、
//!   显式 `schema_version`、逻辑补丁版本号 `logical_patch_version` 与单调逻辑序号 `snapshot_seq`；
//! - 双层域隔离 BLAKE3 防篡改校验：业务载荷摘要（`payload_blake3_hex`）与存储信封
//!   完整性摘要（`content_blake3_hex`）；
//! - 增量合并与前置条件校验（[`apply_i18n_variant_delta_patch_to_snapshot`]）：校验基线
//!   清单摘要、默认语言、资产类别一致性、回退链无环与约束字节上限，确定性生成目标清单快照；
//! - 原子落盘与有界历史环（[`I18nVariantDeltaPatchStore`]）：临时文件写入 + `sync_all` +
//!   `.bak` 备份 + 原子重命名替换 + 回读校验，支持故障注入回滚、`patch_id` 唯一性校验与
//!   超限历史按最旧序号确定性裁剪；
//! - 损坏/篡改/不兼容 Schema 文件按内容哈希隔离至 `quarantine/` 并按 `.bak` -> 最新有效历史
//!   -> 安全空状态降级自愈（[`I18nVariantDeltaPatchStore::recover`]、[`I18nVariantDeltaPatchStore::load_active_safe`]）；
//! - 支持按逻辑序号或 `patch_id` 检视历史快照、确定性回滚与两版补丁结构化差异对比
//!   （[`diff_i18n_variant_delta_patch_snapshots`]）；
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
use crate::i18n_variant_store::{
    I18N_VARIANT_MAX_MOUNT_ID_LEN, I18nVariantAssetKind, I18nVariantEntry, I18nVariantLayerTier,
    I18nVariantManifestSnapshot, I18nVariantOrigin, validate_i18n_variant_virtual_path,
};
use crate::mod_fingerprint::DIGEST_HEX_LEN;

/// 多语言资产变体增量补丁快照当前支持的模式版本号。
pub const I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认多语言资产变体增量补丁存储子目录名。
pub const I18N_VARIANT_DELTA_PATCH_STORE_DIR_NAME: &str = "i18n_variant_delta_patches";

/// 当前生效的多语言资产变体增量补丁快照文件名。
pub const I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_i18n_variant_delta_patch_snapshot.ron";

/// 有界历史快照子目录名。
pub const I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏/篡改文件隔离区子目录名。
pub const I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 历史快照文件标准扩展名。
pub const I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION: &str = ".i18n_variant_patch.ron";

/// 原子替换备份文件后缀。
pub const I18N_VARIANT_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 原子写入临时文件后缀。
pub const I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 隔离区坏文件后缀。
pub const I18N_VARIANT_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".quarantine";

/// 补丁业务载荷 BLAKE3 域隔离前缀（与序号/信封元数据无关）。
pub const I18N_VARIANT_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-delta-patch-payload:v1\0";

/// 补丁快照信封整体完整性 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-delta-patch-snapshot:v1\0";

/// 两版补丁差异报告 BLAKE3 域隔离前缀。
pub const I18N_VARIANT_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:i18n-variant-delta-patch-diff:v1\0";

/// 单类增量列表允许的最大条目数。
pub const I18N_VARIANT_DELTA_PATCH_MAX_DELTAS: usize = 4096;

/// 单条语言回退链允许的最大长度。
pub const I18N_VARIANT_DELTA_PATCH_MAX_FALLBACK_CHAIN_LEN: usize = 16;

/// 默认有界历史版本保留上限。
pub const I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史版本保留上限。
pub const I18N_VARIANT_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 256;

/// 默认隔离区保留坏文件上限。
pub const I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 允许配置的最大隔离区坏文件上限。
pub const I18N_VARIANT_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单份快照原始序列化文本允许的最大字节数（8 MiB）。
pub const I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

/// 补丁标识符最小长度。
pub const I18N_VARIANT_DELTA_PATCH_MIN_PATCH_ID_LEN: usize = 2;

/// 补丁标识符最大长度。
pub const I18N_VARIANT_DELTA_PATCH_MAX_PATCH_ID_LEN: usize = 64;

/// 预检审计发现条目最大数量。
pub const I18N_VARIANT_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 1024;

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const MAX_AUDIT_CODE_LEN: usize = 64;
const MAX_AUDIT_DETAIL_LEN: usize = 512;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 多语言资产变体增量补丁存储引擎的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nVariantDeltaPatchStoreError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型标识。
        kind: &'static str,
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 逻辑快照序号非法（必须 >= 1 或发生溢出）。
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
    /// 虚拟路径非法。
    InvalidVirtualPath {
        /// 字段名称。
        field: &'static str,
        /// 原始非法路径。
        raw_path: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 语言标签不符合 BCP-47 规范。
    InvalidLocale {
        /// 字段名称。
        field: &'static str,
        /// 原始非法语言标签。
        locale: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 挂载源标识符非法。
    InvalidMountId {
        /// 原始非法挂载源标识符。
        mount_id: String,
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
    /// 增量操作载荷语义非法（例如 Add 携带 base、Modify 前后相同等）。
    InvalidDeltaOperation {
        /// 增量类别名称。
        category: &'static str,
        /// 涉及条目键描述。
        key: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 同一类别内出现重复增量键。
    DuplicateDeltaKey {
        /// 增量类别名称。
        category: &'static str,
        /// 重复键描述。
        key: String,
    },
    /// 增量列表未按规范键严格升序排列。
    DeltasNotCanonical {
        /// 增量类别名称。
        category: &'static str,
        /// 前一项键描述。
        previous_key: String,
        /// 乱序项键描述。
        out_of_order_key: String,
    },
    /// 语言回退链非法（空链、超长、自引用或重复项）。
    InvalidFallbackChain {
        /// 源语言标签。
        locale_tag: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 目标语言回退链存在循环依赖。
    FallbackCycleDetected {
        /// 构成环路的语言标签序列。
        cycle_locales: Vec<String>,
    },
    /// 平台/画质/体积约束非法。
    InvalidConstraint {
        /// 变体键描述。
        key: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 同一逻辑资产路径对应的资产类别前后不一致。
    AssetKindMismatch {
        /// 逻辑资产路径。
        logical_path: String,
        /// 既有资产类别。
        existing: I18nVariantAssetKind,
        /// 冲突资产类别。
        incoming: I18nVariantAssetKind,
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

impl fmt::Display for I18nVariantDeltaPatchStoreError {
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
            Self::InvalidVirtualPath {
                field,
                raw_path,
                reason,
            } => write!(
                f,
                "invalid virtual path `{raw_path}` in `{field}`: {reason}"
            ),
            Self::InvalidLocale {
                field,
                locale,
                reason,
            } => write!(f, "invalid locale `{locale}` in `{field}`: {reason}"),
            Self::InvalidMountId { mount_id, reason } => {
                write!(f, "invalid mount_id `{mount_id}`: {reason}")
            }
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid BLAKE3 hex digest in `{field}`: `{value}` (expected 64 lowercase hex chars)"
            ),
            Self::InvalidDeltaOperation {
                category,
                key,
                reason,
            } => write!(f, "invalid {category} delta for `{key}`: {reason}"),
            Self::DuplicateDeltaKey { category, key } => {
                write!(f, "duplicate {category} delta key `{key}`")
            }
            Self::DeltasNotCanonical {
                category,
                previous_key,
                out_of_order_key,
            } => write!(
                f,
                "{category} deltas are not in canonical ascending order: `{previous_key}` precedes `{out_of_order_key}`"
            ),
            Self::InvalidFallbackChain { locale_tag, reason } => {
                write!(f, "invalid fallback chain for `{locale_tag}`: {reason}")
            }
            Self::FallbackCycleDetected { cycle_locales } => write!(
                f,
                "fallback chain cycle detected: {}",
                cycle_locales.join(" -> ")
            ),
            Self::InvalidConstraint { key, reason } => {
                write!(f, "invalid variant constraint for `{key}`: {reason}")
            }
            Self::AssetKindMismatch {
                logical_path,
                existing,
                incoming,
            } => write!(
                f,
                "asset kind mismatch for `{logical_path}`: existing {existing:?}, incoming {incoming:?}"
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
                "i18n variant delta patch snapshot sequence {sequence} not found"
            ),
            Self::PatchIdNotFound { patch_id } => {
                write!(f, "i18n variant delta patch `{patch_id}` not found")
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

impl std::error::Error for I18nVariantDeltaPatchStoreError {}

/// 增量补丁操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantDeltaOpKind {
    /// 新增条目。
    Add,
    /// 修改既有条目。
    Modify,
    /// 移除既有条目。
    Remove,
}

impl I18nVariantDeltaOpKind {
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

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Modify" => Ok(Self::Modify),
            "Remove" => Ok(Self::Remove),
            other => Err(json_err(
                context,
                format!("unknown I18nVariantDeltaOpKind `{other}`"),
            )),
        }
    }
}

/// 变体目标运行平台（与 `unbound-engine-assets` 约束模型对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantDeltaPlatformTarget {
    /// Windows 桌面平台。
    Windows,
    /// Linux 桌面平台。
    Linux,
    /// macOS 桌面平台。
    MacOs,
    /// Steam Deck 掌机平台。
    SteamDeck,
    /// 主机平台。
    Console,
    /// 移动端平台。
    Mobile,
    /// Web / WASM 平台。
    Web,
}

impl I18nVariantDeltaPlatformTarget {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "Windows",
            Self::Linux => "Linux",
            Self::MacOs => "MacOs",
            Self::SteamDeck => "SteamDeck",
            Self::Console => "Console",
            Self::Mobile => "Mobile",
            Self::Web => "Web",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Windows => 1,
            Self::Linux => 2,
            Self::MacOs => 3,
            Self::SteamDeck => 4,
            Self::Console => 5,
            Self::Mobile => 6,
            Self::Web => 7,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        match raw {
            "Windows" => Ok(Self::Windows),
            "Linux" => Ok(Self::Linux),
            "MacOs" => Ok(Self::MacOs),
            "SteamDeck" => Ok(Self::SteamDeck),
            "Console" => Ok(Self::Console),
            "Mobile" => Ok(Self::Mobile),
            "Web" => Ok(Self::Web),
            other => Err(json_err(
                context,
                format!("unknown I18nVariantDeltaPlatformTarget `{other}`"),
            )),
        }
    }
}

/// 变体画质档位（从低到高严格全序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantDeltaQualityTier {
    /// 低画质档位。
    Low,
    /// 中画质档位。
    Medium,
    /// 高画质档位。
    High,
    /// 超高画质档位。
    Ultra,
}

impl I18nVariantDeltaQualityTier {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Ultra => "Ultra",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Ultra => 4,
        }
    }

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        match raw {
            "Low" => Ok(Self::Low),
            "Medium" => Ok(Self::Medium),
            "High" => Ok(Self::High),
            "Ultra" => Ok(Self::Ultra),
            other => Err(json_err(
                context,
                format!("unknown I18nVariantDeltaQualityTier `{other}`"),
            )),
        }
    }
}

/// 多语言资产变体唯一复合键（按 `(logical_path, locale_tag, mount_id)` 规范升序）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaKey {
    /// 规范化逻辑资产路径（如 `ui/title.png`）。
    pub logical_path: String,
    /// 规范化 BCP-47 语言标签（如 `zh-Hant-TW`）。
    pub locale_tag: String,
    /// 挂载源唯一标识（如 `base`、`dlc.voice_jp`）。
    pub mount_id: String,
}

impl I18nVariantDeltaKey {
    /// 构造并规范化校验一条变体复合键。
    pub fn new(
        logical_path: impl AsRef<str>,
        locale_tag: impl AsRef<str>,
        mount_id: impl Into<String>,
    ) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        let logical_path = normalize_virtual_path("logical_path", logical_path.as_ref())?;
        let locale_tag = normalize_locale("locale_tag", locale_tag.as_ref())?;
        let mount_id = mount_id.into();
        validate_mount_id(&mount_id)?;
        Ok(Self {
            logical_path,
            locale_tag,
            mount_id,
        })
    }

    /// 校验键字段是否满足规范化约束。
    pub fn validate(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        let norm_path = normalize_virtual_path("logical_path", &self.logical_path)?;
        if norm_path != self.logical_path {
            return Err(I18nVariantDeltaPatchStoreError::InvalidVirtualPath {
                field: "logical_path",
                raw_path: self.logical_path.clone(),
                reason: format!("expected canonical virtual path `{norm_path}`"),
            });
        }
        let norm_locale = normalize_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(I18nVariantDeltaPatchStoreError::InvalidLocale {
                field: "locale_tag",
                locale: self.locale_tag.clone(),
                reason: format!("expected canonical BCP-47 locale `{norm_locale}`"),
            });
        }
        validate_mount_id(&self.mount_id)
    }

    /// 返回用于日志与错误消息的确定性键展示文本。
    #[must_use]
    pub fn display_key(&self) -> String {
        format!(
            "{}@{}#{}",
            self.logical_path, self.locale_tag, self.mount_id
        )
    }
}

/// 变体适用平台、画质档位与体积上限约束。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaConstraint {
    /// 适用目标平台集合（必须非空）。
    pub platforms: BTreeSet<I18nVariantDeltaPlatformTarget>,
    /// 最低适用画质档位。
    pub min_quality: I18nVariantDeltaQualityTier,
    /// 最高适用画质档位（必须 `>= min_quality`）。
    pub max_quality: I18nVariantDeltaQualityTier,
    /// 可选单变体最大字节数限制（若指定则必须 `> 0`）。
    pub max_byte_size: Option<u64>,
}

impl I18nVariantDeltaConstraint {
    /// 构造并校验一条变体约束。
    pub fn new(
        platforms: BTreeSet<I18nVariantDeltaPlatformTarget>,
        min_quality: I18nVariantDeltaQualityTier,
        max_quality: I18nVariantDeltaQualityTier,
        max_byte_size: Option<u64>,
    ) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        let constraint = Self {
            platforms,
            min_quality,
            max_quality,
            max_byte_size,
        };
        constraint.validate("constraint")?;
        Ok(constraint)
    }

    /// 校验约束合法性。
    pub fn validate(&self, key: &str) -> Result<(), I18nVariantDeltaPatchStoreError> {
        if self.platforms.is_empty() {
            return Err(I18nVariantDeltaPatchStoreError::InvalidConstraint {
                key: key.to_owned(),
                reason: String::from("platforms must not be empty"),
            });
        }
        if self.min_quality > self.max_quality {
            return Err(I18nVariantDeltaPatchStoreError::InvalidConstraint {
                key: key.to_owned(),
                reason: format!(
                    "min_quality ({:?}) must be <= max_quality ({:?})",
                    self.min_quality, self.max_quality
                ),
            });
        }
        if self.max_byte_size == Some(0) {
            return Err(I18nVariantDeltaPatchStoreError::InvalidConstraint {
                key: key.to_owned(),
                reason: String::from("max_byte_size must be > 0 when specified"),
            });
        }
        Ok(())
    }
}

/// 已注册逻辑资产类别增量条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nRegisteredAssetDelta {
    /// 规范化逻辑资产路径。
    pub logical_path: String,
    /// 增量操作类型。
    pub op: I18nVariantDeltaOpKind,
    /// 基线资产类别（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_kind: Option<I18nVariantAssetKind>,
    /// 目标资产类别（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_kind: Option<I18nVariantAssetKind>,
}

impl I18nRegisteredAssetDelta {
    /// 构造并校验一条已注册逻辑资产增量。
    pub fn new(
        logical_path: impl AsRef<str>,
        op: I18nVariantDeltaOpKind,
        base_kind: Option<I18nVariantAssetKind>,
        target_kind: Option<I18nVariantAssetKind>,
    ) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        let logical_path = normalize_virtual_path("logical_path", logical_path.as_ref())?;
        let delta = Self {
            logical_path,
            op,
            base_kind,
            target_kind,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验增量语义与字段规范性。
    pub fn validate(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        let norm = normalize_virtual_path("logical_path", &self.logical_path)?;
        if norm != self.logical_path {
            return Err(I18nVariantDeltaPatchStoreError::InvalidVirtualPath {
                field: "logical_path",
                raw_path: self.logical_path.clone(),
                reason: format!("expected canonical virtual path `{norm}`"),
            });
        }
        match self.op {
            I18nVariantDeltaOpKind::Add => {
                if self.base_kind.is_some() || self.target_kind.is_none() {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "registered_asset_deltas",
                        key: self.logical_path.clone(),
                        reason: String::from("Add requires base_kind=None and target_kind=Some"),
                    });
                }
            }
            I18nVariantDeltaOpKind::Modify => {
                let (Some(base), Some(target)) = (self.base_kind, self.target_kind) else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "registered_asset_deltas",
                        key: self.logical_path.clone(),
                        reason: String::from("Modify requires both base_kind and target_kind"),
                    });
                };
                if base == target {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "registered_asset_deltas",
                        key: self.logical_path.clone(),
                        reason: String::from("Modify base_kind and target_kind must differ"),
                    });
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                if self.base_kind.is_none() || self.target_kind.is_some() {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "registered_asset_deltas",
                        key: self.logical_path.clone(),
                        reason: String::from("Remove requires base_kind=Some and target_kind=None"),
                    });
                }
            }
        }
        Ok(())
    }
}

/// 资产变体条目增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantEntryDelta {
    /// 规范化变体复合键。
    pub key: I18nVariantDeltaKey,
    /// 增量操作类型。
    pub op: I18nVariantDeltaOpKind,
    /// 基线变体条目（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_entry: Option<I18nVariantEntry>,
    /// 目标变体条目（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_entry: Option<I18nVariantEntry>,
}

impl I18nVariantEntryDelta {
    /// 构造并校验一条变体条目增量。
    pub fn new(
        key: I18nVariantDeltaKey,
        op: I18nVariantDeltaOpKind,
        base_entry: Option<I18nVariantEntry>,
        target_entry: Option<I18nVariantEntry>,
    ) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        let delta = Self {
            key,
            op,
            base_entry,
            target_entry,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验变体增量键与条目一致性。
    pub fn validate(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        self.key.validate()?;
        let key_disp = self.key.display_key();
        let check_entry = |entry: &I18nVariantEntry,
                           role: &'static str|
         -> Result<(), I18nVariantDeltaPatchStoreError> {
            validate_variant_entry_strict(entry)?;
            if entry.logical_path != self.key.logical_path
                || entry.locale_tag != self.key.locale_tag
                || entry.origin.mount_id != self.key.mount_id
            {
                return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                    category: "variant_deltas",
                    key: key_disp.clone(),
                    reason: format!("{role} key fields do not match delta key"),
                });
            }
            Ok(())
        };
        match self.op {
            I18nVariantDeltaOpKind::Add => {
                if self.base_entry.is_some() {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "variant_deltas",
                        key: key_disp,
                        reason: String::from("Add requires base_entry=None"),
                    });
                }
                let Some(target) = self.target_entry.as_ref() else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "variant_deltas",
                        key: key_disp,
                        reason: String::from("Add requires target_entry=Some"),
                    });
                };
                check_entry(target, "target_entry")?;
            }
            I18nVariantDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_entry.as_ref(), self.target_entry.as_ref())
                else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "variant_deltas",
                        key: key_disp,
                        reason: String::from("Modify requires both base_entry and target_entry"),
                    });
                };
                check_entry(base, "base_entry")?;
                check_entry(target, "target_entry")?;
                if base == target {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "variant_deltas",
                        key: key_disp,
                        reason: String::from("Modify base_entry and target_entry must differ"),
                    });
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                if self.target_entry.is_some() {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "variant_deltas",
                        key: key_disp,
                        reason: String::from("Remove requires target_entry=None"),
                    });
                }
                let Some(base) = self.base_entry.as_ref() else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "variant_deltas",
                        key: key_disp,
                        reason: String::from("Remove requires base_entry=Some"),
                    });
                };
                check_entry(base, "base_entry")?;
            }
        }
        Ok(())
    }
}

/// 语言回退链增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFallbackChainDelta {
    /// 源语言规范化 BCP-47 标签。
    pub locale_tag: String,
    /// 增量操作类型。
    pub op: I18nVariantDeltaOpKind,
    /// 基线回退语言链（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_chain: Option<Vec<String>>,
    /// 目标回退语言链（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_chain: Option<Vec<String>>,
}

impl I18nFallbackChainDelta {
    /// 构造并规范化校验一条语言回退链增量。
    pub fn new(
        locale_tag: impl AsRef<str>,
        op: I18nVariantDeltaOpKind,
        base_chain: Option<Vec<String>>,
        target_chain: Option<Vec<String>>,
    ) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        let locale_tag = normalize_locale("locale_tag", locale_tag.as_ref())?;
        let base_chain = match base_chain {
            Some(chain) => Some(normalize_fallback_chain(&locale_tag, &chain)?),
            None => None,
        };
        let target_chain = match target_chain {
            Some(chain) => Some(normalize_fallback_chain(&locale_tag, &chain)?),
            None => None,
        };
        let delta = Self {
            locale_tag,
            op,
            base_chain,
            target_chain,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验回退链增量合法性。
    pub fn validate(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        let norm_locale = normalize_locale("locale_tag", &self.locale_tag)?;
        if norm_locale != self.locale_tag {
            return Err(I18nVariantDeltaPatchStoreError::InvalidLocale {
                field: "locale_tag",
                locale: self.locale_tag.clone(),
                reason: format!("expected canonical BCP-47 locale `{norm_locale}`"),
            });
        }
        let check_chain = |chain: &[String]| -> Result<(), I18nVariantDeltaPatchStoreError> {
            let normalized = normalize_fallback_chain(&self.locale_tag, chain)?;
            if normalized != chain {
                return Err(I18nVariantDeltaPatchStoreError::InvalidFallbackChain {
                    locale_tag: self.locale_tag.clone(),
                    reason: String::from("fallback chain contains non-canonical locale tags"),
                });
            }
            Ok(())
        };
        match self.op {
            I18nVariantDeltaOpKind::Add => {
                if self.base_chain.is_some() {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "fallback_chain_deltas",
                        key: self.locale_tag.clone(),
                        reason: String::from("Add requires base_chain=None"),
                    });
                }
                let Some(target) = self.target_chain.as_deref() else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "fallback_chain_deltas",
                        key: self.locale_tag.clone(),
                        reason: String::from("Add requires target_chain=Some"),
                    });
                };
                check_chain(target)?;
            }
            I18nVariantDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_chain.as_deref(), self.target_chain.as_deref())
                else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "fallback_chain_deltas",
                        key: self.locale_tag.clone(),
                        reason: String::from("Modify requires both base_chain and target_chain"),
                    });
                };
                check_chain(base)?;
                check_chain(target)?;
                if base == target {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "fallback_chain_deltas",
                        key: self.locale_tag.clone(),
                        reason: String::from("Modify base_chain and target_chain must differ"),
                    });
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                if self.target_chain.is_some() {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "fallback_chain_deltas",
                        key: self.locale_tag.clone(),
                        reason: String::from("Remove requires target_chain=None"),
                    });
                }
                let Some(base) = self.base_chain.as_deref() else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "fallback_chain_deltas",
                        key: self.locale_tag.clone(),
                        reason: String::from("Remove requires base_chain=Some"),
                    });
                };
                check_chain(base)?;
            }
        }
        Ok(())
    }
}

/// 变体约束增量记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantConstraintDelta {
    /// 规范化变体复合键。
    pub key: I18nVariantDeltaKey,
    /// 增量操作类型。
    pub op: I18nVariantDeltaOpKind,
    /// 基线约束（`Modify`/`Remove` 必填，`Add` 必须为 `None`）。
    pub base_constraint: Option<I18nVariantDeltaConstraint>,
    /// 目标约束（`Add`/`Modify` 必填，`Remove` 必须为 `None`）。
    pub target_constraint: Option<I18nVariantDeltaConstraint>,
}

impl I18nVariantConstraintDelta {
    /// 构造并校验一条变体约束增量。
    pub fn new(
        key: I18nVariantDeltaKey,
        op: I18nVariantDeltaOpKind,
        base_constraint: Option<I18nVariantDeltaConstraint>,
        target_constraint: Option<I18nVariantDeltaConstraint>,
    ) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        let delta = Self {
            key,
            op,
            base_constraint,
            target_constraint,
        };
        delta.validate()?;
        Ok(delta)
    }

    /// 校验约束增量合法性。
    pub fn validate(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        self.key.validate()?;
        let key_disp = self.key.display_key();
        match self.op {
            I18nVariantDeltaOpKind::Add => {
                if self.base_constraint.is_some() {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "constraint_deltas",
                        key: key_disp,
                        reason: String::from("Add requires base_constraint=None"),
                    });
                }
                let Some(target) = self.target_constraint.as_ref() else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "constraint_deltas",
                        key: key_disp,
                        reason: String::from("Add requires target_constraint=Some"),
                    });
                };
                target.validate(&key_disp)?;
            }
            I18nVariantDeltaOpKind::Modify => {
                let (Some(base), Some(target)) = (
                    self.base_constraint.as_ref(),
                    self.target_constraint.as_ref(),
                ) else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "constraint_deltas",
                        key: key_disp,
                        reason: String::from(
                            "Modify requires both base_constraint and target_constraint",
                        ),
                    });
                };
                base.validate(&key_disp)?;
                target.validate(&key_disp)?;
                if base == target {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "constraint_deltas",
                        key: key_disp,
                        reason: String::from(
                            "Modify base_constraint and target_constraint must differ",
                        ),
                    });
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                if self.target_constraint.is_some() {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "constraint_deltas",
                        key: key_disp,
                        reason: String::from("Remove requires target_constraint=None"),
                    });
                }
                let Some(base) = self.base_constraint.as_ref() else {
                    return Err(I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
                        category: "constraint_deltas",
                        key: key_disp,
                        reason: String::from("Remove requires base_constraint=Some"),
                    });
                };
                base.validate(&key_disp)?;
            }
        }
        Ok(())
    }
}

/// 多语言资产变体增量补丁确定性统计摘要（纯整数，零浮点）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaPatchStats {
    /// 新增已注册逻辑资产数。
    pub registered_assets_added: u64,
    /// 修改已注册逻辑资产数。
    pub registered_assets_modified: u64,
    /// 移除已注册逻辑资产数。
    pub registered_assets_removed: u64,
    /// 新增变体条目数。
    pub variants_added: u64,
    /// 修改变体条目数。
    pub variants_modified: u64,
    /// 移除变体条目数。
    pub variants_removed: u64,
    /// 新增语言回退链数。
    pub fallback_chains_added: u64,
    /// 修改语言回退链数。
    pub fallback_chains_modified: u64,
    /// 移除语言回退链数。
    pub fallback_chains_removed: u64,
    /// 新增变体约束数。
    pub constraints_added: u64,
    /// 修改变体约束数。
    pub constraints_modified: u64,
    /// 移除变体约束数。
    pub constraints_removed: u64,
    /// 涉及变更的基线变体总字节数。
    pub base_variant_total_bytes: u64,
    /// 涉及变更的目标变体总字节数。
    pub target_variant_total_bytes: u64,
    /// 本次补丁需要分发的新增/更新变体载荷总字节数。
    pub patch_variant_payload_bytes: u64,
    /// 变体净体积变化（目标总字节数 - 基线总字节数，饱和算术）。
    pub net_variant_byte_delta: i64,
}

impl I18nVariantDeltaPatchStats {
    /// 返回四类增量总条目数。
    #[must_use]
    pub const fn total_delta_count(&self) -> u64 {
        self.registered_assets_added
            .saturating_add(self.registered_assets_modified)
            .saturating_add(self.registered_assets_removed)
            .saturating_add(self.variants_added)
            .saturating_add(self.variants_modified)
            .saturating_add(self.variants_removed)
            .saturating_add(self.fallback_chains_added)
            .saturating_add(self.fallback_chains_modified)
            .saturating_add(self.fallback_chains_removed)
            .saturating_add(self.constraints_added)
            .saturating_add(self.constraints_modified)
            .saturating_add(self.constraints_removed)
    }

    /// 根据四类增量列表确定性计算统计摘要。
    #[must_use]
    pub fn compute(
        registered_asset_deltas: &[I18nRegisteredAssetDelta],
        variant_deltas: &[I18nVariantEntryDelta],
        fallback_chain_deltas: &[I18nFallbackChainDelta],
        constraint_deltas: &[I18nVariantConstraintDelta],
    ) -> Self {
        let mut stats = Self::default();
        for d in registered_asset_deltas {
            match d.op {
                I18nVariantDeltaOpKind::Add => stats.registered_assets_added += 1,
                I18nVariantDeltaOpKind::Modify => stats.registered_assets_modified += 1,
                I18nVariantDeltaOpKind::Remove => stats.registered_assets_removed += 1,
            }
        }
        for d in variant_deltas {
            match d.op {
                I18nVariantDeltaOpKind::Add => stats.variants_added += 1,
                I18nVariantDeltaOpKind::Modify => stats.variants_modified += 1,
                I18nVariantDeltaOpKind::Remove => stats.variants_removed += 1,
            }
            if let Some(base) = d.base_entry.as_ref() {
                stats.base_variant_total_bytes = stats
                    .base_variant_total_bytes
                    .saturating_add(base.byte_size);
            }
            if let Some(target) = d.target_entry.as_ref() {
                stats.target_variant_total_bytes = stats
                    .target_variant_total_bytes
                    .saturating_add(target.byte_size);
                stats.patch_variant_payload_bytes = stats
                    .patch_variant_payload_bytes
                    .saturating_add(target.byte_size);
            }
        }
        for d in fallback_chain_deltas {
            match d.op {
                I18nVariantDeltaOpKind::Add => stats.fallback_chains_added += 1,
                I18nVariantDeltaOpKind::Modify => stats.fallback_chains_modified += 1,
                I18nVariantDeltaOpKind::Remove => stats.fallback_chains_removed += 1,
            }
        }
        for d in constraint_deltas {
            match d.op {
                I18nVariantDeltaOpKind::Add => stats.constraints_added += 1,
                I18nVariantDeltaOpKind::Modify => stats.constraints_modified += 1,
                I18nVariantDeltaOpKind::Remove => stats.constraints_removed += 1,
            }
        }
        let delta_i128 = i128::from(stats.target_variant_total_bytes)
            - i128::from(stats.base_variant_total_bytes);
        stats.net_variant_byte_delta =
            delta_i128.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        stats
    }
}

/// 补丁预检审计状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantDeltaAuditStatus {
    /// 通过预检，无告警或阻断项。
    Clean,
    /// 存在非阻断告警。
    Warning,
    /// 存在阻断性冲突或违规项。
    Blocked,
}

impl I18nVariantDeltaAuditStatus {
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

    fn from_json_str(raw: &str, context: &str) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(json_err(
                context,
                format!("unknown I18nVariantDeltaAuditStatus `{other}`"),
            )),
        }
    }
}

/// 单条补丁预检审计发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaAuditFinding {
    /// 机器可读审计规则代码（如 `CONSTRAINT_SIZE_LIMIT_EXCEEDED`）。
    pub code: String,
    /// 发现项严重等级。
    pub severity: I18nVariantDeltaAuditStatus,
    /// 关联的资产路径、语言标签或变体键。
    pub target_key: String,
    /// 人类可读详情说明。
    pub detail: String,
}

/// 补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaPreflightAudit {
    /// 整体预检裁决状态。
    pub status: I18nVariantDeltaAuditStatus,
    /// 规范升序排列的审计发现列表。
    pub findings: Vec<I18nVariantDeltaAuditFinding>,
}

impl Default for I18nVariantDeltaPreflightAudit {
    fn default() -> Self {
        Self {
            status: I18nVariantDeltaAuditStatus::Clean,
            findings: Vec::new(),
        }
    }
}

impl I18nVariantDeltaPreflightAudit {
    /// 校验预检审计报告字段合法性及状态一致性。
    pub fn validate(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        if self.findings.len() > I18N_VARIANT_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        let mut derived = I18nVariantDeltaAuditStatus::Clean;
        for (idx, finding) in self.findings.iter().enumerate() {
            if finding.code.is_empty() || finding.code.len() > MAX_AUDIT_CODE_LEN {
                return Err(I18nVariantDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.code",
                    reason: format!("finding code length must be in 1..={MAX_AUDIT_CODE_LEN}"),
                });
            }
            if finding.detail.is_empty() || finding.detail.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(I18nVariantDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.detail",
                    reason: format!("finding detail length must be in 1..={MAX_AUDIT_DETAIL_LEN}"),
                });
            }
            if finding.target_key.is_empty() || finding.target_key.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(I18nVariantDeltaPatchStoreError::InvalidMetadataField {
                    field: "preflight_audit.findings.target_key",
                    reason: format!(
                        "finding target_key length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                    ),
                });
            }
            if idx > 0 && self.findings[idx - 1] > *finding {
                return Err(I18nVariantDeltaPatchStoreError::DeltasNotCanonical {
                    category: "preflight_audit.findings",
                    previous_key: self.findings[idx - 1].code.clone(),
                    out_of_order_key: finding.code.clone(),
                });
            }
            if finding.severity > derived {
                derived = finding.severity;
            }
        }
        if self.status < derived {
            return Err(I18nVariantDeltaPatchStoreError::InvalidMetadataField {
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

/// 构造多语言资产变体增量补丁快照的参数包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchBuildParams {
    /// 显式单调递增的逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 显式逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符（规范小写字母/数字/`._-`）。
    pub patch_id: String,
    /// 基线默认回退语言（BCP-47）。
    pub base_default_locale: String,
    /// 目标默认回退语言（BCP-47）。
    pub target_default_locale: String,
    /// 基线清单目录 BLAKE3 摘要（64 位小写十六进制）。
    pub base_manifest_blake3_hex: String,
    /// 目标清单目录 BLAKE3 摘要（64 位小写十六进制）。
    pub target_manifest_blake3_hex: String,
    /// 已注册逻辑资产类别增量列表（输入顺序无关，构造时规范排序）。
    pub registered_asset_deltas: Vec<I18nRegisteredAssetDelta>,
    /// 资产变体条目增量列表（输入顺序无关，构造时规范排序）。
    pub variant_deltas: Vec<I18nVariantEntryDelta>,
    /// 语言回退链增量列表（输入顺序无关，构造时规范排序）。
    pub fallback_chain_deltas: Vec<I18nFallbackChainDelta>,
    /// 变体约束增量列表（输入顺序无关，构造时规范排序）。
    pub constraint_deltas: Vec<I18nVariantConstraintDelta>,
    /// 可选预检审计发现（若为空则自动生成确定性预检审计）。
    pub extra_audit_findings: Vec<I18nVariantDeltaAuditFinding>,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
}

/// 持久化落盘的多语言资产变体增量补丁完整快照（带双层域隔离 BLAKE3 摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaPatchSnapshot {
    /// 模式版本号（固定为 [`I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 显式单调递增的逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号（`>= 1`）。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线默认语言标签（规范化 BCP-47）。
    pub base_default_locale: String,
    /// 目标默认语言标签（规范化 BCP-47）。
    pub target_default_locale: String,
    /// 基线清单目录 BLAKE3 摘要（64 位小写十六进制）。
    pub base_manifest_blake3_hex: String,
    /// 目标清单目录 BLAKE3 摘要（64 位小写十六进制）。
    pub target_manifest_blake3_hex: String,
    /// 已注册逻辑资产类别增量列表（按 `logical_path` 严格升序）。
    pub registered_asset_deltas: Vec<I18nRegisteredAssetDelta>,
    /// 资产变体条目增量列表（按 `key` 严格升序）。
    pub variant_deltas: Vec<I18nVariantEntryDelta>,
    /// 语言回退链增量列表（按 `locale_tag` 严格升序）。
    pub fallback_chain_deltas: Vec<I18nFallbackChainDelta>,
    /// 变体约束增量列表（按 `key` 严格升序）。
    pub constraint_deltas: Vec<I18nVariantConstraintDelta>,
    /// 补丁确定性统计摘要。
    pub stats: I18nVariantDeltaPatchStats,
    /// 补丁预检审计报告。
    pub preflight_audit: I18nVariantDeltaPreflightAudit,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷域隔离 BLAKE3 摘要（覆盖补丁版本、基线/目标摘要、四类增量、统计与预检审计）。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要（覆盖 schema、序号、补丁标识、业务载荷摘要、标签与元数据）。
    pub content_blake3_hex: String,
}

impl I18nVariantDeltaPatchSnapshot {
    /// 根据参数包构造规范化排序、完成预检审计并附带双层 BLAKE3 摘要的补丁快照（跨输入顺序确定性）。
    pub fn build(
        params: I18nVariantDeltaPatchBuildParams,
    ) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        if params.snapshot_seq == 0 {
            return Err(I18nVariantDeltaPatchStoreError::InvalidSequence {
                sequence: params.snapshot_seq,
            });
        }
        if params.logical_patch_version == 0 {
            return Err(
                I18nVariantDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: params.logical_patch_version,
                },
            );
        }
        let patch_id = validate_i18n_variant_delta_patch_id(&params.patch_id)?;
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

        check_delta_limit(
            "registered_asset_deltas",
            params.registered_asset_deltas.len(),
        )?;
        check_delta_limit("variant_deltas", params.variant_deltas.len())?;
        check_delta_limit("fallback_chain_deltas", params.fallback_chain_deltas.len())?;
        check_delta_limit("constraint_deltas", params.constraint_deltas.len())?;

        let mut registered_asset_deltas = Vec::with_capacity(params.registered_asset_deltas.len());
        for d in params.registered_asset_deltas {
            registered_asset_deltas.push(I18nRegisteredAssetDelta::new(
                &d.logical_path,
                d.op,
                d.base_kind,
                d.target_kind,
            )?);
        }
        registered_asset_deltas.sort_by(|a, b| a.logical_path.cmp(&b.logical_path));
        ensure_unique_sorted_registered(&registered_asset_deltas)?;

        let mut variant_deltas = Vec::with_capacity(params.variant_deltas.len());
        for d in params.variant_deltas {
            let key =
                I18nVariantDeltaKey::new(&d.key.logical_path, &d.key.locale_tag, d.key.mount_id)?;
            let base_entry = match d.base_entry {
                Some(e) => Some(normalize_variant_entry(e)?),
                None => None,
            };
            let target_entry = match d.target_entry {
                Some(e) => Some(normalize_variant_entry(e)?),
                None => None,
            };
            variant_deltas.push(I18nVariantEntryDelta::new(
                key,
                d.op,
                base_entry,
                target_entry,
            )?);
        }
        variant_deltas.sort_by(|a, b| a.key.cmp(&b.key));
        ensure_unique_sorted_variants(&variant_deltas)?;

        let mut fallback_chain_deltas = Vec::with_capacity(params.fallback_chain_deltas.len());
        for d in params.fallback_chain_deltas {
            fallback_chain_deltas.push(I18nFallbackChainDelta::new(
                &d.locale_tag,
                d.op,
                d.base_chain,
                d.target_chain,
            )?);
        }
        fallback_chain_deltas.sort_by(|a, b| a.locale_tag.cmp(&b.locale_tag));
        ensure_unique_sorted_fallbacks(&fallback_chain_deltas)?;
        detect_fallback_cycles(&fallback_chain_deltas)?;

        let mut constraint_deltas = Vec::with_capacity(params.constraint_deltas.len());
        for d in params.constraint_deltas {
            let key =
                I18nVariantDeltaKey::new(&d.key.logical_path, &d.key.locale_tag, d.key.mount_id)?;
            constraint_deltas.push(I18nVariantConstraintDelta::new(
                key,
                d.op,
                d.base_constraint,
                d.target_constraint,
            )?);
        }
        constraint_deltas.sort_by(|a, b| a.key.cmp(&b.key));
        ensure_unique_sorted_constraints(&constraint_deltas)?;

        let stats = I18nVariantDeltaPatchStats::compute(
            &registered_asset_deltas,
            &variant_deltas,
            &fallback_chain_deltas,
            &constraint_deltas,
        );

        let mut findings = params.extra_audit_findings;
        collect_deterministic_audit_findings(
            &registered_asset_deltas,
            &variant_deltas,
            &constraint_deltas,
            &mut findings,
        );
        findings.sort();
        findings.dedup();
        let status = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(I18nVariantDeltaAuditStatus::Clean);
        let preflight_audit = I18nVariantDeltaPreflightAudit { status, findings };
        preflight_audit.validate()?;

        let mut snapshot = Self {
            schema_version: I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION,
            snapshot_seq: params.snapshot_seq,
            logical_patch_version: params.logical_patch_version,
            patch_id,
            base_default_locale,
            target_default_locale,
            base_manifest_blake3_hex: params.base_manifest_blake3_hex,
            target_manifest_blake3_hex: params.target_manifest_blake3_hex,
            registered_asset_deltas,
            variant_deltas,
            fallback_chain_deltas,
            constraint_deltas,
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

    /// 计算业务载荷域隔离 BLAKE3 摘要（与 `snapshot_seq`/`patch_id`/信封标签无关）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VARIANT_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_default_locale);
        hash_str(&mut hasher, &self.target_default_locale);
        hash_str(&mut hasher, &self.base_manifest_blake3_hex);
        hash_str(&mut hasher, &self.target_manifest_blake3_hex);

        hash_usize(&mut hasher, self.registered_asset_deltas.len());
        for d in &self.registered_asset_deltas {
            hash_str(&mut hasher, &d.logical_path);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_asset_kind(&mut hasher, d.base_kind);
            hash_opt_asset_kind(&mut hasher, d.target_kind);
        }

        hash_usize(&mut hasher, self.variant_deltas.len());
        for d in &self.variant_deltas {
            hash_delta_key(&mut hasher, &d.key);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_variant_entry(&mut hasher, d.base_entry.as_ref());
            hash_opt_variant_entry(&mut hasher, d.target_entry.as_ref());
        }

        hash_usize(&mut hasher, self.fallback_chain_deltas.len());
        for d in &self.fallback_chain_deltas {
            hash_str(&mut hasher, &d.locale_tag);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_str_slice(&mut hasher, d.base_chain.as_deref());
            hash_opt_str_slice(&mut hasher, d.target_chain.as_deref());
        }

        hash_usize(&mut hasher, self.constraint_deltas.len());
        for d in &self.constraint_deltas {
            hash_delta_key(&mut hasher, &d.key);
            hasher.update(&[d.op.digest_tag()]);
            hash_opt_constraint(&mut hasher, d.base_constraint.as_ref());
            hash_opt_constraint(&mut hasher, d.target_constraint.as_ref());
        }

        hash_stats(&mut hasher, &self.stats);
        hash_audit(&mut hasher, &self.preflight_audit);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算存储信封整体完整性 BLAKE3 摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_VARIANT_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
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

    /// 校验快照全部结构约束、规范顺序、统计一致性、回退链无环及双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        if self.schema_version != I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION {
            return Err(I18nVariantDeltaPatchStoreError::UnsupportedSchemaVersion {
                kind: "I18nVariantDeltaPatchSnapshot",
                found: self.schema_version,
                expected: I18N_VARIANT_DELTA_PATCH_SCHEMA_VERSION,
            });
        }
        if self.snapshot_seq == 0 {
            return Err(I18nVariantDeltaPatchStoreError::InvalidSequence {
                sequence: self.snapshot_seq,
            });
        }
        if self.logical_patch_version == 0 {
            return Err(
                I18nVariantDeltaPatchStoreError::InvalidLogicalPatchVersion {
                    version: self.logical_patch_version,
                },
            );
        }
        let norm_patch_id = validate_i18n_variant_delta_patch_id(&self.patch_id)?;
        if norm_patch_id != self.patch_id {
            return Err(I18nVariantDeltaPatchStoreError::InvalidPatchId {
                patch_id: self.patch_id.clone(),
                reason: format!("expected canonical patch_id `{norm_patch_id}`"),
            });
        }
        let norm_base_locale = normalize_locale("base_default_locale", &self.base_default_locale)?;
        if norm_base_locale != self.base_default_locale {
            return Err(I18nVariantDeltaPatchStoreError::InvalidLocale {
                field: "base_default_locale",
                locale: self.base_default_locale.clone(),
                reason: format!("expected canonical BCP-47 locale `{norm_base_locale}`"),
            });
        }
        let norm_target_locale =
            normalize_locale("target_default_locale", &self.target_default_locale)?;
        if norm_target_locale != self.target_default_locale {
            return Err(I18nVariantDeltaPatchStoreError::InvalidLocale {
                field: "target_default_locale",
                locale: self.target_default_locale.clone(),
                reason: format!("expected canonical BCP-47 locale `{norm_target_locale}`"),
            });
        }
        validate_digest_hex("base_manifest_blake3_hex", &self.base_manifest_blake3_hex)?;
        validate_digest_hex(
            "target_manifest_blake3_hex",
            &self.target_manifest_blake3_hex,
        )?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        check_delta_limit(
            "registered_asset_deltas",
            self.registered_asset_deltas.len(),
        )?;
        check_delta_limit("variant_deltas", self.variant_deltas.len())?;
        check_delta_limit("fallback_chain_deltas", self.fallback_chain_deltas.len())?;
        check_delta_limit("constraint_deltas", self.constraint_deltas.len())?;

        for d in &self.registered_asset_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_registered(&self.registered_asset_deltas)?;

        for d in &self.variant_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_variants(&self.variant_deltas)?;

        for d in &self.fallback_chain_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_fallbacks(&self.fallback_chain_deltas)?;
        detect_fallback_cycles(&self.fallback_chain_deltas)?;

        for d in &self.constraint_deltas {
            d.validate()?;
        }
        ensure_unique_sorted_constraints(&self.constraint_deltas)?;

        let expected_stats = I18nVariantDeltaPatchStats::compute(
            &self.registered_asset_deltas,
            &self.variant_deltas,
            &self.fallback_chain_deltas,
            &self.constraint_deltas,
        );
        if self.stats != expected_stats {
            return Err(I18nVariantDeltaPatchStoreError::StatsMismatch {
                field: "stats",
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }
        self.preflight_audit.validate()?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(I18nVariantDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch `{}` payload_blake3_hex", self.patch_id),
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(I18nVariantDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch `{}` content_blake3_hex", self.patch_id),
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }
        Ok(())
    }

    /// 提取轻量摘要视图。
    #[must_use]
    pub fn summary(&self) -> I18nVariantDeltaPatchSummary {
        I18nVariantDeltaPatchSummary {
            snapshot_seq: self.snapshot_seq,
            logical_patch_version: self.logical_patch_version,
            patch_id: self.patch_id.clone(),
            base_manifest_blake3_hex: self.base_manifest_blake3_hex.clone(),
            target_manifest_blake3_hex: self.target_manifest_blake3_hex.clone(),
            total_deltas: self.stats.total_delta_count(),
            audit_status: self.preflight_audit.status,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 将多语言资产变体增量补丁确定性地应用到基线变体清单快照，并校验全部前置条件与目标摘要。
pub fn apply_i18n_variant_delta_patch_to_snapshot(
    base: &I18nVariantManifestSnapshot,
    patch: &I18nVariantDeltaPatchSnapshot,
    next_snapshot_seq: u64,
) -> Result<I18nVariantManifestSnapshot, I18nVariantDeltaPatchStoreError> {
    if next_snapshot_seq == 0 {
        return Err(I18nVariantDeltaPatchStoreError::InvalidSequence {
            sequence: next_snapshot_seq,
        });
    }
    base.validate().map_err(
        |err| I18nVariantDeltaPatchStoreError::PreconditionConflict {
            field: "base_manifest",
            expected: String::from("valid I18nVariantManifestSnapshot"),
            actual: err.to_string(),
        },
    )?;
    patch.validate()?;

    if patch.preflight_audit.status == I18nVariantDeltaAuditStatus::Blocked {
        return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
            field: "preflight_audit.status",
            expected: String::from("Clean or Warning"),
            actual: String::from("Blocked"),
        });
    }
    if base.catalog_blake3_hex != patch.base_manifest_blake3_hex {
        return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
            field: "base_manifest_blake3_hex",
            expected: patch.base_manifest_blake3_hex.clone(),
            actual: base.catalog_blake3_hex.clone(),
        });
    }
    if base.default_locale != patch.base_default_locale {
        return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
            field: "base_default_locale",
            expected: patch.base_default_locale.clone(),
            actual: base.default_locale.clone(),
        });
    }

    // 1. 应用已注册资产类别增量。
    let mut registered = base.registered_assets.clone();
    for d in &patch.registered_asset_deltas {
        match d.op {
            I18nVariantDeltaOpKind::Add => {
                if let Some(&existing) = registered.get(&d.logical_path) {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "registered_asset_deltas",
                        expected: format!("absent `{}`", d.logical_path),
                        actual: format!("existing `{}` ({existing:?})", d.logical_path),
                    });
                }
                if let Some(target_kind) = d.target_kind {
                    registered.insert(d.logical_path.clone(), target_kind);
                }
            }
            I18nVariantDeltaOpKind::Modify => {
                let Some(&existing) = registered.get(&d.logical_path) else {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "registered_asset_deltas",
                        expected: format!("existing `{}`", d.logical_path),
                        actual: String::from("absent"),
                    });
                };
                if Some(existing) != d.base_kind {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "registered_asset_deltas",
                        expected: format!("{:?}", d.base_kind),
                        actual: format!("{existing:?}"),
                    });
                }
                if let Some(target_kind) = d.target_kind {
                    registered.insert(d.logical_path.clone(), target_kind);
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                let Some(&existing) = registered.get(&d.logical_path) else {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "registered_asset_deltas",
                        expected: format!("existing `{}`", d.logical_path),
                        actual: String::from("absent"),
                    });
                };
                if Some(existing) != d.base_kind {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "registered_asset_deltas",
                        expected: format!("{:?}", d.base_kind),
                        actual: format!("{existing:?}"),
                    });
                }
                registered.remove(&d.logical_path);
            }
        }
    }

    // 2. 应用变体条目增量（按 `(logical_path, locale_tag)` 索引与基线快照对齐）。
    let mut entries_map: BTreeMap<(String, String), I18nVariantEntry> = BTreeMap::new();
    for entry in &base.entries {
        entries_map.insert(
            (entry.logical_path.clone(), entry.locale_tag.clone()),
            entry.clone(),
        );
    }

    for d in &patch.variant_deltas {
        let pair_key = (d.key.logical_path.clone(), d.key.locale_tag.clone());
        match d.op {
            I18nVariantDeltaOpKind::Add => {
                if let Some(existing) = entries_map.get(&pair_key) {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "variant_deltas",
                        expected: format!("absent `{}`", d.key.display_key()),
                        actual: format!("existing mount `{}`", existing.origin.mount_id),
                    });
                }
                if let Some(target) = d.target_entry.clone() {
                    entries_map.insert(pair_key, target);
                }
            }
            I18nVariantDeltaOpKind::Modify => {
                let Some(existing) = entries_map.get(&pair_key) else {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "variant_deltas",
                        expected: format!("existing `{}`", d.key.display_key()),
                        actual: String::from("absent"),
                    });
                };
                if d.base_entry.as_ref() != Some(existing) {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "variant_deltas",
                        expected: format!("matching base_entry for `{}`", d.key.display_key()),
                        actual: format!("diverged entry (blake3={})", existing.blake3_hex),
                    });
                }
                if let Some(target) = d.target_entry.clone() {
                    entries_map.insert(pair_key, target);
                }
            }
            I18nVariantDeltaOpKind::Remove => {
                let Some(existing) = entries_map.get(&pair_key) else {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "variant_deltas",
                        expected: format!("existing `{}`", d.key.display_key()),
                        actual: String::from("absent"),
                    });
                };
                if d.base_entry.as_ref() != Some(existing) {
                    return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                        field: "variant_deltas",
                        expected: format!("matching base_entry for `{}`", d.key.display_key()),
                        actual: format!("diverged entry (blake3={})", existing.blake3_hex),
                    });
                }
                entries_map.remove(&pair_key);
            }
        }
    }

    // 3. 校验所有目标约束的字节数上限与合并后变体一致性。
    for cd in &patch.constraint_deltas {
        if let Some(constraint) = cd.target_constraint.as_ref()
            && let Some(max_bytes) = constraint.max_byte_size
            && let Some(entry) =
                entries_map.get(&(cd.key.logical_path.clone(), cd.key.locale_tag.clone()))
            && entry.origin.mount_id == cd.key.mount_id
            && entry.byte_size > max_bytes
        {
            return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                field: "constraint_deltas.max_byte_size",
                expected: format!("<= {max_bytes}"),
                actual: entry.byte_size.to_string(),
            });
        }
    }

    // 4. 校验合并后变体类别与已注册逻辑资产类别一致。
    for entry in entries_map.values() {
        if let Some(&expected_kind) = registered.get(&entry.logical_path)
            && expected_kind != entry.kind
        {
            return Err(I18nVariantDeltaPatchStoreError::AssetKindMismatch {
                logical_path: entry.logical_path.clone(),
                existing: expected_kind,
                incoming: entry.kind,
            });
        }
    }

    let merged_entries: Vec<I18nVariantEntry> = entries_map.into_values().collect();
    let merged = I18nVariantManifestSnapshot::with_metadata(
        next_snapshot_seq,
        &patch.target_default_locale,
        registered,
        merged_entries,
        base.tags.clone(),
        base.metadata.clone(),
    )
    .map_err(
        |err| I18nVariantDeltaPatchStoreError::PreconditionConflict {
            field: "merged_manifest",
            expected: String::from("valid merged I18nVariantManifestSnapshot"),
            actual: err.to_string(),
        },
    )?;

    if merged.catalog_blake3_hex != patch.target_manifest_blake3_hex {
        return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
            field: "target_manifest_blake3_hex",
            expected: patch.target_manifest_blake3_hex.clone(),
            actual: merged.catalog_blake3_hex.clone(),
        });
    }

    Ok(merged)
}

/// 补丁快照轻量摘要视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantDeltaPatchSummary {
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线清单目录 BLAKE3 摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标清单目录 BLAKE3 摘要。
    pub target_manifest_blake3_hex: String,
    /// 四类增量总条目数。
    pub total_deltas: u64,
    /// 预检审计状态。
    pub audit_status: I18nVariantDeltaAuditStatus,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 存储引擎容量配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchStoreConfig {
    /// 有界历史快照最大保留数量（默认 16，最大 256）。
    pub max_history: usize,
    /// 隔离区坏文件最大保留数量（默认 32，最大 256）。
    pub max_quarantine_files: usize,
}

impl Default for I18nVariantDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine_files: I18N_VARIANT_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
        }
    }
}

impl I18nVariantDeltaPatchStoreConfig {
    /// 校验配置边界合法性。
    pub fn validate(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        if self.max_history == 0 || self.max_history > I18N_VARIANT_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(I18nVariantDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine_files == 0
            || self.max_quarantine_files > I18N_VARIANT_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(I18nVariantDeltaPatchStoreError::InvalidStoreConfig {
                field: "max_quarantine_files",
                value: self.max_quarantine_files,
                max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        Ok(())
    }
}

/// 原子写入故障注入模式（用于验证崩溃回滚与自愈恢复）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nVariantDeltaPatchFaultInjection {
    /// 正常执行，不注入故障。
    #[default]
    None,
    /// 在临时文件替换主文件前注入失败，原激活文件保持不变。
    FailBeforeReplace,
    /// 在替换阶段注入失败并自动从 `.bak` 恢复原激活文件。
    FailDuringReplaceRollback,
    /// 故意写入截断半写数据至主文件以模拟突然断电崩溃（保留 `.bak` 供 `recover()` 自愈）。
    SimulateHalfWriteCrash,
}

/// 原子保存操作返回报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchSaveReport {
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
pub struct I18nVariantDeltaPatchRollbackReport {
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
pub struct I18nVariantDeltaPatchQuarantineRecord {
    /// 原始坏文件路径。
    pub original_path: PathBuf,
    /// 隔离区落盘路径。
    pub quarantine_path: PathBuf,
    /// 隔离原因说明。
    pub reason: String,
}

/// 损坏自愈恢复来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nVariantDeltaPatchRecoverySource {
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
pub struct I18nVariantDeltaPatchRecoveryReport {
    /// 恢复来源状态。
    pub source: I18nVariantDeltaPatchRecoverySource,
    /// 恢复后当前生效的快照摘要（若降级为空则为 `None`）。
    pub recovered_summary: Option<I18nVariantDeltaPatchSummary>,
    /// 清理的残留临时文件列表。
    pub cleaned_temp_files: Vec<PathBuf>,
    /// 本次隔离的损坏/篡改文件记录。
    pub quarantined_files: Vec<I18nVariantDeltaPatchQuarantineRecord>,
    /// 因超出隔离区上限被裁剪的旧隔离文件路径。
    pub pruned_quarantine_files: Vec<PathBuf>,
}

/// 安全加载结果（包含加载快照及可能触发的自愈恢复报告）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchSafeLoadOutcome {
    /// 当前可用的生效快照（空存储或降级为空时为 `None`）。
    pub snapshot: Option<I18nVariantDeltaPatchSnapshot>,
    /// 若触发自愈恢复则携带恢复报告，否则为 `None`。
    pub recovery: Option<I18nVariantDeltaPatchRecoveryReport>,
}

/// 两版补丁间单条增量项的变更方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nVariantDeltaPatchDiffChangeKind {
    /// 仅在目标补丁中新增该增量项。
    Added,
    /// 两版补丁均包含该键，但增量内容发生变化。
    Modified,
    /// 仅在源补丁中存在，目标补丁中已移除该增量项。
    Removed,
}

/// 两版补丁差异项记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchDiffEntry {
    /// 增量键标识。
    pub key: String,
    /// 变更方向。
    pub change: I18nVariantDeltaPatchDiffChangeKind,
    /// 源补丁中的操作类型（新增项为 `None`）。
    pub from_op: Option<I18nVariantDeltaOpKind>,
    /// 目标补丁中的操作类型（移除项为 `None`）。
    pub to_op: Option<I18nVariantDeltaOpKind>,
}

/// 两版多语言资产变体增量补丁快照的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nVariantDeltaPatchDiff {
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
    /// 基线清单摘要是否发生变化。
    pub base_manifest_changed: bool,
    /// 目标清单摘要是否发生变化。
    pub target_manifest_changed: bool,
    /// 预检审计状态是否发生变化。
    pub audit_status_changed: bool,
    /// 已注册资产增量差异列表（按 `key` 升序）。
    pub registered_asset_delta_changes: Vec<I18nVariantDeltaPatchDiffEntry>,
    /// 变体条目增量差异列表（按 `key` 升序）。
    pub variant_delta_changes: Vec<I18nVariantDeltaPatchDiffEntry>,
    /// 语言回退链增量差异列表（按 `key` 升序）。
    pub fallback_chain_delta_changes: Vec<I18nVariantDeltaPatchDiffEntry>,
    /// 变体约束增量差异列表（按 `key` 升序）。
    pub constraint_delta_changes: Vec<I18nVariantDeltaPatchDiffEntry>,
    /// 差异报告确定性 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl I18nVariantDeltaPatchDiff {
    /// 判断两版补丁在业务载荷层面是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.base_manifest_changed
            && !self.target_manifest_changed
            && !self.audit_status_changed
            && self.registered_asset_delta_changes.is_empty()
            && self.variant_delta_changes.is_empty()
            && self.fallback_chain_delta_changes.is_empty()
            && self.constraint_delta_changes.is_empty()
    }
}

/// 计算两版多语言资产变体增量补丁快照的确定性结构化差异。
pub fn diff_i18n_variant_delta_patch_snapshots(
    from: &I18nVariantDeltaPatchSnapshot,
    to: &I18nVariantDeltaPatchSnapshot,
) -> Result<I18nVariantDeltaPatchDiff, I18nVariantDeltaPatchStoreError> {
    from.validate()?;
    to.validate()?;

    let registered_asset_delta_changes = diff_keyed_deltas(
        &from.registered_asset_deltas,
        &to.registered_asset_deltas,
        |d| d.logical_path.clone(),
        |d| d.op,
    );
    let variant_delta_changes = diff_keyed_deltas(
        &from.variant_deltas,
        &to.variant_deltas,
        |d| d.key.display_key(),
        |d| d.op,
    );
    let fallback_chain_delta_changes = diff_keyed_deltas(
        &from.fallback_chain_deltas,
        &to.fallback_chain_deltas,
        |d| d.locale_tag.clone(),
        |d| d.op,
    );
    let constraint_delta_changes = diff_keyed_deltas(
        &from.constraint_deltas,
        &to.constraint_deltas,
        |d| d.key.display_key(),
        |d| d.op,
    );

    let base_manifest_changed = from.base_manifest_blake3_hex != to.base_manifest_blake3_hex;
    let target_manifest_changed = from.target_manifest_blake3_hex != to.target_manifest_blake3_hex;
    let audit_status_changed = from.preflight_audit.status != to.preflight_audit.status;

    let mut hasher = blake3::Hasher::new();
    hasher.update(I18N_VARIANT_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.snapshot_seq);
    hash_u64(&mut hasher, to.snapshot_seq);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, from.logical_patch_version);
    hash_u64(&mut hasher, to.logical_patch_version);
    hasher.update(&[
        u8::from(base_manifest_changed),
        u8::from(target_manifest_changed),
        u8::from(audit_status_changed),
    ]);
    hash_diff_entries(&mut hasher, &registered_asset_delta_changes);
    hash_diff_entries(&mut hasher, &variant_delta_changes);
    hash_diff_entries(&mut hasher, &fallback_chain_delta_changes);
    hash_diff_entries(&mut hasher, &constraint_delta_changes);
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

    Ok(I18nVariantDeltaPatchDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_logical_patch_version: from.logical_patch_version,
        to_logical_patch_version: to.logical_patch_version,
        base_manifest_changed,
        target_manifest_changed,
        audit_status_changed,
        registered_asset_delta_changes,
        variant_delta_changes,
        fallback_chain_delta_changes,
        constraint_delta_changes,
        diff_blake3_hex,
    })
}

/// 多语言资产变体增量补丁原子存储引擎。
#[derive(Debug, Clone)]
pub struct I18nVariantDeltaPatchStore {
    root_dir: PathBuf,
    config: I18nVariantDeltaPatchStoreConfig,
}

impl I18nVariantDeltaPatchStore {
    /// 使用默认配置打开或初始化存储目录。
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, I18nVariantDeltaPatchStoreError> {
        Self::open_with_config(root_dir, I18nVariantDeltaPatchStoreConfig::default())
    }

    /// 使用指定配置打开或初始化存储目录。
    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: I18nVariantDeltaPatchStoreConfig,
    ) -> Result<Self, I18nVariantDeltaPatchStoreError> {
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
            .join(I18N_VARIANT_DELTA_PATCH_ACTIVE_FILE_NAME)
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
            .join(I18N_VARIANT_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(I18N_VARIANT_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前生效的存储容量配置。
    #[must_use]
    pub const fn config(&self) -> I18nVariantDeltaPatchStoreConfig {
        self.config
    }

    /// 原子保存并激活一份多语言资产变体增量补丁快照。
    pub fn save_snapshot(
        &self,
        snapshot: &I18nVariantDeltaPatchSnapshot,
    ) -> Result<I18nVariantDeltaPatchSaveReport, I18nVariantDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, I18nVariantDeltaPatchFaultInjection::None)
    }

    /// 带可选故障注入的原子保存与激活操作。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &I18nVariantDeltaPatchSnapshot,
        fault: I18nVariantDeltaPatchFaultInjection,
    ) -> Result<I18nVariantDeltaPatchSaveReport, I18nVariantDeltaPatchStoreError> {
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
            return Err(I18nVariantDeltaPatchStoreError::NonMonotonicSequence {
                current: max_seq,
                proposed: snapshot.snapshot_seq,
            });
        }

        // 校验 `patch_id` 在激活快照及保留历史中唯一。
        if let Some(existing) = active_existing.as_ref()
            && existing.patch_id == snapshot.patch_id
        {
            return Err(I18nVariantDeltaPatchStoreError::DuplicatePatchId {
                patch_id: snapshot.patch_id.clone(),
                existing_sequence: existing.snapshot_seq,
            });
        }
        for item in &history_entries {
            if item.patch_id == snapshot.patch_id {
                return Err(I18nVariantDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                    existing_sequence: item.snapshot_seq,
                });
            }
        }

        let canonical_ron = to_canonical_i18n_variant_delta_patch_ron(snapshot)?;
        let bytes = canonical_ron.as_bytes();
        let history_path = self.history_file_path(snapshot.snapshot_seq);
        let active_path = self.active_path();

        // 先落盘历史归档（若后续激活阶段回滚，再清理该新建历史文件）。
        atomic_write_verified_file(
            &history_path,
            bytes,
            I18nVariantDeltaPatchFaultInjection::None,
        )?;

        if let Err(err) = atomic_write_verified_file(&active_path, bytes, fault) {
            if !matches!(err, I18nVariantDeltaPatchStoreError::CrashSimulated { .. }) {
                let _ = fs::remove_file(&history_path);
            }
            return Err(err);
        }

        let pruned_sequences = self.prune_history_if_needed(snapshot.snapshot_seq)?;

        Ok(I18nVariantDeltaPatchSaveReport {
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
    ) -> Result<Option<I18nVariantDeltaPatchSnapshot>, I18nVariantDeltaPatchStoreError> {
        let active_path = self.active_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = read_and_validate_snapshot_file(&active_path)?;
        Ok(Some(snapshot))
    }

    /// 安全加载当前生效的补丁快照：若损坏/篡改则自动执行隔离与自愈恢复。
    pub fn load_active_safe(
        &self,
    ) -> Result<I18nVariantDeltaPatchSafeLoadOutcome, I18nVariantDeltaPatchStoreError> {
        match self.load_active() {
            Ok(snapshot) => Ok(I18nVariantDeltaPatchSafeLoadOutcome {
                snapshot,
                recovery: None,
            }),
            Err(_) => {
                let recovery = self.recover()?;
                let snapshot = self.load_active()?;
                Ok(I18nVariantDeltaPatchSafeLoadOutcome {
                    snapshot,
                    recovery: Some(recovery),
                })
            }
        }
    }

    /// 清理残留临时文件、隔离损坏/篡改/不兼容文件，并按 `.bak` -> 最新有效历史 -> 安全空状态自愈。
    pub fn recover(
        &self,
    ) -> Result<I18nVariantDeltaPatchRecoveryReport, I18nVariantDeltaPatchStoreError> {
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
        let mut valid_history: Vec<(u64, PathBuf, I18nVariantDeltaPatchSnapshot)> = Vec::new();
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
                    I18nVariantDeltaPatchRecoverySource::ActiveIntact,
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

        Ok(I18nVariantDeltaPatchRecoveryReport {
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
    ) -> Result<Vec<I18nVariantDeltaPatchSummary>, I18nVariantDeltaPatchStoreError> {
        self.scan_valid_history_summaries()
    }

    /// 按逻辑快照序号读取历史快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(I18nVariantDeltaPatchStoreError::InvalidSequence { sequence });
        }
        let path = self.history_file_path(sequence);
        if !path.exists() {
            return Err(I18nVariantDeltaPatchStoreError::SnapshotNotFound { sequence });
        }
        read_and_validate_snapshot_file(&path)
    }

    /// 按补丁标识符 `patch_id` 查找并读取对应快照（优先检查生效快照，再检索历史）。
    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStoreError> {
        let norm_id = validate_i18n_variant_delta_patch_id(patch_id)?;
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
        Err(I18nVariantDeltaPatchStoreError::PatchIdNotFound { patch_id: norm_id })
    }

    /// 按逻辑序号回滚至指定历史快照，并以严格递增的新序号与新 `patch_id` 原子持久化。
    pub fn rollback_to_sequence(
        &self,
        target_seq: u64,
        new_seq: u64,
        rollback_patch_id: impl AsRef<str>,
    ) -> Result<I18nVariantDeltaPatchRollbackReport, I18nVariantDeltaPatchStoreError> {
        let target = self.load_history_sequence(target_seq)?;
        self.commit_rollback_snapshot(&target, new_seq, rollback_patch_id.as_ref())
    }

    /// 按 `patch_id` 回滚至指定历史快照，并以严格递增的新序号与新 `patch_id` 原子持久化。
    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        new_seq: u64,
        rollback_patch_id: impl AsRef<str>,
    ) -> Result<I18nVariantDeltaPatchRollbackReport, I18nVariantDeltaPatchStoreError> {
        let target = self.load_by_patch_id(target_patch_id)?;
        self.commit_rollback_snapshot(&target, new_seq, rollback_patch_id.as_ref())
    }

    /// 对比有界历史中任意两个逻辑序号对应补丁快照的结构化差异。
    pub fn diff_sequences(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<I18nVariantDeltaPatchDiff, I18nVariantDeltaPatchStoreError> {
        let from = self.load_history_sequence(from_seq)?;
        let to = self.load_history_sequence(to_seq)?;
        diff_i18n_variant_delta_patch_snapshots(&from, &to)
    }

    /// 读取当前生效补丁并增量应用到给定的基线变体清单快照。
    pub fn apply_active_to_manifest_snapshot(
        &self,
        base: &I18nVariantManifestSnapshot,
        next_snapshot_seq: u64,
    ) -> Result<I18nVariantManifestSnapshot, I18nVariantDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(I18nVariantDeltaPatchStoreError::PreconditionConflict {
                field: "active_patch",
                expected: String::from("present active delta patch snapshot"),
                actual: String::from("empty store"),
            });
        };
        apply_i18n_variant_delta_patch_to_snapshot(base, &active, next_snapshot_seq)
    }

    fn commit_rollback_snapshot(
        &self,
        target: &I18nVariantDeltaPatchSnapshot,
        new_seq: u64,
        rollback_patch_id: &str,
    ) -> Result<I18nVariantDeltaPatchRollbackReport, I18nVariantDeltaPatchStoreError> {
        let norm_patch_id = validate_i18n_variant_delta_patch_id(rollback_patch_id)?;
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
        Ok(I18nVariantDeltaPatchRollbackReport {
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
        valid_history: &[(u64, PathBuf, I18nVariantDeltaPatchSnapshot)],
        quarantined_files: &mut Vec<I18nVariantDeltaPatchQuarantineRecord>,
    ) -> Result<
        (
            I18nVariantDeltaPatchRecoverySource,
            Option<I18nVariantDeltaPatchSummary>,
        ),
        I18nVariantDeltaPatchStoreError,
    > {
        let active_path = self.active_path();
        if backup_path.exists() {
            match read_and_validate_snapshot_file(backup_path) {
                Ok(backup_snap) => {
                    let canonical = to_canonical_i18n_variant_delta_patch_ron(&backup_snap)?;
                    atomic_write_verified_file(
                        &active_path,
                        canonical.as_bytes(),
                        I18nVariantDeltaPatchFaultInjection::None,
                    )?;
                    return Ok((
                        I18nVariantDeltaPatchRecoverySource::BackupRestored,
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
            let canonical = to_canonical_i18n_variant_delta_patch_ron(latest_snap)?;
            atomic_write_verified_file(
                &active_path,
                canonical.as_bytes(),
                I18nVariantDeltaPatchFaultInjection::None,
            )?;
            return Ok((
                I18nVariantDeltaPatchRecoverySource::HistoryRestored,
                Some(latest_snap.summary()),
            ));
        }

        Ok((I18nVariantDeltaPatchRecoverySource::DegradedToEmpty, None))
    }

    fn ensure_directories(&self) -> Result<(), I18nVariantDeltaPatchStoreError> {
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
            "seq_{sequence:020}{I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    fn scan_valid_history_summaries(
        &self,
    ) -> Result<Vec<I18nVariantDeltaPatchSummary>, I18nVariantDeltaPatchStoreError> {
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
    ) -> Result<Vec<u64>, I18nVariantDeltaPatchStoreError> {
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
    ) -> Result<I18nVariantDeltaPatchQuarantineRecord, I18nVariantDeltaPatchStoreError> {
        let bytes =
            fs::read(original_path).map_err(|e| io_err("read_for_quarantine", original_path, e))?;
        let hash = blake3::hash(&bytes);
        let hash_hex = encode_hex(hash.as_bytes());
        let stem = original_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let quarantine_name = format!(
            "{stem}_{}{I18N_VARIANT_DELTA_PATCH_QUARANTINE_SUFFIX}",
            &hash_hex[..16]
        );
        let quarantine_path = self.quarantine_dir().join(quarantine_name);
        fs::write(&quarantine_path, &bytes)
            .map_err(|e| io_err("write_quarantine", &quarantine_path, e))?;
        fs::remove_file(original_path)
            .map_err(|e| io_err("remove_quarantined_source", original_path, e))?;
        Ok(I18nVariantDeltaPatchQuarantineRecord {
            original_path: original_path.to_path_buf(),
            quarantine_path,
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine_if_needed(&self) -> Result<Vec<PathBuf>, I18nVariantDeltaPatchStoreError> {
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
pub fn validate_i18n_variant_delta_patch_id(
    raw: &str,
) -> Result<String, I18nVariantDeltaPatchStoreError> {
    if raw.len() < I18N_VARIANT_DELTA_PATCH_MIN_PATCH_ID_LEN
        || raw.len() > I18N_VARIANT_DELTA_PATCH_MAX_PATCH_ID_LEN
    {
        return Err(I18nVariantDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: format!(
                "length must be in {I18N_VARIANT_DELTA_PATCH_MIN_PATCH_ID_LEN}..={I18N_VARIANT_DELTA_PATCH_MAX_PATCH_ID_LEN}"
            ),
        });
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(I18nVariantDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: String::from("must start with lowercase ASCII letter or digit"),
        });
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(I18nVariantDeltaPatchStoreError::InvalidPatchId {
                patch_id: raw.to_owned(),
                reason: String::from("only lowercase ASCII letters, digits, '.', '_', '-' allowed"),
            });
        }
    }
    if raw.contains("..") {
        return Err(I18nVariantDeltaPatchStoreError::InvalidPatchId {
            patch_id: raw.to_owned(),
            reason: String::from("must not contain consecutive dots `..`"),
        });
    }
    Ok(raw.to_owned())
}

// ============================================================================
// 规范 LF RON 编解码
// ============================================================================

/// 将补丁快照编码为规范 LF 结尾的 RON 文本。
pub fn to_canonical_i18n_variant_delta_patch_ron(
    snapshot: &I18nVariantDeltaPatchSnapshot,
) -> Result<String, I18nVariantDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_variant_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将补丁快照编码并写入复用的目标字符串缓冲（与 [`to_canonical_i18n_variant_delta_patch_ron`] 逐字节一致）。
pub fn to_canonical_i18n_variant_delta_patch_ron_into(
    snapshot: &I18nVariantDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let encoded = ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|e| {
        I18nVariantDeltaPatchStoreError::RonCodec {
            context: format!("serialize patch `{}`", snapshot.patch_id),
            message: e.to_string(),
        }
    })?;
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if out.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: out.len(),
            max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析并校验 RON 文本格式的补丁快照（兼容 CRLF 输入，拒绝未知字段与超深嵌套）。
pub fn parse_i18n_variant_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStoreError> {
    if input.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH)
        .map_err(|e| map_ron_safety_error(context, e))?;
    let snapshot: I18nVariantDeltaPatchSnapshot =
        ron::de::from_str(input).map_err(|e| I18nVariantDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: e.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 严格解析并校验 UTF-8 字节流格式的 RON 补丁快照。
pub fn parse_i18n_variant_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStoreError> {
    if bytes.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|e| I18nVariantDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: e.valid_up_to(),
            message: e.to_string(),
        })?;
    parse_i18n_variant_delta_patch_ron_str(text, context)
}

// ============================================================================
// 手写确定性 JSON 编解码（零 `serde_json` 依赖）
// ============================================================================

/// 将补丁快照编码为确定性 LF 结尾 JSON 文本。
pub fn to_canonical_i18n_variant_delta_patch_json(
    snapshot: &I18nVariantDeltaPatchSnapshot,
) -> Result<String, I18nVariantDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_i18n_variant_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将补丁快照编码并写入复用的目标字符串缓冲（与 [`to_canonical_i18n_variant_delta_patch_json`] 逐字节一致）。
pub fn to_canonical_i18n_variant_delta_patch_json_into(
    snapshot: &I18nVariantDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    write_snapshot_json(snapshot, out);
    out.push('\n');
    if out.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: out.len(),
            max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// 严格解析并校验 JSON 文本格式的补丁快照（拒绝浮点数、重复键、未知字段与超深嵌套）。
pub fn parse_i18n_variant_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStoreError> {
    if input.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES,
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
pub fn parse_i18n_variant_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStoreError> {
    if bytes.len() > I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text =
        std::str::from_utf8(bytes).map_err(|e| I18nVariantDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: e.valid_up_to(),
            message: e.to_string(),
        })?;
    parse_i18n_variant_delta_patch_json_str(text, context)
}

// ============================================================================
// 内部校验、哈希与文件原子操作辅助
// ============================================================================

fn normalize_virtual_path(
    field: &'static str,
    raw: &str,
) -> Result<String, I18nVariantDeltaPatchStoreError> {
    validate_i18n_variant_virtual_path(raw).map_err(|e| {
        I18nVariantDeltaPatchStoreError::InvalidVirtualPath {
            field,
            raw_path: raw.to_owned(),
            reason: e.to_string(),
        }
    })
}

fn normalize_locale(
    field: &'static str,
    raw: &str,
) -> Result<String, I18nVariantDeltaPatchStoreError> {
    validate_bcp47_locale(raw, field).map_err(|e| I18nVariantDeltaPatchStoreError::InvalidLocale {
        field,
        locale: raw.to_owned(),
        reason: e.to_string(),
    })
}

fn validate_mount_id(mount_id: &str) -> Result<(), I18nVariantDeltaPatchStoreError> {
    if mount_id.is_empty() {
        return Err(I18nVariantDeltaPatchStoreError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: String::from("mount_id must not be empty"),
        });
    }
    if mount_id.len() > I18N_VARIANT_MAX_MOUNT_ID_LEN {
        return Err(I18nVariantDeltaPatchStoreError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: format!("mount_id exceeds max length {I18N_VARIANT_MAX_MOUNT_ID_LEN}"),
        });
    }
    if mount_id
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(I18nVariantDeltaPatchStoreError::InvalidMountId {
            mount_id: mount_id.to_owned(),
            reason: String::from("mount_id must not contain whitespace or control chars"),
        });
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(I18nVariantDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn normalize_variant_entry(
    entry: I18nVariantEntry,
) -> Result<I18nVariantEntry, I18nVariantDeltaPatchStoreError> {
    I18nVariantEntry::new(
        &entry.logical_path,
        entry.kind,
        &entry.locale_tag,
        &entry.variant_path,
        entry.origin,
        entry.blake3_hex,
        entry.byte_size,
    )
    .map_err(|e| I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
        category: "variant_deltas",
        key: entry.logical_path,
        reason: e.to_string(),
    })
}

fn validate_variant_entry_strict(
    entry: &I18nVariantEntry,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    entry
        .validate()
        .map_err(|e| I18nVariantDeltaPatchStoreError::InvalidDeltaOperation {
            category: "variant_deltas",
            key: entry.logical_path.clone(),
            reason: e.to_string(),
        })
}

fn normalize_fallback_chain(
    locale_tag: &str,
    chain: &[String],
) -> Result<Vec<String>, I18nVariantDeltaPatchStoreError> {
    if chain.is_empty() {
        return Err(I18nVariantDeltaPatchStoreError::InvalidFallbackChain {
            locale_tag: locale_tag.to_owned(),
            reason: String::from("fallback chain must not be empty"),
        });
    }
    if chain.len() > I18N_VARIANT_DELTA_PATCH_MAX_FALLBACK_CHAIN_LEN {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "fallback_chain",
            actual: chain.len(),
            max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_FALLBACK_CHAIN_LEN,
        });
    }
    let mut normalized = Vec::with_capacity(chain.len());
    let mut seen = BTreeSet::new();
    for raw in chain {
        let norm = normalize_locale("fallback_chain", raw)?;
        if norm == locale_tag {
            return Err(I18nVariantDeltaPatchStoreError::InvalidFallbackChain {
                locale_tag: locale_tag.to_owned(),
                reason: format!("fallback chain must not reference itself `{locale_tag}`"),
            });
        }
        if !seen.insert(norm.clone()) {
            return Err(I18nVariantDeltaPatchStoreError::InvalidFallbackChain {
                locale_tag: locale_tag.to_owned(),
                reason: format!("duplicate locale `{norm}` in fallback chain"),
            });
        }
        normalized.push(norm);
    }
    Ok(normalized)
}

fn detect_fallback_cycles(
    deltas: &[I18nFallbackChainDelta],
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    let mut graph: BTreeMap<&str, &[String]> = BTreeMap::new();
    for d in deltas {
        if let Some(chain) = d.target_chain.as_deref() {
            graph.insert(d.locale_tag.as_str(), chain);
        }
    }
    // 三色 DFS 环检测（确定性顺序遍历）。
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    for &start in graph.keys() {
        if state.get(start).copied().unwrap_or(0) == 0 {
            dfs_cycle(start, &graph, &mut state, &mut stack)?;
        }
    }
    Ok(())
}

fn dfs_cycle<'a>(
    node: &'a str,
    graph: &BTreeMap<&'a str, &'a [String]>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<String>,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    state.insert(node, 1);
    stack.push(node.to_owned());
    if let Some(&neighbors) = graph.get(node) {
        for next in neighbors {
            let next_str = next.as_str();
            match state.get(next_str).copied().unwrap_or(0) {
                1 => {
                    let pos = stack.iter().position(|s| s == next_str).unwrap_or(0);
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(next.clone());
                    return Err(I18nVariantDeltaPatchStoreError::FallbackCycleDetected {
                        cycle_locales: cycle,
                    });
                }
                0 if graph.contains_key(next_str) => {
                    dfs_cycle(next_str, graph, state, stack)?;
                }
                _ => {}
            }
        }
    }
    stack.pop();
    state.insert(node, 2);
    Ok(())
}

fn check_delta_limit(
    field: &'static str,
    actual: usize,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    if actual > I18N_VARIANT_DELTA_PATCH_MAX_DELTAS {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field,
            actual,
            max_allowed: I18N_VARIANT_DELTA_PATCH_MAX_DELTAS,
        });
    }
    Ok(())
}

fn ensure_unique_sorted_registered(
    deltas: &[I18nRegisteredAssetDelta],
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        match pair[0].logical_path.cmp(&pair[1].logical_path) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(I18nVariantDeltaPatchStoreError::DuplicateDeltaKey {
                    category: "registered_asset_deltas",
                    key: pair[1].logical_path.clone(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(I18nVariantDeltaPatchStoreError::DeltasNotCanonical {
                    category: "registered_asset_deltas",
                    previous_key: pair[0].logical_path.clone(),
                    out_of_order_key: pair[1].logical_path.clone(),
                });
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_variants(
    deltas: &[I18nVariantEntryDelta],
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        match pair[0].key.cmp(&pair[1].key) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(I18nVariantDeltaPatchStoreError::DuplicateDeltaKey {
                    category: "variant_deltas",
                    key: pair[1].key.display_key(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(I18nVariantDeltaPatchStoreError::DeltasNotCanonical {
                    category: "variant_deltas",
                    previous_key: pair[0].key.display_key(),
                    out_of_order_key: pair[1].key.display_key(),
                });
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_fallbacks(
    deltas: &[I18nFallbackChainDelta],
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        match pair[0].locale_tag.cmp(&pair[1].locale_tag) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(I18nVariantDeltaPatchStoreError::DuplicateDeltaKey {
                    category: "fallback_chain_deltas",
                    key: pair[1].locale_tag.clone(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(I18nVariantDeltaPatchStoreError::DeltasNotCanonical {
                    category: "fallback_chain_deltas",
                    previous_key: pair[0].locale_tag.clone(),
                    out_of_order_key: pair[1].locale_tag.clone(),
                });
            }
        }
    }
    Ok(())
}

fn ensure_unique_sorted_constraints(
    deltas: &[I18nVariantConstraintDelta],
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    for pair in deltas.windows(2) {
        match pair[0].key.cmp(&pair[1].key) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(I18nVariantDeltaPatchStoreError::DuplicateDeltaKey {
                    category: "constraint_deltas",
                    key: pair[1].key.display_key(),
                });
            }
            std::cmp::Ordering::Greater => {
                return Err(I18nVariantDeltaPatchStoreError::DeltasNotCanonical {
                    category: "constraint_deltas",
                    previous_key: pair[0].key.display_key(),
                    out_of_order_key: pair[1].key.display_key(),
                });
            }
        }
    }
    Ok(())
}

fn collect_deterministic_audit_findings(
    registered_asset_deltas: &[I18nRegisteredAssetDelta],
    variant_deltas: &[I18nVariantEntryDelta],
    constraint_deltas: &[I18nVariantConstraintDelta],
    findings: &mut Vec<I18nVariantDeltaAuditFinding>,
) {
    let mut target_kinds: BTreeMap<&str, I18nVariantAssetKind> = BTreeMap::new();
    for d in registered_asset_deltas {
        if let Some(kind) = d.target_kind {
            target_kinds.insert(d.logical_path.as_str(), kind);
        }
    }

    let mut target_constraints: BTreeMap<&I18nVariantDeltaKey, &I18nVariantDeltaConstraint> =
        BTreeMap::new();
    for cd in constraint_deltas {
        if let Some(c) = cd.target_constraint.as_ref() {
            target_constraints.insert(&cd.key, c);
        }
    }

    for vd in variant_deltas {
        if let Some(target) = vd.target_entry.as_ref() {
            if let Some(&expected_kind) = target_kinds.get(vd.key.logical_path.as_str())
                && expected_kind != target.kind
            {
                findings.push(I18nVariantDeltaAuditFinding {
                    code: String::from("ASSET_KIND_CONFLICT"),
                    severity: I18nVariantDeltaAuditStatus::Blocked,
                    target_key: vd.key.display_key(),
                    detail: format!(
                        "variant kind {:?} conflicts with registered asset kind {:?}",
                        target.kind, expected_kind
                    ),
                });
            }
            if let Some(constraint) = target_constraints.get(&vd.key)
                && let Some(max_bytes) = constraint.max_byte_size
                && target.byte_size > max_bytes
            {
                findings.push(I18nVariantDeltaAuditFinding {
                    code: String::from("CONSTRAINT_SIZE_LIMIT_EXCEEDED"),
                    severity: I18nVariantDeltaAuditStatus::Blocked,
                    target_key: vd.key.display_key(),
                    detail: format!(
                        "variant byte_size {} exceeds constraint max_byte_size {}",
                        target.byte_size, max_bytes
                    ),
                });
            }
        }
    }
}

fn validate_tags_and_metadata(
    tags: &BTreeSet<String>,
    metadata: &BTreeMap<String, String>,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "tags",
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(I18nVariantDeltaPatchStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("invalid tag `{tag}`"),
            });
        }
    }
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(I18nVariantDeltaPatchStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            max_allowed: MAX_METADATA_COUNT,
        });
    }
    for (k, v) in metadata {
        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN || k.chars().any(char::is_control) {
            return Err(I18nVariantDeltaPatchStoreError::InvalidMetadataField {
                field: "metadata.key",
                reason: format!("invalid metadata key `{k}`"),
            });
        }
        if v.len() > MAX_METADATA_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(I18nVariantDeltaPatchStoreError::InvalidMetadataField {
                field: "metadata.value",
                reason: format!("invalid metadata value for key `{k}`"),
            });
        }
    }
    Ok(())
}

fn diff_keyed_deltas<T, K, O>(
    from: &[T],
    to: &[T],
    key_fn: K,
    op_fn: O,
) -> Vec<I18nVariantDeltaPatchDiffEntry>
where
    T: PartialEq,
    K: Fn(&T) -> String,
    O: Fn(&T) -> I18nVariantDeltaOpKind,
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

    let mut changes = Vec::new();
    for key in all_keys {
        match (from_map.get(&key), to_map.get(&key)) {
            (None, Some(&to_item)) => changes.push(I18nVariantDeltaPatchDiffEntry {
                key,
                change: I18nVariantDeltaPatchDiffChangeKind::Added,
                from_op: None,
                to_op: Some(op_fn(to_item)),
            }),
            (Some(&from_item), None) => changes.push(I18nVariantDeltaPatchDiffEntry {
                key,
                change: I18nVariantDeltaPatchDiffChangeKind::Removed,
                from_op: Some(op_fn(from_item)),
                to_op: None,
            }),
            (Some(&from_item), Some(&to_item)) if from_item != to_item => {
                changes.push(I18nVariantDeltaPatchDiffEntry {
                    key,
                    change: I18nVariantDeltaPatchDiffChangeKind::Modified,
                    from_op: Some(op_fn(from_item)),
                    to_op: Some(op_fn(to_item)),
                });
            }
            _ => {}
        }
    }
    changes
}

fn hash_u32(hasher: &mut blake3::Hasher, v: u32) {
    hasher.update(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, v: u64) {
    hasher.update(&v.to_le_bytes());
}

fn hash_i32(hasher: &mut blake3::Hasher, v: i32) {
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

fn asset_kind_digest_tag(kind: I18nVariantAssetKind) -> u8 {
    match kind {
        I18nVariantAssetKind::Texture => 1,
        I18nVariantAssetKind::Audio => 2,
        I18nVariantAssetKind::Layout => 3,
        I18nVariantAssetKind::Narrative => 4,
        I18nVariantAssetKind::Subtitle => 5,
    }
}

fn hash_opt_asset_kind(hasher: &mut blake3::Hasher, kind: Option<I18nVariantAssetKind>) {
    match kind {
        None => {
            hasher.update(&[0]);
        }
        Some(k) => {
            hasher.update(&[1, asset_kind_digest_tag(k)]);
        }
    }
}

fn hash_delta_key(hasher: &mut blake3::Hasher, key: &I18nVariantDeltaKey) {
    hash_str(hasher, &key.logical_path);
    hash_str(hasher, &key.locale_tag);
    hash_str(hasher, &key.mount_id);
}

fn hash_opt_variant_entry(hasher: &mut blake3::Hasher, entry: Option<&I18nVariantEntry>) {
    match entry {
        None => {
            hasher.update(&[0]);
        }
        Some(e) => {
            hasher.update(&[1]);
            hash_str(hasher, &e.logical_path);
            hasher.update(&[asset_kind_digest_tag(e.kind)]);
            hash_str(hasher, &e.locale_tag);
            hash_str(hasher, &e.variant_path);
            hash_str(hasher, &e.origin.mount_id);
            match e.origin.tier {
                I18nVariantLayerTier::Base => {
                    hasher.update(&[1]);
                }
                I18nVariantLayerTier::Dlc(p) => {
                    hasher.update(&[2]);
                    hash_i32(hasher, p);
                }
                I18nVariantLayerTier::Mod(p) => {
                    hasher.update(&[3]);
                    hash_i32(hasher, p);
                }
                I18nVariantLayerTier::Patch(p) => {
                    hasher.update(&[4]);
                    hash_i32(hasher, p);
                }
            }
            hash_i32(hasher, e.origin.priority);
            hash_str(hasher, &e.blake3_hex);
            hash_u64(hasher, e.byte_size);
        }
    }
}

fn hash_opt_str_slice(hasher: &mut blake3::Hasher, slice: Option<&[String]>) {
    match slice {
        None => {
            hasher.update(&[0]);
        }
        Some(items) => {
            hasher.update(&[1]);
            hash_usize(hasher, items.len());
            for item in items {
                hash_str(hasher, item);
            }
        }
    }
}

fn hash_opt_constraint(hasher: &mut blake3::Hasher, c: Option<&I18nVariantDeltaConstraint>) {
    match c {
        None => {
            hasher.update(&[0]);
        }
        Some(constraint) => {
            hasher.update(&[1]);
            hash_usize(hasher, constraint.platforms.len());
            for p in &constraint.platforms {
                hasher.update(&[p.digest_tag()]);
            }
            hasher.update(&[
                constraint.min_quality.digest_tag(),
                constraint.max_quality.digest_tag(),
            ]);
            match constraint.max_byte_size {
                None => {
                    hasher.update(&[0]);
                }
                Some(sz) => {
                    hasher.update(&[1]);
                    hash_u64(hasher, sz);
                }
            }
        }
    }
}

fn hash_stats(hasher: &mut blake3::Hasher, s: &I18nVariantDeltaPatchStats) {
    hash_u64(hasher, s.registered_assets_added);
    hash_u64(hasher, s.registered_assets_modified);
    hash_u64(hasher, s.registered_assets_removed);
    hash_u64(hasher, s.variants_added);
    hash_u64(hasher, s.variants_modified);
    hash_u64(hasher, s.variants_removed);
    hash_u64(hasher, s.fallback_chains_added);
    hash_u64(hasher, s.fallback_chains_modified);
    hash_u64(hasher, s.fallback_chains_removed);
    hash_u64(hasher, s.constraints_added);
    hash_u64(hasher, s.constraints_modified);
    hash_u64(hasher, s.constraints_removed);
    hash_u64(hasher, s.base_variant_total_bytes);
    hash_u64(hasher, s.target_variant_total_bytes);
    hash_u64(hasher, s.patch_variant_payload_bytes);
    hash_i64(hasher, s.net_variant_byte_delta);
}

fn hash_audit(hasher: &mut blake3::Hasher, audit: &I18nVariantDeltaPreflightAudit) {
    hasher.update(&[audit.status.digest_tag()]);
    hash_usize(hasher, audit.findings.len());
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hasher.update(&[f.severity.digest_tag()]);
        hash_str(hasher, &f.target_key);
        hash_str(hasher, &f.detail);
    }
}

fn hash_diff_entries(hasher: &mut blake3::Hasher, entries: &[I18nVariantDeltaPatchDiffEntry]) {
    hash_usize(hasher, entries.len());
    for e in entries {
        hash_str(hasher, &e.key);
        let change_tag = match e.change {
            I18nVariantDeltaPatchDiffChangeKind::Added => 1,
            I18nVariantDeltaPatchDiffChangeKind::Modified => 2,
            I18nVariantDeltaPatchDiffChangeKind::Removed => 3,
        };
        hasher.update(&[change_tag]);
        hasher.update(&[e.from_op.map_or(0, I18nVariantDeltaOpKind::digest_tag)]);
        hasher.update(&[e.to_op.map_or(0, I18nVariantDeltaOpKind::digest_tag)]);
    }
}

fn read_and_validate_snapshot_file(
    path: &Path,
) -> Result<I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStoreError> {
    let bytes = fs::read(path).map_err(|e| io_err("read_snapshot", path, e))?;
    parse_i18n_variant_delta_patch_ron_bytes(&bytes, &path.display().to_string())
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(I18N_VARIANT_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn is_temp_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX))
}

fn is_history_snapshot_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.ends_with(I18N_VARIANT_DELTA_PATCH_FILE_EXTENSION))
}

fn sorted_dir_files(dir: &Path) -> Result<Vec<PathBuf>, I18nVariantDeltaPatchStoreError> {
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
    fault: I18nVariantDeltaPatchFaultInjection,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
    let parent = target_path
        .parent()
        .ok_or_else(|| I18nVariantDeltaPatchStoreError::Io {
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

    if fault == I18nVariantDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let half = (bytes.len() / 2).max(1).min(bytes.len());
        fs::write(target_path, &bytes[..half])
            .map_err(|e| io_err("simulate_half_write", target_path, e))?;
        return Err(I18nVariantDeltaPatchStoreError::CrashSimulated {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected half-write crash"),
        });
    }

    let mut temp: NamedTempFile = Builder::new()
        .prefix(".i18n_variant_patch_")
        .suffix(I18N_VARIANT_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|e| io_err("create_temp_file", parent, e))?;
    temp.write_all(bytes)
        .map_err(|e| io_err("write_temp_file", temp.path(), e))?;
    temp.as_file()
        .sync_all()
        .map_err(|e| io_err("sync_temp_file", temp.path(), e))?;

    if fault == I18nVariantDeltaPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(I18nVariantDeltaPatchStoreError::RolledBack {
            operation: "atomic_write_verified_file",
            path: target_path.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    if fault == I18nVariantDeltaPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        if had_existing && backup_path.exists() {
            let _ = fs::copy(&backup_path, target_path);
        }
        return Err(I18nVariantDeltaPatchStoreError::RolledBack {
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
        return Err(I18nVariantDeltaPatchStoreError::RolledBack {
            operation: "readback_verify",
            path: target_path.display().to_string(),
            reason: String::from("readback bytes mismatch; restored from .bak"),
        });
    }

    Ok(())
}

fn map_ron_safety_error(context: &str, err: PersistError) -> I18nVariantDeltaPatchStoreError {
    match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            I18nVariantDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => I18nVariantDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    }
}

fn io_err(
    operation: &'static str,
    path: &Path,
    err: std::io::Error,
) -> I18nVariantDeltaPatchStoreError {
    I18nVariantDeltaPatchStoreError::Io {
        operation,
        path: path.display().to_string(),
        message: err.to_string(),
    }
}

fn json_err(context: &str, message: impl Into<String>) -> I18nVariantDeltaPatchStoreError {
    I18nVariantDeltaPatchStoreError::JsonCodec {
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

fn write_opt_str_json(out: &mut String, val: Option<&str>) {
    match val {
        None => out.push_str("null"),
        Some(s) => write_json_str(out, s),
    }
}

fn write_delta_key_json(out: &mut String, key: &I18nVariantDeltaKey) {
    out.push_str("{\"logical_path\": ");
    write_json_str(out, &key.logical_path);
    out.push_str(", \"locale_tag\": ");
    write_json_str(out, &key.locale_tag);
    out.push_str(", \"mount_id\": ");
    write_json_str(out, &key.mount_id);
    out.push('}');
}

fn write_layer_tier_json(out: &mut String, tier: I18nVariantLayerTier) {
    match tier {
        I18nVariantLayerTier::Base => out.push_str("{\"kind\": \"Base\", \"order\": 0}"),
        I18nVariantLayerTier::Dlc(v) => {
            let _ = write!(out, "{{\"kind\": \"Dlc\", \"order\": {v}}}");
        }
        I18nVariantLayerTier::Mod(v) => {
            let _ = write!(out, "{{\"kind\": \"Mod\", \"order\": {v}}}");
        }
        I18nVariantLayerTier::Patch(v) => {
            let _ = write!(out, "{{\"kind\": \"Patch\", \"order\": {v}}}");
        }
    }
}

fn write_opt_variant_entry_json(out: &mut String, entry: Option<&I18nVariantEntry>) {
    let Some(e) = entry else {
        out.push_str("null");
        return;
    };
    out.push_str("{\"logical_path\": ");
    write_json_str(out, &e.logical_path);
    out.push_str(", \"kind\": ");
    write_json_str(out, e.kind.as_str());
    out.push_str(", \"locale_tag\": ");
    write_json_str(out, &e.locale_tag);
    out.push_str(", \"variant_path\": ");
    write_json_str(out, &e.variant_path);
    out.push_str(", \"origin\": {\"mount_id\": ");
    write_json_str(out, &e.origin.mount_id);
    out.push_str(", \"tier\": ");
    write_layer_tier_json(out, e.origin.tier);
    let _ = write!(
        out,
        ", \"priority\": {}}}, \"blake3_hex\": ",
        e.origin.priority
    );
    write_json_str(out, &e.blake3_hex);
    let _ = write!(out, ", \"byte_size\": {}}}", e.byte_size);
}

fn write_opt_str_list_json(out: &mut String, list: Option<&[String]>) {
    let Some(items) = list else {
        out.push_str("null");
        return;
    };
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, item);
    }
    out.push(']');
}

fn write_opt_constraint_json(out: &mut String, c: Option<&I18nVariantDeltaConstraint>) {
    let Some(constraint) = c else {
        out.push_str("null");
        return;
    };
    out.push_str("{\"platforms\": [");
    for (idx, p) in constraint.platforms.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_json_str(out, p.as_str());
    }
    out.push_str("], \"min_quality\": ");
    write_json_str(out, constraint.min_quality.as_str());
    out.push_str(", \"max_quality\": ");
    write_json_str(out, constraint.max_quality.as_str());
    out.push_str(", \"max_byte_size\": ");
    match constraint.max_byte_size {
        None => out.push_str("null"),
        Some(v) => {
            let _ = write!(out, "{v}");
        }
    }
    out.push('}');
}

fn write_snapshot_json(s: &I18nVariantDeltaPatchSnapshot, out: &mut String) {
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
    out.push_str(",\n  \"base_default_locale\": ");
    write_json_str(out, &s.base_default_locale);
    out.push_str(",\n  \"target_default_locale\": ");
    write_json_str(out, &s.target_default_locale);
    out.push_str(",\n  \"base_manifest_blake3_hex\": ");
    write_json_str(out, &s.base_manifest_blake3_hex);
    out.push_str(",\n  \"target_manifest_blake3_hex\": ");
    write_json_str(out, &s.target_manifest_blake3_hex);

    // registered_asset_deltas
    out.push_str(",\n  \"registered_asset_deltas\": [");
    if !s.registered_asset_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.registered_asset_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"logical_path\": ");
            write_json_str(out, &d.logical_path);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_kind\": ");
            write_opt_str_json(out, d.base_kind.map(I18nVariantAssetKind::as_str));
            out.push_str(", \"target_kind\": ");
            write_opt_str_json(out, d.target_kind.map(I18nVariantAssetKind::as_str));
            out.push('}');
            if idx + 1 < s.registered_asset_deltas.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, 1);
    }
    out.push(']');

    // variant_deltas
    out.push_str(",\n  \"variant_deltas\": [");
    if !s.variant_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.variant_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"key\": ");
            write_delta_key_json(out, &d.key);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_entry\": ");
            write_opt_variant_entry_json(out, d.base_entry.as_ref());
            out.push_str(", \"target_entry\": ");
            write_opt_variant_entry_json(out, d.target_entry.as_ref());
            out.push('}');
            if idx + 1 < s.variant_deltas.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, 1);
    }
    out.push(']');

    // fallback_chain_deltas
    out.push_str(",\n  \"fallback_chain_deltas\": [");
    if !s.fallback_chain_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.fallback_chain_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"locale_tag\": ");
            write_json_str(out, &d.locale_tag);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_chain\": ");
            write_opt_str_list_json(out, d.base_chain.as_deref());
            out.push_str(", \"target_chain\": ");
            write_opt_str_list_json(out, d.target_chain.as_deref());
            out.push('}');
            if idx + 1 < s.fallback_chain_deltas.len() {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, 1);
    }
    out.push(']');

    // constraint_deltas
    out.push_str(",\n  \"constraint_deltas\": [");
    if !s.constraint_deltas.is_empty() {
        out.push('\n');
        for (idx, d) in s.constraint_deltas.iter().enumerate() {
            write_indent(out, 2);
            out.push_str("{\"key\": ");
            write_delta_key_json(out, &d.key);
            out.push_str(", \"op\": ");
            write_json_str(out, d.op.as_str());
            out.push_str(", \"base_constraint\": ");
            write_opt_constraint_json(out, d.base_constraint.as_ref());
            out.push_str(", \"target_constraint\": ");
            write_opt_constraint_json(out, d.target_constraint.as_ref());
            out.push('}');
            if idx + 1 < s.constraint_deltas.len() {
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
    let _ = writeln!(
        out,
        "    \"registered_assets_added\": {},",
        st.registered_assets_added
    );
    let _ = writeln!(
        out,
        "    \"registered_assets_modified\": {},",
        st.registered_assets_modified
    );
    let _ = writeln!(
        out,
        "    \"registered_assets_removed\": {},",
        st.registered_assets_removed
    );
    let _ = writeln!(out, "    \"variants_added\": {},", st.variants_added);
    let _ = writeln!(out, "    \"variants_modified\": {},", st.variants_modified);
    let _ = writeln!(out, "    \"variants_removed\": {},", st.variants_removed);
    let _ = writeln!(
        out,
        "    \"fallback_chains_added\": {},",
        st.fallback_chains_added
    );
    let _ = writeln!(
        out,
        "    \"fallback_chains_modified\": {},",
        st.fallback_chains_modified
    );
    let _ = writeln!(
        out,
        "    \"fallback_chains_removed\": {},",
        st.fallback_chains_removed
    );
    let _ = writeln!(out, "    \"constraints_added\": {},", st.constraints_added);
    let _ = writeln!(
        out,
        "    \"constraints_modified\": {},",
        st.constraints_modified
    );
    let _ = writeln!(
        out,
        "    \"constraints_removed\": {},",
        st.constraints_removed
    );
    let _ = writeln!(
        out,
        "    \"base_variant_total_bytes\": {},",
        st.base_variant_total_bytes
    );
    let _ = writeln!(
        out,
        "    \"target_variant_total_bytes\": {},",
        st.target_variant_total_bytes
    );
    let _ = writeln!(
        out,
        "    \"patch_variant_payload_bytes\": {},",
        st.patch_variant_payload_bytes
    );
    let _ = writeln!(
        out,
        "    \"net_variant_byte_delta\": {}",
        st.net_variant_byte_delta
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

    fn expect_eof(&mut self) -> Result<(), I18nVariantDeltaPatchStoreError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(json_err(
                self.context,
                format!("unexpected trailing content at byte {}", self.pos),
            ));
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, I18nVariantDeltaPatchStoreError> {
        if depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(I18nVariantDeltaPatchStoreError::NestingDepthExceeded {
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

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, I18nVariantDeltaPatchStoreError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, I18nVariantDeltaPatchStoreError> {
        self.pos += 1; // '['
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

    fn parse_string(&mut self) -> Result<String, I18nVariantDeltaPatchStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, I18nVariantDeltaPatchStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(json_err(self.context, "truncated \\uXXXX escape"));
        };
        self.pos += 4;
        let hex_str =
            std::str::from_utf8(slice).map_err(|e| json_err(self.context, e.to_string()))?;
        u16::from_str_radix(hex_str, 16)
            .map_err(|e| json_err(self.context, format!("invalid hex escape: {e}")))
    }

    fn parse_int(&mut self) -> Result<i128, I18nVariantDeltaPatchStoreError> {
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
) -> Result<&'a BTreeMap<String, JsonValue>, I18nVariantDeltaPatchStoreError> {
    match v {
        JsonValue::Object(m) => Ok(m),
        _ => Err(json_err(context, "expected JSON object")),
    }
}

fn check_allowed_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), I18nVariantDeltaPatchStoreError> {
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
) -> Result<&'a JsonValue, I18nVariantDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field `{key}`")))
}

fn expect_str(v: &JsonValue, context: &str) -> Result<String, I18nVariantDeltaPatchStoreError> {
    match v {
        JsonValue::Str(s) => Ok(s.clone()),
        _ => Err(json_err(context, "expected JSON string")),
    }
}

fn expect_u32(v: &JsonValue, context: &str) -> Result<u32, I18nVariantDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| json_err(context, "u32 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_u64(v: &JsonValue, context: &str) -> Result<u64, I18nVariantDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| json_err(context, "u64 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_i32(v: &JsonValue, context: &str) -> Result<i32, I18nVariantDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => i32::try_from(*n).map_err(|_| json_err(context, "i32 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_i64(v: &JsonValue, context: &str) -> Result<i64, I18nVariantDeltaPatchStoreError> {
    match v {
        JsonValue::Int(n) => i64::try_from(*n).map_err(|_| json_err(context, "i64 out of range")),
        _ => Err(json_err(context, "expected JSON integer")),
    }
}

fn expect_array<'a>(
    v: &'a JsonValue,
    context: &str,
) -> Result<&'a [JsonValue], I18nVariantDeltaPatchStoreError> {
    match v {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(json_err(context, "expected JSON array")),
    }
}

fn parse_asset_kind_str(
    raw: &str,
    context: &str,
) -> Result<I18nVariantAssetKind, I18nVariantDeltaPatchStoreError> {
    match raw {
        "Texture" => Ok(I18nVariantAssetKind::Texture),
        "Audio" => Ok(I18nVariantAssetKind::Audio),
        "Layout" => Ok(I18nVariantAssetKind::Layout),
        "Narrative" => Ok(I18nVariantAssetKind::Narrative),
        "Subtitle" => Ok(I18nVariantAssetKind::Subtitle),
        other => Err(json_err(
            context,
            format!("unknown I18nVariantAssetKind `{other}`"),
        )),
    }
}

fn decode_delta_key_json(
    v: &JsonValue,
    context: &str,
) -> Result<I18nVariantDeltaKey, I18nVariantDeltaPatchStoreError> {
    let obj = expect_obj(v, context)?;
    check_allowed_keys(obj, &["logical_path", "locale_tag", "mount_id"], context)?;
    Ok(I18nVariantDeltaKey {
        logical_path: expect_str(req_field(obj, "logical_path", context)?, context)?,
        locale_tag: expect_str(req_field(obj, "locale_tag", context)?, context)?,
        mount_id: expect_str(req_field(obj, "mount_id", context)?, context)?,
    })
}

fn decode_opt_variant_entry_json(
    v: &JsonValue,
    context: &str,
) -> Result<Option<I18nVariantEntry>, I18nVariantDeltaPatchStoreError> {
    if matches!(v, JsonValue::Null) {
        return Ok(None);
    }
    let obj = expect_obj(v, context)?;
    check_allowed_keys(
        obj,
        &[
            "logical_path",
            "kind",
            "locale_tag",
            "variant_path",
            "origin",
            "blake3_hex",
            "byte_size",
        ],
        context,
    )?;
    let origin_obj = expect_obj(req_field(obj, "origin", context)?, context)?;
    check_allowed_keys(origin_obj, &["mount_id", "tier", "priority"], context)?;
    let tier_obj = expect_obj(req_field(origin_obj, "tier", context)?, context)?;
    check_allowed_keys(tier_obj, &["kind", "order"], context)?;
    let tier_kind = expect_str(req_field(tier_obj, "kind", context)?, context)?;
    let tier_order = expect_i32(req_field(tier_obj, "order", context)?, context)?;
    let tier = match tier_kind.as_str() {
        "Base" => I18nVariantLayerTier::Base,
        "Dlc" => I18nVariantLayerTier::Dlc(tier_order),
        "Mod" => I18nVariantLayerTier::Mod(tier_order),
        "Patch" => I18nVariantLayerTier::Patch(tier_order),
        other => {
            return Err(json_err(
                context,
                format!("unknown I18nVariantLayerTier `{other}`"),
            ));
        }
    };
    Ok(Some(I18nVariantEntry {
        logical_path: expect_str(req_field(obj, "logical_path", context)?, context)?,
        kind: parse_asset_kind_str(
            &expect_str(req_field(obj, "kind", context)?, context)?,
            context,
        )?,
        locale_tag: expect_str(req_field(obj, "locale_tag", context)?, context)?,
        variant_path: expect_str(req_field(obj, "variant_path", context)?, context)?,
        origin: I18nVariantOrigin {
            mount_id: expect_str(req_field(origin_obj, "mount_id", context)?, context)?,
            tier,
            priority: expect_i32(req_field(origin_obj, "priority", context)?, context)?,
        },
        blake3_hex: expect_str(req_field(obj, "blake3_hex", context)?, context)?,
        byte_size: expect_u64(req_field(obj, "byte_size", context)?, context)?,
    }))
}

fn decode_opt_constraint_json(
    v: &JsonValue,
    context: &str,
) -> Result<Option<I18nVariantDeltaConstraint>, I18nVariantDeltaPatchStoreError> {
    if matches!(v, JsonValue::Null) {
        return Ok(None);
    }
    let obj = expect_obj(v, context)?;
    check_allowed_keys(
        obj,
        &["platforms", "min_quality", "max_quality", "max_byte_size"],
        context,
    )?;
    let mut platforms = BTreeSet::new();
    for p in expect_array(req_field(obj, "platforms", context)?, context)? {
        let s = expect_str(p, context)?;
        platforms.insert(I18nVariantDeltaPlatformTarget::from_json_str(&s, context)?);
    }
    let min_quality = I18nVariantDeltaQualityTier::from_json_str(
        &expect_str(req_field(obj, "min_quality", context)?, context)?,
        context,
    )?;
    let max_quality = I18nVariantDeltaQualityTier::from_json_str(
        &expect_str(req_field(obj, "max_quality", context)?, context)?,
        context,
    )?;
    let max_byte_size = match req_field(obj, "max_byte_size", context)? {
        JsonValue::Null => None,
        other => Some(expect_u64(other, context)?),
    };
    Ok(Some(I18nVariantDeltaConstraint {
        platforms,
        min_quality,
        max_quality,
        max_byte_size,
    }))
}

fn decode_snapshot_json(
    root: &JsonValue,
    context: &str,
) -> Result<I18nVariantDeltaPatchSnapshot, I18nVariantDeltaPatchStoreError> {
    let obj = expect_obj(root, context)?;
    check_allowed_keys(
        obj,
        &[
            "schema_version",
            "snapshot_seq",
            "logical_patch_version",
            "patch_id",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_blake3_hex",
            "target_manifest_blake3_hex",
            "registered_asset_deltas",
            "variant_deltas",
            "fallback_chain_deltas",
            "constraint_deltas",
            "stats",
            "preflight_audit",
            "tags",
            "metadata",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
    )?;

    let mut registered_asset_deltas = Vec::new();
    for item in expect_array(req_field(obj, "registered_asset_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(
            d,
            &["logical_path", "op", "base_kind", "target_kind"],
            context,
        )?;
        let base_kind = match req_field(d, "base_kind", context)? {
            JsonValue::Null => None,
            v => Some(parse_asset_kind_str(&expect_str(v, context)?, context)?),
        };
        let target_kind = match req_field(d, "target_kind", context)? {
            JsonValue::Null => None,
            v => Some(parse_asset_kind_str(&expect_str(v, context)?, context)?),
        };
        registered_asset_deltas.push(I18nRegisteredAssetDelta {
            logical_path: expect_str(req_field(d, "logical_path", context)?, context)?,
            op: I18nVariantDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_kind,
            target_kind,
        });
    }

    let mut variant_deltas = Vec::new();
    for item in expect_array(req_field(obj, "variant_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(d, &["key", "op", "base_entry", "target_entry"], context)?;
        variant_deltas.push(I18nVariantEntryDelta {
            key: decode_delta_key_json(req_field(d, "key", context)?, context)?,
            op: I18nVariantDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_entry: decode_opt_variant_entry_json(
                req_field(d, "base_entry", context)?,
                context,
            )?,
            target_entry: decode_opt_variant_entry_json(
                req_field(d, "target_entry", context)?,
                context,
            )?,
        });
    }

    let mut fallback_chain_deltas = Vec::new();
    for item in expect_array(req_field(obj, "fallback_chain_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(
            d,
            &["locale_tag", "op", "base_chain", "target_chain"],
            context,
        )?;
        let decode_opt_chain =
            |val: &JsonValue| -> Result<Option<Vec<String>>, I18nVariantDeltaPatchStoreError> {
                if matches!(val, JsonValue::Null) {
                    return Ok(None);
                }
                let arr = expect_array(val, context)?;
                let mut out = Vec::with_capacity(arr.len());
                for elem in arr {
                    out.push(expect_str(elem, context)?);
                }
                Ok(Some(out))
            };
        fallback_chain_deltas.push(I18nFallbackChainDelta {
            locale_tag: expect_str(req_field(d, "locale_tag", context)?, context)?,
            op: I18nVariantDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_chain: decode_opt_chain(req_field(d, "base_chain", context)?)?,
            target_chain: decode_opt_chain(req_field(d, "target_chain", context)?)?,
        });
    }

    let mut constraint_deltas = Vec::new();
    for item in expect_array(req_field(obj, "constraint_deltas", context)?, context)? {
        let d = expect_obj(item, context)?;
        check_allowed_keys(
            d,
            &["key", "op", "base_constraint", "target_constraint"],
            context,
        )?;
        constraint_deltas.push(I18nVariantConstraintDelta {
            key: decode_delta_key_json(req_field(d, "key", context)?, context)?,
            op: I18nVariantDeltaOpKind::from_json_str(
                &expect_str(req_field(d, "op", context)?, context)?,
                context,
            )?,
            base_constraint: decode_opt_constraint_json(
                req_field(d, "base_constraint", context)?,
                context,
            )?,
            target_constraint: decode_opt_constraint_json(
                req_field(d, "target_constraint", context)?,
                context,
            )?,
        });
    }

    let stats_obj = expect_obj(req_field(obj, "stats", context)?, context)?;
    check_allowed_keys(
        stats_obj,
        &[
            "registered_assets_added",
            "registered_assets_modified",
            "registered_assets_removed",
            "variants_added",
            "variants_modified",
            "variants_removed",
            "fallback_chains_added",
            "fallback_chains_modified",
            "fallback_chains_removed",
            "constraints_added",
            "constraints_modified",
            "constraints_removed",
            "base_variant_total_bytes",
            "target_variant_total_bytes",
            "patch_variant_payload_bytes",
            "net_variant_byte_delta",
        ],
        context,
    )?;
    let stats = I18nVariantDeltaPatchStats {
        registered_assets_added: expect_u64(
            req_field(stats_obj, "registered_assets_added", context)?,
            context,
        )?,
        registered_assets_modified: expect_u64(
            req_field(stats_obj, "registered_assets_modified", context)?,
            context,
        )?,
        registered_assets_removed: expect_u64(
            req_field(stats_obj, "registered_assets_removed", context)?,
            context,
        )?,
        variants_added: expect_u64(req_field(stats_obj, "variants_added", context)?, context)?,
        variants_modified: expect_u64(
            req_field(stats_obj, "variants_modified", context)?,
            context,
        )?,
        variants_removed: expect_u64(req_field(stats_obj, "variants_removed", context)?, context)?,
        fallback_chains_added: expect_u64(
            req_field(stats_obj, "fallback_chains_added", context)?,
            context,
        )?,
        fallback_chains_modified: expect_u64(
            req_field(stats_obj, "fallback_chains_modified", context)?,
            context,
        )?,
        fallback_chains_removed: expect_u64(
            req_field(stats_obj, "fallback_chains_removed", context)?,
            context,
        )?,
        constraints_added: expect_u64(
            req_field(stats_obj, "constraints_added", context)?,
            context,
        )?,
        constraints_modified: expect_u64(
            req_field(stats_obj, "constraints_modified", context)?,
            context,
        )?,
        constraints_removed: expect_u64(
            req_field(stats_obj, "constraints_removed", context)?,
            context,
        )?,
        base_variant_total_bytes: expect_u64(
            req_field(stats_obj, "base_variant_total_bytes", context)?,
            context,
        )?,
        target_variant_total_bytes: expect_u64(
            req_field(stats_obj, "target_variant_total_bytes", context)?,
            context,
        )?,
        patch_variant_payload_bytes: expect_u64(
            req_field(stats_obj, "patch_variant_payload_bytes", context)?,
            context,
        )?,
        net_variant_byte_delta: expect_i64(
            req_field(stats_obj, "net_variant_byte_delta", context)?,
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
        findings.push(I18nVariantDeltaAuditFinding {
            code: expect_str(req_field(f_obj, "code", context)?, context)?,
            severity: I18nVariantDeltaAuditStatus::from_json_str(
                &expect_str(req_field(f_obj, "severity", context)?, context)?,
                context,
            )?,
            target_key: expect_str(req_field(f_obj, "target_key", context)?, context)?,
            detail: expect_str(req_field(f_obj, "detail", context)?, context)?,
        });
    }
    let preflight_audit = I18nVariantDeltaPreflightAudit {
        status: I18nVariantDeltaAuditStatus::from_json_str(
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

    Ok(I18nVariantDeltaPatchSnapshot {
        schema_version: expect_u32(req_field(obj, "schema_version", context)?, context)?,
        snapshot_seq: expect_u64(req_field(obj, "snapshot_seq", context)?, context)?,
        logical_patch_version: expect_u64(
            req_field(obj, "logical_patch_version", context)?,
            context,
        )?,
        patch_id: expect_str(req_field(obj, "patch_id", context)?, context)?,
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
        registered_asset_deltas,
        variant_deltas,
        fallback_chain_deltas,
        constraint_deltas,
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

    fn digest(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_entry(
        logical_path: &str,
        kind: I18nVariantAssetKind,
        locale: &str,
        variant_path: &str,
        mount_id: &str,
        hex_ch: char,
        byte_size: u64,
    ) -> I18nVariantEntry {
        I18nVariantEntry::new(
            logical_path,
            kind,
            locale,
            variant_path,
            I18nVariantOrigin::new(mount_id, I18nVariantLayerTier::Base, 0).expect("origin"),
            digest(hex_ch),
            byte_size,
        )
        .expect("entry")
    }

    fn sample_manifest_pair() -> (I18nVariantManifestSnapshot, I18nVariantManifestSnapshot) {
        let mut base_reg = BTreeMap::new();
        base_reg.insert(String::from("ui/title.png"), I18nVariantAssetKind::Texture);
        let base_en = sample_entry(
            "ui/title.png",
            I18nVariantAssetKind::Texture,
            "en-US",
            "ui/l10n/en-US/title.png",
            "base",
            'a',
            1024,
        );
        let base_manifest = I18nVariantManifestSnapshot::new(1, "en-US", base_reg, vec![base_en])
            .expect("base manifest");

        let mut target_reg = BTreeMap::new();
        target_reg.insert(String::from("ui/title.png"), I18nVariantAssetKind::Texture);
        target_reg.insert(String::from("audio/intro.ogg"), I18nVariantAssetKind::Audio);
        let target_en = sample_entry(
            "ui/title.png",
            I18nVariantAssetKind::Texture,
            "en-US",
            "ui/l10n/en-US/title_v2.png",
            "base",
            'b',
            1536,
        );
        let target_zh = sample_entry(
            "audio/intro.ogg",
            I18nVariantAssetKind::Audio,
            "zh-Hans-CN",
            "audio/l10n/zh-Hans-CN/intro.ogg",
            "dlc.cn",
            'c',
            4096,
        );
        let target_manifest =
            I18nVariantManifestSnapshot::new(2, "en-US", target_reg, vec![target_en, target_zh])
                .expect("target manifest");

        (base_manifest, target_manifest)
    }

    fn build_valid_patch(seq: u64, patch_id: &str) -> I18nVariantDeltaPatchSnapshot {
        let (base_manifest, target_manifest) = sample_manifest_pair();
        let base_en = base_manifest.entries[0].clone();
        let target_en = target_manifest.entries[1].clone();
        let target_zh = target_manifest.entries[0].clone();

        let mut platforms = BTreeSet::new();
        platforms.insert(I18nVariantDeltaPlatformTarget::Windows);
        platforms.insert(I18nVariantDeltaPlatformTarget::Linux);

        I18nVariantDeltaPatchSnapshot::build(I18nVariantDeltaPatchBuildParams {
            snapshot_seq: seq,
            logical_patch_version: seq,
            patch_id: patch_id.to_owned(),
            base_default_locale: String::from("en-US"),
            target_default_locale: String::from("en-US"),
            base_manifest_blake3_hex: base_manifest.catalog_blake3_hex,
            target_manifest_blake3_hex: target_manifest.catalog_blake3_hex,
            registered_asset_deltas: vec![
                I18nRegisteredAssetDelta::new(
                    "audio/intro.ogg",
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(I18nVariantAssetKind::Audio),
                )
                .expect("reg delta"),
            ],
            variant_deltas: vec![
                I18nVariantEntryDelta::new(
                    I18nVariantDeltaKey::new("ui/title.png", "en-US", "base").expect("key"),
                    I18nVariantDeltaOpKind::Modify,
                    Some(base_en),
                    Some(target_en),
                )
                .expect("mod delta"),
                I18nVariantEntryDelta::new(
                    I18nVariantDeltaKey::new("audio/intro.ogg", "zh-Hans-CN", "dlc.cn")
                        .expect("key"),
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(target_zh),
                )
                .expect("add delta"),
            ],
            fallback_chain_deltas: vec![
                I18nFallbackChainDelta::new(
                    "zh-Hant-TW",
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(vec![String::from("zh-Hans-CN"), String::from("en-US")]),
                )
                .expect("fallback delta"),
            ],
            constraint_deltas: vec![
                I18nVariantConstraintDelta::new(
                    I18nVariantDeltaKey::new("audio/intro.ogg", "zh-Hans-CN", "dlc.cn")
                        .expect("key"),
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(
                        I18nVariantDeltaConstraint::new(
                            platforms,
                            I18nVariantDeltaQualityTier::Medium,
                            I18nVariantDeltaQualityTier::Ultra,
                            Some(8192),
                        )
                        .expect("constraint"),
                    ),
                )
                .expect("constraint delta"),
            ],
            extra_audit_findings: Vec::new(),
            tags: BTreeSet::from([String::from("spec-297"), String::from("release")]),
            metadata: BTreeMap::from([(String::from("channel"), String::from("stable"))]),
        })
        .expect("valid patch")
    }

    #[test]
    fn build_and_apply_delta_patch_matches_target_manifest() {
        let (base_manifest, target_manifest) = sample_manifest_pair();
        let patch = build_valid_patch(1, "patch-v1.0");
        assert_eq!(patch.stats.registered_assets_added, 1);
        assert_eq!(patch.stats.variants_added, 1);
        assert_eq!(patch.stats.variants_modified, 1);
        assert_eq!(patch.stats.fallback_chains_added, 1);
        assert_eq!(patch.stats.constraints_added, 1);
        assert_eq!(patch.stats.base_variant_total_bytes, 1024);
        assert_eq!(patch.stats.target_variant_total_bytes, 5632);
        assert_eq!(patch.stats.net_variant_byte_delta, 4608);
        assert_eq!(
            patch.preflight_audit.status,
            I18nVariantDeltaAuditStatus::Clean
        );

        let merged =
            apply_i18n_variant_delta_patch_to_snapshot(&base_manifest, &patch, 2).expect("apply");
        assert_eq!(
            merged.catalog_blake3_hex,
            target_manifest.catalog_blake3_hex
        );
        assert_eq!(merged.entries, target_manifest.entries);
    }

    #[test]
    fn fallback_cycle_is_rejected() {
        let err = I18nVariantDeltaPatchSnapshot::build(I18nVariantDeltaPatchBuildParams {
            snapshot_seq: 1,
            logical_patch_version: 1,
            patch_id: String::from("cycle-patch"),
            base_default_locale: String::from("en-US"),
            target_default_locale: String::from("en-US"),
            base_manifest_blake3_hex: digest('1'),
            target_manifest_blake3_hex: digest('2'),
            registered_asset_deltas: Vec::new(),
            variant_deltas: Vec::new(),
            fallback_chain_deltas: vec![
                I18nFallbackChainDelta::new(
                    "zh-Hant-TW",
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(vec![String::from("zh-Hans-CN")]),
                )
                .expect("d1"),
                I18nFallbackChainDelta::new(
                    "zh-Hans-CN",
                    I18nVariantDeltaOpKind::Add,
                    None,
                    Some(vec![String::from("zh-Hant-TW")]),
                )
                .expect("d2"),
            ],
            constraint_deltas: Vec::new(),
            extra_audit_findings: Vec::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        })
        .expect_err("must reject cycle");
        assert!(matches!(
            err,
            I18nVariantDeltaPatchStoreError::FallbackCycleDetected { .. }
        ));
    }

    #[test]
    fn ron_and_json_roundtrip_and_into_match_byte_for_byte() {
        let patch = build_valid_patch(1, "roundtrip-01");
        let ron_text = to_canonical_i18n_variant_delta_patch_ron(&patch).expect("ron");
        let mut ron_buf = String::from("stale");
        to_canonical_i18n_variant_delta_patch_ron_into(&patch, &mut ron_buf).expect("ron_into");
        assert_eq!(ron_text, ron_buf);
        let from_ron =
            parse_i18n_variant_delta_patch_ron_str(&ron_text, "test").expect("parse ron");
        assert_eq!(patch, from_ron);

        let json_text = to_canonical_i18n_variant_delta_patch_json(&patch).expect("json");
        let mut json_buf = String::from("stale");
        to_canonical_i18n_variant_delta_patch_json_into(&patch, &mut json_buf).expect("json_into");
        assert_eq!(json_text, json_buf);
        let from_json =
            parse_i18n_variant_delta_patch_json_str(&json_text, "test").expect("parse json");
        assert_eq!(patch, from_json);
    }

    #[test]
    fn json_rejects_floats_and_unknown_fields() {
        let float_json = r#"{"schema_version": 1.5}"#;
        let err = parse_i18n_variant_delta_patch_json_str(float_json, "float").expect_err("float");
        assert!(matches!(
            err,
            I18nVariantDeltaPatchStoreError::JsonCodec { .. }
        ));

        let patch = build_valid_patch(1, "unknown-field");
        let mut json = to_canonical_i18n_variant_delta_patch_json(&patch).expect("json");
        json = json.replacen("{\n", "{\n  \"unexpected\": 1,\n", 1);
        let err =
            parse_i18n_variant_delta_patch_json_str(&json, "unknown").expect_err("unknown field");
        assert!(matches!(
            err,
            I18nVariantDeltaPatchStoreError::JsonCodec { .. }
        ));
    }

    #[test]
    fn store_atomic_save_fault_rollback_and_crash_recovery() {
        let temp = TempDir::new().expect("tempdir");
        let store = I18nVariantDeltaPatchStore::open(temp.path()).expect("open");
        let p1 = build_valid_patch(1, "patch-001");
        let r1 = store.save_snapshot(&p1).expect("save p1");
        assert_eq!(r1.snapshot_seq, 1);

        let p2 = build_valid_patch(2, "patch-002");
        let err = store
            .save_snapshot_with_fault(&p2, I18nVariantDeltaPatchFaultInjection::FailBeforeReplace)
            .expect_err("fail before replace");
        assert!(matches!(
            err,
            I18nVariantDeltaPatchStoreError::RolledBack { .. }
        ));
        assert_eq!(store.load_active().expect("active"), Some(p1.clone()));

        let err = store
            .save_snapshot_with_fault(
                &p2,
                I18nVariantDeltaPatchFaultInjection::SimulateHalfWriteCrash,
            )
            .expect_err("half write");
        assert!(matches!(
            err,
            I18nVariantDeltaPatchStoreError::CrashSimulated { .. }
        ));
        assert!(store.load_active().is_err());

        let outcome = store.load_active_safe().expect("safe load");
        assert_eq!(outcome.snapshot, Some(p1));
        let recovery = outcome.recovery.expect("recovery report");
        assert_eq!(
            recovery.source,
            I18nVariantDeltaPatchRecoverySource::BackupRestored
        );
        assert_eq!(recovery.quarantined_files.len(), 1);
    }
}
