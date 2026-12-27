//! Mod 锁文件快照与配置档绑定原子存储及有界历史回滚账本（Spec #293）。
//!
//! 本模块提供确定性、可审计、抗崩溃的 Mod 锁文件快照多世代存储与配置档绑定校验能力：
//! - 严格锁文件快照模式（[`ModLockfileSnapshot`]、[`ModLockfileEntry`]、[`ModLockfileActivePointer`]），
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version`、合法 `profile_id` 与
//!   `mod_id`/SemVer 校验、禁止重复 `mod_id`、按 `mod_id` 规范排序条目、域隔离 BLAKE3 锁文件指纹
//!   （`lockfile_blake3_hex`）与快照完整性摘要（`content_blake3_hex`）双重防篡改校验；
//! - 配置档绑定与漂移检测（[`verify_lockfile_profile_binding`]、[`ModLockfileBindingReport`]），
//!   精确识别配置档 ID/世代/内容摘要/锁文件指纹漂移以及条目缺失、多余、版本/启用/锁定状态漂移；
//! - 原子持久化、激活切换、有界世代历史裁剪（`max_history`）与按世代号回滚（[`ModLockfileStore`]），
//!   采用临时文件写入 + `sync_all` + `.bak` 备份 + 原子替换 + 回读校验机制；
//! - 确定性故障注入（[`ModLockfileFaultInjection`]：替换前失败、替换中自动回滚、半写崩溃残留）与
//!   幂等启动恢复（[`ModLockfileStore::recover`]），确保任意故障下原锁文件快照与激活指针 100% 完整无损；
//! - 规范 LF RON / JSON 往返解析与 `*_into(&mut String)` 复用缓冲零漂移导出接口，保证跨输入顺序与
//!   复用脏缓冲区均逐字节一致。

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
use crate::mod_profile_store::{ModProfileDocument, validate_profile_id};

/// Mod 锁文件快照文档当前支持的模式版本号。
pub const MOD_LOCKFILE_SCHEMA_VERSION: u32 = 1;

/// 激活锁文件指针文档当前支持的模式版本号。
pub const MOD_LOCKFILE_ACTIVE_SCHEMA_VERSION: u32 = 1;

/// 默认锁文件存储根目录名。
pub const MOD_LOCKFILE_STORE_DIR_NAME: &str = "mod_lockfiles";

/// 锁文件快照当前主文件子目录名。
pub const MOD_LOCKFILE_SNAPSHOTS_DIR_NAME: &str = "snapshots";

/// 锁文件世代历史快照子目录名。
pub const MOD_LOCKFILE_HISTORY_DIR_NAME: &str = "history";

/// 当前激活锁文件指针文件名。
pub const MOD_LOCKFILE_ACTIVE_FILE_NAME: &str = "active_lockfile.ron";

/// 锁文件快照文件标准扩展名。
pub const MOD_LOCKFILE_FILE_EXTENSION: &str = ".lockfile.ron";

/// 锁文件原子替换备份文件后缀。
pub const MOD_LOCKFILE_BACKUP_SUFFIX: &str = ".bak";

/// 锁文件原子写入临时文件后缀。
pub const MOD_LOCKFILE_TEMP_SUFFIX: &str = ".tmp";

/// 锁文件条目集合确定性指纹 BLAKE3 域隔离前缀。
pub const MOD_LOCKFILE_FINGERPRINT_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-lockfile-fingerprint:v1\0";

/// 锁文件快照文档内容完整性 BLAKE3 摘要域隔离前缀。
pub const MOD_LOCKFILE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-lockfile-snapshot:v1\0";

/// 激活锁文件指针完整性 BLAKE3 摘要域隔离前缀。
pub const MOD_LOCKFILE_ACTIVE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-lockfile-active-pointer:v1\0";

/// 单个锁文件快照允许的最大 Mod 条目数量。
pub const MOD_LOCKFILE_MAX_ENTRIES: usize = 256;

/// 默认有界历史快照保留上限。
pub const MOD_LOCKFILE_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史快照保留上限。
pub const MOD_LOCKFILE_MAX_HISTORY_LIMIT: usize = 256;

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// Mod 锁文件快照持久化存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModLockfileStoreError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型（如 `mod_lockfile_snapshot` 或 `mod_lockfile_active_pointer`）。
        kind: &'static str,
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 配置档标识符非法（空串、路径穿越、超长或包含非法字符）。
    InvalidProfileId {
        /// 原始非法标识符。
        profile_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 条目中的 `mod_id` 非法。
    InvalidModId {
        /// 原始非法 `mod_id`。
        mod_id: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 条目中的 `resolved_version` 不是合法 SemVer。
    InvalidModVersion {
        /// 所属 `mod_id`。
        mod_id: String,
        /// 原始非法版本号。
        version: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 锁文件快照内出现重复的 `mod_id`。
    DuplicateModId {
        /// 重复的 `mod_id`。
        mod_id: String,
    },
    /// 锁文件快照条目未按 `mod_id` 严格升序规范化排列。
    EntriesNotCanonical {
        /// 前一项 `mod_id`。
        previous_mod_id: String,
        /// 违反升序的 `mod_id`。
        out_of_order_mod_id: String,
    },
    /// 锁文件快照 Mod 条目数量超过上限。
    TooManyEntries {
        /// 实际条目数。
        count: usize,
        /// 允许的最大条目数。
        max_allowed: usize,
    },
    /// 逻辑世代号非法（必须 >= 1 或发生溢出）。
    InvalidGeneration {
        /// 字段名称（如 `generation` 或 `profile_generation`）。
        field: &'static str,
        /// 非法世代号。
        generation: u64,
    },
    /// 新保存的逻辑世代号未严格递增。
    NonMonotonicGeneration {
        /// 配置档标识符。
        profile_id: String,
        /// 当前磁盘上的世代号。
        current: u64,
        /// 提议保存的新世代号。
        proposed: u64,
    },
    /// 十六进制 BLAKE3 摘要格式非法。
    InvalidDigestHex {
        /// 字段名称。
        field: &'static str,
        /// 原始非法值。
        value: String,
    },
    /// 标签或扩展元数据字段非法。
    InvalidMetadataField {
        /// 字段名称。
        field: &'static str,
        /// 校验失败原因。
        reason: String,
    },
    /// 完整性校验、指纹或篡改检测失败。
    IntegrityMismatch {
        /// 校验上下文。
        context: String,
        /// 期望摘要或预期状态。
        expected: String,
        /// 实际计算摘要或实际状态。
        actual: String,
    },
    /// 关联配置档文档自身校验失败。
    ProfileValidationFailed {
        /// 配置档标识符。
        profile_id: String,
        /// 失败原因。
        reason: String,
    },
    /// 锁文件快照与目标配置档存在绑定漂移。
    ProfileBindingDrift {
        /// 配置档标识符。
        profile_id: String,
        /// 检测到的漂移条目数。
        drift_count: usize,
        /// 摘要说明。
        summary: String,
    },
    /// 目标锁文件快照不存在。
    SnapshotNotFound {
        /// 配置档标识符。
        profile_id: String,
    },
    /// 目标历史世代快照不存在。
    GenerationNotFound {
        /// 配置档标识符。
        profile_id: String,
        /// 目标世代号。
        generation: u64,
    },
    /// 历史快照上限配置超出允许范围。
    InvalidHistoryLimit {
        /// 请求的历史上限。
        max_history: usize,
        /// 允许的最大上限。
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
        /// 涉及配置档标识符。
        profile_id: String,
        /// 涉及文件路径。
        path: String,
        /// 故障原因。
        reason: String,
    },
    /// 故障注入模拟了进程半写崩溃，残留损坏目标与 `.bak` 备份等待 `recover()` 恢复。
    CrashSimulated {
        /// 操作名称。
        operation: &'static str,
        /// 涉及配置档标识符。
        profile_id: String,
        /// 涉及文件路径。
        path: String,
        /// 模拟崩溃原因。
        reason: String,
    },
    /// 崩溃恢复失败（例如主文件与 `.bak` 备份均损坏）。
    RecoveryFailed {
        /// 涉及文件路径。
        path: String,
        /// 失败原因。
        reason: String,
    },
    /// 文件系统 I/O 错误。
    Io {
        /// 操作名称。
        operation: &'static str,
        /// 涉及路径。
        path: String,
        /// 错误详情。
        message: String,
    },
}

impl ModLockfileStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    /// 返回稳定、可机读的错误分类码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => "MOD_LOCKFILE_UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidProfileId { .. } => "MOD_LOCKFILE_INVALID_PROFILE_ID",
            Self::InvalidModId { .. } => "MOD_LOCKFILE_INVALID_MOD_ID",
            Self::InvalidModVersion { .. } => "MOD_LOCKFILE_INVALID_MOD_VERSION",
            Self::DuplicateModId { .. } => "MOD_LOCKFILE_DUPLICATE_MOD_ID",
            Self::EntriesNotCanonical { .. } => "MOD_LOCKFILE_ENTRIES_NOT_CANONICAL",
            Self::TooManyEntries { .. } => "MOD_LOCKFILE_TOO_MANY_ENTRIES",
            Self::InvalidGeneration { .. } => "MOD_LOCKFILE_INVALID_GENERATION",
            Self::NonMonotonicGeneration { .. } => "MOD_LOCKFILE_NON_MONOTONIC_GENERATION",
            Self::InvalidDigestHex { .. } => "MOD_LOCKFILE_INVALID_DIGEST_HEX",
            Self::InvalidMetadataField { .. } => "MOD_LOCKFILE_INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "MOD_LOCKFILE_INTEGRITY_MISMATCH",
            Self::ProfileValidationFailed { .. } => "MOD_LOCKFILE_PROFILE_VALIDATION_FAILED",
            Self::ProfileBindingDrift { .. } => "MOD_LOCKFILE_PROFILE_BINDING_DRIFT",
            Self::SnapshotNotFound { .. } => "MOD_LOCKFILE_SNAPSHOT_NOT_FOUND",
            Self::GenerationNotFound { .. } => "MOD_LOCKFILE_GENERATION_NOT_FOUND",
            Self::InvalidHistoryLimit { .. } => "MOD_LOCKFILE_INVALID_HISTORY_LIMIT",
            Self::InvalidUtf8 { .. } => "MOD_LOCKFILE_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_LOCKFILE_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_LOCKFILE_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "MOD_LOCKFILE_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "MOD_LOCKFILE_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_LOCKFILE_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "MOD_LOCKFILE_RECOVERY_FAILED",
            Self::Io { .. } => "MOD_LOCKFILE_IO_ERROR",
        }
    }
}

impl fmt::Display for ModLockfileStoreError {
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
            Self::InvalidProfileId { profile_id, reason } => {
                write!(f, "invalid profile_id {profile_id:?}: {reason}")
            }
            Self::InvalidModId { mod_id, reason } => {
                write!(f, "invalid mod_id {mod_id:?}: {reason}")
            }
            Self::InvalidModVersion {
                mod_id,
                version,
                reason,
            } => write!(
                f,
                "invalid resolved_version {version:?} for mod {mod_id:?}: {reason}"
            ),
            Self::DuplicateModId { mod_id } => {
                write!(f, "duplicate mod_id {mod_id:?} in mod lockfile snapshot")
            }
            Self::EntriesNotCanonical {
                previous_mod_id,
                out_of_order_mod_id,
            } => write!(
                f,
                "lockfile entries are not canonically sorted by mod_id: {previous_mod_id:?} precedes {out_of_order_mod_id:?}"
            ),
            Self::TooManyEntries { count, max_allowed } => write!(
                f,
                "mod lockfile entry count {count} exceeds maximum allowed {max_allowed}"
            ),
            Self::InvalidGeneration { field, generation } => {
                write!(f, "invalid {field} {generation} (must be >= 1)")
            }
            Self::NonMonotonicGeneration {
                profile_id,
                current,
                proposed,
            } => write!(
                f,
                "non-monotonic lockfile generation for profile {profile_id:?}: current={current}, proposed={proposed}"
            ),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid 64-char lowercase BLAKE3 hex in {field}: {value:?}"
            ),
            Self::InvalidMetadataField { field, reason } => {
                write!(f, "invalid metadata field {field}: {reason}")
            }
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected {expected}, got {actual}"
            ),
            Self::ProfileValidationFailed { profile_id, reason } => write!(
                f,
                "bound mod profile {profile_id:?} failed validation: {reason}"
            ),
            Self::ProfileBindingDrift {
                profile_id,
                drift_count,
                summary,
            } => write!(
                f,
                "lockfile binding drift for profile {profile_id:?} ({drift_count} issue(s)): {summary}"
            ),
            Self::SnapshotNotFound { profile_id } => {
                write!(
                    f,
                    "mod lockfile snapshot for profile {profile_id:?} not found"
                )
            }
            Self::GenerationNotFound {
                profile_id,
                generation,
            } => write!(
                f,
                "historical lockfile generation {generation} not found for profile {profile_id:?}"
            ),
            Self::InvalidHistoryLimit {
                max_history,
                max_allowed,
            } => write!(
                f,
                "max_history {max_history} exceeds maximum allowed {max_allowed}"
            ),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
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
                profile_id,
                path,
                reason,
            } => write!(
                f,
                "{operation} for profile {profile_id:?} rolled back on {path}: {reason}"
            ),
            Self::CrashSimulated {
                operation,
                profile_id,
                path,
                reason,
            } => write!(
                f,
                "simulated half-write crash during {operation} for profile {profile_id:?} on {path}: {reason}"
            ),
            Self::RecoveryFailed { path, reason } => {
                write!(f, "crash recovery failed for {path}: {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on {path}: {message}"),
        }
    }
}

impl std::error::Error for ModLockfileStoreError {}

/// 单个 Mod 在锁文件快照中的解析锁定条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileEntry {
    /// 唯一 Mod 标识符。
    pub mod_id: String,
    /// 实际解析锁定的 SemVer 版本号。
    pub resolved_version: String,
    /// 该 Mod 在锁定快照中是否启用。
    pub enabled: bool,
    /// 该 Mod 是否锁定版本（禁止自动升级）。
    pub pinned: bool,
    /// Mod 清单文件 BLAKE3 摘要（64 字符小写十六进制）。
    pub manifest_blake3_hex: String,
    /// Mod VFS 资源树 BLAKE3 摘要（64 字符小写十六进制）。
    pub vfs_blake3_hex: String,
}

impl ModLockfileEntry {
    /// 构造并校验单个 [`ModLockfileEntry`]。
    ///
    /// # Errors
    ///
    /// 当 `mod_id`、`resolved_version` 或任意 BLAKE3 摘要非法时返回 [`ModLockfileStoreError`]。
    pub fn new(
        mod_id: impl Into<String>,
        resolved_version: impl Into<String>,
        enabled: bool,
        pinned: bool,
        manifest_blake3_hex: impl Into<String>,
        vfs_blake3_hex: impl Into<String>,
    ) -> Result<Self, ModLockfileStoreError> {
        let entry = Self {
            mod_id: mod_id.into(),
            resolved_version: resolved_version.into(),
            enabled,
            pinned,
            manifest_blake3_hex: manifest_blake3_hex.into(),
            vfs_blake3_hex: vfs_blake3_hex.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验锁文件条目字段合法性。
    ///
    /// # Errors
    ///
    /// 当 `mod_id`、`resolved_version` 或摘要格式非法时返回 [`ModLockfileStoreError`]。
    pub fn validate(&self) -> Result<(), ModLockfileStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| ModLockfileStoreError::InvalidModId {
            mod_id: self.mod_id.clone(),
            reason: err.to_string(),
        })?;
        validate_mod_version(&self.resolved_version).map_err(|err| {
            ModLockfileStoreError::InvalidModVersion {
                mod_id: self.mod_id.clone(),
                version: self.resolved_version.clone(),
                reason: err.to_string(),
            }
        })?;
        validate_digest_hex("manifest_blake3_hex", &self.manifest_blake3_hex)?;
        validate_digest_hex("vfs_blake3_hex", &self.vfs_blake3_hex)?;
        Ok(())
    }
}

#[derive(Serialize)]
struct ModLockfileFingerprintPayload<'a> {
    schema_version: u32,
    profile_id: &'a str,
    entries: &'a [ModLockfileEntry],
}

#[derive(Serialize)]
struct ModLockfileSnapshotContentPayload<'a> {
    schema_version: u32,
    profile_id: &'a str,
    profile_generation: u64,
    profile_content_blake3_hex: &'a str,
    generation: u64,
    entries: &'a [ModLockfileEntry],
    lockfile_blake3_hex: &'a str,
    tags: &'a BTreeSet<String>,
    metadata: &'a BTreeMap<String, String>,
}

/// 严格版本的 Mod 锁文件快照文档（含配置档绑定、规范化条目集合、确定性指纹与世代号）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileSnapshot {
    /// 文档模式版本号。
    pub schema_version: u32,
    /// 绑定的配置档唯一标识符。
    pub profile_id: String,
    /// 绑定的配置档逻辑世代号（>= 1）。
    pub profile_generation: u64,
    /// 绑定的配置档内容 BLAKE3 摘要（64 字符小写十六进制）。
    pub profile_content_blake3_hex: String,
    /// 单调递增的锁文件快照世代号（从 1 开始）。
    pub generation: u64,
    /// 按 `mod_id` 严格升序排列的锁定 Mod 条目集合（禁止重复 `mod_id`）。
    pub entries: Vec<ModLockfileEntry>,
    /// 域隔离 BLAKE3 锁文件条目集合确定性指纹（64 字符小写十六进制）。
    pub lockfile_blake3_hex: String,
    /// 规范排序的标签集合。
    pub tags: BTreeSet<String>,
    /// 规范排序的扩展键值元数据。
    pub metadata: BTreeMap<String, String>,
    /// 文档内建域隔离 BLAKE3 内容完整性校验摘要（64 字符小写十六进制）。
    pub content_blake3_hex: String,
}

impl ModLockfileSnapshot {
    /// 创建新的 [`ModLockfileSnapshot`]，自动按 `mod_id` 规范化排序条目并计算双层 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当任意字段非法、存在重复 `mod_id` 或校验失败时返回 [`ModLockfileStoreError`]。
    pub fn new(
        profile_id: impl Into<String>,
        profile_generation: u64,
        profile_content_blake3_hex: impl Into<String>,
        generation: u64,
        entries: Vec<ModLockfileEntry>,
    ) -> Result<Self, ModLockfileStoreError> {
        Self::with_metadata(
            profile_id,
            profile_generation,
            profile_content_blake3_hex,
            generation,
            entries,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 创建包含标签与扩展元数据的 [`ModLockfileSnapshot`]，自动规范化排序条目并计算摘要。
    ///
    /// # Errors
    ///
    /// 当任意字段非法、存在重复 `mod_id` 或校验失败时返回 [`ModLockfileStoreError`]。
    pub fn with_metadata(
        profile_id: impl Into<String>,
        profile_generation: u64,
        profile_content_blake3_hex: impl Into<String>,
        generation: u64,
        mut entries: Vec<ModLockfileEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModLockfileStoreError> {
        // 先检测重复 mod_id 再按 mod_id 规范升序排列，确保跨输入顺序逐字节确定性。
        let mut seen = BTreeSet::new();
        for entry in &entries {
            entry.validate()?;
            if !seen.insert(entry.mod_id.as_str()) {
                return Err(ModLockfileStoreError::DuplicateModId {
                    mod_id: entry.mod_id.clone(),
                });
            }
        }
        entries.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));

        let mut snapshot = Self {
            schema_version: MOD_LOCKFILE_SCHEMA_VERSION,
            profile_id: profile_id.into(),
            profile_generation,
            profile_content_blake3_hex: profile_content_blake3_hex.into(),
            generation,
            entries,
            lockfile_blake3_hex: String::new(),
            tags,
            metadata,
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.lockfile_blake3_hex = snapshot.compute_lockfile_blake3_hex()?;
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex()?;
        Ok(snapshot)
    }

    /// 基于已校验的 [`ModProfileDocument`] 构造绑定该配置档的锁文件快照。
    ///
    /// # Errors
    ///
    /// 当配置档文档校验失败或锁文件条目/元数据非法时返回 [`ModLockfileStoreError`]。
    pub fn from_profile(
        profile: &ModProfileDocument,
        generation: u64,
        entries: Vec<ModLockfileEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModLockfileStoreError> {
        profile
            .validate()
            .map_err(|err| ModLockfileStoreError::ProfileValidationFailed {
                profile_id: profile.profile_id.clone(),
                reason: err.to_string(),
            })?;
        Self::with_metadata(
            profile.profile_id.clone(),
            profile.generation,
            profile.content_blake3_hex.clone(),
            generation,
            entries,
            tags,
            metadata,
        )
    }

    /// 基于当前快照创建下一逻辑世代的快照草稿（`generation + 1` 并重算双层摘要）。
    ///
    /// # Errors
    ///
    /// 当世代号溢出或新字段校验失败时返回 [`ModLockfileStoreError`]。
    pub fn next_generation(
        &self,
        profile_generation: u64,
        profile_content_blake3_hex: impl Into<String>,
        entries: Vec<ModLockfileEntry>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModLockfileStoreError> {
        let next_gen =
            self.generation
                .checked_add(1)
                .ok_or(ModLockfileStoreError::InvalidGeneration {
                    field: "generation",
                    generation: self.generation,
                })?;
        Self::with_metadata(
            self.profile_id.clone(),
            profile_generation,
            profile_content_blake3_hex,
            next_gen,
            entries,
            tags,
            metadata,
        )
    }

    /// 计算域隔离的 32 字节锁文件条目集合确定性指纹。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或规范编码失败时返回 [`ModLockfileStoreError`]。
    pub fn compute_lockfile_digest(&self) -> Result<[u8; 32], ModLockfileStoreError> {
        self.validate_fields()?;
        let payload = ModLockfileFingerprintPayload {
            schema_version: self.schema_version,
            profile_id: &self.profile_id,
            entries: &self.entries,
        };
        let encoded =
            ron::ser::to_string_pretty(&payload, canonical_pretty_config()).map_err(|err| {
                ModLockfileStoreError::RonCodec {
                    context: String::from("ModLockfileSnapshot::compute_lockfile_digest"),
                    message: err.to_string(),
                }
            })?;
        Ok(compute_domain_digest(
            MOD_LOCKFILE_FINGERPRINT_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    /// 计算域隔离的 64 字符小写十六进制锁文件指纹。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或编码失败时返回 [`ModLockfileStoreError`]。
    pub fn compute_lockfile_blake3_hex(&self) -> Result<String, ModLockfileStoreError> {
        let digest = self.compute_lockfile_digest()?;
        Ok(encode_hex(&digest))
    }

    /// 计算域隔离的 32 字节快照完整内容 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或规范编码失败时返回 [`ModLockfileStoreError`]。
    pub fn compute_content_digest(&self) -> Result<[u8; 32], ModLockfileStoreError> {
        self.validate_fields()?;
        validate_digest_hex("lockfile_blake3_hex", &self.lockfile_blake3_hex)?;
        let payload = ModLockfileSnapshotContentPayload {
            schema_version: self.schema_version,
            profile_id: &self.profile_id,
            profile_generation: self.profile_generation,
            profile_content_blake3_hex: &self.profile_content_blake3_hex,
            generation: self.generation,
            entries: &self.entries,
            lockfile_blake3_hex: &self.lockfile_blake3_hex,
            tags: &self.tags,
            metadata: &self.metadata,
        };
        let encoded =
            ron::ser::to_string_pretty(&payload, canonical_pretty_config()).map_err(|err| {
                ModLockfileStoreError::RonCodec {
                    context: String::from("ModLockfileSnapshot::compute_content_digest"),
                    message: err.to_string(),
                }
            })?;
        Ok(compute_domain_digest(
            MOD_LOCKFILE_SNAPSHOT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    /// 计算域隔离的 64 字符小写十六进制快照内容完整性摘要。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或编码失败时返回 [`ModLockfileStoreError`]。
    pub fn compute_content_blake3_hex(&self) -> Result<String, ModLockfileStoreError> {
        let digest = self.compute_content_digest()?;
        Ok(encode_hex(&digest))
    }

    /// 校验快照所有语义约束、`lockfile_blake3_hex` 指纹及 `content_blake3_hex` 完整性。
    ///
    /// # Errors
    ///
    /// 当任意字段非法、条目未规范排序、存在重复 `mod_id` 或任意摘要不匹配时返回 [`ModLockfileStoreError`]。
    pub fn validate(&self) -> Result<(), ModLockfileStoreError> {
        self.validate_fields()?;
        validate_digest_hex("lockfile_blake3_hex", &self.lockfile_blake3_hex)?;
        let actual_lockfile = self.compute_lockfile_blake3_hex()?;
        if actual_lockfile != self.lockfile_blake3_hex {
            return Err(ModLockfileStoreError::IntegrityMismatch {
                context: format!(
                    "mod lockfile fingerprint for {:?} gen {}",
                    self.profile_id, self.generation
                ),
                expected: self.lockfile_blake3_hex.clone(),
                actual: actual_lockfile,
            });
        }
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(ModLockfileStoreError::IntegrityMismatch {
                context: format!(
                    "mod lockfile snapshot {:?} gen {}",
                    self.profile_id, self.generation
                ),
                expected: self.content_blake3_hex.clone(),
                actual: actual_content,
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModLockfileStoreError> {
        if self.schema_version != MOD_LOCKFILE_SCHEMA_VERSION {
            return Err(ModLockfileStoreError::UnsupportedSchemaVersion {
                kind: "mod_lockfile_snapshot",
                found: self.schema_version,
                expected: MOD_LOCKFILE_SCHEMA_VERSION,
            });
        }
        validate_lockfile_profile_id(&self.profile_id)?;
        if self.profile_generation == 0 {
            return Err(ModLockfileStoreError::InvalidGeneration {
                field: "profile_generation",
                generation: self.profile_generation,
            });
        }
        validate_digest_hex(
            "profile_content_blake3_hex",
            &self.profile_content_blake3_hex,
        )?;
        if self.generation == 0 {
            return Err(ModLockfileStoreError::InvalidGeneration {
                field: "generation",
                generation: self.generation,
            });
        }
        if self.entries.len() > MOD_LOCKFILE_MAX_ENTRIES {
            return Err(ModLockfileStoreError::TooManyEntries {
                count: self.entries.len(),
                max_allowed: MOD_LOCKFILE_MAX_ENTRIES,
            });
        }
        let mut seen = BTreeSet::new();
        let mut prev_id: Option<&str> = None;
        for entry in &self.entries {
            entry.validate()?;
            if !seen.insert(entry.mod_id.as_str()) {
                return Err(ModLockfileStoreError::DuplicateModId {
                    mod_id: entry.mod_id.clone(),
                });
            }
            if let Some(prev) = prev_id
                && entry.mod_id.as_str() < prev
            {
                return Err(ModLockfileStoreError::EntriesNotCanonical {
                    previous_mod_id: prev.to_owned(),
                    out_of_order_mod_id: entry.mod_id.clone(),
                });
            }
            prev_id = Some(entry.mod_id.as_str());
        }
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    /// 统计当前锁文件快照中处于启用状态的 Mod 数量。
    #[must_use]
    pub fn enabled_mod_count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.enabled).count()
    }

    /// 导出规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`ModLockfileStoreError`]。
    pub fn to_canonical_ron(&self) -> Result<String, ModLockfileStoreError> {
        to_canonical_mod_lockfile_ron(self)
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`ModLockfileStoreError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModLockfileStoreError> {
        to_canonical_mod_lockfile_ron_into(self, out)
    }

    /// 导出规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModLockfileStoreError`]。
    pub fn to_canonical_json(&self) -> Result<String, ModLockfileStoreError> {
        to_canonical_mod_lockfile_json(self)
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModLockfileStoreError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), ModLockfileStoreError> {
        to_canonical_mod_lockfile_json_into(self, out)
    }
}

/// 锁文件快照与配置档之间的绑定漂移类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModLockfileDriftKind {
    /// 配置档标识符不匹配。
    ProfileIdMismatch,
    /// 配置档世代号漂移。
    ProfileGenerationDrift,
    /// 配置档内容完整性摘要漂移。
    ProfileContentDigestDrift,
    /// 配置档记录的 `lockfile_blake3_hex` 与快照指纹不一致。
    ProfileLockfileDigestMismatch,
    /// 配置档中的 Mod 在锁文件快照中缺失。
    MissingLockedMod,
    /// 锁文件快照中存在配置档未声明的多余 Mod。
    ExtraLockedMod,
    /// 同一 Mod 的声明版本与锁文件解析版本不一致。
    ModVersionDrift,
    /// 同一 Mod 的启用状态不一致。
    ModEnabledStateDrift,
    /// 同一 Mod 的版本锁定状态不一致。
    ModPinnedStateDrift,
}

/// 单条配置档与锁文件绑定漂移诊断项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileDriftItem {
    /// 漂移分类。
    pub kind: ModLockfileDriftKind,
    /// 关联的 `mod_id`（文档级绑定漂移时为 `None`）。
    pub mod_id: Option<String>,
    /// 期望值（通常来自配置档）。
    pub expected: String,
    /// 实际值（来自锁文件快照）。
    pub actual: String,
}

/// 锁文件快照与配置档绑定校验结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileBindingReport {
    /// 配置档标识符。
    pub profile_id: String,
    /// 配置档世代号。
    pub profile_generation: u64,
    /// 锁文件快照世代号。
    pub lockfile_generation: u64,
    /// 锁文件快照与配置档是否完全一致无漂移。
    pub is_bound: bool,
    /// 检测到的所有漂移项（确定性顺序）。
    pub drifts: Vec<ModLockfileDriftItem>,
}

/// 校验 [`ModLockfileSnapshot`] 与 [`ModProfileDocument`] 之间的绑定一致性与漂移状态。
///
/// # Errors
///
/// 当锁文件快照自身完整性校验失败或配置档文档自身校验失败时返回 [`ModLockfileStoreError`]。
pub fn verify_lockfile_profile_binding(
    snapshot: &ModLockfileSnapshot,
    profile: &ModProfileDocument,
) -> Result<ModLockfileBindingReport, ModLockfileStoreError> {
    snapshot.validate()?;
    profile
        .validate()
        .map_err(|err| ModLockfileStoreError::ProfileValidationFailed {
            profile_id: profile.profile_id.clone(),
            reason: err.to_string(),
        })?;

    let mut drifts = Vec::new();
    if snapshot.profile_id != profile.profile_id {
        drifts.push(ModLockfileDriftItem {
            kind: ModLockfileDriftKind::ProfileIdMismatch,
            mod_id: None,
            expected: profile.profile_id.clone(),
            actual: snapshot.profile_id.clone(),
        });
    }
    if snapshot.profile_generation != profile.generation {
        drifts.push(ModLockfileDriftItem {
            kind: ModLockfileDriftKind::ProfileGenerationDrift,
            mod_id: None,
            expected: profile.generation.to_string(),
            actual: snapshot.profile_generation.to_string(),
        });
    }
    if snapshot.profile_content_blake3_hex != profile.content_blake3_hex {
        drifts.push(ModLockfileDriftItem {
            kind: ModLockfileDriftKind::ProfileContentDigestDrift,
            mod_id: None,
            expected: profile.content_blake3_hex.clone(),
            actual: snapshot.profile_content_blake3_hex.clone(),
        });
    }
    if let Some(expected_lockfile) = &profile.lockfile_blake3_hex
        && expected_lockfile != &snapshot.lockfile_blake3_hex
    {
        drifts.push(ModLockfileDriftItem {
            kind: ModLockfileDriftKind::ProfileLockfileDigestMismatch,
            mod_id: None,
            expected: expected_lockfile.clone(),
            actual: snapshot.lockfile_blake3_hex.clone(),
        });
    }

    let mut profile_mods = BTreeMap::new();
    for entry in &profile.entries {
        profile_mods.insert(entry.mod_id.as_str(), entry);
    }
    let mut lock_mods = BTreeMap::new();
    for entry in &snapshot.entries {
        lock_mods.insert(entry.mod_id.as_str(), entry);
    }

    for (mod_id, p_entry) in &profile_mods {
        match lock_mods.get(mod_id) {
            None => {
                drifts.push(ModLockfileDriftItem {
                    kind: ModLockfileDriftKind::MissingLockedMod,
                    mod_id: Some((*mod_id).to_owned()),
                    expected: p_entry.declared_version.clone(),
                    actual: String::from("<missing>"),
                });
            }
            Some(l_entry) => {
                if p_entry.declared_version != l_entry.resolved_version {
                    drifts.push(ModLockfileDriftItem {
                        kind: ModLockfileDriftKind::ModVersionDrift,
                        mod_id: Some((*mod_id).to_owned()),
                        expected: p_entry.declared_version.clone(),
                        actual: l_entry.resolved_version.clone(),
                    });
                }
                if p_entry.enabled != l_entry.enabled {
                    drifts.push(ModLockfileDriftItem {
                        kind: ModLockfileDriftKind::ModEnabledStateDrift,
                        mod_id: Some((*mod_id).to_owned()),
                        expected: p_entry.enabled.to_string(),
                        actual: l_entry.enabled.to_string(),
                    });
                }
                if p_entry.pinned != l_entry.pinned {
                    drifts.push(ModLockfileDriftItem {
                        kind: ModLockfileDriftKind::ModPinnedStateDrift,
                        mod_id: Some((*mod_id).to_owned()),
                        expected: p_entry.pinned.to_string(),
                        actual: l_entry.pinned.to_string(),
                    });
                }
            }
        }
    }
    for (mod_id, l_entry) in &lock_mods {
        if !profile_mods.contains_key(mod_id) {
            drifts.push(ModLockfileDriftItem {
                kind: ModLockfileDriftKind::ExtraLockedMod,
                mod_id: Some((*mod_id).to_owned()),
                expected: String::from("<absent>"),
                actual: l_entry.resolved_version.clone(),
            });
        }
    }

    Ok(ModLockfileBindingReport {
        profile_id: profile.profile_id.clone(),
        profile_generation: profile.generation,
        lockfile_generation: snapshot.generation,
        is_bound: drifts.is_empty(),
        drifts,
    })
}

#[derive(Serialize)]
struct ModLockfileActivePointerPayload<'a> {
    schema_version: u32,
    active_profile_id: &'a str,
    active_generation: u64,
    lockfile_blake3_hex: &'a str,
    snapshot_content_blake3_hex: &'a str,
}

/// 当前激活锁文件快照的防篡改指针文档。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileActivePointer {
    /// 指针文档模式版本号。
    pub schema_version: u32,
    /// 当前激活的 `profile_id`。
    pub active_profile_id: String,
    /// 激活锁文件快照对应的逻辑世代号。
    pub active_generation: u64,
    /// 激活锁文件条目集合确定性指纹。
    pub lockfile_blake3_hex: String,
    /// 激活锁文件快照的内容 BLAKE3 摘要。
    pub snapshot_content_blake3_hex: String,
    /// 指针自身域隔离 BLAKE3 完整性摘要。
    pub pointer_blake3_hex: String,
}

impl ModLockfileActivePointer {
    /// 基于已校验的 [`ModLockfileSnapshot`] 构造激活指针。
    ///
    /// # Errors
    ///
    /// 当锁文件快照校验失败时返回 [`ModLockfileStoreError`]。
    pub fn from_snapshot(snapshot: &ModLockfileSnapshot) -> Result<Self, ModLockfileStoreError> {
        snapshot.validate()?;
        let mut ptr = Self {
            schema_version: MOD_LOCKFILE_ACTIVE_SCHEMA_VERSION,
            active_profile_id: snapshot.profile_id.clone(),
            active_generation: snapshot.generation,
            lockfile_blake3_hex: snapshot.lockfile_blake3_hex.clone(),
            snapshot_content_blake3_hex: snapshot.content_blake3_hex.clone(),
            pointer_blake3_hex: String::new(),
        };
        ptr.pointer_blake3_hex = ptr.compute_pointer_blake3_hex()?;
        Ok(ptr)
    }

    /// 计算指针域隔离 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当字段非法或编码失败时返回 [`ModLockfileStoreError`]。
    pub fn compute_pointer_blake3_hex(&self) -> Result<String, ModLockfileStoreError> {
        self.validate_fields()?;
        let payload = ModLockfileActivePointerPayload {
            schema_version: self.schema_version,
            active_profile_id: &self.active_profile_id,
            active_generation: self.active_generation,
            lockfile_blake3_hex: &self.lockfile_blake3_hex,
            snapshot_content_blake3_hex: &self.snapshot_content_blake3_hex,
        };
        let encoded =
            ron::ser::to_string_pretty(&payload, canonical_pretty_config()).map_err(|err| {
                ModLockfileStoreError::RonCodec {
                    context: String::from("ModLockfileActivePointer::compute_pointer_blake3_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(MOD_LOCKFILE_ACTIVE_DIGEST_DOMAIN, encoded.as_bytes());
        Ok(encode_hex(&digest))
    }

    /// 校验指针字段与 `pointer_blake3_hex` 完整性。
    ///
    /// # Errors
    ///
    /// 当版本不受支持、字段非法或完整性不匹配时返回 [`ModLockfileStoreError`]。
    pub fn validate(&self) -> Result<(), ModLockfileStoreError> {
        self.validate_fields()?;
        validate_digest_hex("pointer_blake3_hex", &self.pointer_blake3_hex)?;
        let actual = self.compute_pointer_blake3_hex()?;
        if actual != self.pointer_blake3_hex {
            return Err(ModLockfileStoreError::IntegrityMismatch {
                context: String::from("active_lockfile pointer"),
                expected: self.pointer_blake3_hex.clone(),
                actual,
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModLockfileStoreError> {
        if self.schema_version != MOD_LOCKFILE_ACTIVE_SCHEMA_VERSION {
            return Err(ModLockfileStoreError::UnsupportedSchemaVersion {
                kind: "mod_lockfile_active_pointer",
                found: self.schema_version,
                expected: MOD_LOCKFILE_ACTIVE_SCHEMA_VERSION,
            });
        }
        validate_lockfile_profile_id(&self.active_profile_id)?;
        if self.active_generation == 0 {
            return Err(ModLockfileStoreError::InvalidGeneration {
                field: "active_generation",
                generation: self.active_generation,
            });
        }
        validate_digest_hex("lockfile_blake3_hex", &self.lockfile_blake3_hex)?;
        validate_digest_hex(
            "snapshot_content_blake3_hex",
            &self.snapshot_content_blake3_hex,
        )?;
        Ok(())
    }
}

/// 锁文件存储引擎配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModLockfileStoreConfig {
    /// 每个配置档保留的历史世代锁文件快照最大数量（`0..=MOD_LOCKFILE_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
}

impl Default for ModLockfileStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_LOCKFILE_DEFAULT_MAX_HISTORY,
        }
    }
}

impl ModLockfileStoreConfig {
    /// 校验存储配置合法性。
    ///
    /// # Errors
    ///
    /// 当 `max_history` 超过 [`MOD_LOCKFILE_MAX_HISTORY_LIMIT`] 时返回 [`ModLockfileStoreError::InvalidHistoryLimit`]。
    pub const fn validate(&self) -> Result<(), ModLockfileStoreError> {
        if self.max_history > MOD_LOCKFILE_MAX_HISTORY_LIMIT {
            return Err(ModLockfileStoreError::InvalidHistoryLimit {
                max_history: self.max_history,
                max_allowed: MOD_LOCKFILE_MAX_HISTORY_LIMIT,
            });
        }
        Ok(())
    }
}

/// 原子持久化与激活切换的确定性故障注入点。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModLockfileFaultInjection {
    /// 不注入任何故障。
    #[default]
    None,
    /// 在临时文件落盘后、原子替换目标锁文件前注入故障（自动清理临时文件，原文件无损）。
    FailBeforeReplace,
    /// 在生成 `.bak` 备份后、替换目标锁文件期间注入故障（自动从 `.bak` 恢复并清理残留）。
    FailDuringReplaceRollback,
    /// 模拟写盘半写崩溃：保留 `.bak` 有效备份、向目标文件写入截断损坏字节并残留 `.tmp` 文件，
    /// 等待调用 [`ModLockfileStore::recover`] 幂等恢复。
    SimulateHalfWriteCrash,
    /// 在替换 `active_lockfile.ron` 前注入故障（原激活指针不受影响）。
    FailBeforeActivePointerReplace,
    /// 模拟替换 `active_lockfile.ron` 期间半写崩溃：保留 `active_lockfile.ron.bak` 有效备份、
    /// 将 `active_lockfile.ron` 写为截断损坏内容并残留 `.tmp` 文件，等待 [`ModLockfileStore::recover`] 恢复。
    SimulateActivePointerHalfWriteCrash,
}

/// 锁文件快照保存结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileSaveReport {
    /// 保存的配置档标识符。
    pub profile_id: String,
    /// 之前磁盘上的世代号（新建快照时为 `None`）。
    pub previous_generation: Option<u64>,
    /// 本次保存的新世代号。
    pub saved_generation: u64,
    /// 锁文件条目集合确定性指纹。
    pub lockfile_blake3_hex: String,
    /// 快照内容完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 是否将上一世代归档至历史目录。
    pub archived_previous_generation: bool,
    /// 因超出 `max_history` 被清理的旧世代号列表（升序）。
    pub pruned_generations: Vec<u64>,
    /// 若该配置档锁文件当前处于激活状态，是否同步更新了激活指针。
    pub active_pointer_updated: bool,
}

/// 锁文件快照世代回滚结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileRollbackReport {
    /// 配置档标识符。
    pub profile_id: String,
    /// 回滚前的当前世代号。
    pub previous_generation: u64,
    /// 从哪个历史世代号恢复内容。
    pub restored_from_generation: u64,
    /// 回滚后写入的新单调世代号（`previous_generation + 1`）。
    pub new_generation: u64,
    /// 回滚后的完整锁文件快照。
    pub snapshot: ModLockfileSnapshot,
    /// 若该配置档锁文件为当前激活项，是否同步更新了激活指针。
    pub active_pointer_updated: bool,
}

/// 锁文件快照列表摘要项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileSummary {
    /// 配置档标识符。
    pub profile_id: String,
    /// 绑定的配置档世代号。
    pub profile_generation: u64,
    /// 当前锁文件逻辑世代号。
    pub generation: u64,
    /// 锁定 Mod 总条目数。
    pub entry_count: usize,
    /// 已启用 Mod 数量。
    pub enabled_count: usize,
    /// 当前锁文件确定性指纹。
    pub lockfile_blake3_hex: String,
    /// 当前快照内容完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 是否为当前激活锁文件快照。
    pub is_active: bool,
}

/// 启动崩溃恢复报告。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModLockfileRecoveryReport {
    /// 已清理的残留 `.tmp` 文件路径列表（字典序）。
    pub removed_temp_files: Vec<String>,
    /// 从 `.bak` 备份恢复的配置档标识符列表（字典序）。
    pub restored_snapshots: Vec<String>,
    /// 主文件健康但清理掉的多余 `.bak` 备份路径列表（字典序）。
    pub cleaned_backups: Vec<String>,
    /// 首次新建时半写损坏且无 `.bak` 备份而被清理的文件路径列表（字典序）。
    pub removed_corrupted_new_files: Vec<String>,
    /// 是否从 `active_lockfile.ron.bak` 恢复了激活指针。
    pub active_pointer_restored: bool,
}

impl ModLockfileRecoveryReport {
    /// 若本次恢复执行了任何清理或回滚动作则返回 `true`。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.restored_snapshots.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.removed_corrupted_new_files.is_empty()
            || self.active_pointer_restored
    }
}

/// Mod 锁文件快照原子持久化与有界历史回滚存储引擎。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileStore {
    root: PathBuf,
    config: ModLockfileStoreConfig,
}

impl ModLockfileStore {
    /// 使用默认配置（`max_history = 16`）构造存储引擎。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: ModLockfileStoreConfig::default(),
        }
    }

    /// 使用自定义配置构造存储引擎。
    ///
    /// # Errors
    ///
    /// 当 `config.max_history` 超出允许范围时返回 [`ModLockfileStoreError::InvalidHistoryLimit`]。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: ModLockfileStoreConfig,
    ) -> Result<Self, ModLockfileStoreError> {
        config.validate()?;
        Ok(Self {
            root: root.into(),
            config,
        })
    }

    /// 返回存储根目录路径。
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 返回当前存储配置。
    #[must_use]
    pub const fn config(&self) -> ModLockfileStoreConfig {
        self.config
    }

    /// 返回锁文件快照主文件子目录路径。
    #[must_use]
    pub fn snapshots_dir(&self) -> PathBuf {
        self.root.join(MOD_LOCKFILE_SNAPSHOTS_DIR_NAME)
    }

    /// 返回历史世代快照子目录路径。
    #[must_use]
    pub fn history_root_dir(&self) -> PathBuf {
        self.root.join(MOD_LOCKFILE_HISTORY_DIR_NAME)
    }

    /// 返回当前激活锁文件指针文件路径。
    #[must_use]
    pub fn active_pointer_path(&self) -> PathBuf {
        self.root.join(MOD_LOCKFILE_ACTIVE_FILE_NAME)
    }

    /// 返回指定配置档当前锁文件快照主文件路径。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法时返回 [`ModLockfileStoreError::InvalidProfileId`]。
    pub fn snapshot_path(&self, profile_id: &str) -> Result<PathBuf, ModLockfileStoreError> {
        validate_lockfile_profile_id(profile_id)?;
        Ok(self
            .snapshots_dir()
            .join(format!("{profile_id}{MOD_LOCKFILE_FILE_EXTENSION}")))
    }

    /// 返回指定配置档锁文件快照的 `.bak` 备份文件路径。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法时返回 [`ModLockfileStoreError::InvalidProfileId`]。
    pub fn snapshot_backup_path(&self, profile_id: &str) -> Result<PathBuf, ModLockfileStoreError> {
        let primary = self.snapshot_path(profile_id)?;
        Ok(backup_path_for(&primary))
    }

    /// 返回指定配置档的历史快照目录路径。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法时返回 [`ModLockfileStoreError::InvalidProfileId`]。
    pub fn snapshot_history_dir(&self, profile_id: &str) -> Result<PathBuf, ModLockfileStoreError> {
        validate_lockfile_profile_id(profile_id)?;
        Ok(self.history_root_dir().join(profile_id))
    }

    /// 返回指定配置档某一历史世代锁文件快照的文件路径。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法或 `generation == 0` 时返回 [`ModLockfileStoreError`]。
    pub fn snapshot_history_path(
        &self,
        profile_id: &str,
        generation: u64,
    ) -> Result<PathBuf, ModLockfileStoreError> {
        validate_lockfile_profile_id(profile_id)?;
        if generation == 0 {
            return Err(ModLockfileStoreError::InvalidGeneration {
                field: "generation",
                generation,
            });
        }
        Ok(self
            .snapshot_history_dir(profile_id)?
            .join(format!("gen_{generation:020}{MOD_LOCKFILE_FILE_EXTENSION}")))
    }

    /// 原子保存锁文件快照（不注入故障）。
    ///
    /// # Errors
    ///
    /// 当快照校验失败、世代号未严格递增或磁盘 I/O 失败时返回 [`ModLockfileStoreError`]。
    pub fn save_snapshot(
        &self,
        snapshot: &ModLockfileSnapshot,
    ) -> Result<ModLockfileSaveReport, ModLockfileStoreError> {
        self.save_snapshot_with_fault(snapshot, ModLockfileFaultInjection::None)
    }

    /// 先校验锁文件快照与目标配置档严格绑定无漂移，再原子保存（不注入故障）。
    ///
    /// # Errors
    ///
    /// 当快照或配置档校验失败、存在绑定漂移、世代号未递增或磁盘写入失败时返回 [`ModLockfileStoreError`]。
    pub fn save_snapshot_for_profile(
        &self,
        snapshot: &ModLockfileSnapshot,
        profile: &ModProfileDocument,
    ) -> Result<ModLockfileSaveReport, ModLockfileStoreError> {
        self.save_snapshot_for_profile_with_fault(
            snapshot,
            profile,
            ModLockfileFaultInjection::None,
        )
    }

    /// 先校验锁文件快照与目标配置档严格绑定无漂移，再带故障注入点地原子保存。
    ///
    /// # Errors
    ///
    /// 当快照或配置档校验失败、存在绑定漂移、发生回滚或模拟崩溃时返回 [`ModLockfileStoreError`]。
    pub fn save_snapshot_for_profile_with_fault(
        &self,
        snapshot: &ModLockfileSnapshot,
        profile: &ModProfileDocument,
        fault: ModLockfileFaultInjection,
    ) -> Result<ModLockfileSaveReport, ModLockfileStoreError> {
        let binding = verify_lockfile_profile_binding(snapshot, profile)?;
        if !binding.is_bound {
            let summary = format_drift_summary(&binding.drifts);
            return Err(ModLockfileStoreError::ProfileBindingDrift {
                profile_id: profile.profile_id.clone(),
                drift_count: binding.drifts.len(),
                summary,
            });
        }
        self.save_snapshot_with_fault(snapshot, fault)
    }

    /// 带故障注入点地原子保存锁文件快照。
    ///
    /// # Errors
    ///
    /// 当校验失败、发生回滚、模拟崩溃或 I/O 错误时返回 [`ModLockfileStoreError`]。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModLockfileSnapshot,
        fault: ModLockfileFaultInjection,
    ) -> Result<ModLockfileSaveReport, ModLockfileStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let target_path = self.snapshot_path(&snapshot.profile_id)?;
        let existing = match fs::read(&target_path) {
            Ok(bytes) => {
                let ctx = target_path.display().to_string();
                let existing_doc = parse_mod_lockfile_ron_bytes(&bytes, &ctx)?;
                if snapshot.generation <= existing_doc.generation {
                    return Err(ModLockfileStoreError::NonMonotonicGeneration {
                        profile_id: snapshot.profile_id.clone(),
                        current: existing_doc.generation,
                        proposed: snapshot.generation,
                    });
                }
                Some((existing_doc, bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(ModLockfileStoreError::io(
                    "read_existing_snapshot",
                    &target_path,
                    &err,
                ));
            }
        };

        let encoded = to_canonical_mod_lockfile_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();

        let snapshot_fault = match fault {
            ModLockfileFaultInjection::FailBeforeReplace
            | ModLockfileFaultInjection::FailDuringReplaceRollback
            | ModLockfileFaultInjection::SimulateHalfWriteCrash => fault,
            ModLockfileFaultInjection::None
            | ModLockfileFaultInjection::FailBeforeActivePointerReplace
            | ModLockfileFaultInjection::SimulateActivePointerHalfWriteCrash => {
                ModLockfileFaultInjection::None
            }
        };

        atomic_replace_with_backup(
            &target_path,
            encoded_bytes,
            "save_snapshot",
            &snapshot.profile_id,
            snapshot_fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_mod_lockfile_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.lockfile_blake3_hex != snapshot.lockfile_blake3_hex
                    || parsed.generation != snapshot.generation
                {
                    return Err(ModLockfileStoreError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: snapshot.content_blake3_hex.clone(),
                        actual: parsed.content_blake3_hex,
                    });
                }
                Ok(())
            },
        )?;

        let mut archived_previous_generation = false;
        let mut pruned_generations = Vec::new();
        let previous_generation = existing.as_ref().map(|(doc, _)| doc.generation);

        if let Some((prev_doc, prev_bytes)) = &existing
            && self.config.max_history > 0
        {
            let hist_dir = self.snapshot_history_dir(&snapshot.profile_id)?;
            fs::create_dir_all(&hist_dir)
                .map_err(|err| ModLockfileStoreError::io("create_history_dir", &hist_dir, &err))?;
            let hist_path =
                self.snapshot_history_path(&snapshot.profile_id, prev_doc.generation)?;
            atomic_write_new_file(&hist_path, prev_bytes)?;
            archived_previous_generation = true;
            pruned_generations = self.prune_history(&snapshot.profile_id)?;
        }

        let mut active_pointer_updated = false;
        if let Some(current_ptr) = self.get_active_pointer()?
            && current_ptr.active_profile_id == snapshot.profile_id
        {
            let next_ptr = ModLockfileActivePointer::from_snapshot(snapshot)?;
            let ptr_fault = match fault {
                ModLockfileFaultInjection::FailBeforeActivePointerReplace
                | ModLockfileFaultInjection::SimulateActivePointerHalfWriteCrash => fault,
                _ => ModLockfileFaultInjection::None,
            };
            self.write_active_pointer(&next_ptr, ptr_fault)?;
            active_pointer_updated = true;
        }

        Ok(ModLockfileSaveReport {
            profile_id: snapshot.profile_id.clone(),
            previous_generation,
            saved_generation: snapshot.generation,
            lockfile_blake3_hex: snapshot.lockfile_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            archived_previous_generation,
            pruned_generations,
            active_pointer_updated,
        })
    }

    /// 读取指定配置档当前的锁文件快照；若不存在则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法、I/O 失败、RON 损坏或完整性校验不通过时返回 [`ModLockfileStoreError`]。
    pub fn get_snapshot(
        &self,
        profile_id: &str,
    ) -> Result<Option<ModLockfileSnapshot>, ModLockfileStoreError> {
        let path = self.snapshot_path(profile_id)?;
        match fs::read(&path) {
            Ok(bytes) => {
                let ctx = path.display().to_string();
                let doc = parse_mod_lockfile_ron_bytes(&bytes, &ctx)?;
                if doc.profile_id != profile_id {
                    return Err(ModLockfileStoreError::IntegrityMismatch {
                        context: format!("profile_id path binding {}", path.display()),
                        expected: profile_id.to_owned(),
                        actual: doc.profile_id,
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModLockfileStoreError::io("read_snapshot", &path, &err)),
        }
    }

    /// 读取指定配置档某一历史世代的锁文件快照；若不存在则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当参数非法、文件损坏或完整性校验失败时返回 [`ModLockfileStoreError`]。
    pub fn get_snapshot_history_generation(
        &self,
        profile_id: &str,
        generation: u64,
    ) -> Result<Option<ModLockfileSnapshot>, ModLockfileStoreError> {
        let path = self.snapshot_history_path(profile_id, generation)?;
        match fs::read(&path) {
            Ok(bytes) => {
                let ctx = path.display().to_string();
                let doc = parse_mod_lockfile_ron_bytes(&bytes, &ctx)?;
                if doc.profile_id != profile_id || doc.generation != generation {
                    return Err(ModLockfileStoreError::IntegrityMismatch {
                        context: format!("history snapshot binding {}", path.display()),
                        expected: format!("{profile_id}@{generation}"),
                        actual: format!("{}@{}", doc.profile_id, doc.generation),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModLockfileStoreError::io(
                "read_history_snapshot",
                &path,
                &err,
            )),
        }
    }

    /// 按 `generation` 升序枚举指定配置档的所有保留历史锁文件快照。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法、目录读取失败或任意历史快照损坏/篡改时返回 [`ModLockfileStoreError`]。
    pub fn list_snapshot_history(
        &self,
        profile_id: &str,
    ) -> Result<Vec<ModLockfileSnapshot>, ModLockfileStoreError> {
        let hist_dir = self.snapshot_history_dir(profile_id)?;
        let generations = list_history_generations_in_dir(&hist_dir)?;
        let mut docs = Vec::with_capacity(generations.len());
        for generation in generations {
            if let Some(doc) = self.get_snapshot_history_generation(profile_id, generation)? {
                docs.push(doc);
            }
        }
        Ok(docs)
    }

    /// 按 `profile_id` 字典序枚举存储中的所有锁文件快照摘要。
    ///
    /// # Errors
    ///
    /// 当目录读取失败、激活指针损坏或任意快照损坏/篡改时返回 [`ModLockfileStoreError`]。
    pub fn list_snapshots(&self) -> Result<Vec<ModLockfileSummary>, ModLockfileStoreError> {
        let snapshots_dir = self.snapshots_dir();
        if !snapshots_dir.exists() {
            return Ok(Vec::new());
        }
        let active_id = self.get_active_pointer()?.map(|ptr| ptr.active_profile_id);

        let mut profile_ids = BTreeSet::new();
        let entries = fs::read_dir(&snapshots_dir)
            .map_err(|err| ModLockfileStoreError::io("read_snapshots_dir", &snapshots_dir, &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModLockfileStoreError::io("read_snapshots_dir_entry", &snapshots_dir, &err)
            })?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if let Some(profile_id) = name.strip_suffix(MOD_LOCKFILE_FILE_EXTENSION) {
                validate_lockfile_profile_id(profile_id)?;
                profile_ids.insert(profile_id.to_owned());
            }
        }

        let mut summaries = Vec::with_capacity(profile_ids.len());
        for profile_id in profile_ids {
            if let Some(doc) = self.get_snapshot(&profile_id)? {
                let is_active = active_id.as_deref() == Some(doc.profile_id.as_str());
                summaries.push(ModLockfileSummary {
                    profile_id: doc.profile_id.clone(),
                    profile_generation: doc.profile_generation,
                    generation: doc.generation,
                    entry_count: doc.entries.len(),
                    enabled_count: doc.enabled_mod_count(),
                    lockfile_blake3_hex: doc.lockfile_blake3_hex.clone(),
                    content_blake3_hex: doc.content_blake3_hex.clone(),
                    is_active,
                });
            }
        }
        Ok(summaries)
    }

    /// 切换当前激活锁文件快照（不注入故障）。
    ///
    /// # Errors
    ///
    /// 当目标快照不存在、已篡改或写入失败时返回 [`ModLockfileStoreError`]。
    pub fn set_active_lockfile(
        &self,
        profile_id: &str,
    ) -> Result<ModLockfileActivePointer, ModLockfileStoreError> {
        self.set_active_lockfile_with_fault(profile_id, ModLockfileFaultInjection::None)
    }

    /// 带故障注入点地切换当前激活锁文件快照。
    ///
    /// # Errors
    ///
    /// 当目标快照不存在、校验失败、发生回滚或模拟崩溃时返回 [`ModLockfileStoreError`]。
    pub fn set_active_lockfile_with_fault(
        &self,
        profile_id: &str,
        fault: ModLockfileFaultInjection,
    ) -> Result<ModLockfileActivePointer, ModLockfileStoreError> {
        validate_lockfile_profile_id(profile_id)?;
        let Some(doc) = self.get_snapshot(profile_id)? else {
            return Err(ModLockfileStoreError::SnapshotNotFound {
                profile_id: profile_id.to_owned(),
            });
        };
        let ptr = ModLockfileActivePointer::from_snapshot(&doc)?;
        self.ensure_layout()?;
        self.write_active_pointer(&ptr, fault)?;
        Ok(ptr)
    }

    /// 读取并校验当前激活锁文件指针文档；若尚未设置激活项则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当指针文件损坏、存在未知字段或 `pointer_blake3_hex` 篡改时返回 [`ModLockfileStoreError`]。
    pub fn get_active_pointer(
        &self,
    ) -> Result<Option<ModLockfileActivePointer>, ModLockfileStoreError> {
        let path = self.active_pointer_path();
        match fs::read(&path) {
            Ok(bytes) => {
                let ctx = path.display().to_string();
                let ptr = parse_active_pointer_ron_bytes(&bytes, &ctx)?;
                Ok(Some(ptr))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModLockfileStoreError::io(
                "read_active_pointer",
                &path,
                &err,
            )),
        }
    }

    /// 读取当前激活的完整锁文件快照，并验证其世代号、指纹与内容摘要与激活指针一致。
    ///
    /// # Errors
    ///
    /// 当指针损坏、指向的快照缺失或内容与指针摘要不一致时返回 [`ModLockfileStoreError`]。
    pub fn get_active_snapshot(
        &self,
    ) -> Result<Option<ModLockfileSnapshot>, ModLockfileStoreError> {
        let Some(ptr) = self.get_active_pointer()? else {
            return Ok(None);
        };
        let Some(doc) = self.get_snapshot(&ptr.active_profile_id)? else {
            return Err(ModLockfileStoreError::SnapshotNotFound {
                profile_id: ptr.active_profile_id,
            });
        };
        if doc.generation != ptr.active_generation
            || doc.lockfile_blake3_hex != ptr.lockfile_blake3_hex
            || doc.content_blake3_hex != ptr.snapshot_content_blake3_hex
        {
            return Err(ModLockfileStoreError::IntegrityMismatch {
                context: format!(
                    "active lockfile {:?} pointer binding",
                    ptr.active_profile_id
                ),
                expected: format!(
                    "gen={} lockfile={} content={}",
                    ptr.active_generation, ptr.lockfile_blake3_hex, ptr.snapshot_content_blake3_hex
                ),
                actual: format!(
                    "gen={} lockfile={} content={}",
                    doc.generation, doc.lockfile_blake3_hex, doc.content_blake3_hex
                ),
            });
        }
        Ok(Some(doc))
    }

    /// 校验磁盘上对应配置档的当前锁文件快照与给定 [`ModProfileDocument`] 的绑定一致性。
    ///
    /// # Errors
    ///
    /// 当锁文件快照不存在、快照或配置档校验失败时返回 [`ModLockfileStoreError`]。
    pub fn verify_profile_binding(
        &self,
        profile: &ModProfileDocument,
    ) -> Result<ModLockfileBindingReport, ModLockfileStoreError> {
        let Some(snapshot) = self.get_snapshot(&profile.profile_id)? else {
            return Err(ModLockfileStoreError::SnapshotNotFound {
                profile_id: profile.profile_id.clone(),
            });
        };
        verify_lockfile_profile_binding(&snapshot, profile)
    }

    /// 校验当前激活锁文件快照与给定 [`ModProfileDocument`] 的绑定一致性。
    ///
    /// # Errors
    ///
    /// 当尚未激活任何锁文件快照、激活指针/快照损坏或配置档校验失败时返回 [`ModLockfileStoreError`]。
    pub fn verify_active_binding(
        &self,
        profile: &ModProfileDocument,
    ) -> Result<ModLockfileBindingReport, ModLockfileStoreError> {
        let Some(snapshot) = self.get_active_snapshot()? else {
            return Err(ModLockfileStoreError::SnapshotNotFound {
                profile_id: profile.profile_id.clone(),
            });
        };
        verify_lockfile_profile_binding(&snapshot, profile)
    }

    /// 将指定配置档的锁文件按世代号回滚至历史快照（生成新的单调递增世代号以保留审计链）。
    ///
    /// # Errors
    ///
    /// 当快照或目标历史世代不存在、快照损坏或原子保存失败时返回 [`ModLockfileStoreError`]。
    pub fn rollback_to_generation(
        &self,
        profile_id: &str,
        target_generation: u64,
    ) -> Result<ModLockfileRollbackReport, ModLockfileStoreError> {
        self.rollback_to_generation_with_fault(
            profile_id,
            target_generation,
            ModLockfileFaultInjection::None,
        )
    }

    /// 带故障注入点地将指定配置档的锁文件回滚至历史世代。
    ///
    /// # Errors
    ///
    /// 当快照或目标历史世代不存在、快照校验失败、触发回滚或模拟崩溃时返回 [`ModLockfileStoreError`]。
    pub fn rollback_to_generation_with_fault(
        &self,
        profile_id: &str,
        target_generation: u64,
        fault: ModLockfileFaultInjection,
    ) -> Result<ModLockfileRollbackReport, ModLockfileStoreError> {
        validate_lockfile_profile_id(profile_id)?;
        if target_generation == 0 {
            return Err(ModLockfileStoreError::InvalidGeneration {
                field: "generation",
                generation: target_generation,
            });
        }
        let Some(current) = self.get_snapshot(profile_id)? else {
            return Err(ModLockfileStoreError::SnapshotNotFound {
                profile_id: profile_id.to_owned(),
            });
        };
        let Some(historical) =
            self.get_snapshot_history_generation(profile_id, target_generation)?
        else {
            return Err(ModLockfileStoreError::GenerationNotFound {
                profile_id: profile_id.to_owned(),
                generation: target_generation,
            });
        };

        let next_gen =
            current
                .generation
                .checked_add(1)
                .ok_or(ModLockfileStoreError::InvalidGeneration {
                    field: "generation",
                    generation: current.generation,
                })?;
        let restored = ModLockfileSnapshot::with_metadata(
            historical.profile_id,
            historical.profile_generation,
            historical.profile_content_blake3_hex,
            next_gen,
            historical.entries,
            historical.tags,
            historical.metadata,
        )?;
        let save_report = self.save_snapshot_with_fault(&restored, fault)?;
        Ok(ModLockfileRollbackReport {
            profile_id: profile_id.to_owned(),
            previous_generation: current.generation,
            restored_from_generation: target_generation,
            new_generation: save_report.saved_generation,
            snapshot: restored,
            active_pointer_updated: save_report.active_pointer_updated,
        })
    }

    /// 幂等启动崩溃恢复：清理残留 `.tmp` 文件，依据 `.bak` 备份无损恢复半写损坏的锁文件快照与激活指针。
    ///
    /// 连续重复调用 `recover()` 具有严格幂等性：第二次调用在无新故障时返回零动作报告。
    ///
    /// # Errors
    ///
    /// 当主文件与 `.bak` 备份同时损坏无法恢复或发生 I/O 错误时返回 [`ModLockfileStoreError`]。
    pub fn recover(&self) -> Result<ModLockfileRecoveryReport, ModLockfileStoreError> {
        let mut report = ModLockfileRecoveryReport::default();
        if !self.root.exists() {
            return Ok(report);
        }

        // 1. 清理根目录、snapshots 目录及各 history 子目录下的残留 .tmp 文件
        let mut temp_dirs = vec![self.root.clone(), self.snapshots_dir()];
        let hist_root = self.history_root_dir();
        if hist_root.exists() {
            let mut subdirs = BTreeSet::new();
            let entries = fs::read_dir(&hist_root)
                .map_err(|err| ModLockfileStoreError::io("read_history_root", &hist_root, &err))?;
            for entry in entries {
                let entry = entry.map_err(|err| {
                    ModLockfileStoreError::io("read_history_root_entry", &hist_root, &err)
                })?;
                let path = entry.path();
                if path.is_dir() {
                    subdirs.insert(path);
                }
            }
            temp_dirs.extend(subdirs);
        }
        for dir in temp_dirs {
            cleanup_temp_files_in_dir(&dir, &mut report.removed_temp_files)?;
        }
        report.removed_temp_files.sort();

        // 2. 扫描 snapshots/ 下的主文件与 .bak 备份文件
        let snapshots_dir = self.snapshots_dir();
        if snapshots_dir.exists() {
            let mut candidate_ids = BTreeSet::new();
            let entries = fs::read_dir(&snapshots_dir).map_err(|err| {
                ModLockfileStoreError::io("read_snapshots_dir", &snapshots_dir, &err)
            })?;
            let bak_ext = format!("{MOD_LOCKFILE_FILE_EXTENSION}{MOD_LOCKFILE_BACKUP_SUFFIX}");
            for entry in entries {
                let entry = entry.map_err(|err| {
                    ModLockfileStoreError::io("read_snapshots_dir_entry", &snapshots_dir, &err)
                })?;
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                if let Some(id) = name.strip_suffix(&bak_ext) {
                    validate_lockfile_profile_id(id)?;
                    candidate_ids.insert(id.to_owned());
                } else if let Some(id) = name.strip_suffix(MOD_LOCKFILE_FILE_EXTENSION) {
                    validate_lockfile_profile_id(id)?;
                    candidate_ids.insert(id.to_owned());
                }
            }

            for profile_id in candidate_ids {
                let primary_path = self.snapshot_path(&profile_id)?;
                let bak_path = backup_path_for(&primary_path);
                let primary_exists = primary_path.exists();
                let bak_exists = bak_path.exists();

                let primary_valid = if primary_exists {
                    read_and_validate_snapshot(&primary_path, &profile_id).is_ok()
                } else {
                    false
                };

                if primary_valid {
                    if bak_exists {
                        fs::remove_file(&bak_path).map_err(|err| {
                            ModLockfileStoreError::io("remove_stale_backup", &bak_path, &err)
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                } else if bak_exists {
                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                        ModLockfileStoreError::io("read_snapshot_backup", &bak_path, &err)
                    })?;
                    let bak_ctx = bak_path.display().to_string();
                    let bak_doc =
                        parse_mod_lockfile_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
                            ModLockfileStoreError::RecoveryFailed {
                                path: bak_ctx.clone(),
                                reason: format!("backup file is also corrupted: {err}"),
                            }
                        })?;
                    if bak_doc.profile_id != profile_id {
                        return Err(ModLockfileStoreError::RecoveryFailed {
                            path: bak_ctx,
                            reason: format!(
                                "backup profile_id {:?} does not match expected {profile_id:?}",
                                bak_doc.profile_id
                            ),
                        });
                    }
                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                    fs::remove_file(&bak_path).map_err(|err| {
                        ModLockfileStoreError::io("remove_restored_backup", &bak_path, &err)
                    })?;
                    report.restored_snapshots.push(profile_id);
                } else if primary_exists {
                    fs::remove_file(&primary_path).map_err(|err| {
                        ModLockfileStoreError::io(
                            "remove_corrupted_new_snapshot",
                            &primary_path,
                            &err,
                        )
                    })?;
                    report
                        .removed_corrupted_new_files
                        .push(primary_path.display().to_string());
                }
            }
        }

        // 3. 恢复 active_lockfile.ron 与 active_lockfile.ron.bak
        let active_path = self.active_pointer_path();
        let active_bak = backup_path_for(&active_path);
        let active_exists = active_path.exists();
        let active_bak_exists = active_bak.exists();

        let active_valid = if active_exists {
            fs::read(&active_path)
                .ok()
                .and_then(|bytes| {
                    parse_active_pointer_ron_bytes(&bytes, &active_path.display().to_string()).ok()
                })
                .is_some()
        } else {
            false
        };

        if active_valid {
            if active_bak_exists {
                fs::remove_file(&active_bak).map_err(|err| {
                    ModLockfileStoreError::io("remove_stale_active_backup", &active_bak, &err)
                })?;
                report
                    .cleaned_backups
                    .push(active_bak.display().to_string());
            }
        } else if active_bak_exists {
            let bak_bytes = fs::read(&active_bak).map_err(|err| {
                ModLockfileStoreError::io("read_active_pointer_backup", &active_bak, &err)
            })?;
            let bak_ctx = active_bak.display().to_string();
            parse_active_pointer_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
                ModLockfileStoreError::RecoveryFailed {
                    path: bak_ctx,
                    reason: format!("active pointer backup is also corrupted: {err}"),
                }
            })?;
            atomic_write_new_file(&active_path, &bak_bytes)?;
            fs::remove_file(&active_bak).map_err(|err| {
                ModLockfileStoreError::io("remove_restored_active_backup", &active_bak, &err)
            })?;
            report.active_pointer_restored = true;
        } else if active_exists {
            fs::remove_file(&active_path).map_err(|err| {
                ModLockfileStoreError::io("remove_corrupted_active_pointer", &active_path, &err)
            })?;
            report
                .removed_corrupted_new_files
                .push(active_path.display().to_string());
        }

        report.cleaned_backups.sort();
        report.removed_corrupted_new_files.sort();
        Ok(report)
    }

    fn ensure_layout(&self) -> Result<(), ModLockfileStoreError> {
        fs::create_dir_all(self.snapshots_dir()).map_err(|err| {
            ModLockfileStoreError::io("create_snapshots_dir", &self.snapshots_dir(), &err)
        })?;
        fs::create_dir_all(self.history_root_dir()).map_err(|err| {
            ModLockfileStoreError::io("create_history_root_dir", &self.history_root_dir(), &err)
        })?;
        Ok(())
    }

    fn prune_history(&self, profile_id: &str) -> Result<Vec<u64>, ModLockfileStoreError> {
        let hist_dir = self.snapshot_history_dir(profile_id)?;
        let generations = list_history_generations_in_dir(&hist_dir)?;
        if generations.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let remove_count = generations.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(remove_count);
        for &generation in generations.iter().take(remove_count) {
            let path = self.snapshot_history_path(profile_id, generation)?;
            if path.exists() {
                fs::remove_file(&path)
                    .map_err(|err| ModLockfileStoreError::io("prune_history_file", &path, &err))?;
                pruned.push(generation);
            }
        }
        Ok(pruned)
    }

    fn write_active_pointer(
        &self,
        pointer: &ModLockfileActivePointer,
        fault: ModLockfileFaultInjection,
    ) -> Result<(), ModLockfileStoreError> {
        pointer.validate()?;
        let target_path = self.active_pointer_path();
        let encoded = to_canonical_active_pointer_ron(pointer)?;
        let mapped_fault = match fault {
            ModLockfileFaultInjection::FailBeforeActivePointerReplace
            | ModLockfileFaultInjection::FailBeforeReplace => {
                ModLockfileFaultInjection::FailBeforeReplace
            }
            ModLockfileFaultInjection::FailDuringReplaceRollback => {
                ModLockfileFaultInjection::FailDuringReplaceRollback
            }
            ModLockfileFaultInjection::SimulateActivePointerHalfWriteCrash
            | ModLockfileFaultInjection::SimulateHalfWriteCrash => {
                ModLockfileFaultInjection::SimulateHalfWriteCrash
            }
            ModLockfileFaultInjection::None => ModLockfileFaultInjection::None,
        };
        atomic_replace_with_backup(
            &target_path,
            encoded.as_bytes(),
            "set_active_lockfile",
            &pointer.active_profile_id,
            mapped_fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_active_pointer_ron_bytes(written_bytes, &ctx)?;
                if parsed.pointer_blake3_hex != pointer.pointer_blake3_hex {
                    return Err(ModLockfileStoreError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: pointer.pointer_blake3_hex.clone(),
                        actual: parsed.pointer_blake3_hex,
                    });
                }
                Ok(())
            },
        )
    }
}

/// 将 [`ModLockfileSnapshot`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当快照校验失败或 RON 编码失败时返回 [`ModLockfileStoreError`]。
pub fn to_canonical_mod_lockfile_ron(
    snapshot: &ModLockfileSnapshot,
) -> Result<String, ModLockfileStoreError> {
    let mut out = String::new();
    to_canonical_mod_lockfile_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`ModLockfileSnapshot`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当快照校验失败或 RON 编码失败时返回 [`ModLockfileStoreError`]。
pub fn to_canonical_mod_lockfile_ron_into(
    snapshot: &ModLockfileSnapshot,
    out: &mut String,
) -> Result<(), ModLockfileStoreError> {
    snapshot.validate()?;
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            ModLockfileStoreError::RonCodec {
                context: String::from("ModLockfileSnapshot::to_canonical_ron"),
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

/// 严格解析 RON 文本格式的 [`ModLockfileSnapshot`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当 RON 语法错误、嵌套超深、存在未知字段、存在重复/乱序 `mod_id` 或完整性摘要不匹配时返回 [`ModLockfileStoreError`]。
pub fn parse_mod_lockfile_ron_str(
    input: &str,
    context: &str,
) -> Result<ModLockfileSnapshot, ModLockfileStoreError> {
    validate_ron_safety(input, context)?;
    let doc: ModLockfileSnapshot =
        ron::Options::default()
            .from_str(input)
            .map_err(|err| ModLockfileStoreError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    doc.validate()?;
    Ok(doc)
}

/// 严格解析 UTF-8 RON 字节流格式的 [`ModLockfileSnapshot`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当包含非法 UTF-8、RON 解码失败或语义/完整性校验不通过时返回 [`ModLockfileStoreError`]。
pub fn parse_mod_lockfile_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModLockfileSnapshot, ModLockfileStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| ModLockfileStoreError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_mod_lockfile_ron_str(text, context)
}

/// 将 [`ModLockfileSnapshot`] 序列化为规范化 LF JSON 文本。
///
/// # Errors
///
/// 当快照校验失败时返回 [`ModLockfileStoreError`]。
pub fn to_canonical_mod_lockfile_json(
    snapshot: &ModLockfileSnapshot,
) -> Result<String, ModLockfileStoreError> {
    let mut out = String::new();
    to_canonical_mod_lockfile_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`ModLockfileSnapshot`] 直接序列化为规范化 LF JSON 文本（零文档级中间分配）。
///
/// # Errors
///
/// 当快照校验失败时返回 [`ModLockfileStoreError`]。
pub fn to_canonical_mod_lockfile_json_into(
    snapshot: &ModLockfileSnapshot,
    out: &mut String,
) -> Result<(), ModLockfileStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", snapshot.schema_version);
    out.push_str("  \"profile_id\": ");
    write_json_string(out, &snapshot.profile_id);
    out.push_str(",\n");
    let _ = writeln!(
        out,
        "  \"profile_generation\": {},",
        snapshot.profile_generation
    );
    out.push_str("  \"profile_content_blake3_hex\": ");
    write_json_string(out, &snapshot.profile_content_blake3_hex);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"generation\": {},", snapshot.generation);
    out.push_str("  \"entries\": ");
    write_entries_json(out, &snapshot.entries, 2);
    out.push_str(",\n");
    out.push_str("  \"lockfile_blake3_hex\": ");
    write_json_string(out, &snapshot.lockfile_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"tags\": ");
    write_string_set_json(out, &snapshot.tags, 2);
    out.push_str(",\n");
    out.push_str("  \"metadata\": ");
    write_string_map_json(out, &snapshot.metadata, 2);
    out.push_str(",\n");
    out.push_str("  \"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push_str("\n}\n");
    Ok(())
}

/// 严格解析规范化 JSON 文本格式的 [`ModLockfileSnapshot`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当 JSON 语法错误、存在重复或未知字段、超深嵌套或完整性校验不通过时返回 [`ModLockfileStoreError`]。
pub fn parse_mod_lockfile_json_str(
    input: &str,
    context: &str,
) -> Result<ModLockfileSnapshot, ModLockfileStoreError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let doc = decode_snapshot_from_json(&value, context)?;
    doc.validate()?;
    Ok(doc)
}

/// 严格解析 UTF-8 JSON 字节流格式的 [`ModLockfileSnapshot`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当包含非法 UTF-8、JSON 解析错误或语义/完整性校验失败时返回 [`ModLockfileStoreError`]。
pub fn parse_mod_lockfile_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModLockfileSnapshot, ModLockfileStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| ModLockfileStoreError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_mod_lockfile_json_str(text, context)
}

fn validate_lockfile_profile_id(profile_id: &str) -> Result<(), ModLockfileStoreError> {
    validate_profile_id(profile_id).map_err(|err| ModLockfileStoreError::InvalidProfileId {
        profile_id: profile_id.to_owned(),
        reason: err.to_string(),
    })
}

fn format_drift_summary(drifts: &[ModLockfileDriftItem]) -> String {
    let mut out = String::new();
    for (idx, item) in drifts.iter().enumerate() {
        if idx > 0 {
            out.push_str("; ");
        }
        match &item.mod_id {
            Some(mod_id) => {
                let _ = write!(
                    out,
                    "{:?}({mod_id}: expected={}, actual={})",
                    item.kind, item.expected, item.actual
                );
            }
            None => {
                let _ = write!(
                    out,
                    "{:?}(expected={}, actual={})",
                    item.kind, item.expected, item.actual
                );
            }
        }
    }
    out
}

fn to_canonical_active_pointer_ron(
    pointer: &ModLockfileActivePointer,
) -> Result<String, ModLockfileStoreError> {
    pointer.validate()?;
    let mut encoded =
        ron::ser::to_string_pretty(pointer, canonical_pretty_config()).map_err(|err| {
            ModLockfileStoreError::RonCodec {
                context: String::from("ModLockfileActivePointer::to_canonical_ron"),
                message: err.to_string(),
            }
        })?;
    if !encoded.ends_with('\n') {
        encoded.push('\n');
    }
    Ok(encoded)
}

fn parse_active_pointer_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModLockfileActivePointer, ModLockfileStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| ModLockfileStoreError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    validate_ron_safety(text, context)?;
    let ptr: ModLockfileActivePointer =
        ron::Options::default()
            .from_str(text)
            .map_err(|err| ModLockfileStoreError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    ptr.validate()?;
    Ok(ptr)
}

fn read_and_validate_snapshot(
    path: &Path,
    expected_profile_id: &str,
) -> Result<ModLockfileSnapshot, ModLockfileStoreError> {
    let bytes =
        fs::read(path).map_err(|err| ModLockfileStoreError::io("read_snapshot", path, &err))?;
    let ctx = path.display().to_string();
    let doc = parse_mod_lockfile_ron_bytes(&bytes, &ctx)?;
    if doc.profile_id != expected_profile_id {
        return Err(ModLockfileStoreError::IntegrityMismatch {
            context: ctx,
            expected: expected_profile_id.to_owned(),
            actual: doc.profile_id,
        });
    }
    Ok(doc)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_LOCKFILE_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModLockfileStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut tmp_paths = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModLockfileStoreError::io("read_dir_for_tmp", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| ModLockfileStoreError::io("read_dir_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(MOD_LOCKFILE_TEMP_SUFFIX))
        {
            tmp_paths.push(path);
        }
    }
    tmp_paths.sort();
    for path in tmp_paths {
        fs::remove_file(&path)
            .map_err(|err| ModLockfileStoreError::io("remove_stale_tmp", &path, &err))?;
        removed.push(path.display().to_string());
    }
    Ok(())
}

fn list_history_generations_in_dir(dir: &Path) -> Result<Vec<u64>, ModLockfileStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut generations = BTreeSet::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModLockfileStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| ModLockfileStoreError::io("read_history_entry", dir, &err))?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("gen_")
            .and_then(|s| s.strip_suffix(MOD_LOCKFILE_FILE_EXTENSION))
            && let Ok(generation) = stem.parse::<u64>()
            && generation >= 1
        {
            generations.insert(generation);
        }
    }
    Ok(generations.into_iter().collect())
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, ModLockfileStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-lockfile-")
        .suffix(MOD_LOCKFILE_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModLockfileStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| ModLockfileStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| ModLockfileStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModLockfileStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all()
                    .map_err(|err| ModLockfileStoreError::io("sync_target_file", target, &err))?;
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
                return Err(ModLockfileStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModLockfileStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(target: &Path, bytes: &[u8]) -> Result<(), ModLockfileStoreError> {
    let parent = target.parent().ok_or_else(|| ModLockfileStoreError::Io {
        operation: "resolve_parent_dir",
        path: target.display().to_string(),
        message: String::from("target path has no parent directory"),
    })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModLockfileStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    profile_id: &str,
    fault: ModLockfileFaultInjection,
    verify_readback: F,
) -> Result<(), ModLockfileStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModLockfileStoreError>,
{
    let parent = target.parent().ok_or_else(|| ModLockfileStoreError::Io {
        operation: "resolve_parent_dir",
        path: target.display().to_string(),
        message: String::from("target path has no parent directory"),
    })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModLockfileStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModLockfileFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModLockfileStoreError::RolledBack {
            operation,
            profile_id: profile_id.to_owned(),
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
            return Err(ModLockfileStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModLockfileFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp_path) = temp
            .keep()
            .map_err(|err| ModLockfileStoreError::io("keep_simulated_tmp", parent, &err.error))?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len])
            .map_err(|err| ModLockfileStoreError::io("write_simulated_half_write", target, &err))?;
        return Err(ModLockfileStoreError::CrashSimulated {
            operation,
            profile_id: profile_id.to_owned(),
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModLockfileFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModLockfileStoreError::RolledBack {
            operation,
            profile_id: profile_id.to_owned(),
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModLockfileStoreError::RolledBack {
            operation,
            profile_id: profile_id.to_owned(),
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| ModLockfileStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModLockfileStoreError::RolledBack {
            operation,
            profile_id: profile_id.to_owned(),
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path)
            .map_err(|err| ModLockfileStoreError::io("remove_committed_backup", &bak_path, &err))?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModLockfileStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target)
            .map_err(|err| ModLockfileStoreError::io("remove_partial_new_target", target, &err))?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModLockfileStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), ModLockfileStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModLockfileStoreError::NestingDepthExceeded { depth, max_depth }
        }
        PersistError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        } => ModLockfileStoreError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        },
        other => ModLockfileStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn compute_domain_digest(domain: &[u8], canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), ModLockfileStoreError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(ModLockfileStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        })
    }
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), ModLockfileStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModLockfileStoreError::InvalidMetadataField {
            field: "tags",
            reason: format!(
                "tags count {} exceeds maximum allowed {MAX_TAG_COUNT}",
                tags.len()
            ),
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(ModLockfileStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("invalid tag {tag:?}"),
            });
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(ModLockfileStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!(
                    "tag {tag:?} must contain only ASCII alphanumeric or '.', '_', '-', '/', ':'"
                ),
            });
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), ModLockfileStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(ModLockfileStoreError::InvalidMetadataField {
            field: "metadata",
            reason: format!(
                "metadata entry count {} exceeds maximum allowed {MAX_METADATA_COUNT}",
                metadata.len()
            ),
        });
    }
    for (key, value) in metadata {
        if key.is_empty()
            || key.len() > MAX_METADATA_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(ModLockfileStoreError::InvalidMetadataField {
                field: "metadata",
                reason: format!("invalid metadata key {key:?}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(ModLockfileStoreError::InvalidMetadataField {
                field: "metadata",
                reason: format!("invalid metadata value for key {key:?}"),
            });
        }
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

fn write_entries_json(out: &mut String, entries: &[ModLockfileEntry], indent: usize) {
    if entries.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = entries.len();
    for (idx, entry) in entries.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &entry.mod_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"resolved_version\": ");
        write_json_string(out, &entry.resolved_version);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"enabled\": {},", entry.enabled);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"pinned\": {},", entry.pinned);
        write_indent(out, indent + 4);
        out.push_str("\"manifest_blake3_hex\": ");
        write_json_string(out, &entry.manifest_blake3_hex);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"vfs_blake3_hex\": ");
        write_json_string(out, &entry.vfs_blake3_hex);
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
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
    for (idx, (key, value)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": ");
        write_json_string(out, value);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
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

    fn err(&self, message: impl Into<String>) -> ModLockfileStoreError {
        ModLockfileStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, ModLockfileStoreError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ModLockfileStoreError> {
        if depth > self.max_depth {
            return Err(ModLockfileStoreError::NestingDepthExceeded {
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
            b'0'..=b'9' => self.parse_unsigned_integer(),
            _ => Err(self.err(format!("unexpected JSON token byte 0x{b:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, ModLockfileStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_unsigned_integer(&mut self) -> Result<JsonValue, ModLockfileStoreError> {
        let start = self.pos;
        let Some(&first_digit) = self.bytes.get(self.pos) else {
            return Err(self.err("expected digit in JSON integer"));
        };
        if first_digit == b'0' {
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
            .map(JsonValue::U64)
            .map_err(|err| self.err(format!("invalid u64 JSON number: {err}")))
    }

    fn parse_string(&mut self) -> Result<String, ModLockfileStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, ModLockfileStoreError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ModLockfileStoreError> {
        if depth > self.max_depth {
            return Err(ModLockfileStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.pos += 1;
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

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ModLockfileStoreError> {
        if depth > self.max_depth {
            return Err(ModLockfileStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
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

fn json_err(context: &str, message: impl Into<String>) -> ModLockfileStoreError {
    ModLockfileStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModLockfileStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(
            context,
            format!("expected JSON object for {field}"),
        )),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    object_name: &str,
) -> Result<(), ModLockfileStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(
                context,
                format!("unknown field {key:?} in {object_name}"),
            ));
        }
    }
    Ok(())
}

fn expect_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u64, ModLockfileStoreError> {
    match map.get(key) {
        Some(JsonValue::U64(v)) => Ok(*v),
        Some(_) => Err(json_err(
            context,
            format!("expected unsigned integer for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_u32(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u32, ModLockfileStoreError> {
    let raw = expect_u64(map, key, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows u32")))
}

fn expect_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<bool, ModLockfileStoreError> {
    match map.get(key) {
        Some(JsonValue::Bool(v)) => Ok(*v),
        Some(_) => Err(json_err(context, format!("expected boolean for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<String, ModLockfileStoreError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(json_err(context, format!("expected string for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn decode_entry_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModLockfileEntry, ModLockfileStoreError> {
    let map = expect_object(value, context, "ModLockfileEntry")?;
    reject_unknown_keys(
        map,
        &[
            "mod_id",
            "resolved_version",
            "enabled",
            "pinned",
            "manifest_blake3_hex",
            "vfs_blake3_hex",
        ],
        context,
        "ModLockfileEntry",
    )?;
    Ok(ModLockfileEntry {
        mod_id: expect_string(map, "mod_id", context)?,
        resolved_version: expect_string(map, "resolved_version", context)?,
        enabled: expect_bool(map, "enabled", context)?,
        pinned: expect_bool(map, "pinned", context)?,
        manifest_blake3_hex: expect_string(map, "manifest_blake3_hex", context)?,
        vfs_blake3_hex: expect_string(map, "vfs_blake3_hex", context)?,
    })
}

fn decode_snapshot_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModLockfileSnapshot, ModLockfileStoreError> {
    let map = expect_object(value, context, "ModLockfileSnapshot")?;
    reject_unknown_keys(
        map,
        &[
            "schema_version",
            "profile_id",
            "profile_generation",
            "profile_content_blake3_hex",
            "generation",
            "entries",
            "lockfile_blake3_hex",
            "tags",
            "metadata",
            "content_blake3_hex",
        ],
        context,
        "ModLockfileSnapshot",
    )?;

    let entries_val = map
        .get("entries")
        .ok_or_else(|| json_err(context, "missing required field entries"))?;
    let JsonValue::Array(raw_entries) = entries_val else {
        return Err(json_err(context, "expected array for entries"));
    };
    let mut entries = Vec::with_capacity(raw_entries.len());
    for item in raw_entries {
        entries.push(decode_entry_from_json(item, context)?);
    }

    let tags_val = map
        .get("tags")
        .ok_or_else(|| json_err(context, "missing required field tags"))?;
    let JsonValue::Array(raw_tags) = tags_val else {
        return Err(json_err(context, "expected array for tags"));
    };
    let mut tags = BTreeSet::new();
    for item in raw_tags {
        let JsonValue::String(tag) = item else {
            return Err(json_err(context, "expected string element in tags"));
        };
        tags.insert(tag.clone());
    }

    let metadata_val = map
        .get("metadata")
        .ok_or_else(|| json_err(context, "missing required field metadata"))?;
    let metadata_obj = expect_object(metadata_val, context, "metadata")?;
    let mut metadata = BTreeMap::new();
    for (k, v) in metadata_obj {
        let JsonValue::String(val_str) = v else {
            return Err(json_err(
                context,
                format!("expected string value for metadata key {k:?}"),
            ));
        };
        metadata.insert(k.clone(), val_str.clone());
    }

    Ok(ModLockfileSnapshot {
        schema_version: expect_u32(map, "schema_version", context)?,
        profile_id: expect_string(map, "profile_id", context)?,
        profile_generation: expect_u64(map, "profile_generation", context)?,
        profile_content_blake3_hex: expect_string(map, "profile_content_blake3_hex", context)?,
        generation: expect_u64(map, "generation", context)?,
        entries,
        lockfile_blake3_hex: expect_string(map, "lockfile_blake3_hex", context)?,
        tags,
        metadata,
        content_blake3_hex: expect_string(map, "content_blake3_hex", context)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_profile_store::ModProfileEntry;
    use tempfile::TempDir;

    fn hex(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_entries() -> Vec<ModLockfileEntry> {
        vec![
            ModLockfileEntry::new("world.biomes", "2.1.0", true, false, hex('2'), hex('3'))
                .expect("valid entry"),
            ModLockfileEntry::new("core.base", "1.0.0", true, true, hex('0'), hex('1'))
                .expect("valid entry"),
        ]
    }

    #[test]
    fn canonicalizes_entry_order_and_detects_tampering() {
        let snap_a =
            ModLockfileSnapshot::new("campaign", 1, hex('a'), 1, sample_entries()).expect("snap_a");
        let mut reversed = sample_entries();
        reversed.reverse();
        let snap_b =
            ModLockfileSnapshot::new("campaign", 1, hex('a'), 1, reversed).expect("snap_b");

        assert_eq!(snap_a, snap_b);
        assert_eq!(snap_a.entries[0].mod_id, "core.base");
        assert_eq!(snap_a.entries[1].mod_id, "world.biomes");
        assert_eq!(snap_a.lockfile_blake3_hex, snap_b.lockfile_blake3_hex);
        assert_eq!(snap_a.content_blake3_hex, snap_b.content_blake3_hex);

        let mut tampered = snap_a;
        tampered.entries[0].enabled = false;
        assert!(matches!(
            tampered.validate(),
            Err(ModLockfileStoreError::IntegrityMismatch { .. })
        ));
    }

    #[test]
    fn verifies_profile_binding_and_detects_drift() {
        let profile_entries = vec![
            ModProfileEntry::new("core.base", true, true, "1.0.0").expect("entry"),
            ModProfileEntry::new("world.biomes", true, false, "2.1.0").expect("entry"),
        ];
        let profile = ModProfileDocument::new("campaign", "Campaign", profile_entries, None, 1)
            .expect("profile");
        let snap = ModLockfileSnapshot::from_profile(
            &profile,
            1,
            sample_entries(),
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("snap");

        let report = verify_lockfile_profile_binding(&snap, &profile).expect("verify");
        assert!(report.is_bound);
        assert!(report.drifts.is_empty());

        let drifted_profile = ModProfileDocument::new(
            "campaign",
            "Campaign G2",
            vec![
                ModProfileEntry::new("core.base", true, true, "1.0.1").expect("entry"),
                ModProfileEntry::new("ui.hud", true, false, "0.5.0").expect("entry"),
            ],
            Some(hex('f')),
            2,
        )
        .expect("drifted");
        let drift_report =
            verify_lockfile_profile_binding(&snap, &drifted_profile).expect("verify drift");
        assert!(!drift_report.is_bound);
        assert!(
            drift_report
                .drifts
                .iter()
                .any(|d| d.kind == ModLockfileDriftKind::ProfileGenerationDrift)
        );
        assert!(
            drift_report
                .drifts
                .iter()
                .any(|d| d.kind == ModLockfileDriftKind::ModVersionDrift)
        );
        assert!(
            drift_report
                .drifts
                .iter()
                .any(|d| d.kind == ModLockfileDriftKind::MissingLockedMod)
        );
        assert!(
            drift_report
                .drifts
                .iter()
                .any(|d| d.kind == ModLockfileDriftKind::ExtraLockedMod)
        );
    }

    #[test]
    fn save_prune_rollback_and_crash_recovery() {
        let dir = TempDir::new().expect("tempdir");
        let store =
            ModLockfileStore::with_config(dir.path(), ModLockfileStoreConfig { max_history: 2 })
                .expect("store");

        let g1 = ModLockfileSnapshot::new("coop", 1, hex('1'), 1, sample_entries()).expect("g1");
        store.save_snapshot(&g1).expect("save g1");
        store.set_active_lockfile("coop").expect("activate");

        let g2 = g1
            .next_generation(
                2,
                hex('2'),
                sample_entries(),
                BTreeSet::new(),
                BTreeMap::new(),
            )
            .expect("g2");
        store.save_snapshot(&g2).expect("save g2");

        let g3 = g2
            .next_generation(
                3,
                hex('3'),
                sample_entries(),
                BTreeSet::new(),
                BTreeMap::new(),
            )
            .expect("g3");
        store.save_snapshot(&g3).expect("save g3");

        let g4 = g3
            .next_generation(
                4,
                hex('4'),
                sample_entries(),
                BTreeSet::new(),
                BTreeMap::new(),
            )
            .expect("g4");
        let rep4 = store.save_snapshot(&g4).expect("save g4");
        assert_eq!(rep4.pruned_generations, vec![1]);

        let rb = store.rollback_to_generation("coop", 2).expect("rollback");
        assert_eq!(rb.new_generation, 5);
        assert_eq!(rb.snapshot.profile_generation, 2);
        assert!(rb.active_pointer_updated);

        let g6 = rb
            .snapshot
            .next_generation(
                6,
                hex('6'),
                sample_entries(),
                BTreeSet::new(),
                BTreeMap::new(),
            )
            .expect("g6");
        assert!(matches!(
            store.save_snapshot_with_fault(&g6, ModLockfileFaultInjection::SimulateHalfWriteCrash),
            Err(ModLockfileStoreError::CrashSimulated { .. })
        ));
        assert!(store.get_snapshot("coop").is_err());

        let rec = store.recover().expect("recover");
        assert!(rec.had_recovery_actions());
        assert_eq!(rec.restored_snapshots, vec![String::from("coop")]);
        assert_eq!(
            store.get_snapshot("coop").expect("get").as_ref(),
            Some(&rb.snapshot)
        );
        assert!(!store.recover().expect("idempotent").had_recovery_actions());
    }
}
