//! Mod 加载配置档原子持久化与版本回滚存储引擎（Spec #293）。
//!
//! 本模块提供确定性、可审计、抗崩溃的 Mod 加载配置档多版本存储能力：
//! - 严格配置档模式（[`ModProfileDocument`]、[`ModProfileEntry`]、[`ModProfileActivePointer`]），
//!   强制 `#[serde(deny_unknown_fields)]`、显式 `schema_version`、合法 `profile_id` 与
//!   `mod_id`/SemVer 校验、禁止重复 `mod_id`、域隔离 BLAKE3 完整性指纹（`content_blake3_hex`）与防篡改校验；
//! - 原子持久化、有界世代历史快照（`max_history`）与按世代号回滚（[`ModProfileStore`]），
//!   采用临时文件写入 + `sync_all` + `.bak` 备份 + 原子替换 + 回读校验机制；
//! - 确定性故障注入（[`ModProfileFaultInjection`]：替换前失败、替换中自动回滚、半写崩溃残留）与
//!   幂等启动恢复（[`ModProfileStore::recover`]），确保任意故障下原配置档与激活指针 100% 完整无损；
//! - 规范 LF RON / JSON 往返解析与 `*_into(&mut String)` 复用缓冲零分配导出接口，保证跨输入顺序与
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

/// Mod 配置档文档当前支持的模式版本号。
pub const MOD_PROFILE_SCHEMA_VERSION: u32 = 1;

/// 激活配置档指针文档当前支持的模式版本号。
pub const MOD_PROFILE_ACTIVE_SCHEMA_VERSION: u32 = 1;

/// 默认配置档存储根目录名。
pub const MOD_PROFILE_STORE_DIR_NAME: &str = "mod_profiles";

/// 配置档当前主文件子目录名。
pub const MOD_PROFILE_PROFILES_DIR_NAME: &str = "profiles";

/// 配置档世代历史快照子目录名。
pub const MOD_PROFILE_HISTORY_DIR_NAME: &str = "history";

/// 当前激活配置档指针文件名。
pub const MOD_PROFILE_ACTIVE_FILE_NAME: &str = "active_profile.ron";

/// 配置档文件标准扩展名。
pub const MOD_PROFILE_FILE_EXTENSION: &str = ".profile.ron";

/// 配置档原子替换备份文件后缀。
pub const MOD_PROFILE_BACKUP_SUFFIX: &str = ".bak";

/// 配置档原子写入临时文件后缀。
pub const MOD_PROFILE_TEMP_SUFFIX: &str = ".tmp";

/// 配置档文档内容完整性 BLAKE3 摘要域隔离前缀。
pub const MOD_PROFILE_DIGEST_DOMAIN: &[u8] = b"unbound-engine-persist:mod-profile-document:v1\0";

/// 激活配置档指针完整性 BLAKE3 摘要域隔离前缀。
pub const MOD_PROFILE_ACTIVE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-profile-active-pointer:v1\0";

/// `profile_id` 允许的最小长度（字节）。
pub const MOD_PROFILE_ID_MIN_LEN: usize = 1;

/// `profile_id` 允许的最大长度（字节）。
pub const MOD_PROFILE_ID_MAX_LEN: usize = 64;

/// 配置档名称允许的最大长度（字节）。
pub const MOD_PROFILE_NAME_MAX_LEN: usize = 128;

/// 单个配置档允许的最大 Mod 条目数量。
pub const MOD_PROFILE_MAX_ENTRIES: usize = 256;

/// 默认有界历史快照保留上限。
pub const MOD_PROFILE_DEFAULT_MAX_HISTORY: usize = 16;

/// 允许配置的最大历史快照保留上限。
pub const MOD_PROFILE_MAX_HISTORY_LIMIT: usize = 256;

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// Mod 加载配置档持久化存储的结构化错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModProfileStoreError {
    /// 模式版本号不受支持。
    UnsupportedSchemaVersion {
        /// 实体类型（如 `mod_profile` 或 `mod_profile_active_pointer`）。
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
    /// 配置档显示名称非法。
    InvalidProfileName {
        /// 原始非法名称。
        name: String,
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
    /// 条目中的 `declared_version` 不是合法 SemVer。
    InvalidModVersion {
        /// 所属 `mod_id`。
        mod_id: String,
        /// 原始非法版本号。
        version: String,
        /// 校验失败原因。
        reason: String,
    },
    /// 配置档内出现重复的 `mod_id`。
    DuplicateModId {
        /// 重复的 `mod_id`。
        mod_id: String,
    },
    /// 配置档 Mod 条目数量超过上限。
    TooManyEntries {
        /// 实际条目数。
        count: usize,
        /// 允许的最大条目数。
        max_allowed: usize,
    },
    /// 逻辑世代号非法（必须 >= 1）。
    InvalidGeneration {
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
    /// 完整性校验或篡改检测失败。
    IntegrityMismatch {
        /// 校验上下文。
        context: String,
        /// 期望摘要或预期状态。
        expected: String,
        /// 实际计算摘要或实际状态。
        actual: String,
    },
    /// 目标配置档不存在。
    ProfileNotFound {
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

impl ModProfileStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => "MOD_PROFILE_UNSUPPORTED_SCHEMA_VERSION",
            Self::InvalidProfileId { .. } => "MOD_PROFILE_INVALID_PROFILE_ID",
            Self::InvalidProfileName { .. } => "MOD_PROFILE_INVALID_PROFILE_NAME",
            Self::InvalidModId { .. } => "MOD_PROFILE_INVALID_MOD_ID",
            Self::InvalidModVersion { .. } => "MOD_PROFILE_INVALID_MOD_VERSION",
            Self::DuplicateModId { .. } => "MOD_PROFILE_DUPLICATE_MOD_ID",
            Self::TooManyEntries { .. } => "MOD_PROFILE_TOO_MANY_ENTRIES",
            Self::InvalidGeneration { .. } => "MOD_PROFILE_INVALID_GENERATION",
            Self::NonMonotonicGeneration { .. } => "MOD_PROFILE_NON_MONOTONIC_GENERATION",
            Self::InvalidDigestHex { .. } => "MOD_PROFILE_INVALID_DIGEST_HEX",
            Self::InvalidMetadataField { .. } => "MOD_PROFILE_INVALID_METADATA_FIELD",
            Self::IntegrityMismatch { .. } => "MOD_PROFILE_INTEGRITY_MISMATCH",
            Self::ProfileNotFound { .. } => "MOD_PROFILE_NOT_FOUND",
            Self::GenerationNotFound { .. } => "MOD_PROFILE_GENERATION_NOT_FOUND",
            Self::InvalidHistoryLimit { .. } => "MOD_PROFILE_INVALID_HISTORY_LIMIT",
            Self::InvalidUtf8 { .. } => "MOD_PROFILE_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_PROFILE_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_PROFILE_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "MOD_PROFILE_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "MOD_PROFILE_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_PROFILE_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "MOD_PROFILE_RECOVERY_FAILED",
            Self::Io { .. } => "MOD_PROFILE_IO_ERROR",
        }
    }
}

impl fmt::Display for ModProfileStoreError {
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
            Self::InvalidProfileName { name, reason } => {
                write!(f, "invalid profile name {name:?}: {reason}")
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
                "invalid declared_version {version:?} for mod {mod_id:?}: {reason}"
            ),
            Self::DuplicateModId { mod_id } => {
                write!(f, "duplicate mod_id {mod_id:?} in mod profile")
            }
            Self::TooManyEntries { count, max_allowed } => write!(
                f,
                "mod profile entry count {count} exceeds maximum allowed {max_allowed}"
            ),
            Self::InvalidGeneration { generation } => {
                write!(f, "invalid profile generation {generation} (must be >= 1)")
            }
            Self::NonMonotonicGeneration {
                profile_id,
                current,
                proposed,
            } => write!(
                f,
                "non-monotonic generation for profile {profile_id:?}: current={current}, proposed={proposed}"
            ),
            Self::InvalidDigestHex { field, value } => {
                write!(
                    f,
                    "invalid 64-char lowercase BLAKE3 hex in {field}: {value:?}"
                )
            }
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
            Self::ProfileNotFound { profile_id } => {
                write!(f, "mod profile {profile_id:?} not found")
            }
            Self::GenerationNotFound {
                profile_id,
                generation,
            } => write!(
                f,
                "historical generation {generation} not found for profile {profile_id:?}"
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

impl std::error::Error for ModProfileStoreError {}

/// 校验配置档标识符 `profile_id` 合法性（防止路径穿越、空串、超长与非法字符）。
///
/// # Errors
///
/// 当 `profile_id` 为空、长度超过 [`MOD_PROFILE_ID_MAX_LEN`]、包含路径分隔符或 `..`、
/// 或不满足 `[a-z0-9][a-z0-9_-]*` 规则时返回 [`ModProfileStoreError::InvalidProfileId`]。
pub fn validate_profile_id(profile_id: &str) -> Result<(), ModProfileStoreError> {
    let bytes = profile_id.as_bytes();
    if bytes.len() < MOD_PROFILE_ID_MIN_LEN || bytes.len() > MOD_PROFILE_ID_MAX_LEN {
        return Err(ModProfileStoreError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            reason: format!(
                "length must be within {MOD_PROFILE_ID_MIN_LEN}..={MOD_PROFILE_ID_MAX_LEN} bytes"
            ),
        });
    }
    if profile_id.contains("..")
        || profile_id.contains('/')
        || profile_id.contains('\\')
        || profile_id.contains('\0')
    {
        return Err(ModProfileStoreError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            reason: String::from("must not contain path traversal or separator characters"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModProfileStoreError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            reason: String::from("must start with a lowercase ASCII alphanumeric character"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(ModProfileStoreError::InvalidProfileId {
            profile_id: profile_id.to_owned(),
            reason: String::from("allowed characters are lowercase ASCII [a-z0-9_-]"),
        });
    }
    Ok(())
}

/// 单个 Mod 在配置档中的加载条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileEntry {
    /// 唯一 Mod 标识符。
    pub mod_id: String,
    /// 是否启用该 Mod。
    pub enabled: bool,
    /// 是否锁定版本（禁止自动升级）。
    pub pinned: bool,
    /// 声明的 SemVer 版本号。
    pub declared_version: String,
}

impl ModProfileEntry {
    /// 构造并校验单个 [`ModProfileEntry`]。
    ///
    /// # Errors
    ///
    /// 当 `mod_id` 或 `declared_version` 非法时返回 [`ModProfileStoreError`]。
    pub fn new(
        mod_id: impl Into<String>,
        enabled: bool,
        pinned: bool,
        declared_version: impl Into<String>,
    ) -> Result<Self, ModProfileStoreError> {
        let entry = Self {
            mod_id: mod_id.into(),
            enabled,
            pinned,
            declared_version: declared_version.into(),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验条目字段合法性。
    ///
    /// # Errors
    ///
    /// 当 `mod_id` 或 `declared_version` 不符合规范时返回 [`ModProfileStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| ModProfileStoreError::InvalidModId {
            mod_id: self.mod_id.clone(),
            reason: err.to_string(),
        })?;
        validate_mod_version(&self.declared_version).map_err(|err| {
            ModProfileStoreError::InvalidModVersion {
                mod_id: self.mod_id.clone(),
                version: self.declared_version.clone(),
                reason: err.to_string(),
            }
        })?;
        Ok(())
    }
}

#[derive(Serialize)]
struct ModProfileContentPayload<'a> {
    schema_version: u32,
    profile_id: &'a str,
    name: &'a str,
    entries: &'a [ModProfileEntry],
    lockfile_blake3_hex: &'a Option<String>,
    generation: u64,
    tags: &'a BTreeSet<String>,
    metadata: &'a BTreeMap<String, String>,
}

/// 严格版本的 Mod 加载配置档文档。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDocument {
    /// 文档模式版本号。
    pub schema_version: u32,
    /// 配置档唯一标识符。
    pub profile_id: String,
    /// 配置档展示名称。
    pub name: String,
    /// 生效 Mod 有序列表（保留加载顺序，禁止重复 `mod_id`）。
    pub entries: Vec<ModProfileEntry>,
    /// 可选锁文件 BLAKE3 摘要（64 字符小写十六进制）。
    pub lockfile_blake3_hex: Option<String>,
    /// 单调递增的逻辑世代号（从 1 开始）。
    pub generation: u64,
    /// 规范排序的标签集合。
    pub tags: BTreeSet<String>,
    /// 规范排序的扩展键值元数据。
    pub metadata: BTreeMap<String, String>,
    /// 文档内建域隔离 BLAKE3 内容完整性校验摘要（64 字符小写十六进制）。
    pub content_blake3_hex: String,
}

impl ModProfileDocument {
    /// 创建新的 [`ModProfileDocument`] 并自动计算内建 `content_blake3_hex` 完整性摘要。
    ///
    /// # Errors
    ///
    /// 当任意字段非法、存在重复 `mod_id` 或校验失败时返回 [`ModProfileStoreError`]。
    pub fn new(
        profile_id: impl Into<String>,
        name: impl Into<String>,
        entries: Vec<ModProfileEntry>,
        lockfile_blake3_hex: Option<String>,
        generation: u64,
    ) -> Result<Self, ModProfileStoreError> {
        Self::with_metadata(
            profile_id,
            name,
            entries,
            lockfile_blake3_hex,
            generation,
            BTreeSet::new(),
            BTreeMap::new(),
        )
    }

    /// 创建包含标签与扩展元数据的 [`ModProfileDocument`] 并自动计算完整性摘要。
    ///
    /// # Errors
    ///
    /// 当任意字段非法、存在重复 `mod_id` 或校验失败时返回 [`ModProfileStoreError`]。
    pub fn with_metadata(
        profile_id: impl Into<String>,
        name: impl Into<String>,
        entries: Vec<ModProfileEntry>,
        lockfile_blake3_hex: Option<String>,
        generation: u64,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModProfileStoreError> {
        let mut doc = Self {
            schema_version: MOD_PROFILE_SCHEMA_VERSION,
            profile_id: profile_id.into(),
            name: name.into(),
            entries,
            lockfile_blake3_hex,
            generation,
            tags,
            metadata,
            content_blake3_hex: String::new(),
        };
        doc.validate_fields()?;
        doc.content_blake3_hex = doc.compute_content_blake3_hex()?;
        Ok(doc)
    }

    /// 基于当前配置档创建下一逻辑世代的文档草稿（`generation + 1` 并重算完整性摘要）。
    ///
    /// # Errors
    ///
    /// 当世代号溢出或新字段校验失败时返回 [`ModProfileStoreError`]。
    pub fn next_generation(
        &self,
        name: impl Into<String>,
        entries: Vec<ModProfileEntry>,
        lockfile_blake3_hex: Option<String>,
        tags: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Result<Self, ModProfileStoreError> {
        let next_gen =
            self.generation
                .checked_add(1)
                .ok_or(ModProfileStoreError::InvalidGeneration {
                    generation: self.generation,
                })?;
        Self::with_metadata(
            self.profile_id.clone(),
            name,
            entries,
            lockfile_blake3_hex,
            next_gen,
            tags,
            metadata,
        )
    }

    /// 重新计算并更新 `content_blake3_hex` 字段。
    ///
    /// # Errors
    ///
    /// 当除摘要外的字段校验失败时返回 [`ModProfileStoreError`]。
    pub fn recompute_content_blake3_hex(&mut self) -> Result<String, ModProfileStoreError> {
        self.validate_fields()?;
        let digest = self.compute_content_blake3_hex()?;
        self.content_blake3_hex = digest.clone();
        Ok(digest)
    }

    /// 计算域隔离的 32 字节内容 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或规范编码失败时返回 [`ModProfileStoreError`]。
    pub fn compute_content_digest(&self) -> Result<[u8; 32], ModProfileStoreError> {
        self.validate_fields()?;
        let payload = ModProfileContentPayload {
            schema_version: self.schema_version,
            profile_id: &self.profile_id,
            name: &self.name,
            entries: &self.entries,
            lockfile_blake3_hex: &self.lockfile_blake3_hex,
            generation: self.generation,
            tags: &self.tags,
            metadata: &self.metadata,
        };
        let encoded =
            ron::ser::to_string_pretty(&payload, canonical_pretty_config()).map_err(|err| {
                ModProfileStoreError::RonCodec {
                    context: String::from("ModProfileDocument::compute_content_digest"),
                    message: err.to_string(),
                }
            })?;
        Ok(compute_domain_digest(
            MOD_PROFILE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    /// 计算域隔离的 64 字符小写十六进制 BLAKE3 内容摘要。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或编码失败时返回 [`ModProfileStoreError`]。
    pub fn compute_content_blake3_hex(&self) -> Result<String, ModProfileStoreError> {
        let digest = self.compute_content_digest()?;
        Ok(encode_hex(&digest))
    }

    /// 校验文档所有语义约束与内建 `content_blake3_hex` 完整性。
    ///
    /// # Errors
    ///
    /// 当任意字段非法、存在重复 `mod_id` 或 `content_blake3_hex` 与实际内容不匹配时返回 [`ModProfileStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileStoreError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let actual = self.compute_content_blake3_hex()?;
        if actual != self.content_blake3_hex {
            return Err(ModProfileStoreError::IntegrityMismatch {
                context: format!("mod profile {:?} gen {}", self.profile_id, self.generation),
                expected: self.content_blake3_hex.clone(),
                actual,
            });
        }
        Ok(())
    }

    /// 仅校验文档结构字段（不检查 `content_blake3_hex`）。
    fn validate_fields(&self) -> Result<(), ModProfileStoreError> {
        if self.schema_version != MOD_PROFILE_SCHEMA_VERSION {
            return Err(ModProfileStoreError::UnsupportedSchemaVersion {
                kind: "mod_profile",
                found: self.schema_version,
                expected: MOD_PROFILE_SCHEMA_VERSION,
            });
        }
        validate_profile_id(&self.profile_id)?;
        validate_profile_name(&self.name)?;
        if self.generation == 0 {
            return Err(ModProfileStoreError::InvalidGeneration {
                generation: self.generation,
            });
        }
        if self.entries.len() > MOD_PROFILE_MAX_ENTRIES {
            return Err(ModProfileStoreError::TooManyEntries {
                count: self.entries.len(),
                max_allowed: MOD_PROFILE_MAX_ENTRIES,
            });
        }
        let mut seen_mods = BTreeSet::new();
        for entry in &self.entries {
            entry.validate()?;
            if !seen_mods.insert(entry.mod_id.as_str()) {
                return Err(ModProfileStoreError::DuplicateModId {
                    mod_id: entry.mod_id.clone(),
                });
            }
        }
        if let Some(lockfile_hex) = &self.lockfile_blake3_hex {
            validate_digest_hex("lockfile_blake3_hex", lockfile_hex)?;
        }
        validate_tags(&self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }

    /// 统计当前配置档中处于启用状态的 Mod 数量。
    #[must_use]
    pub fn enabled_mod_count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.enabled).count()
    }

    /// 导出规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`ModProfileStoreError`]。
    pub fn to_canonical_ron(&self) -> Result<String, ModProfileStoreError> {
        to_canonical_mod_profile_ron(self)
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当校验或编码失败时返回 [`ModProfileStoreError`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), ModProfileStoreError> {
        to_canonical_mod_profile_ron_into(self, out)
    }

    /// 导出规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModProfileStoreError`]。
    pub fn to_canonical_json(&self) -> Result<String, ModProfileStoreError> {
        to_canonical_mod_profile_json(self)
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当校验失败时返回 [`ModProfileStoreError`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), ModProfileStoreError> {
        to_canonical_mod_profile_json_into(self, out)
    }
}

#[derive(Serialize)]
struct ModProfileActivePointerPayload<'a> {
    schema_version: u32,
    active_profile_id: &'a str,
    active_generation: u64,
    profile_content_blake3_hex: &'a str,
}

/// 当前激活配置档的防篡改指针文档。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileActivePointer {
    /// 指针文档模式版本号。
    pub schema_version: u32,
    /// 当前激活的 `profile_id`。
    pub active_profile_id: String,
    /// 激活配置档对应的逻辑世代号。
    pub active_generation: u64,
    /// 激活配置档的内容 BLAKE3 摘要。
    pub profile_content_blake3_hex: String,
    /// 指针自身域隔离 BLAKE3 完整性摘要。
    pub pointer_blake3_hex: String,
}

impl ModProfileActivePointer {
    /// 基于已校验的 [`ModProfileDocument`] 构造激活指针。
    ///
    /// # Errors
    ///
    /// 当配置档文档校验失败时返回 [`ModProfileStoreError`]。
    pub fn from_document(doc: &ModProfileDocument) -> Result<Self, ModProfileStoreError> {
        doc.validate()?;
        let mut ptr = Self {
            schema_version: MOD_PROFILE_ACTIVE_SCHEMA_VERSION,
            active_profile_id: doc.profile_id.clone(),
            active_generation: doc.generation,
            profile_content_blake3_hex: doc.content_blake3_hex.clone(),
            pointer_blake3_hex: String::new(),
        };
        ptr.pointer_blake3_hex = ptr.compute_pointer_blake3_hex()?;
        Ok(ptr)
    }

    /// 计算指针域隔离 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当字段非法或编码失败时返回 [`ModProfileStoreError`]。
    pub fn compute_pointer_blake3_hex(&self) -> Result<String, ModProfileStoreError> {
        self.validate_fields()?;
        let payload = ModProfileActivePointerPayload {
            schema_version: self.schema_version,
            active_profile_id: &self.active_profile_id,
            active_generation: self.active_generation,
            profile_content_blake3_hex: &self.profile_content_blake3_hex,
        };
        let encoded =
            ron::ser::to_string_pretty(&payload, canonical_pretty_config()).map_err(|err| {
                ModProfileStoreError::RonCodec {
                    context: String::from("ModProfileActivePointer::compute_pointer_blake3_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(MOD_PROFILE_ACTIVE_DIGEST_DOMAIN, encoded.as_bytes());
        Ok(encode_hex(&digest))
    }

    /// 校验指针字段与 `pointer_blake3_hex` 完整性。
    ///
    /// # Errors
    ///
    /// 当版本不受支持、字段非法或完整性不匹配时返回 [`ModProfileStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileStoreError> {
        self.validate_fields()?;
        validate_digest_hex("pointer_blake3_hex", &self.pointer_blake3_hex)?;
        let actual = self.compute_pointer_blake3_hex()?;
        if actual != self.pointer_blake3_hex {
            return Err(ModProfileStoreError::IntegrityMismatch {
                context: String::from("active_profile pointer"),
                expected: self.pointer_blake3_hex.clone(),
                actual,
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModProfileStoreError> {
        if self.schema_version != MOD_PROFILE_ACTIVE_SCHEMA_VERSION {
            return Err(ModProfileStoreError::UnsupportedSchemaVersion {
                kind: "mod_profile_active_pointer",
                found: self.schema_version,
                expected: MOD_PROFILE_ACTIVE_SCHEMA_VERSION,
            });
        }
        validate_profile_id(&self.active_profile_id)?;
        if self.active_generation == 0 {
            return Err(ModProfileStoreError::InvalidGeneration {
                generation: self.active_generation,
            });
        }
        validate_digest_hex(
            "profile_content_blake3_hex",
            &self.profile_content_blake3_hex,
        )?;
        Ok(())
    }
}

/// 配置档存储引擎配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModProfileStoreConfig {
    /// 每个配置档保留的历史世代快照最大数量（`0..=MOD_PROFILE_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
}

impl Default for ModProfileStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_PROFILE_DEFAULT_MAX_HISTORY,
        }
    }
}

impl ModProfileStoreConfig {
    /// 校验存储配置合法性。
    ///
    /// # Errors
    ///
    /// 当 `max_history` 超过 [`MOD_PROFILE_MAX_HISTORY_LIMIT`] 时返回 [`ModProfileStoreError::InvalidHistoryLimit`]。
    pub const fn validate(&self) -> Result<(), ModProfileStoreError> {
        if self.max_history > MOD_PROFILE_MAX_HISTORY_LIMIT {
            return Err(ModProfileStoreError::InvalidHistoryLimit {
                max_history: self.max_history,
                max_allowed: MOD_PROFILE_MAX_HISTORY_LIMIT,
            });
        }
        Ok(())
    }
}

/// 原子持久化与激活切换的确定性故障注入点。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModProfileFaultInjection {
    /// 不注入任何故障。
    #[default]
    None,
    /// 在临时文件落盘后、原子替换目标配置档前注入故障（自动清理临时文件，原文件无损）。
    FailBeforeReplace,
    /// 在生成 `.bak` 备份后、替换目标配置档期间注入故障（自动从 `.bak` 恢复并清理残留）。
    FailDuringReplaceRollback,
    /// 模拟写盘半写崩溃：保留 `.bak` 有效备份、向目标文件写入截断损坏字节并残留 `.tmp` 文件，
    /// 等待调用 [`ModProfileStore::recover`] 幂等恢复。
    SimulateHalfWriteCrash,
    /// 在替换 `active_profile.ron` 前注入故障（原激活指针不受影响）。
    FailBeforeActivePointerReplace,
    /// 模拟替换 `active_profile.ron` 期间半写崩溃：保留 `active_profile.ron.bak` 有效备份、
    /// 将 `active_profile.ron` 写为截断损坏内容并残留 `.tmp` 文件，等待 [`ModProfileStore::recover`] 恢复。
    SimulateActivePointerHalfWriteCrash,
}

/// 配置档保存结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileSaveReport {
    /// 保存的配置档标识符。
    pub profile_id: String,
    /// 之前磁盘上的世代号（新建配置档时为 `None`）。
    pub previous_generation: Option<u64>,
    /// 本次保存的新世代号。
    pub saved_generation: u64,
    /// 保存文档的完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 是否将上一世代归档至历史目录。
    pub archived_previous_generation: bool,
    /// 因超出 `max_history` 被清理的旧世代号列表（升序）。
    pub pruned_generations: Vec<u64>,
    /// 若该配置档当前处于激活状态，是否同步更新了激活指针。
    pub active_pointer_updated: bool,
}

/// 配置档世代回滚结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileRollbackReport {
    /// 配置档标识符。
    pub profile_id: String,
    /// 回滚前的当前世代号。
    pub previous_generation: u64,
    /// 从哪个历史世代号恢复内容。
    pub restored_from_generation: u64,
    /// 回滚后写入的新单调世代号（`previous_generation + 1`）。
    pub new_generation: u64,
    /// 回滚后的完整配置档文档。
    pub document: ModProfileDocument,
    /// 若该配置档为当前激活配置档，是否同步更新了激活指针。
    pub active_pointer_updated: bool,
}

/// 配置档列表摘要项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileSummary {
    /// 配置档标识符。
    pub profile_id: String,
    /// 配置档名称。
    pub name: String,
    /// 当前逻辑世代号。
    pub generation: u64,
    /// Mod 总条目数。
    pub entry_count: usize,
    /// 已启用 Mod 数量。
    pub enabled_count: usize,
    /// 当前内容完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 是否为当前激活配置档。
    pub is_active: bool,
}

/// 启动崩溃恢复报告。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModProfileRecoveryReport {
    /// 已清理的残留 `.tmp` 文件路径列表（字典序）。
    pub removed_temp_files: Vec<String>,
    /// 从 `.bak` 备份恢复的配置档标识符列表（字典序）。
    pub restored_profiles: Vec<String>,
    /// 主文件健康但清理掉的多余 `.bak` 备份路径列表（字典序）。
    pub cleaned_backups: Vec<String>,
    /// 首次新建时半写损坏且无 `.bak` 备份而被清理的文件路径列表（字典序）。
    pub removed_corrupted_new_files: Vec<String>,
    /// 是否从 `active_profile.ron.bak` 恢复了激活指针。
    pub active_pointer_restored: bool,
}

impl ModProfileRecoveryReport {
    /// 若本次恢复执行了任何清理或回滚动作则返回 `true`。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.restored_profiles.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.removed_corrupted_new_files.is_empty()
            || self.active_pointer_restored
    }
}

/// Mod 加载配置档原子持久化与版本回滚存储引擎。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileStore {
    root: PathBuf,
    config: ModProfileStoreConfig,
}

impl ModProfileStore {
    /// 使用默认配置（`max_history = 16`）构造存储引擎。
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            config: ModProfileStoreConfig::default(),
        }
    }

    /// 使用自定义配置构造存储引擎。
    ///
    /// # Errors
    ///
    /// 当 `config.max_history` 超出允许范围时返回 [`ModProfileStoreError::InvalidHistoryLimit`]。
    pub fn with_config(
        root: impl Into<PathBuf>,
        config: ModProfileStoreConfig,
    ) -> Result<Self, ModProfileStoreError> {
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
    pub const fn config(&self) -> ModProfileStoreConfig {
        self.config
    }

    /// 返回配置档主文件子目录路径。
    #[must_use]
    pub fn profiles_dir(&self) -> PathBuf {
        self.root.join(MOD_PROFILE_PROFILES_DIR_NAME)
    }

    /// 返回历史世代快照子目录路径。
    #[must_use]
    pub fn history_root_dir(&self) -> PathBuf {
        self.root.join(MOD_PROFILE_HISTORY_DIR_NAME)
    }

    /// 返回当前激活配置档指针文件路径。
    #[must_use]
    pub fn active_pointer_path(&self) -> PathBuf {
        self.root.join(MOD_PROFILE_ACTIVE_FILE_NAME)
    }

    /// 返回指定配置档当前主文件路径。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法时返回 [`ModProfileStoreError::InvalidProfileId`]。
    pub fn profile_path(&self, profile_id: &str) -> Result<PathBuf, ModProfileStoreError> {
        validate_profile_id(profile_id)?;
        Ok(self
            .profiles_dir()
            .join(format!("{profile_id}{MOD_PROFILE_FILE_EXTENSION}")))
    }

    /// 返回指定配置档的 `.bak` 备份文件路径。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法时返回 [`ModProfileStoreError::InvalidProfileId`]。
    pub fn profile_backup_path(&self, profile_id: &str) -> Result<PathBuf, ModProfileStoreError> {
        let primary = self.profile_path(profile_id)?;
        Ok(backup_path_for(&primary))
    }

    /// 返回指定配置档的历史快照目录路径。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法时返回 [`ModProfileStoreError::InvalidProfileId`]。
    pub fn profile_history_dir(&self, profile_id: &str) -> Result<PathBuf, ModProfileStoreError> {
        validate_profile_id(profile_id)?;
        Ok(self.history_root_dir().join(profile_id))
    }

    /// 返回指定配置档某一历史世代快照的文件路径。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法或 `generation == 0` 时返回 [`ModProfileStoreError`]。
    pub fn profile_history_path(
        &self,
        profile_id: &str,
        generation: u64,
    ) -> Result<PathBuf, ModProfileStoreError> {
        validate_profile_id(profile_id)?;
        if generation == 0 {
            return Err(ModProfileStoreError::InvalidGeneration { generation });
        }
        Ok(self
            .profile_history_dir(profile_id)?
            .join(format!("gen_{generation:020}{MOD_PROFILE_FILE_EXTENSION}")))
    }

    /// 原子保存配置档文档（不注入故障）。
    ///
    /// # Errors
    ///
    /// 当文档校验失败、世代号未严格递增或磁盘 I/O 失败时返回 [`ModProfileStoreError`]。
    pub fn save_profile(
        &self,
        document: &ModProfileDocument,
    ) -> Result<ModProfileSaveReport, ModProfileStoreError> {
        self.save_profile_with_fault(document, ModProfileFaultInjection::None)
    }

    /// 带故障注入点地原子保存配置档文档。
    ///
    /// 写入流程：
    /// 1. 校验文档语义与完整性；若已有旧配置档，校验 `generation` 严格递增；
    /// 2. 写临时文件并 `sync_all`，生成 `.bak` 备份，原子替换目标主文件并回读校验；
    /// 3. 提交成功后，若 `max_history > 0` 则归档上一世代并裁剪超出上限的最旧快照；
    /// 4. 若该配置档当前为激活配置档，则原子更新 `active_profile.ron`。
    ///
    /// # Errors
    ///
    /// 当校验失败、发生回滚、模拟崩溃或 I/O 错误时返回 [`ModProfileStoreError`]。
    pub fn save_profile_with_fault(
        &self,
        document: &ModProfileDocument,
        fault: ModProfileFaultInjection,
    ) -> Result<ModProfileSaveReport, ModProfileStoreError> {
        document.validate()?;
        self.ensure_layout()?;

        let target_path = self.profile_path(&document.profile_id)?;
        let existing = match fs::read(&target_path) {
            Ok(bytes) => {
                let ctx = target_path.display().to_string();
                let doc = parse_mod_profile_ron_bytes(&bytes, &ctx)?;
                if document.generation <= doc.generation {
                    return Err(ModProfileStoreError::NonMonotonicGeneration {
                        profile_id: document.profile_id.clone(),
                        current: doc.generation,
                        proposed: document.generation,
                    });
                }
                Some((doc, bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(ModProfileStoreError::io(
                    "read_existing_profile",
                    &target_path,
                    &err,
                ));
            }
        };

        let encoded = to_canonical_mod_profile_ron(document)?;
        let encoded_bytes = encoded.as_bytes();

        let profile_fault = match fault {
            ModProfileFaultInjection::FailBeforeReplace
            | ModProfileFaultInjection::FailDuringReplaceRollback
            | ModProfileFaultInjection::SimulateHalfWriteCrash => fault,
            ModProfileFaultInjection::None
            | ModProfileFaultInjection::FailBeforeActivePointerReplace
            | ModProfileFaultInjection::SimulateActivePointerHalfWriteCrash => {
                ModProfileFaultInjection::None
            }
        };

        atomic_replace_with_backup(
            &target_path,
            encoded_bytes,
            "save_profile",
            &document.profile_id,
            profile_fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_mod_profile_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != document.content_blake3_hex
                    || parsed.generation != document.generation
                {
                    return Err(ModProfileStoreError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: document.content_blake3_hex.clone(),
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
            let hist_dir = self.profile_history_dir(&document.profile_id)?;
            fs::create_dir_all(&hist_dir)
                .map_err(|err| ModProfileStoreError::io("create_history_dir", &hist_dir, &err))?;
            let hist_path = self.profile_history_path(&document.profile_id, prev_doc.generation)?;
            atomic_write_new_file(&hist_path, prev_bytes)?;
            archived_previous_generation = true;
            pruned_generations = self.prune_history(&document.profile_id)?;
        }

        let mut active_pointer_updated = false;
        if let Some(current_ptr) = self.get_active_pointer()?
            && current_ptr.active_profile_id == document.profile_id
        {
            let next_ptr = ModProfileActivePointer::from_document(document)?;
            let ptr_fault = match fault {
                ModProfileFaultInjection::FailBeforeActivePointerReplace
                | ModProfileFaultInjection::SimulateActivePointerHalfWriteCrash => fault,
                _ => ModProfileFaultInjection::None,
            };
            self.write_active_pointer(&next_ptr, ptr_fault)?;
            active_pointer_updated = true;
        }

        Ok(ModProfileSaveReport {
            profile_id: document.profile_id.clone(),
            previous_generation,
            saved_generation: document.generation,
            content_blake3_hex: document.content_blake3_hex.clone(),
            archived_previous_generation,
            pruned_generations,
            active_pointer_updated,
        })
    }

    /// 读取指定配置档的当前版本；若不存在则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法、I/O 失败、RON 损坏或完整性校验不通过时返回 [`ModProfileStoreError`]。
    pub fn get_profile(
        &self,
        profile_id: &str,
    ) -> Result<Option<ModProfileDocument>, ModProfileStoreError> {
        let path = self.profile_path(profile_id)?;
        match fs::read(&path) {
            Ok(bytes) => {
                let ctx = path.display().to_string();
                let doc = parse_mod_profile_ron_bytes(&bytes, &ctx)?;
                if doc.profile_id != profile_id {
                    return Err(ModProfileStoreError::IntegrityMismatch {
                        context: format!("profile_id path binding {}", path.display()),
                        expected: profile_id.to_owned(),
                        actual: doc.profile_id,
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModProfileStoreError::io("read_profile", &path, &err)),
        }
    }

    /// 读取指定配置档的某个历史世代快照；若不存在则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当参数非法、文件损坏或完整性校验失败时返回 [`ModProfileStoreError`]。
    pub fn get_profile_history_generation(
        &self,
        profile_id: &str,
        generation: u64,
    ) -> Result<Option<ModProfileDocument>, ModProfileStoreError> {
        let path = self.profile_history_path(profile_id, generation)?;
        match fs::read(&path) {
            Ok(bytes) => {
                let ctx = path.display().to_string();
                let doc = parse_mod_profile_ron_bytes(&bytes, &ctx)?;
                if doc.profile_id != profile_id || doc.generation != generation {
                    return Err(ModProfileStoreError::IntegrityMismatch {
                        context: format!("history snapshot binding {}", path.display()),
                        expected: format!("{profile_id}@{generation}"),
                        actual: format!("{}@{}", doc.profile_id, doc.generation),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModProfileStoreError::io(
                "read_history_snapshot",
                &path,
                &err,
            )),
        }
    }

    /// 按 `generation` 升序枚举指定配置档的所有保留历史快照。
    ///
    /// # Errors
    ///
    /// 当 `profile_id` 非法、目录读取失败或任意历史快照损坏/篡改时返回 [`ModProfileStoreError`]。
    pub fn list_profile_history(
        &self,
        profile_id: &str,
    ) -> Result<Vec<ModProfileDocument>, ModProfileStoreError> {
        let hist_dir = self.profile_history_dir(profile_id)?;
        let generations = list_history_generations_in_dir(&hist_dir)?;
        let mut docs = Vec::with_capacity(generations.len());
        for generation in generations {
            if let Some(doc) = self.get_profile_history_generation(profile_id, generation)? {
                docs.push(doc);
            }
        }
        Ok(docs)
    }

    /// 按 `profile_id` 字典序枚举存储中的所有配置档摘要。
    ///
    /// # Errors
    ///
    /// 当目录读取失败、激活指针损坏或任意配置档损坏/篡改时返回 [`ModProfileStoreError`]。
    pub fn list_profiles(&self) -> Result<Vec<ModProfileSummary>, ModProfileStoreError> {
        let profiles_dir = self.profiles_dir();
        if !profiles_dir.exists() {
            return Ok(Vec::new());
        }
        let active_id = self.get_active_pointer()?.map(|ptr| ptr.active_profile_id);

        let mut profile_ids = BTreeSet::new();
        let entries = fs::read_dir(&profiles_dir)
            .map_err(|err| ModProfileStoreError::io("read_profiles_dir", &profiles_dir, &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModProfileStoreError::io("read_profiles_dir_entry", &profiles_dir, &err)
            })?;
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if let Some(profile_id) = name.strip_suffix(MOD_PROFILE_FILE_EXTENSION) {
                validate_profile_id(profile_id)?;
                profile_ids.insert(profile_id.to_owned());
            }
        }

        let mut summaries = Vec::with_capacity(profile_ids.len());
        for profile_id in profile_ids {
            if let Some(doc) = self.get_profile(&profile_id)? {
                let is_active = active_id.as_deref() == Some(doc.profile_id.as_str());
                summaries.push(ModProfileSummary {
                    profile_id: doc.profile_id.clone(),
                    name: doc.name.clone(),
                    generation: doc.generation,
                    entry_count: doc.entries.len(),
                    enabled_count: doc.enabled_mod_count(),
                    content_blake3_hex: doc.content_blake3_hex.clone(),
                    is_active,
                });
            }
        }
        Ok(summaries)
    }

    /// 切换当前激活配置档（不注入故障）。
    ///
    /// # Errors
    ///
    /// 当目标配置档不存在、已篡改或写入失败时返回 [`ModProfileStoreError`]。
    pub fn set_active_profile(
        &self,
        profile_id: &str,
    ) -> Result<ModProfileActivePointer, ModProfileStoreError> {
        self.set_active_profile_with_fault(profile_id, ModProfileFaultInjection::None)
    }

    /// 带故障注入点地切换当前激活配置档。
    ///
    /// # Errors
    ///
    /// 当目标配置档不存在、校验失败、发生回滚或模拟崩溃时返回 [`ModProfileStoreError`]。
    pub fn set_active_profile_with_fault(
        &self,
        profile_id: &str,
        fault: ModProfileFaultInjection,
    ) -> Result<ModProfileActivePointer, ModProfileStoreError> {
        validate_profile_id(profile_id)?;
        let Some(doc) = self.get_profile(profile_id)? else {
            return Err(ModProfileStoreError::ProfileNotFound {
                profile_id: profile_id.to_owned(),
            });
        };
        let ptr = ModProfileActivePointer::from_document(&doc)?;
        self.ensure_layout()?;
        self.write_active_pointer(&ptr, fault)?;
        Ok(ptr)
    }

    /// 读取并校验当前激活指针文档；若尚未设置激活配置档则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当指针文件损坏、存在未知字段或 `pointer_blake3_hex` 篡改时返回 [`ModProfileStoreError`]。
    pub fn get_active_pointer(
        &self,
    ) -> Result<Option<ModProfileActivePointer>, ModProfileStoreError> {
        let path = self.active_pointer_path();
        match fs::read(&path) {
            Ok(bytes) => {
                let ctx = path.display().to_string();
                let ptr = parse_active_pointer_ron_bytes(&bytes, &ctx)?;
                Ok(Some(ptr))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModProfileStoreError::io("read_active_pointer", &path, &err)),
        }
    }

    /// 读取当前激活的完整配置档文档，并验证其世代号与内容摘要与激活指针一致。
    ///
    /// # Errors
    ///
    /// 当指针损坏、指向的配置档缺失或内容与指针摘要不一致时返回 [`ModProfileStoreError`]。
    pub fn get_active_profile(&self) -> Result<Option<ModProfileDocument>, ModProfileStoreError> {
        let Some(ptr) = self.get_active_pointer()? else {
            return Ok(None);
        };
        let Some(doc) = self.get_profile(&ptr.active_profile_id)? else {
            return Err(ModProfileStoreError::ProfileNotFound {
                profile_id: ptr.active_profile_id,
            });
        };
        if doc.generation != ptr.active_generation
            || doc.content_blake3_hex != ptr.profile_content_blake3_hex
        {
            return Err(ModProfileStoreError::IntegrityMismatch {
                context: format!("active profile {:?} pointer binding", ptr.active_profile_id),
                expected: format!(
                    "gen={} digest={}",
                    ptr.active_generation, ptr.profile_content_blake3_hex
                ),
                actual: format!("gen={} digest={}", doc.generation, doc.content_blake3_hex),
            });
        }
        Ok(Some(doc))
    }

    /// 将指定配置档按世代号回滚至历史快照（生成新的单调递增世代号以保留审计链）。
    ///
    /// # Errors
    ///
    /// 当配置档或目标历史世代不存在、快照损坏或原子保存失败时返回 [`ModProfileStoreError`]。
    pub fn rollback_profile_to_generation(
        &self,
        profile_id: &str,
        target_generation: u64,
    ) -> Result<ModProfileRollbackReport, ModProfileStoreError> {
        self.rollback_profile_to_generation_with_fault(
            profile_id,
            target_generation,
            ModProfileFaultInjection::None,
        )
    }

    /// 带故障注入点地将指定配置档回滚至历史世代。
    ///
    /// # Errors
    ///
    /// 当配置档或目标历史世代不存在、快照校验失败、触发回滚或模拟崩溃时返回 [`ModProfileStoreError`]。
    pub fn rollback_profile_to_generation_with_fault(
        &self,
        profile_id: &str,
        target_generation: u64,
        fault: ModProfileFaultInjection,
    ) -> Result<ModProfileRollbackReport, ModProfileStoreError> {
        validate_profile_id(profile_id)?;
        if target_generation == 0 {
            return Err(ModProfileStoreError::InvalidGeneration {
                generation: target_generation,
            });
        }
        let Some(current) = self.get_profile(profile_id)? else {
            return Err(ModProfileStoreError::ProfileNotFound {
                profile_id: profile_id.to_owned(),
            });
        };
        let Some(historical) =
            self.get_profile_history_generation(profile_id, target_generation)?
        else {
            return Err(ModProfileStoreError::GenerationNotFound {
                profile_id: profile_id.to_owned(),
                generation: target_generation,
            });
        };

        let next_gen =
            current
                .generation
                .checked_add(1)
                .ok_or(ModProfileStoreError::InvalidGeneration {
                    generation: current.generation,
                })?;
        let restored_doc = ModProfileDocument::with_metadata(
            historical.profile_id,
            historical.name,
            historical.entries,
            historical.lockfile_blake3_hex,
            next_gen,
            historical.tags,
            historical.metadata,
        )?;
        let save_report = self.save_profile_with_fault(&restored_doc, fault)?;
        Ok(ModProfileRollbackReport {
            profile_id: profile_id.to_owned(),
            previous_generation: current.generation,
            restored_from_generation: target_generation,
            new_generation: save_report.saved_generation,
            document: restored_doc,
            active_pointer_updated: save_report.active_pointer_updated,
        })
    }

    /// 幂等启动崩溃恢复：清理残留 `.tmp` 文件，依据 `.bak` 备份无损恢复半写损坏的配置档与激活指针。
    ///
    /// 连续重复调用 `recover()` 具有严格幂等性：第二次调用在无新故障时返回零动作报告。
    ///
    /// # Errors
    ///
    /// 当主文件与 `.bak` 备份同时损坏无法恢复或发生 I/O 错误时返回 [`ModProfileStoreError`]。
    pub fn recover(&self) -> Result<ModProfileRecoveryReport, ModProfileStoreError> {
        let mut report = ModProfileRecoveryReport::default();
        if !self.root.exists() {
            return Ok(report);
        }

        // 1. 清理根目录、profiles 目录及各 history 子目录下的残留 .tmp 文件
        let mut temp_dirs = vec![self.root.clone(), self.profiles_dir()];
        let hist_root = self.history_root_dir();
        if hist_root.exists() {
            let mut subdirs = BTreeSet::new();
            let entries = fs::read_dir(&hist_root)
                .map_err(|err| ModProfileStoreError::io("read_history_root", &hist_root, &err))?;
            for entry in entries {
                let entry = entry.map_err(|err| {
                    ModProfileStoreError::io("read_history_root_entry", &hist_root, &err)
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

        // 2. 扫描 profiles/ 下的主文件与 .bak 备份文件
        let profiles_dir = self.profiles_dir();
        if profiles_dir.exists() {
            let mut candidate_ids = BTreeSet::new();
            let entries = fs::read_dir(&profiles_dir).map_err(|err| {
                ModProfileStoreError::io("read_profiles_dir", &profiles_dir, &err)
            })?;
            let bak_ext = format!("{MOD_PROFILE_FILE_EXTENSION}{MOD_PROFILE_BACKUP_SUFFIX}");
            for entry in entries {
                let entry = entry.map_err(|err| {
                    ModProfileStoreError::io("read_profiles_dir_entry", &profiles_dir, &err)
                })?;
                let file_name = entry.file_name();
                let Some(name) = file_name.to_str() else {
                    continue;
                };
                if let Some(id) = name.strip_suffix(&bak_ext) {
                    validate_profile_id(id)?;
                    candidate_ids.insert(id.to_owned());
                } else if let Some(id) = name.strip_suffix(MOD_PROFILE_FILE_EXTENSION) {
                    validate_profile_id(id)?;
                    candidate_ids.insert(id.to_owned());
                }
            }

            for profile_id in candidate_ids {
                let primary_path = self.profile_path(&profile_id)?;
                let bak_path = backup_path_for(&primary_path);
                let primary_exists = primary_path.exists();
                let bak_exists = bak_path.exists();

                let primary_valid = if primary_exists {
                    read_and_validate_profile(&primary_path, &profile_id).is_ok()
                } else {
                    false
                };

                if primary_valid {
                    if bak_exists {
                        fs::remove_file(&bak_path).map_err(|err| {
                            ModProfileStoreError::io("remove_stale_backup", &bak_path, &err)
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                } else if bak_exists {
                    let bak_bytes = fs::read(&bak_path).map_err(|err| {
                        ModProfileStoreError::io("read_profile_backup", &bak_path, &err)
                    })?;
                    let bak_ctx = bak_path.display().to_string();
                    let bak_doc =
                        parse_mod_profile_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
                            ModProfileStoreError::RecoveryFailed {
                                path: bak_ctx.clone(),
                                reason: format!("backup file is also corrupted: {err}"),
                            }
                        })?;
                    if bak_doc.profile_id != profile_id {
                        return Err(ModProfileStoreError::RecoveryFailed {
                            path: bak_ctx,
                            reason: format!(
                                "backup profile_id {:?} does not match expected {profile_id:?}",
                                bak_doc.profile_id
                            ),
                        });
                    }
                    atomic_write_new_file(&primary_path, &bak_bytes)?;
                    fs::remove_file(&bak_path).map_err(|err| {
                        ModProfileStoreError::io("remove_restored_backup", &bak_path, &err)
                    })?;
                    report.restored_profiles.push(profile_id);
                } else if primary_exists {
                    // 首次新建时半写损坏且没有旧版本备份：安全移除残缺文件
                    fs::remove_file(&primary_path).map_err(|err| {
                        ModProfileStoreError::io(
                            "remove_corrupted_new_profile",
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

        // 3. 恢复 active_profile.ron 与 active_profile.ron.bak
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
                    ModProfileStoreError::io("remove_stale_active_backup", &active_bak, &err)
                })?;
                report
                    .cleaned_backups
                    .push(active_bak.display().to_string());
            }
        } else if active_bak_exists {
            let bak_bytes = fs::read(&active_bak).map_err(|err| {
                ModProfileStoreError::io("read_active_pointer_backup", &active_bak, &err)
            })?;
            let bak_ctx = active_bak.display().to_string();
            parse_active_pointer_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
                ModProfileStoreError::RecoveryFailed {
                    path: bak_ctx,
                    reason: format!("active pointer backup is also corrupted: {err}"),
                }
            })?;
            atomic_write_new_file(&active_path, &bak_bytes)?;
            fs::remove_file(&active_bak).map_err(|err| {
                ModProfileStoreError::io("remove_restored_active_backup", &active_bak, &err)
            })?;
            report.active_pointer_restored = true;
        } else if active_exists {
            fs::remove_file(&active_path).map_err(|err| {
                ModProfileStoreError::io("remove_corrupted_active_pointer", &active_path, &err)
            })?;
            report
                .removed_corrupted_new_files
                .push(active_path.display().to_string());
        }

        report.cleaned_backups.sort();
        report.removed_corrupted_new_files.sort();
        Ok(report)
    }

    fn ensure_layout(&self) -> Result<(), ModProfileStoreError> {
        fs::create_dir_all(self.profiles_dir()).map_err(|err| {
            ModProfileStoreError::io("create_profiles_dir", &self.profiles_dir(), &err)
        })?;
        fs::create_dir_all(self.history_root_dir()).map_err(|err| {
            ModProfileStoreError::io("create_history_root_dir", &self.history_root_dir(), &err)
        })?;
        Ok(())
    }

    fn prune_history(&self, profile_id: &str) -> Result<Vec<u64>, ModProfileStoreError> {
        let hist_dir = self.profile_history_dir(profile_id)?;
        let generations = list_history_generations_in_dir(&hist_dir)?;
        if generations.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let remove_count = generations.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(remove_count);
        for &generation in generations.iter().take(remove_count) {
            let path = self.profile_history_path(profile_id, generation)?;
            if path.exists() {
                fs::remove_file(&path)
                    .map_err(|err| ModProfileStoreError::io("prune_history_file", &path, &err))?;
                pruned.push(generation);
            }
        }
        Ok(pruned)
    }

    fn write_active_pointer(
        &self,
        pointer: &ModProfileActivePointer,
        fault: ModProfileFaultInjection,
    ) -> Result<(), ModProfileStoreError> {
        pointer.validate()?;
        let target_path = self.active_pointer_path();
        let encoded = to_canonical_active_pointer_ron(pointer)?;
        let mapped_fault = match fault {
            ModProfileFaultInjection::FailBeforeActivePointerReplace
            | ModProfileFaultInjection::FailBeforeReplace => {
                ModProfileFaultInjection::FailBeforeReplace
            }
            ModProfileFaultInjection::FailDuringReplaceRollback => {
                ModProfileFaultInjection::FailDuringReplaceRollback
            }
            ModProfileFaultInjection::SimulateActivePointerHalfWriteCrash
            | ModProfileFaultInjection::SimulateHalfWriteCrash => {
                ModProfileFaultInjection::SimulateHalfWriteCrash
            }
            ModProfileFaultInjection::None => ModProfileFaultInjection::None,
        };
        atomic_replace_with_backup(
            &target_path,
            encoded.as_bytes(),
            "set_active_profile",
            &pointer.active_profile_id,
            mapped_fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_active_pointer_ron_bytes(written_bytes, &ctx)?;
                if parsed.pointer_blake3_hex != pointer.pointer_blake3_hex {
                    return Err(ModProfileStoreError::IntegrityMismatch {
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

/// 将 [`ModProfileDocument`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当文档校验失败或 RON 编码失败时返回 [`ModProfileStoreError`]。
pub fn to_canonical_mod_profile_ron(
    document: &ModProfileDocument,
) -> Result<String, ModProfileStoreError> {
    let mut out = String::new();
    to_canonical_mod_profile_ron_into(document, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`ModProfileDocument`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当文档校验失败或 RON 编码失败时返回 [`ModProfileStoreError`]。
pub fn to_canonical_mod_profile_ron_into(
    document: &ModProfileDocument,
    out: &mut String,
) -> Result<(), ModProfileStoreError> {
    document.validate()?;
    let encoded =
        ron::ser::to_string_pretty(document, canonical_pretty_config()).map_err(|err| {
            ModProfileStoreError::RonCodec {
                context: String::from("ModProfileDocument::to_canonical_ron"),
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

/// 严格解析 RON 文本格式的 [`ModProfileDocument`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当 RON 语法错误、嵌套超深、存在未知字段、存在重复 `mod_id` 或完整性摘要不匹配时返回 [`ModProfileStoreError`]。
pub fn parse_mod_profile_ron_str(
    input: &str,
    context: &str,
) -> Result<ModProfileDocument, ModProfileStoreError> {
    validate_ron_safety(input, context)?;
    let doc: ModProfileDocument =
        ron::Options::default()
            .from_str(input)
            .map_err(|err| ModProfileStoreError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    doc.validate()?;
    Ok(doc)
}

/// 严格解析 UTF-8 RON 字节流格式的 [`ModProfileDocument`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当包含非法 UTF-8、RON 解码失败或语义/完整性校验不通过时返回 [`ModProfileStoreError`]。
pub fn parse_mod_profile_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModProfileDocument, ModProfileStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| ModProfileStoreError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_mod_profile_ron_str(text, context)
}

/// 将 [`ModProfileDocument`] 序列化为规范化 LF JSON 文本。
///
/// # Errors
///
/// 当文档校验失败时返回 [`ModProfileStoreError`]。
pub fn to_canonical_mod_profile_json(
    document: &ModProfileDocument,
) -> Result<String, ModProfileStoreError> {
    let mut out = String::new();
    to_canonical_mod_profile_json_into(document, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`ModProfileDocument`] 直接序列化为规范化 LF JSON 文本（零文档级中间分配）。
///
/// # Errors
///
/// 当文档校验失败时返回 [`ModProfileStoreError`]。
pub fn to_canonical_mod_profile_json_into(
    document: &ModProfileDocument,
    out: &mut String,
) -> Result<(), ModProfileStoreError> {
    document.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", document.schema_version);
    out.push_str("  \"profile_id\": ");
    write_json_string(out, &document.profile_id);
    out.push_str(",\n");
    out.push_str("  \"name\": ");
    write_json_string(out, &document.name);
    out.push_str(",\n");
    out.push_str("  \"entries\": ");
    write_entries_json(out, &document.entries, 2);
    out.push_str(",\n");
    out.push_str("  \"lockfile_blake3_hex\": ");
    match &document.lockfile_blake3_hex {
        Some(hex) => write_json_string(out, hex),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    let _ = writeln!(out, "  \"generation\": {},", document.generation);
    out.push_str("  \"tags\": ");
    write_string_set_json(out, &document.tags, 2);
    out.push_str(",\n");
    out.push_str("  \"metadata\": ");
    write_string_map_json(out, &document.metadata, 2);
    out.push_str(",\n");
    out.push_str("  \"content_blake3_hex\": ");
    write_json_string(out, &document.content_blake3_hex);
    out.push_str("\n}\n");
    Ok(())
}

/// 严格解析规范化 JSON 文本格式的 [`ModProfileDocument`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当 JSON 语法错误、存在重复或未知字段、超深嵌套或完整性校验不通过时返回 [`ModProfileStoreError`]。
pub fn parse_mod_profile_json_str(
    input: &str,
    context: &str,
) -> Result<ModProfileDocument, ModProfileStoreError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let doc = decode_document_from_json(&value, context)?;
    doc.validate()?;
    Ok(doc)
}

/// 严格解析 UTF-8 JSON 字节流格式的 [`ModProfileDocument`] 并执行语义与完整性校验。
///
/// # Errors
///
/// 当包含非法 UTF-8、JSON 解析错误或语义/完整性校验失败时返回 [`ModProfileStoreError`]。
pub fn parse_mod_profile_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModProfileDocument, ModProfileStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| ModProfileStoreError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    parse_mod_profile_json_str(text, context)
}

fn to_canonical_active_pointer_ron(
    pointer: &ModProfileActivePointer,
) -> Result<String, ModProfileStoreError> {
    pointer.validate()?;
    let mut encoded =
        ron::ser::to_string_pretty(pointer, canonical_pretty_config()).map_err(|err| {
            ModProfileStoreError::RonCodec {
                context: String::from("ModProfileActivePointer::to_canonical_ron"),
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
) -> Result<ModProfileActivePointer, ModProfileStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| ModProfileStoreError::InvalidUtf8 {
        context: context.to_owned(),
        valid_up_to: err.valid_up_to(),
        message: err.to_string(),
    })?;
    validate_ron_safety(text, context)?;
    let ptr: ModProfileActivePointer =
        ron::Options::default()
            .from_str(text)
            .map_err(|err| ModProfileStoreError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    ptr.validate()?;
    Ok(ptr)
}

fn read_and_validate_profile(
    path: &Path,
    expected_profile_id: &str,
) -> Result<ModProfileDocument, ModProfileStoreError> {
    let bytes =
        fs::read(path).map_err(|err| ModProfileStoreError::io("read_profile", path, &err))?;
    let ctx = path.display().to_string();
    let doc = parse_mod_profile_ron_bytes(&bytes, &ctx)?;
    if doc.profile_id != expected_profile_id {
        return Err(ModProfileStoreError::IntegrityMismatch {
            context: ctx,
            expected: expected_profile_id.to_owned(),
            actual: doc.profile_id,
        });
    }
    Ok(doc)
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_PROFILE_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModProfileStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut tmp_paths = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|err| ModProfileStoreError::io("read_dir_for_tmp", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| ModProfileStoreError::io("read_dir_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(MOD_PROFILE_TEMP_SUFFIX))
        {
            tmp_paths.push(path);
        }
    }
    tmp_paths.sort();
    for path in tmp_paths {
        fs::remove_file(&path)
            .map_err(|err| ModProfileStoreError::io("remove_stale_tmp", &path, &err))?;
        removed.push(path.display().to_string());
    }
    Ok(())
}

fn list_history_generations_in_dir(dir: &Path) -> Result<Vec<u64>, ModProfileStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut generations = BTreeSet::new();
    let entries =
        fs::read_dir(dir).map_err(|err| ModProfileStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| ModProfileStoreError::io("read_history_entry", dir, &err))?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("gen_")
            .and_then(|s| s.strip_suffix(MOD_PROFILE_FILE_EXTENSION))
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
) -> Result<NamedTempFile, ModProfileStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-profile-")
        .suffix(MOD_PROFILE_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModProfileStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| ModProfileStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| ModProfileStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModProfileStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all()
                    .map_err(|err| ModProfileStoreError::io("sync_target_file", target, &err))?;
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
                return Err(ModProfileStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModProfileStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(target: &Path, bytes: &[u8]) -> Result<(), ModProfileStoreError> {
    let parent = target.parent().ok_or_else(|| ModProfileStoreError::Io {
        operation: "resolve_parent_dir",
        path: target.display().to_string(),
        message: String::from("target path has no parent directory"),
    })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModProfileStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    profile_id: &str,
    fault: ModProfileFaultInjection,
    verify_readback: F,
) -> Result<(), ModProfileStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModProfileStoreError>,
{
    let parent = target.parent().ok_or_else(|| ModProfileStoreError::Io {
        operation: "resolve_parent_dir",
        path: target.display().to_string(),
        message: String::from("target path has no parent directory"),
    })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModProfileStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModProfileFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModProfileStoreError::RolledBack {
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
            return Err(ModProfileStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModProfileFaultInjection::SimulateHalfWriteCrash {
        // 保留一份残留 .tmp 文件，并将目标文件截断为半写损坏字节，同时保留 .bak 备份等待 recover()
        let (_file, _kept_tmp_path) = temp
            .keep()
            .map_err(|err| ModProfileStoreError::io("keep_simulated_tmp", parent, &err.error))?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len])
            .map_err(|err| ModProfileStoreError::io("write_simulated_half_write", target, &err))?;
        return Err(ModProfileStoreError::CrashSimulated {
            operation,
            profile_id: profile_id.to_owned(),
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModProfileFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModProfileStoreError::RolledBack {
            operation,
            profile_id: profile_id.to_owned(),
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModProfileStoreError::RolledBack {
            operation,
            profile_id: profile_id.to_owned(),
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback_result = fs::read(target)
        .map_err(|err| ModProfileStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback_result {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModProfileStoreError::RolledBack {
            operation,
            profile_id: profile_id.to_owned(),
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path)
            .map_err(|err| ModProfileStoreError::io("remove_committed_backup", &bak_path, &err))?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModProfileStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target)
            .map_err(|err| ModProfileStoreError::io("remove_partial_new_target", target, &err))?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path)
            .map_err(|err| ModProfileStoreError::io("remove_rolled_back_backup", bak_path, &err))?;
    }
    Ok(())
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), ModProfileStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModProfileStoreError::NestingDepthExceeded { depth, max_depth }
        }
        PersistError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        } => ModProfileStoreError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        },
        other => ModProfileStoreError::RonCodec {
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

fn validate_digest_hex(field: &'static str, value: &str) -> Result<(), ModProfileStoreError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(ModProfileStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        })
    }
}

fn validate_profile_name(name: &str) -> Result<(), ModProfileStoreError> {
    if name.is_empty() {
        return Err(ModProfileStoreError::InvalidProfileName {
            name: name.to_owned(),
            reason: String::from("profile name must not be empty"),
        });
    }
    if name.len() > MOD_PROFILE_NAME_MAX_LEN {
        return Err(ModProfileStoreError::InvalidProfileName {
            name: name.to_owned(),
            reason: format!(
                "profile name exceeds maximum length of {MOD_PROFILE_NAME_MAX_LEN} bytes"
            ),
        });
    }
    if name.trim() != name {
        return Err(ModProfileStoreError::InvalidProfileName {
            name: name.to_owned(),
            reason: String::from("profile name must not have leading or trailing whitespace"),
        });
    }
    if name.chars().any(char::is_control) {
        return Err(ModProfileStoreError::InvalidProfileName {
            name: name.to_owned(),
            reason: String::from("profile name must not contain control characters"),
        });
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>) -> Result<(), ModProfileStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModProfileStoreError::InvalidMetadataField {
            field: "tags",
            reason: format!(
                "tags count {} exceeds maximum allowed {MAX_TAG_COUNT}",
                tags.len()
            ),
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(ModProfileStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!("invalid tag {tag:?}"),
            });
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(ModProfileStoreError::InvalidMetadataField {
                field: "tags",
                reason: format!(
                    "tag {tag:?} must contain only ASCII alphanumeric or '.', '_', '-', '/', ':'"
                ),
            });
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<(), ModProfileStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(ModProfileStoreError::InvalidMetadataField {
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
            return Err(ModProfileStoreError::InvalidMetadataField {
                field: "metadata",
                reason: format!("invalid metadata key {key:?}"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(ModProfileStoreError::InvalidMetadataField {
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

fn write_entries_json(out: &mut String, entries: &[ModProfileEntry], indent: usize) {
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
        let _ = writeln!(out, "\"enabled\": {},", entry.enabled);
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"pinned\": {},", entry.pinned);
        write_indent(out, indent + 4);
        out.push_str("\"declared_version\": ");
        write_json_string(out, &entry.declared_version);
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

    fn err(&self, message: impl Into<String>) -> ModProfileStoreError {
        ModProfileStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, ModProfileStoreError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ModProfileStoreError> {
        if depth > self.max_depth {
            return Err(ModProfileStoreError::NestingDepthExceeded {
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
    ) -> Result<JsonValue, ModProfileStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_unsigned_integer(&mut self) -> Result<JsonValue, ModProfileStoreError> {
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

    fn parse_string(&mut self) -> Result<String, ModProfileStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, ModProfileStoreError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ModProfileStoreError> {
        if depth > self.max_depth {
            return Err(ModProfileStoreError::NestingDepthExceeded {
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

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ModProfileStoreError> {
        if depth > self.max_depth {
            return Err(ModProfileStoreError::NestingDepthExceeded {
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

fn json_err(context: &str, message: impl Into<String>) -> ModProfileStoreError {
    ModProfileStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModProfileStoreError> {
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
) -> Result<(), ModProfileStoreError> {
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
) -> Result<u64, ModProfileStoreError> {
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
) -> Result<u32, ModProfileStoreError> {
    let raw = expect_u64(map, key, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows u32")))
}

fn expect_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<bool, ModProfileStoreError> {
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
) -> Result<String, ModProfileStoreError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(json_err(context, format!("expected string for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_optional_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<String>, ModProfileStoreError> {
    match map.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(json_err(
            context,
            format!("expected string or null for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn decode_entry_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModProfileEntry, ModProfileStoreError> {
    let map = expect_object(value, context, "ModProfileEntry")?;
    reject_unknown_keys(
        map,
        &["mod_id", "enabled", "pinned", "declared_version"],
        context,
        "ModProfileEntry",
    )?;
    Ok(ModProfileEntry {
        mod_id: expect_string(map, "mod_id", context)?,
        enabled: expect_bool(map, "enabled", context)?,
        pinned: expect_bool(map, "pinned", context)?,
        declared_version: expect_string(map, "declared_version", context)?,
    })
}

fn decode_document_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModProfileDocument, ModProfileStoreError> {
    let map = expect_object(value, context, "ModProfileDocument")?;
    reject_unknown_keys(
        map,
        &[
            "schema_version",
            "profile_id",
            "name",
            "entries",
            "lockfile_blake3_hex",
            "generation",
            "tags",
            "metadata",
            "content_blake3_hex",
        ],
        context,
        "ModProfileDocument",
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

    Ok(ModProfileDocument {
        schema_version: expect_u32(map, "schema_version", context)?,
        profile_id: expect_string(map, "profile_id", context)?,
        name: expect_string(map, "name", context)?,
        entries,
        lockfile_blake3_hex: expect_optional_string(map, "lockfile_blake3_hex", context)?,
        generation: expect_u64(map, "generation", context)?,
        tags,
        metadata,
        content_blake3_hex: expect_string(map, "content_blake3_hex", context)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_lockfile_hex() -> String {
        "a".repeat(64)
    }

    fn sample_doc(profile_id: &str, name: &str, generation: u64) -> ModProfileDocument {
        let entries = vec![
            ModProfileEntry::new("core.base", true, true, "1.0.0").expect("valid entry"),
            ModProfileEntry::new("combat.rebalance", true, false, "2.3.1-beta.1")
                .expect("valid entry"),
        ];
        ModProfileDocument::new(
            profile_id,
            name,
            entries,
            Some(sample_lockfile_hex()),
            generation,
        )
        .expect("valid profile document")
    }

    #[test]
    fn rejects_invalid_profile_ids_and_duplicate_mods() {
        for bad_id in [
            "",
            "../escape",
            "a/b",
            "a\\b",
            "UpperCase",
            "-leading",
            "a b",
        ] {
            assert!(matches!(
                validate_profile_id(bad_id),
                Err(ModProfileStoreError::InvalidProfileId { .. })
            ));
        }
        let too_long = "a".repeat(MOD_PROFILE_ID_MAX_LEN + 1);
        assert!(matches!(
            validate_profile_id(&too_long),
            Err(ModProfileStoreError::InvalidProfileId { .. })
        ));

        let dup_entries = vec![
            ModProfileEntry::new("core.base", true, true, "1.0.0").expect("valid"),
            ModProfileEntry::new("core.base", false, false, "1.1.0").expect("valid"),
        ];
        assert!(matches!(
            ModProfileDocument::new("default", "Default", dup_entries, None, 1),
            Err(ModProfileStoreError::DuplicateModId { .. })
        ));
    }

    #[test]
    fn rejects_tampered_document_and_unknown_fields() {
        let mut doc = sample_doc("default", "Default", 1);
        doc.entries[0].enabled = false;
        assert!(matches!(
            doc.validate(),
            Err(ModProfileStoreError::IntegrityMismatch { .. })
        ));

        let valid = sample_doc("default", "Default", 1);
        let ron_text = valid.to_canonical_ron().expect("ron");
        let with_unknown_ron = ron_text.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    extra_unknown: true,",
            1,
        );
        assert!(matches!(
            parse_mod_profile_ron_str(&with_unknown_ron, "unknown_ron"),
            Err(ModProfileStoreError::RonCodec { .. })
        ));

        let json_text = valid.to_canonical_json().expect("json");
        let with_unknown_json = json_text.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1,\n  \"unexpected\": 42,",
            1,
        );
        assert!(matches!(
            parse_mod_profile_json_str(&with_unknown_json, "unknown_json"),
            Err(ModProfileStoreError::JsonCodec { .. })
        ));
    }

    #[test]
    fn save_activate_history_and_rollback_roundtrip() {
        let dir = TempDir::new().expect("tempdir");
        let store =
            ModProfileStore::with_config(dir.path(), ModProfileStoreConfig { max_history: 2 })
                .expect("store");

        let g1 = sample_doc("campaign", "Campaign G1", 1);
        let r1 = store.save_profile(&g1).expect("save g1");
        assert_eq!(r1.previous_generation, None);
        assert_eq!(r1.saved_generation, 1);

        store.set_active_profile("campaign").expect("activate");
        assert_eq!(
            store.get_active_profile().expect("active").as_ref(),
            Some(&g1)
        );

        let g2 = sample_doc("campaign", "Campaign G2", 2);
        let r2 = store.save_profile(&g2).expect("save g2");
        assert_eq!(r2.previous_generation, Some(1));
        assert!(r2.archived_previous_generation);
        assert!(r2.active_pointer_updated);

        let g3 = sample_doc("campaign", "Campaign G3", 3);
        let r3 = store.save_profile(&g3).expect("save g3");
        assert!(r3.pruned_generations.is_empty());

        let g4 = sample_doc("campaign", "Campaign G4", 4);
        let r4 = store.save_profile(&g4).expect("save g4");
        assert_eq!(r4.pruned_generations, vec![1]);

        let history = store.list_profile_history("campaign").expect("history");
        let gens: Vec<u64> = history.iter().map(|d| d.generation).collect();
        assert_eq!(gens, vec![2, 3]);

        let rb = store
            .rollback_profile_to_generation("campaign", 2)
            .expect("rollback to gen 2");
        assert_eq!(rb.previous_generation, 4);
        assert_eq!(rb.restored_from_generation, 2);
        assert_eq!(rb.new_generation, 5);
        assert_eq!(rb.document.name, "Campaign G2");
        assert!(rb.active_pointer_updated);

        let active = store
            .get_active_profile()
            .expect("active after rollback")
            .expect("some active");
        assert_eq!(active.generation, 5);
        assert_eq!(active.name, "Campaign G2");
    }

    #[test]
    fn fault_injection_and_idempotent_crash_recovery() {
        let dir = TempDir::new().expect("tempdir");
        let store = ModProfileStore::new(dir.path());

        let g1 = sample_doc("survival", "Survival G1", 1);
        store.save_profile(&g1).expect("save g1");
        store.set_active_profile("survival").expect("set active");

        let g2 = sample_doc("survival", "Survival G2", 2);
        assert!(matches!(
            store.save_profile_with_fault(&g2, ModProfileFaultInjection::FailBeforeReplace),
            Err(ModProfileStoreError::RolledBack { .. })
        ));
        assert_eq!(
            store.get_profile("survival").expect("get").as_ref(),
            Some(&g1)
        );

        assert!(matches!(
            store.save_profile_with_fault(&g2, ModProfileFaultInjection::FailDuringReplaceRollback),
            Err(ModProfileStoreError::RolledBack { .. })
        ));
        assert_eq!(
            store.get_profile("survival").expect("get").as_ref(),
            Some(&g1)
        );

        assert!(matches!(
            store.save_profile_with_fault(&g2, ModProfileFaultInjection::SimulateHalfWriteCrash),
            Err(ModProfileStoreError::CrashSimulated { .. })
        ));
        // 崩溃后主文件已损坏，未恢复前读取必须失败
        assert!(store.get_profile("survival").is_err());

        let rec1 = store.recover().expect("recover 1");
        assert!(rec1.had_recovery_actions());
        assert_eq!(rec1.restored_profiles, vec![String::from("survival")]);
        assert!(!rec1.removed_temp_files.is_empty());
        assert_eq!(
            store.get_profile("survival").expect("get").as_ref(),
            Some(&g1)
        );
        assert_eq!(
            store.get_active_profile().expect("active").as_ref(),
            Some(&g1)
        );

        let rec2 = store.recover().expect("recover 2");
        assert!(!rec2.had_recovery_actions());
    }

    #[test]
    fn canonical_ron_json_roundtrip_and_buffer_reuse_byte_identical() {
        let mut tags_a = BTreeSet::new();
        tags_a.insert(String::from("zeta"));
        tags_a.insert(String::from("alpha"));
        let mut meta_a = BTreeMap::new();
        meta_a.insert(String::from("z_key"), String::from("val_z"));
        meta_a.insert(String::from("a_key"), String::from("val_a"));

        let mut tags_b = BTreeSet::new();
        tags_b.insert(String::from("alpha"));
        tags_b.insert(String::from("zeta"));
        let mut meta_b = BTreeMap::new();
        meta_b.insert(String::from("a_key"), String::from("val_a"));
        meta_b.insert(String::from("z_key"), String::from("val_z"));

        let entries = vec![
            ModProfileEntry::new("core.base", true, true, "1.0.0").expect("valid"),
            ModProfileEntry::new("ui.hud", false, true, "0.9.2+build.7").expect("valid"),
        ];
        let doc_a = ModProfileDocument::with_metadata(
            "pvp",
            "PvP Loadout",
            entries.clone(),
            Some(sample_lockfile_hex()),
            1,
            tags_a,
            meta_a,
        )
        .expect("doc_a");
        let doc_b = ModProfileDocument::with_metadata(
            "pvp",
            "PvP Loadout",
            entries,
            Some(sample_lockfile_hex()),
            1,
            tags_b,
            meta_b,
        )
        .expect("doc_b");

        assert_eq!(doc_a.content_blake3_hex, doc_b.content_blake3_hex);

        let ron_a = to_canonical_mod_profile_ron(&doc_a).expect("ron_a");
        let mut ron_buf = String::from("dirty-prefix-bytes-that-must-be-cleared");
        to_canonical_mod_profile_ron_into(&doc_b, &mut ron_buf).expect("ron_into");
        assert_eq!(ron_a, ron_buf);
        assert_eq!(
            parse_mod_profile_ron_str(&ron_a, "ron_rt").expect("parse ron"),
            doc_a
        );

        let json_a = to_canonical_mod_profile_json(&doc_a).expect("json_a");
        let mut json_buf = String::from("dirty-json-prefix-that-must-be-cleared");
        to_canonical_mod_profile_json_into(&doc_b, &mut json_buf).expect("json_into");
        assert_eq!(json_a, json_buf);
        assert_eq!(
            parse_mod_profile_json_str(&json_a, "json_rt").expect("parse json"),
            doc_a
        );
    }
}
