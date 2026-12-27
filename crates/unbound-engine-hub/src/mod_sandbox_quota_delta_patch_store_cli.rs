//! Mod 沙箱资源配额增量补丁存储离线校验与审计 CLI 模块（Spec #293 · Hub 轨道）。
//!
//! 本模块与 `unbound-engine-persist::mod_sandbox_quota_delta_patch_store`（PR #555）的落盘契约、
//! 配额数值边界与硬上限校验、高危提权扩容/锁定配额门禁及双层域隔离 BLAKE3 摘要逐字节对齐，提供
//! `unbound-engine-hub mod-sandbox-quota-delta-patch-store` 子命令，支持 5 项确定性离线操作：
//! - `inspect`：检视存储布局、活跃快照、历史世代环、备份文件、隔离区坏文件与残留 `.tmp`；
//! - `verify`：逐文件校验结构合法性、拒绝未知字段与浮点、校验双层域隔离 BLAKE3 摘要（`payload` 与 `content`）及快照序列一致性（支持 `--strict` 与 `--seq`）；
//! - `diff`：对比任意两版快照（`--from`/`--to` 或 `--from-seq`/`--to-seq`）的配额档位、上限、锁定策略与高危提权结构化差异，并支持差异门禁开关；
//! - `audit`：对 Mod 沙箱资源配额增量补丁及演进链执行离线合规门禁审计（配额硬上限越界、软硬上限倒置、非法零值、高危提权扩容、受保护/不可变配额越权修改与阻断审计）；
//! - `prune`：修剪超限历史快照、隔离区坏文件与残留 `.tmp`，始终保护当前活跃快照（支持 `--dry-run`）。
//!
//! ## 专属退出码约定（与既有退出码严格不冲突）
//! - `0`（`EXIT_OK`）：操作成功且全部校验/审计门禁通过；
//! - `120`（`EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED`）：离线完整性校验失败（文件损坏、未知字段、浮点、双层 BLAKE3 摘要不匹配、配额边界非法或 `--strict` 发现残留文件）；
//! - `121`（`EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION`）：策略审计或差异门禁违规；
//! - `122`（`EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR`）：目录/文件读写失败、目标序号不存在、非法参数或输出格式错误。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_OK, HubError,
};

/// CLI 结构化 JSON/RON 报告模式版本号。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u64 = 1;

/// 持久化 Mod 沙箱资源配额增量补丁快照模式版本号（与 `unbound-engine-persist` 逐字节对齐）。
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

/// 补丁业务载荷 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-quota-delta-patch-payload:v1\0";

/// 补丁快照信封整体完整性 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-quota-delta-patch-snapshot:v1\0";

/// Mod 沙箱资源配额目录快照 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_CATALOG_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-quota-catalog-snapshot:v1\0";

/// 两版补丁差异报告 BLAKE3 域隔离前缀（与 `unbound-engine-persist` 逐字节一致）。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-persist:mod-sandbox-quota-delta-patch-diff:v1\0";

/// Hub CLI 报告确定性 BLAKE3 域隔离前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-sandbox-quota-delta-patch-store-cli:v1\0";

/// 单份补丁允许的最大 Mod 配额增量条目数。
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

/// 最大 RON/JSON 嵌套深度。
pub const MAX_MOD_SANDBOX_QUOTA_DELTA_PATCH_RON_DEPTH: usize = 64;

const PROFILE_ID_MIN_LEN: usize = 2;
const PROFILE_ID_MAX_LEN: usize = 64;
const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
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
const DIGEST_HEX_LEN: usize = 64;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// CLI 公共枚举与领域模型（与 `unbound-engine-persist` 逐字段对齐）
// ============================================================================

/// CLI 确定性输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxQuotaDeltaPatchStoreOutputFormat {
    /// 人类可读确定性文本报告。
    Text,
    /// 确定性格式化 JSON 报告。
    Json,
    /// 确定性格式化 RON 报告。
    Ron,
}

impl ModSandboxQuotaDeltaPatchStoreOutputFormat {
    /// 返回稳定小写格式名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    /// 解析命令行 `--format` 参数。
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

/// 存储目录整体完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModSandboxQuotaDeltaPatchStoreIntegrityStatus {
    /// 存储完好无损坏。
    Healthy,
    /// 存储为空（无激活与历史快照）。
    Empty,
    /// 存在损坏、篡改或校验失败文件。
    Corrupted,
}

impl ModSandboxQuotaDeltaPatchStoreIntegrityStatus {
    /// 返回稳定小写状态名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
        }
    }
}

/// Mod 沙箱资源配额权限档位（数值秩越高表示权限越宽松）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Strict" => Ok(Self::Strict),
            "Standard" => Ok(Self::Standard),
            "Custom" => Ok(Self::Custom),
            "Elevated" => Ok(Self::Elevated),
            other => Err(format!("unknown ModSandboxQuotaTier `{other}`")),
        }
    }
}

/// Mod 沙箱配额锁定/保护策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Unlocked" => Ok(Self::Unlocked),
            "LockCeiling" => Ok(Self::LockCeiling),
            "Immutable" => Ok(Self::Immutable),
            other => Err(format!("unknown ModSandboxQuotaLockPolicy `{other}`")),
        }
    }
}

/// 增量补丁操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" | "add" => Ok(Self::Add),
            "Modify" | "modify" => Ok(Self::Modify),
            "Remove" | "remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModSandboxQuotaDeltaOpKind `{other}`")),
        }
    }
}

/// 单个 Mod 沙箱的整数资源配额上限配置（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

    /// 校验全部整数配额边界、帧时间片不超 CPU 预算、非法零值及系统硬上限。
    pub fn validate(&self, mod_id: &str) -> Result<(), String> {
        if self.max_memory_bytes == 0 {
            return Err(format!(
                "invalid mod sandbox quota entry `{mod_id}`: max_memory_bytes must be >= 1"
            ));
        }
        if self.max_memory_bytes > MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES {
            return Err(format!(
                "hard ceiling exceeded for `{mod_id}` field `max_memory_bytes`: actual {}, max allowed {MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES}",
                self.max_memory_bytes
            ));
        }
        if self.max_cpu_budget_us == 0 {
            return Err(format!(
                "invalid mod sandbox quota entry `{mod_id}`: max_cpu_budget_us must be >= 1"
            ));
        }
        if self.max_cpu_budget_us > MOD_SANDBOX_QUOTA_HARD_MAX_CPU_BUDGET_US {
            return Err(format!(
                "hard ceiling exceeded for `{mod_id}` field `max_cpu_budget_us`: actual {}, max allowed {MOD_SANDBOX_QUOTA_HARD_MAX_CPU_BUDGET_US}",
                self.max_cpu_budget_us
            ));
        }
        if self.max_frame_slice_us == 0 {
            return Err(format!(
                "invalid mod sandbox quota entry `{mod_id}`: max_frame_slice_us must be >= 1"
            ));
        }
        if self.max_frame_slice_us > MOD_SANDBOX_QUOTA_HARD_MAX_FRAME_SLICE_US {
            return Err(format!(
                "hard ceiling exceeded for `{mod_id}` field `max_frame_slice_us`: actual {}, max allowed {MOD_SANDBOX_QUOTA_HARD_MAX_FRAME_SLICE_US}",
                self.max_frame_slice_us
            ));
        }
        if self.max_frame_slice_us > self.max_cpu_budget_us {
            return Err(format!(
                "invalid mod sandbox quota entry `{mod_id}`: max_frame_slice_us ({}) must be <= max_cpu_budget_us ({})",
                self.max_frame_slice_us, self.max_cpu_budget_us
            ));
        }
        if self.max_file_handles == 0 {
            return Err(format!(
                "invalid mod sandbox quota entry `{mod_id}`: max_file_handles must be >= 1"
            ));
        }
        if self.max_file_handles > MOD_SANDBOX_QUOTA_HARD_MAX_FILE_HANDLES {
            return Err(format!(
                "hard ceiling exceeded for `{mod_id}` field `max_file_handles`: actual {}, max allowed {MOD_SANDBOX_QUOTA_HARD_MAX_FILE_HANDLES}",
                self.max_file_handles
            ));
        }
        if self.max_asset_cache_bytes == 0 {
            return Err(format!(
                "invalid mod sandbox quota entry `{mod_id}`: max_asset_cache_bytes must be >= 1"
            ));
        }
        if self.max_asset_cache_bytes > MOD_SANDBOX_QUOTA_HARD_MAX_ASSET_CACHE_BYTES {
            return Err(format!(
                "hard ceiling exceeded for `{mod_id}` field `max_asset_cache_bytes`: actual {}, max allowed {MOD_SANDBOX_QUOTA_HARD_MAX_ASSET_CACHE_BYTES}",
                self.max_asset_cache_bytes
            ));
        }
        if self.max_rate_ops_per_sec == 0 {
            return Err(format!(
                "invalid mod sandbox quota entry `{mod_id}`: max_rate_ops_per_sec must be >= 1"
            ));
        }
        if self.max_rate_ops_per_sec > MOD_SANDBOX_QUOTA_HARD_MAX_RATE_OPS_PER_SEC {
            return Err(format!(
                "hard ceiling exceeded for `{mod_id}` field `max_rate_ops_per_sec`: actual {}, max allowed {MOD_SANDBOX_QUOTA_HARD_MAX_RATE_OPS_PER_SEC}",
                self.max_rate_ops_per_sec
            ));
        }
        if self.warning_threshold_bps == 0
            || self.warning_threshold_bps > MOD_SANDBOX_QUOTA_BPS_SCALE
        {
            return Err(format!(
                "invalid mod sandbox quota entry `{mod_id}`: warning_threshold_bps ({}) must be in 1..={MOD_SANDBOX_QUOTA_BPS_SCALE}",
                self.warning_threshold_bps
            ));
        }
        Ok(())
    }
}

/// 单条 Mod 沙箱资源配额持久化记录。
#[derive(Debug, Clone, PartialEq, Eq)]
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
    ) -> Result<Self, String> {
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
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_sandbox_quota_mod_id(&self.mod_id)?;
        self.limits.validate(&self.mod_id)?;

        if self.allowed_mount_domains.len() > MAX_SET_ENTRIES_PER_MOD {
            return Err(format!(
                "entry.allowed_mount_domains count {} exceeds max {MAX_SET_ENTRIES_PER_MOD}",
                self.allowed_mount_domains.len()
            ));
        }
        for domain in &self.allowed_mount_domains {
            validate_normalized_set_token(&self.mod_id, "allowed_mount_domains", domain, false)?;
        }

        if self.denied_extensions.len() > MAX_SET_ENTRIES_PER_MOD {
            return Err(format!(
                "entry.denied_extensions count {} exceeds max {MAX_SET_ENTRIES_PER_MOD}",
                self.denied_extensions.len()
            ));
        }
        for ext in &self.denied_extensions {
            validate_normalized_set_token(&self.mod_id, "denied_extensions", ext, true)?;
        }

        if self.notes.len() > MAX_NOTES_LEN
            || self.notes.chars().any(char::is_control)
            || self.notes.trim() != self.notes
        {
            return Err(format!(
                "invalid mod sandbox quota entry `{}`: notes must be trimmed, <= {MAX_NOTES_LEN} bytes, and contain no control characters",
                self.mod_id
            ));
        }

        Ok(())
    }

    /// 返回该配额条目是否受锁定保护门禁约束。
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.lock_policy.is_locked()
    }
}

/// 单条 Mod 沙箱资源配额增量记录。
#[derive(Debug, Clone, PartialEq, Eq)]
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
    ) -> Result<Self, String> {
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
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_sandbox_quota_mod_id(&self.mod_id)?;
        let check_entry = |entry: &ModSandboxQuotaEntry,
                           role: &'static str|
         -> Result<(), String> {
            entry.validate()?;
            if entry.mod_id != self.mod_id {
                return Err(format!(
                    "invalid quota delta for `{}`: {role} mod_id `{}` does not match delta mod_id `{}`",
                    self.mod_id, entry.mod_id, self.mod_id
                ));
            }
            Ok(())
        };
        match self.op {
            ModSandboxQuotaDeltaOpKind::Add => {
                if self.base_entry.is_some() {
                    return Err(format!(
                        "invalid quota delta for `{}`: Add requires base_entry=None",
                        self.mod_id
                    ));
                }
                let Some(target) = self.target_entry.as_ref() else {
                    return Err(format!(
                        "invalid quota delta for `{}`: Add requires target_entry=Some",
                        self.mod_id
                    ));
                };
                check_entry(target, "target_entry")?;
            }
            ModSandboxQuotaDeltaOpKind::Modify => {
                let (Some(base), Some(target)) =
                    (self.base_entry.as_ref(), self.target_entry.as_ref())
                else {
                    return Err(format!(
                        "invalid quota delta for `{}`: Modify requires both base_entry and target_entry",
                        self.mod_id
                    ));
                };
                check_entry(base, "base_entry")?;
                check_entry(target, "target_entry")?;
                if base == target {
                    return Err(format!(
                        "invalid quota delta for `{}`: Modify base_entry and target_entry must differ",
                        self.mod_id
                    ));
                }
            }
            ModSandboxQuotaDeltaOpKind::Remove => {
                if self.target_entry.is_some() {
                    return Err(format!(
                        "invalid quota delta for `{}`: Remove requires target_entry=None",
                        self.mod_id
                    ));
                }
                let Some(base) = self.base_entry.as_ref() else {
                    return Err(format!(
                        "invalid quota delta for `{}`: Remove requires base_entry=Some",
                        self.mod_id
                    ));
                };
                check_entry(base, "base_entry")?;
            }
        }
        Ok(())
    }
}

/// Mod 沙箱资源配额增量补丁确定性统计摘要（纯整数，零浮点）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStats {
    /// 新增 Mod 配额条目数。
    pub entries_added: u64,
    /// 修改 Mod 配额条目数。
    pub entries_modified: u64,
    /// 移除 Mod 配额条目数。
    pub entries_removed: u64,
    /// 涉及高危提权扩容的条目数（新增 `Elevated` 或修改中存在扩容/降档/放宽摘要校验/移除拒绝扩展名/新增挂载域）。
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

    /// 根据增量列表与档案标识变更确定性计算统计摘要（与 `unbound-engine-persist` 完全一致）。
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!("unknown ModSandboxQuotaDeltaAuditStatus `{other}`")),
        }
    }
}

/// 单条补丁预检审计发现项。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// 校验预检审计报告字段合法性、规范顺序与状态一致性。
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings count {} exceeds max {MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_AUDIT_FINDINGS}",
                self.findings.len()
            ));
        }
        let mut derived = ModSandboxQuotaDeltaAuditStatus::Clean;
        for (idx, finding) in self.findings.iter().enumerate() {
            if finding.code.is_empty() || finding.code.len() > MAX_AUDIT_CODE_LEN {
                return Err(format!(
                    "preflight_audit.findings[{idx}].code length must be in 1..={MAX_AUDIT_CODE_LEN}"
                ));
            }
            if finding.detail.is_empty() || finding.detail.len() > MAX_AUDIT_DETAIL_LEN {
                return Err(format!(
                    "preflight_audit.findings[{idx}].detail length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                ));
            }
            if finding.target_mod_id.is_empty()
                || finding.target_mod_id.len() > MAX_AUDIT_DETAIL_LEN
            {
                return Err(format!(
                    "preflight_audit.findings[{idx}].target_mod_id length must be in 1..={MAX_AUDIT_DETAIL_LEN}"
                ));
            }
            if idx > 0 && self.findings[idx - 1] > *finding {
                return Err(format!(
                    "preflight_audit.findings is not in canonical ascending order at index {idx}"
                ));
            }
            if finding.severity > derived {
                derived = finding.severity;
            }
        }
        if self.status < derived {
            return Err(format!(
                "preflight_audit.status {:?} is lower than highest finding severity {:?}",
                self.status, derived
            ));
        }
        Ok(())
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// 业务载荷域隔离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl ModSandboxQuotaDeltaPatchSnapshot {
    /// 根据参数包构造规范化排序、完成预检审计并附带双层 BLAKE3 摘要的补丁快照。
    pub fn build(params: ModSandboxQuotaDeltaPatchBuildParams) -> Result<Self, String> {
        if params.snapshot_seq == 0 {
            return Err(format!(
                "invalid snapshot sequence {} (must be >= 1)",
                params.snapshot_seq
            ));
        }
        if params.logical_patch_version == 0 {
            return Err(format!(
                "invalid logical patch version {} (must be >= 1)",
                params.logical_patch_version
            ));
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
            return Err(format!(
                "quota_deltas count {} exceeds max {MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS}",
                params.quota_deltas.len()
            ));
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

    /// 计算业务载荷域隔离 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_SANDBOX_QUOTA_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.logical_patch_version);
        hash_str(&mut hasher, &self.base_profile_id);
        hash_str(&mut hasher, &self.target_profile_id);
        hash_str(&mut hasher, &self.base_catalog_blake3_hex);
        hash_str(&mut hasher, &self.target_catalog_blake3_hex);

        hash_usize(&mut hasher, self.quota_deltas.len());
        for d in &self.quota_deltas {
            hash_str(&mut hasher, &d.mod_id);
            hasher.write_bytes(&[d.op.digest_tag()]);
            hash_opt_quota_entry(&mut hasher, d.base_entry.as_ref());
            hash_opt_quota_entry(&mut hasher, d.target_entry.as_ref());
        }

        hash_stats(&mut hasher, &self.stats);
        hash_audit(&mut hasher, &self.preflight_audit);
        hash_to_hex(&hasher.finalize())
    }

    /// 计算存储信封整体完整性 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_SANDBOX_QUOTA_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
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
        hash_to_hex(&hasher.finalize())
    }

    /// 校验快照全部结构约束、规范顺序、配额边界、统计一致性及双层 BLAKE3 完整性。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema version for ModSandboxQuotaDeltaPatchSnapshot: found {}, expected {MOD_SANDBOX_QUOTA_DELTA_PATCH_SCHEMA_VERSION}",
                self.schema_version
            ));
        }
        if self.snapshot_seq == 0 {
            return Err(format!(
                "invalid snapshot sequence {} (must be >= 1)",
                self.snapshot_seq
            ));
        }
        if self.logical_patch_version == 0 {
            return Err(format!(
                "invalid logical patch version {} (must be >= 1)",
                self.logical_patch_version
            ));
        }
        let norm_patch_id = validate_mod_sandbox_quota_delta_patch_id(&self.patch_id)?;
        if norm_patch_id != self.patch_id {
            return Err(format!(
                "invalid patch_id `{}`: expected canonical `{norm_patch_id}`",
                self.patch_id
            ));
        }
        validate_mod_sandbox_quota_profile_id("base_profile_id", &self.base_profile_id)?;
        validate_mod_sandbox_quota_profile_id("target_profile_id", &self.target_profile_id)?;
        validate_digest_hex("base_catalog_blake3_hex", &self.base_catalog_blake3_hex)?;
        validate_digest_hex("target_catalog_blake3_hex", &self.target_catalog_blake3_hex)?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_tags_and_metadata(&self.tags, &self.metadata)?;

        if self.quota_deltas.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "quota_deltas count {} exceeds max {MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_DELTAS}",
                self.quota_deltas.len()
            ));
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
            return Err(format!(
                "stats mismatch: expected {expected_stats:?}, actual {:?}",
                self.stats
            ));
        }
        self.preflight_audit.validate()?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "integrity mismatch in patch `{}` payload_blake3_hex: expected {expected_payload}, actual {}",
                self.patch_id, self.payload_blake3_hex
            ));
        }
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "integrity mismatch in patch `{}` content_blake3_hex: expected {expected_content}, actual {}",
                self.patch_id, self.content_blake3_hex
            ));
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
            entries_added: self.stats.entries_added,
            entries_modified: self.stats.entries_modified,
            entries_removed: self.stats.entries_removed,
            privilege_escalations: self.stats.privilege_escalations,
            quota_tightenings: self.stats.quota_tightenings,
            locked_entries_modified: self.stats.locked_entries_modified,
            locked_entries_removed: self.stats.locked_entries_removed,
            net_memory_bytes_delta: self.stats.net_memory_bytes_delta,
            audit_status: self.preflight_audit.status,
            findings_count: self.preflight_audit.findings.len(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 补丁快照轻量摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// 新增配额条目数。
    pub entries_added: u64,
    /// 修改配额条目数。
    pub entries_modified: u64,
    /// 移除配额条目数。
    pub entries_removed: u64,
    /// 高危提权扩容条目数。
    pub privilege_escalations: u64,
    /// 配额收紧条目数。
    pub quota_tightenings: u64,
    /// 锁定/受保护条目修改数。
    pub locked_entries_modified: u64,
    /// 锁定/受保护条目移除数。
    pub locked_entries_removed: u64,
    /// 内存配额净变化字节数。
    pub net_memory_bytes_delta: i64,
    /// 预检审计状态。
    pub audit_status: ModSandboxQuotaDeltaAuditStatus,
    /// 预检审计发现条目数。
    pub findings_count: usize,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体完整性 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

// ============================================================================
// 两版补丁差异模型（与 `unbound-engine-persist` 摘要兼容并补充细粒度差异标记）
// ============================================================================

/// 两版补丁差异变更方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModSandboxQuotaDeltaPatchDiffChangeKind {
    /// 仅在目标补丁中新增该增量项。
    Added,
    /// 两版补丁均包含该 `mod_id`，但增量内容发生变化。
    Modified,
    /// 仅在源补丁中存在，目标补丁中已移除该增量项。
    Removed,
}

impl ModSandboxQuotaDeltaPatchDiffChangeKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Modified => "Modified",
            Self::Removed => "Removed",
        }
    }

    const fn digest_tag(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Modified => 2,
            Self::Removed => 3,
        }
    }
}

/// 两版补丁结构化差异项记录。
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
    /// 配额权限档位是否发生变化。
    pub tier_changed: bool,
    /// 整数资源配额上限是否发生变化。
    pub limits_changed: bool,
    /// 是否引入高危提权扩容。
    pub privilege_escalated: bool,
    /// 锁定保护策略是否发生变化。
    pub lock_policy_changed: bool,
    /// 是否触及锁定或不可变配额条目。
    pub locked_entry_touched: bool,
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
    /// 差异报告确定性 BLAKE3 摘要（与 `unbound-engine-persist` 逐字节一致）。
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

    /// 返回配额增量差异条目总数。
    #[must_use]
    pub fn total_change_count(&self) -> usize {
        self.quota_delta_changes.len()
    }
}

// ============================================================================
// 五项 CLI 子操作选项与报告结构
// ============================================================================

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreInspectOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 历史快照目录检视条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreHistoryItem {
    /// 文件名。
    pub file_name: String,
    /// 从文件名解析的逻辑序号（若可解析）。
    pub filename_seq: Option<u64>,
    /// 文件是否通过完整校验。
    pub valid: bool,
    /// 若有效则为快照摘要。
    pub summary: Option<ModSandboxQuotaDeltaPatchSummary>,
    /// 若损坏则为失败原因。
    pub error: Option<String>,
}

/// `inspect` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreInspectReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 存储整体完整性状态。
    pub integrity_status: ModSandboxQuotaDeltaPatchStoreIntegrityStatus,
    /// 激活快照文件是否存在。
    pub active_present: bool,
    /// 激活快照是否通过完整校验。
    pub active_valid: bool,
    /// 激活快照摘要（若有效）。
    pub active_summary: Option<ModSandboxQuotaDeltaPatchSummary>,
    /// 激活快照错误详情（若损坏）。
    pub active_error: Option<String>,
    /// `.bak` 备份文件是否存在。
    pub backup_present: bool,
    /// 有效历史快照数量。
    pub valid_history_count: usize,
    /// 损坏历史快照数量。
    pub corrupted_history_count: usize,
    /// 历史快照明细列表（按文件名升序）。
    pub history_items: Vec<ModSandboxQuotaDeltaPatchStoreHistoryItem>,
    /// 隔离区坏文件列表（按文件名升序）。
    pub quarantine_files: Vec<String>,
    /// 残留 `.tmp` 临时文件列表（按相对路径升序）。
    pub leftover_tmp_files: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreVerifyOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 严格模式（残留 `.tmp` 或隔离区文件也将触发校验失败）。
    pub strict: bool,
    /// 仅校验指定历史逻辑序号。
    pub target_seq: Option<u64>,
    /// 输出格式。
    pub format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 单文件离线校验记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreFileCheck {
    /// 文件角色（`active` / `backup` / `history`）。
    pub role: String,
    /// 规范化相对路径。
    pub relative_path: String,
    /// 是否通过双层 BLAKE3 与结构校验。
    pub valid: bool,
    /// 快照序号（若有效）。
    pub snapshot_seq: Option<u64>,
    /// 补丁标识符（若有效）。
    pub patch_id: Option<String>,
    /// 业务载荷摘要（若有效）。
    pub payload_blake3_hex: Option<String>,
    /// 存储信封摘要（若有效）。
    pub content_blake3_hex: Option<String>,
    /// 错误原因（若失败）。
    pub error: Option<String>,
}

/// `verify` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreVerifyReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 是否启用严格模式。
    pub strict: bool,
    /// 可选目标序号。
    pub target_seq: Option<u64>,
    /// 是否全部校验通过。
    pub verified: bool,
    /// 校验通过文件数。
    pub valid_file_count: usize,
    /// 校验失败文件数。
    pub failed_file_count: usize,
    /// 残留 `.tmp` 文件列表。
    pub leftover_tmp_files: Vec<String>,
    /// 隔离区坏文件列表。
    pub quarantine_files: Vec<String>,
    /// 逐文件校验明细。
    pub checks: Vec<ModSandboxQuotaDeltaPatchStoreFileCheck>,
    /// 严格模式/序列一致性告警或违规说明。
    pub strict_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreDiffOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 若存在任何差异则以审计违规退出码 `121` 失败。
    pub fail_on_change: bool,
    /// 若存在移除类配额差异或删除操作则失败（退出码 `121`）。
    pub fail_on_removed: bool,
    /// 若差异涉及高危提权扩容则失败（退出码 `121`）。
    pub fail_on_privilege_escalation: bool,
    /// 若差异涉及锁定/不可变配额修改、删除或锁定策略变更则失败（退出码 `121`）。
    pub fail_on_locked_change: bool,
    /// 若预检审计状态恶化则失败（退出码 `121`）。
    pub fail_on_audit_regression: bool,
    /// 若目标补丁状态为 `Blocked` 则失败（退出码 `121`）。
    pub fail_on_blocked: bool,
    /// 输出格式。
    pub format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreDiffReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 核心差异报告。
    pub diff: ModSandboxQuotaDeltaPatchDiff,
    /// 是否检测到任何差异。
    pub changed: bool,
    /// 涉及移除的差异条目数。
    pub removed_change_count: usize,
    /// 涉及高危提权扩容的差异条目数。
    pub privilege_escalation_count: usize,
    /// 涉及锁定/不可变配额的差异条目数。
    pub locked_change_count: usize,
    /// 源审计状态。
    pub from_audit_status: ModSandboxQuotaDeltaAuditStatus,
    /// 目标审计状态。
    pub to_audit_status: ModSandboxQuotaDeltaAuditStatus,
    /// 审计状态是否恶化。
    pub audit_regressed: bool,
    /// 是否通过全部差异门禁。
    pub gate_passed: bool,
    /// 触发的门禁违规列表。
    pub gate_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreAuditOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 要求当前激活补丁预检状态必须为 `Clean`。
    pub require_clean: bool,
    /// 若激活快照存在 `Blocked` 状态则失败（退出码 `121`）。
    pub fail_on_blocked: bool,
    /// 若存在 `Warning`（或更高级别）告警则失败（退出码 `121`）。
    pub fail_on_warnings: bool,
    /// 禁止高危提权扩容变更。
    pub disallow_privilege_escalation: bool,
    /// 禁止受保护/不可变配额越权修改或删除。
    pub disallow_locked_change: bool,
    /// 禁止修改配额配置档案标识符（`base_profile_id != target_profile_id`）。
    pub disallow_profile_id_change: bool,
    /// 禁止目标条目使用 `Elevated` 提权档位。
    pub disallow_elevated_tier: bool,
    /// 要求所有目标条目强制开启 `require_content_digest == true`。
    pub require_content_digest: bool,
    /// 允许的最大审计发现数（超过则失败，退出码 `121`）。
    pub max_findings: Option<usize>,
    /// 可选策略内存硬上限（字节）。
    pub max_memory_bytes: Option<u64>,
    /// 可选策略 CPU 预算硬上限（微秒）。
    pub max_cpu_budget_us: Option<u64>,
    /// 可选策略单帧时间片硬上限（微秒）。
    pub max_frame_slice_us: Option<u64>,
    /// 可选策略文件句柄硬上限。
    pub max_file_handles: Option<u32>,
    /// 可选策略资产缓存硬上限（字节）。
    pub max_asset_cache_bytes: Option<u64>,
    /// 可选策略速率阈值硬上限（ops/sec）。
    pub max_rate_ops_per_sec: Option<u64>,
    /// 可选策略软告警阈值万分比上限（`1..=10_000`）。
    pub max_warning_threshold_bps: Option<u32>,
    /// 输出格式。
    pub format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// 相邻两版历史补丁之间的演进审计跃迁记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreAuditTransition {
    /// 源快照序号。
    pub from_seq: u64,
    /// 目标快照序号。
    pub to_seq: u64,
    /// 源补丁标识符。
    pub from_patch_id: String,
    /// 目标补丁标识符。
    pub to_patch_id: String,
    /// 差异条目总数。
    pub total_changes: usize,
    /// 审计状态是否恶化。
    pub audit_regressed: bool,
    /// 差异报告 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

/// `audit` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStoreAuditReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 当前激活补丁摘要。
    pub active_summary: ModSandboxQuotaDeltaPatchSummary,
    /// 有效历史快照数量。
    pub history_count: usize,
    /// 相邻版本演进记录。
    pub transitions: Vec<ModSandboxQuotaDeltaPatchStoreAuditTransition>,
    /// 是否通过全部策略审计门禁。
    pub policy_gate_passed: bool,
    /// 策略审计违规列表。
    pub gate_violations: Vec<String>,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

/// `prune` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStorePruneOptions {
    /// 存储根目录。
    pub store_dir: PathBuf,
    /// 保留的最大历史快照数量（`1..=256`）。
    pub max_history: usize,
    /// 保留的最大隔离区坏文件数量（`1..=256`）。
    pub max_quarantine: usize,
    /// 是否清理残留 `.tmp` 临时文件。
    pub clean_tmp: bool,
    /// 演练模式（仅计算修剪计划，不实际删除任何文件）。
    pub dry_run: bool,
    /// 输出格式。
    pub format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
    /// 可选原子写入文件路径。
    pub out_path: Option<PathBuf>,
}

/// `prune` 子命令结构化报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchStorePruneReport {
    /// 存储根目录（规范化展示路径）。
    pub store_dir: String,
    /// 是否为演练模式。
    pub dry_run: bool,
    /// 配置的最大历史保留数。
    pub max_history: usize,
    /// 配置的最大隔离区保留数。
    pub max_quarantine: usize,
    /// 受保护的当前激活快照序号（永不裁剪）。
    pub protected_active_seq: Option<u64>,
    /// 裁剪（或计划裁剪）的历史文件列表。
    pub pruned_history_files: Vec<String>,
    /// 裁剪（或计划裁剪）的隔离区文件列表。
    pub pruned_quarantine_files: Vec<String>,
    /// 清理（或计划清理）的残留 `.tmp` 文件列表。
    pub cleaned_tmp_files: Vec<String>,
    /// 修剪后保留的历史文件数。
    pub retained_history_count: usize,
    /// 修剪后保留的隔离区文件数。
    pub retained_quarantine_count: usize,
    /// 确定性报告 BLAKE3 摘要。
    pub report_blake3_hex: String,
}

// ============================================================================
// 文件名、校验与快照持久化辅助
// ============================================================================

/// 返回指定逻辑序号对应的标准历史快照文件名。
#[must_use]
pub fn mod_sandbox_quota_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}{MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION}")
}

/// 从历史快照文件名中解析逻辑序号。
#[must_use]
pub fn parse_mod_sandbox_quota_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let stem = file_name
        .strip_prefix("seq_")?
        .strip_suffix(MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION)?;
    if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok().filter(|&seq| seq >= 1)
}

/// 校验并规范化补丁唯一标识符（2..=64 字符，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`，禁 `..`）。
pub fn validate_mod_sandbox_quota_delta_patch_id(raw: &str) -> Result<String, String> {
    if raw.len() < MOD_SANDBOX_QUOTA_DELTA_PATCH_MIN_PATCH_ID_LEN
        || raw.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PATCH_ID_LEN
    {
        return Err(format!(
            "invalid patch_id `{raw}`: length must be in {MOD_SANDBOX_QUOTA_DELTA_PATCH_MIN_PATCH_ID_LEN}..={MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PATCH_ID_LEN}"
        ));
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "invalid patch_id `{raw}`: must start with lowercase ASCII letter or digit"
        ));
    }
    for &b in bytes {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')) {
            return Err(format!(
                "invalid patch_id `{raw}`: only lowercase ASCII letters, digits, '.', '_', '-' allowed"
            ));
        }
    }
    if raw.contains("..") {
        return Err(format!(
            "invalid patch_id `{raw}`: must not contain consecutive dots `..`"
        ));
    }
    Ok(raw.to_owned())
}

/// 校验配额配置档案标识符格式（长度 2..=64，首字符 `[a-z0-9]`，其余 `[a-z0-9._-]`，禁 `..`）。
pub fn validate_mod_sandbox_quota_profile_id(field: &str, value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() < PROFILE_ID_MIN_LEN || bytes.len() > PROFILE_ID_MAX_LEN {
        return Err(format!(
            "invalid profile_id `{value}` in `{field}`: length must be within {PROFILE_ID_MIN_LEN}..={PROFILE_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "invalid profile_id `{value}` in `{field}`: must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid profile_id `{value}` in `{field}`: contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    if value.contains("..") {
        return Err(format!(
            "invalid profile_id `{value}` in `{field}`: must not contain consecutive dots `..`"
        ));
    }
    Ok(())
}

/// 校验 Mod 标识符格式（与 `unbound-engine-persist::mod_fingerprint::validate_mod_id` 对齐）。
pub fn validate_mod_sandbox_quota_mod_id(mod_id: &str) -> Result<(), String> {
    let bytes = mod_id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(format!(
            "invalid mod_id `{mod_id}`: length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "invalid mod_id `{mod_id}`: must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid mod_id `{mod_id}`: contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

/// 将 Mod 沙箱资源配额增量补丁快照编码为确定性 LF 结尾 RON 文本。
pub fn to_canonical_mod_sandbox_quota_delta_patch_ron(
    snapshot: &ModSandboxQuotaDeltaPatchSnapshot,
) -> Result<String, String> {
    snapshot.validate()?;
    let mut out = String::new();
    write_snapshot_ron(snapshot, &mut out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if out.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "encoded RON payload {} bytes exceeds max {MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            out.len()
        ));
    }
    Ok(out)
}

/// 从 RON 或 JSON 文本严格解析并校验 Mod 沙箱资源配额增量补丁快照（拒绝未知字段、浮点与双层 BLAKE3 篡改）。
pub fn parse_mod_sandbox_quota_delta_patch_snapshot_str(
    input: &str,
    context: &str,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, String> {
    if input.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "{context}: payload {} bytes exceeds max {MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let trimmed = input.trim_start();
    let snapshot = if trimmed.starts_with('{') {
        let parsed = ParsedJson::parse(input).map_err(|e| format!("{context}: {e}"))?;
        decode_snapshot_from_json(&parsed, context)?
    } else {
        let mut parser = RonParser::new(input, context);
        let value = parser.parse_value(0)?;
        parser.expect_eof()?;
        decode_snapshot_from_ron(&value, context)?
    };
    snapshot.validate()?;
    Ok(snapshot)
}

/// 将补丁快照以原子落盘方式写入指定存储目录（同时写入历史与激活快照，并保留原激活 `.bak`）。
pub fn save_mod_sandbox_quota_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &ModSandboxQuotaDeltaPatchSnapshot,
) -> Result<PathBuf, String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(store_dir)
        .map_err(|e| format!("create store dir `{}`: {e}", store_dir.display()))?;
    fs::create_dir_all(&history_dir)
        .map_err(|e| format!("create history dir `{}`: {e}", history_dir.display()))?;
    fs::create_dir_all(&quarantine_dir)
        .map_err(|e| format!("create quarantine dir `{}`: {e}", quarantine_dir.display()))?;

    let canonical_ron = to_canonical_mod_sandbox_quota_delta_patch_ron(snapshot)?;
    let history_path = history_dir.join(mod_sandbox_quota_delta_patch_history_file_name(
        snapshot.snapshot_seq,
    ));
    atomic_write_bytes(&history_path, canonical_ron.as_bytes())?;

    let active_path = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let existing_bytes = fs::read(&active_path)
            .map_err(|e| format!("read existing active `{}`: {e}", active_path.display()))?;
        let backup_path = backup_path_for(&active_path);
        atomic_write_bytes(&backup_path, &existing_bytes)?;
    }
    atomic_write_bytes(&active_path, canonical_ron.as_bytes())?;
    Ok(active_path)
}

/// 计算两版 Mod 沙箱资源配额增量补丁快照的确定性结构化差异（`diff_blake3_hex` 与 `unbound-engine-persist` 逐字节一致）。
pub fn compute_mod_sandbox_quota_delta_patch_diff(
    from: &ModSandboxQuotaDeltaPatchSnapshot,
    to: &ModSandboxQuotaDeltaPatchSnapshot,
) -> Result<ModSandboxQuotaDeltaPatchDiff, String> {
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
                quota_delta_changes.push(build_diff_entry(
                    key,
                    ModSandboxQuotaDeltaPatchDiffChangeKind::Added,
                    None,
                    Some(to_item),
                ));
            }
            (Some(&from_item), None) => {
                quota_delta_changes.push(build_diff_entry(
                    key,
                    ModSandboxQuotaDeltaPatchDiffChangeKind::Removed,
                    Some(from_item),
                    None,
                ));
            }
            (Some(&from_item), Some(&to_item)) if from_item != to_item => {
                quota_delta_changes.push(build_diff_entry(
                    key,
                    ModSandboxQuotaDeltaPatchDiffChangeKind::Modified,
                    Some(from_item),
                    Some(to_item),
                ));
            }
            _ => {}
        }
    }

    let base_catalog_changed = from.base_catalog_blake3_hex != to.base_catalog_blake3_hex
        || from.base_profile_id != to.base_profile_id;
    let target_catalog_changed = from.target_catalog_blake3_hex != to.target_catalog_blake3_hex
        || from.target_profile_id != to.target_profile_id;
    let audit_status_changed = from.preflight_audit.status != to.preflight_audit.status;

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_QUOTA_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut hasher, from.snapshot_seq);
    hash_u64(&mut hasher, to.snapshot_seq);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, from.logical_patch_version);
    hash_u64(&mut hasher, to.logical_patch_version);
    hasher.write_bytes(&[
        u8::from(base_catalog_changed),
        u8::from(target_catalog_changed),
        u8::from(audit_status_changed),
    ]);
    hash_usize(&mut hasher, quota_delta_changes.len());
    for e in &quota_delta_changes {
        hash_str(&mut hasher, &e.mod_id);
        hasher.write_bytes(&[e.change.digest_tag()]);
        hasher.write_bytes(&[e.from_op.map_or(0, ModSandboxQuotaDeltaOpKind::digest_tag)]);
        hasher.write_bytes(&[e.to_op.map_or(0, ModSandboxQuotaDeltaOpKind::digest_tag)]);
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());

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

fn build_diff_entry(
    key: &str,
    change: ModSandboxQuotaDeltaPatchDiffChangeKind,
    from_item: Option<&ModSandboxQuotaEntryDelta>,
    to_item: Option<&ModSandboxQuotaEntryDelta>,
) -> ModSandboxQuotaDeltaPatchDiffEntry {
    let from_effective = from_item.and_then(|d| d.target_entry.as_ref().or(d.base_entry.as_ref()));
    let to_effective = to_item.and_then(|d| d.target_entry.as_ref().or(d.base_entry.as_ref()));

    let tier_changed = match (from_effective, to_effective) {
        (Some(a), Some(b)) => a.tier != b.tier,
        (None, Some(_)) | (Some(_), None) => true,
        (None, None) => false,
    };

    let limits_changed = match (from_effective, to_effective) {
        (Some(a), Some(b)) => a.limits != b.limits,
        (None, Some(_)) | (Some(_), None) => true,
        (None, None) => false,
    };

    let privilege_escalated = to_item.is_some_and(|d| match d.op {
        ModSandboxQuotaDeltaOpKind::Add => d
            .target_entry
            .as_ref()
            .is_some_and(|t| first_add_privilege_escalation(t).is_some()),
        ModSandboxQuotaDeltaOpKind::Modify => matches!(
            (d.base_entry.as_ref(), d.target_entry.as_ref()),
            (Some(b), Some(t)) if first_modify_privilege_escalation(b, t).is_some()
        ),
        ModSandboxQuotaDeltaOpKind::Remove => false,
    }) || match (from_effective, to_effective) {
        (Some(a), Some(b)) => first_modify_privilege_escalation(a, b).is_some(),
        _ => false,
    };

    let lock_policy_changed = match (from_effective, to_effective) {
        (Some(a), Some(b)) => a.lock_policy != b.lock_policy,
        (None, Some(b)) => b.is_locked(),
        (Some(a), None) => a.is_locked(),
        (None, None) => false,
    };

    let locked_entry_touched = to_item.is_some_and(|d| match d.op {
        ModSandboxQuotaDeltaOpKind::Modify => matches!(
            (d.base_entry.as_ref(), d.target_entry.as_ref()),
            (Some(b), Some(t)) if requires_locked_mutation_approval(b, Some(t))
        ),
        ModSandboxQuotaDeltaOpKind::Remove => d.base_entry.as_ref().is_some_and(|b| b.is_locked()),
        ModSandboxQuotaDeltaOpKind::Add => d.target_entry.as_ref().is_some_and(|t| t.is_locked()),
    }) || from_item.is_some_and(|d| {
        d.base_entry.as_ref().is_some_and(|b| b.is_locked())
            || d.target_entry.as_ref().is_some_and(|t| t.is_locked())
    });

    ModSandboxQuotaDeltaPatchDiffEntry {
        mod_id: key.to_owned(),
        change,
        from_op: from_item.map(|d| d.op),
        to_op: to_item.map(|d| d.op),
        tier_changed,
        limits_changed,
        privilege_escalated,
        lock_policy_changed,
        locked_entry_touched,
    }
}

// ============================================================================
// 五项核心离线 CLI 操作实现
// ============================================================================

/// 执行 `inspect` 离线检视操作。
pub fn inspect_mod_sandbox_quota_delta_patch_store_cli(
    options: &ModSandboxQuotaDeltaPatchStoreInspectOptions,
) -> Result<(ModSandboxQuotaDeltaPatchStoreInspectReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_present = active_path.is_file();
    let backup_present = backup_path_for(&active_path).is_file();

    let (active_valid, active_summary, active_error) = if active_present {
        match read_and_validate_snapshot(&active_path) {
            Ok(snap) => (true, Some(snap.summary()), None),
            Err(err) => (false, None, Some(err)),
        }
    } else {
        (false, None, None)
    };

    let history_dir = options
        .store_dir
        .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_items = Vec::new();
    let mut valid_history_count = 0usize;
    let mut corrupted_history_count = 0usize;

    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
    })? {
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !file_name.ends_with(MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let filename_seq = parse_mod_sandbox_quota_delta_patch_history_sequence(file_name);
        match read_and_validate_snapshot(&path) {
            Ok(snap) => {
                if let Some(expected_seq) = filename_seq
                    && snap.snapshot_seq != expected_seq
                {
                    corrupted_history_count += 1;
                    history_items.push(ModSandboxQuotaDeltaPatchStoreHistoryItem {
                        file_name: file_name.to_owned(),
                        filename_seq,
                        valid: false,
                        summary: None,
                        error: Some(format!(
                            "filename sequence {expected_seq} does not match snapshot_seq {}",
                            snap.snapshot_seq
                        )),
                    });
                } else {
                    valid_history_count += 1;
                    history_items.push(ModSandboxQuotaDeltaPatchStoreHistoryItem {
                        file_name: file_name.to_owned(),
                        filename_seq,
                        valid: true,
                        summary: Some(snap.summary()),
                        error: None,
                    });
                }
            }
            Err(err) => {
                corrupted_history_count += 1;
                history_items.push(ModSandboxQuotaDeltaPatchStoreHistoryItem {
                    file_name: file_name.to_owned(),
                    filename_seq,
                    valid: false,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;
    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;

    let integrity_status = if (active_present && !active_valid) || corrupted_history_count > 0 {
        ModSandboxQuotaDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !active_present && valid_history_count == 0 {
        ModSandboxQuotaDeltaPatchStoreIntegrityStatus::Empty
    } else {
        ModSandboxQuotaDeltaPatchStoreIntegrityStatus::Healthy
    };

    let mut report = ModSandboxQuotaDeltaPatchStoreInspectReport {
        store_dir: store_dir_display,
        integrity_status,
        active_present,
        active_valid,
        active_summary,
        active_error,
        backup_present,
        valid_history_count,
        corrupted_history_count,
        history_items,
        quarantine_files,
        leftover_tmp_files,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_inspect_report_digest(&report);

    let rendered = render_inspect_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

/// 执行 `verify` 逐文件离线完整性校验操作。
pub fn verify_mod_sandbox_quota_delta_patch_store_cli(
    options: &ModSandboxQuotaDeltaPatchStoreVerifyOptions,
) -> Result<(ModSandboxQuotaDeltaPatchStoreVerifyReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let mut checks = Vec::new();
    let mut sequence_consistency_violations = Vec::new();

    if let Some(target_seq) = options.target_seq {
        if target_seq == 0 {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_SEQ",
                "target `--seq` must be >= 1",
                options.format,
            ));
        }
        let history_name = mod_sandbox_quota_delta_patch_history_file_name(target_seq);
        let history_path = options
            .store_dir
            .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(&history_name);
        if !history_path.is_file() {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
                &format!(
                    "history snapshot sequence {target_seq} not found in `{store_dir_display}`"
                ),
                options.format,
            ));
        }
        let rel = format!("{MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME}/{history_name}");
        checks.push(check_snapshot_file(
            "history",
            &rel,
            &history_path,
            Some(target_seq),
        ));
    } else {
        let active_path = options
            .store_dir
            .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME);
        let mut active_seq: Option<u64> = None;
        if active_path.is_file() {
            let check = check_snapshot_file(
                "active",
                MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME,
                &active_path,
                None,
            );
            active_seq = check.snapshot_seq;
            checks.push(check);
        }
        let backup_path = backup_path_for(&active_path);
        if backup_path.is_file() {
            let bak_rel = format!(
                "{MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME}{MOD_SANDBOX_QUOTA_DELTA_PATCH_BACKUP_SUFFIX}"
            );
            checks.push(check_snapshot_file("backup", &bak_rel, &backup_path, None));
        }
        let history_dir = options
            .store_dir
            .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME);
        let mut seen_history_seqs: BTreeSet<u64> = BTreeSet::new();
        let mut max_history_seq: u64 = 0;
        for path in list_sorted_files(&history_dir).map_err(|e| {
            make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
        })? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION) {
                continue;
            }
            let expected_seq = parse_mod_sandbox_quota_delta_patch_history_sequence(name);
            let rel = format!("{MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME}/{name}");
            let check = check_snapshot_file("history", &rel, &path, expected_seq);
            if check.valid
                && let Some(seq) = check.snapshot_seq
            {
                if !seen_history_seqs.insert(seq) {
                    sequence_consistency_violations.push(format!(
                        "duplicate history snapshot sequence {seq} detected in `{rel}`"
                    ));
                }
                if seq > max_history_seq {
                    max_history_seq = seq;
                }
            }
            checks.push(check);
        }
        if let Some(a_seq) = active_seq
            && max_history_seq > a_seq
        {
            sequence_consistency_violations.push(format!(
                "active snapshot sequence {a_seq} lags behind latest history sequence {max_history_seq}"
            ));
        }
    }

    let leftover_tmp_files = list_leftover_tmp_files(&options.store_dir).map_err(|e| {
        make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;
    let quarantine_files = list_quarantine_file_names(&options.store_dir).map_err(|e| {
        make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;

    let mut strict_violations = sequence_consistency_violations;
    if options.strict {
        if !leftover_tmp_files.is_empty() {
            strict_violations.push(format!(
                "strict verify found {} residual temp file(s)",
                leftover_tmp_files.len()
            ));
        }
        if !quarantine_files.is_empty() {
            strict_violations.push(format!(
                "strict verify found {} quarantined file(s)",
                quarantine_files.len()
            ));
        }
    }

    let valid_file_count = checks.iter().filter(|c| c.valid).count();
    let failed_file_count = checks.iter().filter(|c| !c.valid).count();
    let verified = failed_file_count == 0 && strict_violations.is_empty();

    let mut report = ModSandboxQuotaDeltaPatchStoreVerifyReport {
        store_dir: store_dir_display,
        strict: options.strict,
        target_seq: options.target_seq,
        verified,
        valid_file_count,
        failed_file_count,
        leftover_tmp_files,
        quarantine_files,
        checks,
        strict_violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_verify_report_digest(&report);

    let rendered = render_verify_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.verified {
        return Err(HubError::ModSandboxQuotaDeltaPatchStoreVerifyFailed {
            code: "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `diff` 两版补丁差异对比与可选策略门禁。
pub fn diff_mod_sandbox_quota_delta_patch_store_cli(
    options: &ModSandboxQuotaDeltaPatchStoreDiffOptions,
) -> Result<(ModSandboxQuotaDeltaPatchStoreDiffReport, String), HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let from_snap = load_sequence_snapshot(&options.store_dir, options.from_seq, options.format)?;
    let to_snap = load_sequence_snapshot(&options.store_dir, options.to_seq, options.format)?;

    let diff = compute_mod_sandbox_quota_delta_patch_diff(&from_snap, &to_snap).map_err(|e| {
        make_verify_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED",
            &e,
            options.format,
        )
    })?;

    let changed = !diff.is_empty();
    let removed_change_count = diff
        .quota_delta_changes
        .iter()
        .filter(|e| {
            e.change == ModSandboxQuotaDeltaPatchDiffChangeKind::Removed
                || e.to_op == Some(ModSandboxQuotaDeltaOpKind::Remove)
        })
        .count();
    let privilege_escalation_count = diff
        .quota_delta_changes
        .iter()
        .filter(|e| e.privilege_escalated)
        .count();
    let locked_change_count = diff
        .quota_delta_changes
        .iter()
        .filter(|e| e.locked_entry_touched || e.lock_policy_changed)
        .count();
    let from_audit_status = from_snap.preflight_audit.status;
    let to_audit_status = to_snap.preflight_audit.status;
    let audit_regressed = to_audit_status > from_audit_status;

    let mut gate_violations = Vec::new();
    if options.fail_on_change && changed {
        gate_violations.push(format!(
            "diff detected {} quota delta change(s) between seq {} and seq {}",
            diff.total_change_count(),
            options.from_seq,
            options.to_seq
        ));
    }
    if options.fail_on_removed && removed_change_count > 0 {
        gate_violations.push(format!(
            "diff detected {removed_change_count} removed quota delta change(s) between seq {} and seq {}",
            options.from_seq, options.to_seq
        ));
    }
    if options.fail_on_privilege_escalation && privilege_escalation_count > 0 {
        gate_violations.push(format!(
            "diff detected {privilege_escalation_count} privilege escalation(s) between seq {} and seq {}",
            options.from_seq, options.to_seq
        ));
    }
    if options.fail_on_locked_change && locked_change_count > 0 {
        gate_violations.push(format!(
            "diff detected {locked_change_count} locked/immutable quota change(s) between seq {} and seq {}",
            options.from_seq, options.to_seq
        ));
    }
    if options.fail_on_audit_regression && audit_regressed {
        gate_violations.push(format!(
            "preflight audit status regressed from {} to {}",
            from_audit_status.as_str(),
            to_audit_status.as_str()
        ));
    }
    if options.fail_on_blocked && to_audit_status == ModSandboxQuotaDeltaAuditStatus::Blocked {
        gate_violations.push(format!(
            "target snapshot seq {} has Blocked preflight audit status",
            options.to_seq
        ));
    }

    let gate_passed = gate_violations.is_empty();
    let mut report = ModSandboxQuotaDeltaPatchStoreDiffReport {
        store_dir: store_dir_display,
        diff,
        changed,
        removed_change_count,
        privilege_escalation_count,
        locked_change_count,
        from_audit_status,
        to_audit_status,
        audit_regressed,
        gate_passed,
        gate_violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_diff_report_digest(&report);

    let rendered = render_diff_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.gate_passed {
        return Err(HubError::ModSandboxQuotaDeltaPatchStoreAuditViolation {
            code: "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_DIFF_GATE_VIOLATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `audit` 离线合规门禁审计操作。
pub fn audit_mod_sandbox_quota_delta_patch_store_cli(
    options: &ModSandboxQuotaDeltaPatchStoreAuditOptions,
) -> Result<(ModSandboxQuotaDeltaPatchStoreAuditReport, String), HubError> {
    if let Some(limit) = options.max_warning_threshold_bps
        && (limit == 0 || limit > MOD_SANDBOX_QUOTA_BPS_SCALE)
    {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-warning-threshold-bps` must be within 1..={MOD_SANDBOX_QUOTA_BPS_SCALE} (got {limit})"
            ),
            options.format,
        ));
    }
    if let (Some(cpu_cap), Some(slice_cap)) =
        (options.max_cpu_budget_us, options.max_frame_slice_us)
        && slice_cap > cpu_cap
    {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-frame-slice-us` ({slice_cap}) must be <= `--max-cpu-budget-us` ({cpu_cap})"
            ),
            options.format,
        ));
    }

    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME);
    if !active_path.is_file() {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_EMPTY",
            &format!("no active snapshot found in `{store_dir_display}`"),
            options.format,
        ));
    }
    let active_snap = read_and_validate_snapshot(&active_path).map_err(|e| {
        make_verify_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CORRUPTED",
            &e,
            options.format,
        )
    })?;

    let history_dir = options
        .store_dir
        .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_snaps: Vec<ModSandboxQuotaDeltaPatchSnapshot> = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let snap = read_and_validate_snapshot(&path).map_err(|e| {
            make_verify_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CORRUPTED",
                &e,
                options.format,
            )
        })?;
        history_snaps.push(snap);
    }
    history_snaps.sort_by_key(|s| s.snapshot_seq);

    let mut transitions = Vec::new();
    for pair in history_snaps.windows(2) {
        let diff = compute_mod_sandbox_quota_delta_patch_diff(&pair[0], &pair[1]).map_err(|e| {
            make_verify_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED",
                &e,
                options.format,
            )
        })?;
        transitions.push(ModSandboxQuotaDeltaPatchStoreAuditTransition {
            from_seq: pair[0].snapshot_seq,
            to_seq: pair[1].snapshot_seq,
            from_patch_id: pair[0].patch_id.clone(),
            to_patch_id: pair[1].patch_id.clone(),
            total_changes: diff.total_change_count(),
            audit_regressed: pair[1].preflight_audit.status > pair[0].preflight_audit.status,
            diff_blake3_hex: diff.diff_blake3_hex,
        });
    }

    let mut gate_violations = Vec::new();
    let active_status = active_snap.preflight_audit.status;
    if options.require_clean && active_status != ModSandboxQuotaDeltaAuditStatus::Clean {
        gate_violations.push(format!(
            "active snapshot seq {} audit status is {} (required Clean)",
            active_snap.snapshot_seq,
            active_status.as_str()
        ));
    }
    if options.fail_on_blocked && active_status == ModSandboxQuotaDeltaAuditStatus::Blocked {
        gate_violations.push(format!(
            "active snapshot seq {} (`{}`) is Blocked with {} finding(s)",
            active_snap.snapshot_seq,
            active_snap.patch_id,
            active_snap.preflight_audit.findings.len()
        ));
    }
    if options.fail_on_warnings && active_status >= ModSandboxQuotaDeltaAuditStatus::Warning {
        gate_violations.push(format!(
            "active snapshot seq {} (`{}`) has audit status {} (>= Warning)",
            active_snap.snapshot_seq,
            active_snap.patch_id,
            active_status.as_str()
        ));
    }
    if options.disallow_privilege_escalation && active_snap.stats.privilege_escalations > 0 {
        gate_violations.push(format!(
            "active snapshot seq {} contains {} privilege escalation(s) while --disallow-privilege-escalation is set",
            active_snap.snapshot_seq, active_snap.stats.privilege_escalations
        ));
    }
    if options.disallow_locked_change
        && (active_snap.stats.locked_entries_modified > 0
            || active_snap.stats.locked_entries_removed > 0)
    {
        gate_violations.push(format!(
            "active snapshot seq {} mutates locked/immutable quota entries (modified={}, removed={}) while --disallow-locked-change is set",
            active_snap.snapshot_seq,
            active_snap.stats.locked_entries_modified,
            active_snap.stats.locked_entries_removed
        ));
    }
    if options.disallow_profile_id_change && active_snap.stats.profile_id_changed {
        gate_violations.push(format!(
            "active snapshot changes policy_profile_id from `{}` to `{}` while --disallow-profile-id-change is set",
            active_snap.base_profile_id, active_snap.target_profile_id
        ));
    }
    if let Some(max_findings) = options.max_findings
        && active_snap.preflight_audit.findings.len() > max_findings
    {
        gate_violations.push(format!(
            "active snapshot findings count {} exceeds --max-findings {max_findings}",
            active_snap.preflight_audit.findings.len()
        ));
    }

    for delta in &active_snap.quota_deltas {
        if let Some(target) = delta.target_entry.as_ref() {
            if options.disallow_elevated_tier && target.tier == ModSandboxQuotaTier::Elevated {
                gate_violations.push(format!(
                    "mod `{}` uses Elevated tier while --disallow-elevated-tier is set",
                    delta.mod_id
                ));
            }
            if options.require_content_digest && !target.limits.require_content_digest {
                gate_violations.push(format!(
                    "mod `{}` disables require_content_digest while --require-content-digest is set",
                    delta.mod_id
                ));
            }
            if let Some(cap) = options.max_memory_bytes
                && target.limits.max_memory_bytes > cap
            {
                gate_violations.push(format!(
                    "mod `{}` max_memory_bytes {} exceeds policy ceiling --max-memory-bytes {cap}",
                    delta.mod_id, target.limits.max_memory_bytes
                ));
            }
            if let Some(cap) = options.max_cpu_budget_us
                && target.limits.max_cpu_budget_us > cap
            {
                gate_violations.push(format!(
                    "mod `{}` max_cpu_budget_us {} exceeds policy ceiling --max-cpu-budget-us {cap}",
                    delta.mod_id, target.limits.max_cpu_budget_us
                ));
            }
            if let Some(cap) = options.max_frame_slice_us
                && target.limits.max_frame_slice_us > cap
            {
                gate_violations.push(format!(
                    "mod `{}` max_frame_slice_us {} exceeds policy ceiling --max-frame-slice-us {cap}",
                    delta.mod_id, target.limits.max_frame_slice_us
                ));
            }
            if let Some(cap) = options.max_file_handles
                && target.limits.max_file_handles > cap
            {
                gate_violations.push(format!(
                    "mod `{}` max_file_handles {} exceeds policy ceiling --max-file-handles {cap}",
                    delta.mod_id, target.limits.max_file_handles
                ));
            }
            if let Some(cap) = options.max_asset_cache_bytes
                && target.limits.max_asset_cache_bytes > cap
            {
                gate_violations.push(format!(
                    "mod `{}` max_asset_cache_bytes {} exceeds policy ceiling --max-asset-cache-bytes {cap}",
                    delta.mod_id, target.limits.max_asset_cache_bytes
                ));
            }
            if let Some(cap) = options.max_rate_ops_per_sec
                && target.limits.max_rate_ops_per_sec > cap
            {
                gate_violations.push(format!(
                    "mod `{}` max_rate_ops_per_sec {} exceeds policy ceiling --max-rate-ops-per-sec {cap}",
                    delta.mod_id, target.limits.max_rate_ops_per_sec
                ));
            }
            if let Some(cap) = options.max_warning_threshold_bps
                && target.limits.warning_threshold_bps > cap
            {
                gate_violations.push(format!(
                    "mod `{}` warning_threshold_bps {} exceeds policy ceiling --max-warning-threshold-bps {cap}",
                    delta.mod_id, target.limits.warning_threshold_bps
                ));
            }
        }
    }

    let policy_gate_passed = gate_violations.is_empty();
    let mut report = ModSandboxQuotaDeltaPatchStoreAuditReport {
        store_dir: store_dir_display,
        active_summary: active_snap.summary(),
        history_count: history_snaps.len(),
        transitions,
        policy_gate_passed,
        gate_violations,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_audit_report_digest(&report);

    let rendered = render_audit_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;

    if !report.policy_gate_passed {
        return Err(HubError::ModSandboxQuotaDeltaPatchStoreAuditViolation {
            code: "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION",
            report: rendered,
        });
    }
    Ok((report, rendered))
}

/// 执行 `prune` 安全修剪操作（始终保护当前激活快照序号，支持 `--dry-run`）。
pub fn prune_mod_sandbox_quota_delta_patch_store_cli(
    options: &ModSandboxQuotaDeltaPatchStorePruneOptions,
) -> Result<(ModSandboxQuotaDeltaPatchStorePruneReport, String), HubError> {
    if options.max_history == 0
        || options.max_history > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-history` must be within 1..={MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_HISTORY_LIMIT} (got {})",
                options.max_history
            ),
            options.format,
        ));
    }
    if options.max_quarantine == 0
        || options.max_quarantine > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_CONFIG",
            &format!(
                "`--max-quarantine` must be within 1..={MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_QUARANTINE_LIMIT} (got {})",
                options.max_quarantine
            ),
            options.format,
        ));
    }

    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let store_dir_display = normalize_display_path(&options.store_dir);

    let active_path = options
        .store_dir
        .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME);
    let protected_active_seq = if active_path.is_file() {
        read_and_validate_snapshot(&active_path)
            .ok()
            .map(|snap| snap.snapshot_seq)
    } else {
        None
    };

    let history_dir = options
        .store_dir
        .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_entries: Vec<(u64, String, PathBuf)> = Vec::new();
    for path in list_sorted_files(&history_dir).map_err(|e| {
        make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
    })? {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(MOD_SANDBOX_QUOTA_DELTA_PATCH_FILE_EXTENSION) {
            continue;
        }
        let seq = parse_mod_sandbox_quota_delta_patch_history_sequence(name)
            .or_else(|| {
                read_and_validate_snapshot(&path)
                    .ok()
                    .map(|s| s.snapshot_seq)
            })
            .unwrap_or(0);
        history_entries.push((seq, name.to_owned(), path));
    }
    history_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut pruned_history_files = Vec::new();
    let mut remaining_history = history_entries.len();
    for (seq, name, path) in &history_entries {
        if remaining_history <= options.max_history {
            break;
        }
        if protected_active_seq.is_some_and(|active_seq| active_seq == *seq && *seq > 0) {
            continue;
        }
        if !options.dry_run {
            fs::remove_file(path).map_err(|e| {
                make_io_or_format_error(
                    "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO",
                    &format!("remove history file `{}`: {e}", path.display()),
                    options.format,
                )
            })?;
        }
        pruned_history_files.push(name.clone());
        remaining_history -= 1;
    }

    let quarantine_dir = options
        .store_dir
        .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let quarantine_paths = list_sorted_files(&quarantine_dir).map_err(|e| {
        make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
    })?;
    let mut pruned_quarantine_files = Vec::new();
    let mut remaining_quarantine = quarantine_paths.len();
    for path in &quarantine_paths {
        if remaining_quarantine <= options.max_quarantine {
            break;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !options.dry_run {
            fs::remove_file(path).map_err(|e| {
                make_io_or_format_error(
                    "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO",
                    &format!("remove quarantine file `{}`: {e}", path.display()),
                    options.format,
                )
            })?;
        }
        pruned_quarantine_files.push(name.to_owned());
        remaining_quarantine -= 1;
    }

    let mut cleaned_tmp_files = Vec::new();
    if options.clean_tmp {
        let tmp_entries = list_leftover_tmp_entries(&options.store_dir).map_err(|e| {
            make_io_or_format_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO", &e, options.format)
        })?;
        for (rel, path) in tmp_entries {
            if !options.dry_run {
                fs::remove_file(&path).map_err(|e| {
                    make_io_or_format_error(
                        "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO",
                        &format!("remove residual temp file `{}`: {e}", path.display()),
                        options.format,
                    )
                })?;
            }
            cleaned_tmp_files.push(rel);
        }
    }

    let mut report = ModSandboxQuotaDeltaPatchStorePruneReport {
        store_dir: store_dir_display,
        dry_run: options.dry_run,
        max_history: options.max_history,
        max_quarantine: options.max_quarantine,
        protected_active_seq,
        pruned_history_files,
        pruned_quarantine_files,
        cleaned_tmp_files,
        retained_history_count: remaining_history,
        retained_quarantine_count: remaining_quarantine,
        report_blake3_hex: String::new(),
    };
    report.report_blake3_hex = compute_prune_report_digest(&report);

    let rendered = render_prune_report(&report, options.format);
    write_optional_out(options.out_path.as_deref(), &rendered, options.format)?;
    Ok((report, rendered))
}

// ============================================================================
// CLI 帮助与命令行参数分发
// ============================================================================

/// 返回 `mod-sandbox-quota-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn mod_sandbox_quota_delta_patch_store_usage_text() -> String {
    [
        "unbound-engine-hub mod-sandbox-quota-delta-patch-store - offline verification, diff, audit, and prune CLI for mod sandbox quota delta patch stores (Spec #293)",
        "",
        "Usage:",
        "  unbound-engine-hub mod-sandbox-quota-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-quota-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--seq <u64>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-quota-delta-patch-store diff (<store_dir> | --store <store_dir>) (--from <seq> | --from-seq <seq>) (--to <seq> | --to-seq <seq>) [--fail-on-change] [--fail-on-removed] [--fail-on-privilege-escalation] [--fail-on-locked-change] [--fail-on-audit-regression] [--fail-on-blocked] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-quota-delta-patch-store audit (<store_dir> | --store <store_dir>) [--require-clean] [--fail-on-blocked] [--fail-on-warnings] [--disallow-privilege-escalation] [--disallow-locked-change] [--disallow-profile-id-change] [--disallow-elevated-tier] [--require-content-digest] [--max-findings <usize>] [--max-memory-bytes <u64>] [--max-cpu-budget-us <u64>] [--max-frame-slice-us <u64>] [--max-file-handles <u32>] [--max-asset-cache-bytes <u64>] [--max-rate-ops-per-sec <u64>] [--max-warning-threshold-bps <u32>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-quota-delta-patch-store prune (<store_dir> | --store <store_dir>) [--max-history <usize>] [--max-quarantine <usize>] [--clean-tmp] [--dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "",
        "Exit codes:",
        "  0   - Success (all checks and policy gates passed)",
        "  120 - Verification failure (corrupted/tampered snapshot, unknown field, float, dual-layer BLAKE3 mismatch, invalid quota bounds, or strict residual files)",
        "  121 - Audit violation (compliance policy gate or diff gate failure)",
        "  122 - I/O, missing store/sequence, invalid config, or format error",
    ]
    .join("\n")
}

/// 分发 `unbound-engine-hub mod-sandbox-quota-delta-patch-store` 子命令参数。
pub fn run_mod_sandbox_quota_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let Some((action, rest)) = args.split_first() else {
        return Ok(mod_sandbox_quota_delta_patch_store_usage_text());
    };
    match action.as_str() {
        "help" | "--help" | "-h" => Ok(mod_sandbox_quota_delta_patch_store_usage_text()),
        "inspect" => run_inspect_args(rest),
        "verify" => run_verify_args(rest),
        "diff" => run_diff_args(rest),
        "audit" => run_audit_args(rest),
        "prune" => run_prune_args(rest),
        other => Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_UNKNOWN_ACTION",
            &format!(
                "unknown action `{other}` for `mod-sandbox-quota-delta-patch-store` (expected `inspect`, `verify`, `diff`, `audit`, or `prune`)"
            ),
            detect_requested_format(rest),
        )),
    }
}

fn detect_requested_format(args: &[String]) -> ModSandboxQuotaDeltaPatchStoreOutputFormat {
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            return ModSandboxQuotaDeltaPatchStoreOutputFormat::Json;
        }
        if arg == "--ron" {
            return ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron;
        }
        if arg == "--format"
            && let Some(val) = args.get(idx + 1)
            && let Ok(fmt) = ModSandboxQuotaDeltaPatchStoreOutputFormat::parse(val)
        {
            return fmt;
        }
        if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(fmt) = ModSandboxQuotaDeltaPatchStoreOutputFormat::parse(val)
        {
            return fmt;
        }
        idx += 1;
    }
    ModSandboxQuotaDeltaPatchStoreOutputFormat::Text
}

fn parse_common_flag(
    args: &[String],
    idx: &mut usize,
    store_dir: &mut Option<PathBuf>,
    format: &mut ModSandboxQuotaDeltaPatchStoreOutputFormat,
    out_path: &mut Option<PathBuf>,
) -> Result<bool, HubError> {
    let arg = args[*idx].as_str();
    let err_fmt = *format;
    if arg == "--store" {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                "missing value for `--store`",
                err_fmt,
            ));
        };
        *store_dir = Some(PathBuf::from(val));
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--store=") {
        *store_dir = Some(PathBuf::from(val));
        *idx += 1;
        return Ok(true);
    }
    if arg == "--format" {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_FORMAT",
                "missing value for `--format` (expected `text`, `json`, or `ron`)",
                err_fmt,
            ));
        };
        *format = ModSandboxQuotaDeltaPatchStoreOutputFormat::parse(val).map_err(|e| {
            make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_FORMAT",
                &e,
                detect_requested_format(args),
            )
        })?;
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--format=") {
        *format = ModSandboxQuotaDeltaPatchStoreOutputFormat::parse(val).map_err(|e| {
            make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_FORMAT",
                &e,
                detect_requested_format(args),
            )
        })?;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--json" {
        *format = ModSandboxQuotaDeltaPatchStoreOutputFormat::Json;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--ron" {
        *format = ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron;
        *idx += 1;
        return Ok(true);
    }
    if arg == "--out" {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                "missing value for `--out`",
                err_fmt,
            ));
        };
        *out_path = Some(PathBuf::from(val));
        *idx += 2;
        return Ok(true);
    }
    if let Some(val) = arg.strip_prefix("--out=") {
        *out_path = Some(PathBuf::from(val));
        *idx += 1;
        return Ok(true);
    }
    Ok(false)
}

fn require_store_dir(
    store_dir: Option<PathBuf>,
    action: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> Result<PathBuf, HubError> {
    store_dir.ok_or_else(|| {
        make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_MISSING_STORE",
            &format!("missing `<store_dir>` or `--store <store_dir>` for `{action}`"),
            format,
        )
    })
}

fn run_inspect_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(mod_sandbox_quota_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut format = ModSandboxQuotaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `inspect`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "inspect", format)?;
    let (_, rendered) = inspect_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreInspectOptions {
            store_dir,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_verify_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(mod_sandbox_quota_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut format = ModSandboxQuotaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--strict" {
            strict = true;
            idx += 1;
        } else if arg == "--seq" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                    "missing value for `--seq`",
                    detect_requested_format(args),
                ));
            };
            target_seq = Some(parse_u64_flag("--seq", val, detect_requested_format(args))?);
            idx += 2;
        } else if let Some(val) = arg.strip_prefix("--seq=") {
            target_seq = Some(parse_u64_flag("--seq", val, detect_requested_format(args))?);
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `verify`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "verify", format)?;
    let (_, rendered) = verify_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreVerifyOptions {
            store_dir,
            strict,
            target_seq,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_diff_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(mod_sandbox_quota_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_removed = false;
    let mut fail_on_privilege_escalation = false;
    let mut fail_on_locked_change = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_blocked = false;
    let mut format = ModSandboxQuotaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        if arg == "--from" || arg == "--from-seq" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                    &format!("missing value for `{arg}`"),
                    detect_requested_format(args),
                ));
            };
            from_seq = Some(parse_u64_flag(arg, val, detect_requested_format(args))?);
            idx += 2;
        } else if let Some(val) = arg
            .strip_prefix("--from=")
            .or_else(|| arg.strip_prefix("--from-seq="))
        {
            from_seq = Some(parse_u64_flag(
                "--from",
                val,
                detect_requested_format(args),
            )?);
            idx += 1;
        } else if arg == "--to" || arg == "--to-seq" {
            let Some(val) = args.get(idx + 1) else {
                return Err(make_io_or_format_error(
                    "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                    &format!("missing value for `{arg}`"),
                    detect_requested_format(args),
                ));
            };
            to_seq = Some(parse_u64_flag(arg, val, detect_requested_format(args))?);
            idx += 2;
        } else if let Some(val) = arg
            .strip_prefix("--to=")
            .or_else(|| arg.strip_prefix("--to-seq="))
        {
            to_seq = Some(parse_u64_flag("--to", val, detect_requested_format(args))?);
            idx += 1;
        } else if arg == "--fail-on-change" {
            fail_on_change = true;
            idx += 1;
        } else if arg == "--fail-on-removed" {
            fail_on_removed = true;
            idx += 1;
        } else if arg == "--fail-on-privilege-escalation" {
            fail_on_privilege_escalation = true;
            idx += 1;
        } else if arg == "--fail-on-locked-change" {
            fail_on_locked_change = true;
            idx += 1;
        } else if arg == "--fail-on-audit-regression" {
            fail_on_audit_regression = true;
            idx += 1;
        } else if arg == "--fail-on-blocked" {
            fail_on_blocked = true;
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `diff`"),
                detect_requested_format(args),
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "diff", format)?;
    let Some(from_seq) = from_seq else {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
            "missing required `--from <seq>` / `--from-seq <seq>` for `diff`",
            format,
        ));
    };
    let Some(to_seq) = to_seq else {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
            "missing required `--to <seq>` / `--to-seq <seq>` for `diff`",
            format,
        ));
    };
    let (_, rendered) =
        diff_mod_sandbox_quota_delta_patch_store_cli(&ModSandboxQuotaDeltaPatchStoreDiffOptions {
            store_dir,
            from_seq,
            to_seq,
            fail_on_change,
            fail_on_removed,
            fail_on_privilege_escalation,
            fail_on_locked_change,
            fail_on_audit_regression,
            fail_on_blocked,
            format,
            out_path,
        })?;
    Ok(rendered)
}

fn run_audit_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(mod_sandbox_quota_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut require_clean = false;
    let mut fail_on_blocked = false;
    let mut fail_on_warnings = false;
    let mut disallow_privilege_escalation = false;
    let mut disallow_locked_change = false;
    let mut disallow_profile_id_change = false;
    let mut disallow_elevated_tier = false;
    let mut require_content_digest = false;
    let mut max_findings: Option<usize> = None;
    let mut max_memory_bytes: Option<u64> = None;
    let mut max_cpu_budget_us: Option<u64> = None;
    let mut max_frame_slice_us: Option<u64> = None;
    let mut max_file_handles: Option<u32> = None;
    let mut max_asset_cache_bytes: Option<u64> = None;
    let mut max_rate_ops_per_sec: Option<u64> = None;
    let mut max_warning_threshold_bps: Option<u32> = None;
    let mut format = ModSandboxQuotaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        let err_fmt = detect_requested_format(args);
        if arg == "--require-clean" {
            require_clean = true;
            idx += 1;
        } else if arg == "--fail-on-blocked" {
            fail_on_blocked = true;
            idx += 1;
        } else if arg == "--fail-on-warnings" {
            fail_on_warnings = true;
            idx += 1;
        } else if arg == "--disallow-privilege-escalation" {
            disallow_privilege_escalation = true;
            idx += 1;
        } else if arg == "--disallow-locked-change" {
            disallow_locked_change = true;
            idx += 1;
        } else if arg == "--disallow-profile-id-change" {
            disallow_profile_id_change = true;
            idx += 1;
        } else if arg == "--disallow-elevated-tier" {
            disallow_elevated_tier = true;
            idx += 1;
        } else if arg == "--require-content-digest" {
            require_content_digest = true;
            idx += 1;
        } else if let Some(val) = consume_flag_value(args, &mut idx, "--max-findings", err_fmt)? {
            max_findings = Some(parse_usize_flag("--max-findings", val, err_fmt)?);
        } else if let Some(val) = consume_flag_value(args, &mut idx, "--max-memory-bytes", err_fmt)?
        {
            max_memory_bytes = Some(parse_u64_flag("--max-memory-bytes", val, err_fmt)?);
        } else if let Some(val) =
            consume_flag_value(args, &mut idx, "--max-cpu-budget-us", err_fmt)?
        {
            max_cpu_budget_us = Some(parse_u64_flag("--max-cpu-budget-us", val, err_fmt)?);
        } else if let Some(val) =
            consume_flag_value(args, &mut idx, "--max-frame-slice-us", err_fmt)?
        {
            max_frame_slice_us = Some(parse_u64_flag("--max-frame-slice-us", val, err_fmt)?);
        } else if let Some(val) = consume_flag_value(args, &mut idx, "--max-file-handles", err_fmt)?
        {
            max_file_handles = Some(parse_u32_flag("--max-file-handles", val, err_fmt)?);
        } else if let Some(val) =
            consume_flag_value(args, &mut idx, "--max-asset-cache-bytes", err_fmt)?
        {
            max_asset_cache_bytes = Some(parse_u64_flag("--max-asset-cache-bytes", val, err_fmt)?);
        } else if let Some(val) =
            consume_flag_value(args, &mut idx, "--max-rate-ops-per-sec", err_fmt)?
        {
            max_rate_ops_per_sec = Some(parse_u64_flag("--max-rate-ops-per-sec", val, err_fmt)?);
        } else if let Some(val) =
            consume_flag_value(args, &mut idx, "--max-warning-threshold-bps", err_fmt)?
        {
            max_warning_threshold_bps =
                Some(parse_u32_flag("--max-warning-threshold-bps", val, err_fmt)?);
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `audit`"),
                err_fmt,
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "audit", format)?;
    let (_, rendered) = audit_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStoreAuditOptions {
            store_dir,
            require_clean,
            fail_on_blocked,
            fail_on_warnings,
            disallow_privilege_escalation,
            disallow_locked_change,
            disallow_profile_id_change,
            disallow_elevated_tier,
            require_content_digest,
            max_findings,
            max_memory_bytes,
            max_cpu_budget_us,
            max_frame_slice_us,
            max_file_handles,
            max_asset_cache_bytes,
            max_rate_ops_per_sec,
            max_warning_threshold_bps,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn run_prune_args(args: &[String]) -> Result<String, HubError> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        return Ok(mod_sandbox_quota_delta_patch_store_usage_text());
    }
    let mut store_dir: Option<PathBuf> = None;
    let mut max_history = MOD_SANDBOX_QUOTA_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = MOD_SANDBOX_QUOTA_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut clean_tmp = false;
    let mut dry_run = false;
    let mut format = ModSandboxQuotaDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut idx = 0;
    while idx < args.len() {
        if parse_common_flag(args, &mut idx, &mut store_dir, &mut format, &mut out_path)? {
            continue;
        }
        let arg = args[idx].as_str();
        let err_fmt = detect_requested_format(args);
        if let Some(val) = consume_flag_value(args, &mut idx, "--max-history", err_fmt)? {
            max_history = parse_usize_flag("--max-history", val, err_fmt)?;
        } else if let Some(val) = consume_flag_value(args, &mut idx, "--max-quarantine", err_fmt)? {
            max_quarantine = parse_usize_flag("--max-quarantine", val, err_fmt)?;
        } else if arg == "--clean-tmp" {
            clean_tmp = true;
            idx += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            idx += 1;
        } else if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("unknown argument `{arg}` for `prune`"),
                err_fmt,
            ));
        }
    }
    let store_dir = require_store_dir(store_dir, "prune", format)?;
    let (_, rendered) = prune_mod_sandbox_quota_delta_patch_store_cli(
        &ModSandboxQuotaDeltaPatchStorePruneOptions {
            store_dir,
            max_history,
            max_quarantine,
            clean_tmp,
            dry_run,
            format,
            out_path,
        },
    )?;
    Ok(rendered)
}

fn consume_flag_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> Result<Option<&'a str>, HubError> {
    let arg = args[*idx].as_str();
    if arg == flag {
        let Some(val) = args.get(*idx + 1) else {
            return Err(make_io_or_format_error(
                "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
                &format!("missing value for `{flag}`"),
                format,
            ));
        };
        *idx += 2;
        return Ok(Some(val.as_str()));
    }
    if let Some(rest) = arg.strip_prefix(flag)
        && let Some(val) = rest.strip_prefix('=')
    {
        *idx += 1;
        return Ok(Some(val));
    }
    Ok(None)
}

fn parse_u32_flag(
    flag: &str,
    raw: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> Result<u32, HubError> {
    raw.parse::<u32>().map_err(|_| {
        make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("invalid integer for `{flag}`: `{raw}`"),
            format,
        )
    })
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("invalid integer for `{flag}`: `{raw}`"),
            format,
        )
    })
}

fn parse_usize_flag(
    flag: &str,
    raw: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!("invalid integer for `{flag}`: `{raw}`"),
            format,
        )
    })
}

// ============================================================================
// 内部校验、门禁评估、哈希与文件系统辅助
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

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(format!(
            "invalid BLAKE3 hex digest in `{field}`: `{value}` (expected 64 lowercase hex chars)"
        ));
    }
    Ok(())
}

fn validate_normalized_set_token(
    mod_id: &str,
    field: &str,
    value: &str,
    forbid_leading_dot: bool,
) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_SET_ENTRY_LEN {
        return Err(format!(
            "invalid mod sandbox quota entry `{mod_id}`: {field} token `{value}` length must be in 1..={MAX_SET_ENTRY_LEN}"
        ));
    }
    if value.chars().any(char::is_control) || value.trim() != value {
        return Err(format!(
            "invalid mod sandbox quota entry `{mod_id}`: {field} token `{value}` must be trimmed and contain no control characters"
        ));
    }
    if value.to_ascii_lowercase() != value {
        return Err(format!(
            "invalid mod sandbox quota entry `{mod_id}`: {field} token `{value}` must be lowercase canonical"
        ));
    }
    if forbid_leading_dot && value.starts_with('.') {
        return Err(format!(
            "invalid mod sandbox quota entry `{mod_id}`: {field} extension `{value}` must not start with `.`"
        ));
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

fn ensure_unique_sorted_quota_deltas(deltas: &[ModSandboxQuotaEntryDelta]) -> Result<(), String> {
    for pair in deltas.windows(2) {
        match pair[0].mod_id.cmp(&pair[1].mod_id) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => {
                return Err(format!("duplicate quota delta key `{}`", pair[1].mod_id));
            }
            std::cmp::Ordering::Greater => {
                return Err(format!(
                    "quota deltas are not in canonical ascending order: `{}` precedes `{}`",
                    pair[0].mod_id, pair[1].mod_id
                ));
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
) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "tags count {} exceeds max {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(format!("invalid tag `{tag}`"));
        }
    }
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "metadata count {} exceeds max {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (k, v) in metadata {
        if k.is_empty() || k.len() > MAX_METADATA_KEY_LEN || k.chars().any(char::is_control) {
            return Err(format!("invalid metadata key `{k}`"));
        }
        if v.len() > MAX_METADATA_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(format!("invalid metadata value for key `{k}`"));
        }
    }
    Ok(())
}

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_i64(hasher: &mut Blake3Hasher, v: i64) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_usize(hasher: &mut Blake3Hasher, v: usize) {
    hash_u64(hasher, v as u64);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_usize(hasher, s.len());
    hasher.write_bytes(s.as_bytes());
}

fn hash_quota_entry(hasher: &mut Blake3Hasher, e: &ModSandboxQuotaEntry) {
    hash_str(hasher, &e.mod_id);
    hasher.write_bytes(&[e.tier.digest_tag()]);
    hash_u64(hasher, e.limits.max_memory_bytes);
    hash_u64(hasher, e.limits.max_cpu_budget_us);
    hash_u64(hasher, e.limits.max_frame_slice_us);
    hash_u32(hasher, e.limits.max_file_handles);
    hash_u64(hasher, e.limits.max_asset_cache_bytes);
    hash_u64(hasher, e.limits.max_rate_ops_per_sec);
    hash_u32(hasher, e.limits.warning_threshold_bps);
    hasher.write_bytes(&[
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

fn hash_opt_quota_entry(hasher: &mut Blake3Hasher, entry: Option<&ModSandboxQuotaEntry>) {
    match entry {
        None => hasher.write_bytes(&[0]),
        Some(e) => {
            hasher.write_bytes(&[1]);
            hash_quota_entry(hasher, e);
        }
    }
}

fn hash_stats(hasher: &mut Blake3Hasher, s: &ModSandboxQuotaDeltaPatchStats) {
    hash_u64(hasher, s.entries_added);
    hash_u64(hasher, s.entries_modified);
    hash_u64(hasher, s.entries_removed);
    hash_u64(hasher, s.privilege_escalations);
    hash_u64(hasher, s.quota_tightenings);
    hash_u64(hasher, s.locked_entries_modified);
    hash_u64(hasher, s.locked_entries_removed);
    hasher.write_bytes(&[u8::from(s.profile_id_changed)]);
    hash_u64(hasher, s.base_total_memory_bytes);
    hash_u64(hasher, s.target_total_memory_bytes);
    hash_i64(hasher, s.net_memory_bytes_delta);
}

fn hash_audit(hasher: &mut Blake3Hasher, audit: &ModSandboxQuotaDeltaPreflightAudit) {
    hasher.write_bytes(&[audit.status.digest_tag()]);
    hash_usize(hasher, audit.findings.len());
    for f in &audit.findings {
        hash_str(hasher, &f.code);
        hasher.write_bytes(&[f.severity.digest_tag()]);
        hash_str(hasher, &f.target_mod_id);
        hash_str(hasher, &f.detail);
    }
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_SANDBOX_QUOTA_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn ensure_store_dir_exists(
    store_dir: &Path,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if !store_dir.is_dir() {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist or is not a directory",
                normalize_display_path(store_dir)
            ),
            format,
        ));
    }
    Ok(())
}

fn list_sorted_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|e| format!("read directory `{}`: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read dir entry in `{}`: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    Ok(files)
}

fn list_quarantine_file_names(store_dir: &Path) -> Result<Vec<String>, String> {
    let qdir = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let mut names = Vec::new();
    for path in list_sorted_files(&qdir)? {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn list_leftover_tmp_entries(store_dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut found = Vec::new();
    for path in list_sorted_files(store_dir)? {
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX)
        {
            found.push((name.to_owned(), path));
        }
    }
    for sub in [
        MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME,
        MOD_SANDBOX_QUOTA_DELTA_PATCH_QUARANTINE_DIR_NAME,
    ] {
        let subdir = store_dir.join(sub);
        for path in list_sorted_files(&subdir)? {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.ends_with(MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX)
            {
                found.push((format!("{sub}/{name}"), path));
            }
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

fn list_leftover_tmp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    Ok(list_leftover_tmp_entries(store_dir)?
        .into_iter()
        .map(|(rel, _)| rel)
        .collect())
}

fn read_and_validate_snapshot(path: &Path) -> Result<ModSandboxQuotaDeltaPatchSnapshot, String> {
    let bytes = fs::read(path).map_err(|e| format!("read `{}`: {e}", path.display()))?;
    if bytes.len() > MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "`{}` size {} exceeds max {MOD_SANDBOX_QUOTA_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            path.display(),
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("invalid UTF-8 in `{}`: {e}", path.display()))?;
    parse_mod_sandbox_quota_delta_patch_snapshot_str(text, &normalize_display_path(path))
}

fn load_sequence_snapshot(
    store_dir: &Path,
    seq: u64,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, HubError> {
    if seq == 0 {
        return Err(make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_INVALID_SEQ",
            "snapshot sequence must be >= 1",
            format,
        ));
    }
    let history_path = store_dir
        .join(MOD_SANDBOX_QUOTA_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(mod_sandbox_quota_delta_patch_history_file_name(seq));
    if history_path.is_file() {
        return read_and_validate_snapshot(&history_path).map_err(|e| {
            make_verify_error("MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CORRUPTED", &e, format)
        });
    }
    let active_path = store_dir.join(MOD_SANDBOX_QUOTA_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file()
        && let Ok(active) = read_and_validate_snapshot(&active_path)
        && active.snapshot_seq == seq
    {
        return Ok(active);
    }
    Err(make_io_or_format_error(
        "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_SEQ_NOT_FOUND",
        &format!(
            "snapshot sequence {seq} not found in `{}`",
            normalize_display_path(store_dir)
        ),
        format,
    ))
}

fn check_snapshot_file(
    role: &str,
    relative_path: &str,
    path: &Path,
    expected_seq: Option<u64>,
) -> ModSandboxQuotaDeltaPatchStoreFileCheck {
    match read_and_validate_snapshot(path) {
        Ok(snap) => {
            if let Some(exp) = expected_seq
                && snap.snapshot_seq != exp
            {
                return ModSandboxQuotaDeltaPatchStoreFileCheck {
                    role: role.to_owned(),
                    relative_path: relative_path.to_owned(),
                    valid: false,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id),
                    payload_blake3_hex: Some(snap.payload_blake3_hex),
                    content_blake3_hex: Some(snap.content_blake3_hex),
                    error: Some(format!(
                        "filename sequence {exp} does not match snapshot_seq {}",
                        snap.snapshot_seq
                    )),
                };
            }
            ModSandboxQuotaDeltaPatchStoreFileCheck {
                role: role.to_owned(),
                relative_path: relative_path.to_owned(),
                valid: true,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id),
                payload_blake3_hex: Some(snap.payload_blake3_hex),
                content_blake3_hex: Some(snap.content_blake3_hex),
                error: None,
            }
        }
        Err(err) => ModSandboxQuotaDeltaPatchStoreFileCheck {
            role: role.to_owned(),
            relative_path: relative_path.to_owned(),
            valid: false,
            snapshot_seq: None,
            patch_id: None,
            payload_blake3_hex: None,
            content_blake3_hex: None,
            error: Some(err),
        },
    }
}

fn atomic_write_bytes(target_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("create parent directory `{}`: {e}", parent.display()))?;

    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let temp_path = parent.join(format!(
        ".{file_name}.{pid}.{seq}{MOD_SANDBOX_QUOTA_DELTA_PATCH_TEMP_SUFFIX}"
    ));

    let write_res = (|| -> Result<(), String> {
        let mut file = fs::File::create(&temp_path)
            .map_err(|e| format!("create temp file `{}`: {e}", temp_path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("write temp file `{}`: {e}", temp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("sync temp file `{}`: {e}", temp_path.display()))?;
        drop(file);
        fs::rename(&temp_path, target_path).map_err(|e| {
            format!(
                "atomic rename `{}` -> `{}`: {e}",
                temp_path.display(),
                target_path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}

fn write_optional_out(
    out_path: Option<&Path>,
    rendered: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    let Some(path) = out_path else {
        return Ok(());
    };
    let mut payload = rendered.to_owned();
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    atomic_write_bytes(path, payload.as_bytes()).map_err(|e| {
        make_io_or_format_error(
            "MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
            &e,
            format,
        )
    })
}

fn make_verify_error(
    code: &'static str,
    message: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModSandboxQuotaDeltaPatchStoreVerifyFailed {
        code,
        report: render_error_payload(
            code,
            EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED,
            message,
            format,
        ),
    }
}

fn make_io_or_format_error(
    code: &'static str,
    message: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModSandboxQuotaDeltaPatchStoreIoOrFormatError {
        code,
        report: render_error_payload(
            code,
            EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            message,
            format,
        ),
    }
}

fn render_error_payload(
    code: &str,
    exit_code: u8,
    message: &str,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Text => format!("[{code}] {message}"),
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            (
                "command",
                JsonValue::string("mod-sandbox-quota-delta-patch-store"),
            ),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-quota-delta-patch-store\",\n");
            out.push_str("    status: \"failed\",\n");
            out.push_str("    error_code: ");
            write_ron_str(&mut out, code);
            let _ = writeln!(out, ",\n    exit_code: {exit_code},");
            out.push_str("    message: ");
            write_ron_str(&mut out, message);
            out.push_str(",\n)");
            out
        }
    }
}

// ============================================================================
// 报告确定性摘要计算
// ============================================================================

fn compute_inspect_report_digest(report: &ModSandboxQuotaDeltaPatchStoreInspectReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "inspect");
    hash_str(&mut h, &report.store_dir);
    hash_str(&mut h, report.integrity_status.as_str());
    h.write_bytes(&[
        u8::from(report.active_present),
        u8::from(report.active_valid),
        u8::from(report.backup_present),
    ]);
    if let Some(s) = report.active_summary.as_ref() {
        hash_u64(&mut h, s.snapshot_seq);
        hash_str(&mut h, &s.content_blake3_hex);
    }
    hash_usize(&mut h, report.valid_history_count);
    hash_usize(&mut h, report.corrupted_history_count);
    for item in &report.history_items {
        hash_str(&mut h, &item.file_name);
        h.write_bytes(&[u8::from(item.valid)]);
    }
    for q in &report.quarantine_files {
        hash_str(&mut h, q);
    }
    for t in &report.leftover_tmp_files {
        hash_str(&mut h, t);
    }
    hash_to_hex(&h.finalize())
}

fn compute_verify_report_digest(report: &ModSandboxQuotaDeltaPatchStoreVerifyReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "verify");
    hash_str(&mut h, &report.store_dir);
    h.write_bytes(&[u8::from(report.strict), u8::from(report.verified)]);
    hash_u64(&mut h, report.target_seq.unwrap_or(0));
    hash_usize(&mut h, report.valid_file_count);
    hash_usize(&mut h, report.failed_file_count);
    for c in &report.checks {
        hash_str(&mut h, &c.role);
        hash_str(&mut h, &c.relative_path);
        h.write_bytes(&[u8::from(c.valid)]);
        if let Some(hex) = c.content_blake3_hex.as_ref() {
            hash_str(&mut h, hex);
        }
    }
    for v in &report.strict_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_diff_report_digest(report: &ModSandboxQuotaDeltaPatchStoreDiffReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "diff");
    hash_str(&mut h, &report.store_dir);
    hash_str(&mut h, &report.diff.diff_blake3_hex);
    h.write_bytes(&[
        u8::from(report.changed),
        u8::from(report.audit_regressed),
        u8::from(report.gate_passed),
    ]);
    hash_usize(&mut h, report.removed_change_count);
    hash_usize(&mut h, report.privilege_escalation_count);
    hash_usize(&mut h, report.locked_change_count);
    for v in &report.gate_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_audit_report_digest(report: &ModSandboxQuotaDeltaPatchStoreAuditReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "audit");
    hash_str(&mut h, &report.store_dir);
    hash_u64(&mut h, report.active_summary.snapshot_seq);
    hash_str(&mut h, &report.active_summary.content_blake3_hex);
    hash_usize(&mut h, report.history_count);
    h.write_bytes(&[u8::from(report.policy_gate_passed)]);
    for tr in &report.transitions {
        hash_u64(&mut h, tr.from_seq);
        hash_u64(&mut h, tr.to_seq);
        hash_str(&mut h, &tr.diff_blake3_hex);
    }
    for v in &report.gate_violations {
        hash_str(&mut h, v);
    }
    hash_to_hex(&h.finalize())
}

fn compute_prune_report_digest(report: &ModSandboxQuotaDeltaPatchStorePruneReport) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(MOD_SANDBOX_QUOTA_DELTA_PATCH_CLI_REPORT_DIGEST_DOMAIN);
    hash_str(&mut h, "prune");
    hash_str(&mut h, &report.store_dir);
    h.write_bytes(&[u8::from(report.dry_run)]);
    hash_usize(&mut h, report.max_history);
    hash_usize(&mut h, report.max_quarantine);
    hash_u64(&mut h, report.protected_active_seq.unwrap_or(0));
    for f in &report.pruned_history_files {
        hash_str(&mut h, f);
    }
    for f in &report.pruned_quarantine_files {
        hash_str(&mut h, f);
    }
    for f in &report.cleaned_tmp_files {
        hash_str(&mut h, f);
    }
    hash_to_hex(&h.finalize())
}

// ============================================================================
// 确定性报告渲染（Text / JSON / RON）
// ============================================================================

fn summary_to_json(s: &ModSandboxQuotaDeltaPatchSummary) -> JsonValue {
    JsonValue::object([
        ("audit_status", JsonValue::string(s.audit_status.as_str())),
        (
            "base_catalog_blake3_hex",
            JsonValue::string(&s.base_catalog_blake3_hex),
        ),
        ("base_profile_id", JsonValue::string(&s.base_profile_id)),
        (
            "content_blake3_hex",
            JsonValue::string(&s.content_blake3_hex),
        ),
        ("entries_added", JsonValue::U64(s.entries_added)),
        ("entries_modified", JsonValue::U64(s.entries_modified)),
        ("entries_removed", JsonValue::U64(s.entries_removed)),
        ("findings_count", JsonValue::usize(s.findings_count)),
        (
            "locked_entries_modified",
            JsonValue::U64(s.locked_entries_modified),
        ),
        (
            "locked_entries_removed",
            JsonValue::U64(s.locked_entries_removed),
        ),
        (
            "logical_patch_version",
            JsonValue::U64(s.logical_patch_version),
        ),
        (
            "net_memory_bytes_delta",
            JsonValue::I64(s.net_memory_bytes_delta),
        ),
        ("patch_id", JsonValue::string(&s.patch_id)),
        (
            "payload_blake3_hex",
            JsonValue::string(&s.payload_blake3_hex),
        ),
        (
            "privilege_escalations",
            JsonValue::U64(s.privilege_escalations),
        ),
        ("quota_tightenings", JsonValue::U64(s.quota_tightenings)),
        ("snapshot_seq", JsonValue::U64(s.snapshot_seq)),
        (
            "target_catalog_blake3_hex",
            JsonValue::string(&s.target_catalog_blake3_hex),
        ),
        ("target_profile_id", JsonValue::string(&s.target_profile_id)),
        ("total_deltas", JsonValue::U64(s.total_deltas)),
    ])
}

fn render_inspect_report(
    r: &ModSandboxQuotaDeltaPatchStoreInspectReport,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "mod-sandbox-quota-delta-patch-store inspect: status={} store_dir={}",
                    r.integrity_status.as_str(),
                    r.store_dir
                ),
                format!(
                    "active: present={} valid={} backup_present={}",
                    r.active_present, r.active_valid, r.backup_present
                ),
                format!(
                    "history: valid={} corrupted={} quarantine={} leftover_tmp={}",
                    r.valid_history_count,
                    r.corrupted_history_count,
                    r.quarantine_files.len(),
                    r.leftover_tmp_files.len()
                ),
            ];
            if let Some(s) = r.active_summary.as_ref() {
                lines.push(format!(
                    "active_snapshot: seq={} version={} patch_id={} profile={}->{} deltas={} escalations={} audit={}",
                    s.snapshot_seq,
                    s.logical_patch_version,
                    s.patch_id,
                    s.base_profile_id,
                    s.target_profile_id,
                    s.total_deltas,
                    s.privilege_escalations,
                    s.audit_status.as_str()
                ));
            }
            if let Some(err) = r.active_error.as_ref() {
                lines.push(format!("active_error: {err}"));
            }
            lines.push(format!("report_blake3: {}", r.report_blake3_hex));
            lines.join("\n")
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Json => {
            let history_json = JsonValue::Array(
                r.history_items
                    .iter()
                    .map(|item| {
                        JsonValue::object([
                            (
                                "error",
                                item.error
                                    .as_ref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            ("file_name", JsonValue::string(&item.file_name)),
                            (
                                "filename_seq",
                                item.filename_seq.map_or(JsonValue::Null, JsonValue::U64),
                            ),
                            (
                                "summary",
                                item.summary
                                    .as_ref()
                                    .map_or(JsonValue::Null, summary_to_json),
                            ),
                            ("valid", JsonValue::Bool(item.valid)),
                        ])
                    })
                    .collect(),
            );
            JsonValue::object([
                ("action", JsonValue::string("inspect")),
                (
                    "active_error",
                    r.active_error
                        .as_ref()
                        .map_or(JsonValue::Null, JsonValue::string),
                ),
                ("active_present", JsonValue::Bool(r.active_present)),
                (
                    "active_summary",
                    r.active_summary
                        .as_ref()
                        .map_or(JsonValue::Null, summary_to_json),
                ),
                ("active_valid", JsonValue::Bool(r.active_valid)),
                ("backup_present", JsonValue::Bool(r.backup_present)),
                (
                    "command",
                    JsonValue::string("mod-sandbox-quota-delta-patch-store"),
                ),
                (
                    "corrupted_history_count",
                    JsonValue::usize(r.corrupted_history_count),
                ),
                ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
                ("history_items", history_json),
                (
                    "integrity_status",
                    JsonValue::string(r.integrity_status.as_str()),
                ),
                (
                    "leftover_tmp_files",
                    JsonValue::Array(r.leftover_tmp_files.iter().map(JsonValue::string).collect()),
                ),
                (
                    "quarantine_files",
                    JsonValue::Array(r.quarantine_files.iter().map(JsonValue::string).collect()),
                ),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("ok")),
                ("store_dir", JsonValue::string(&r.store_dir)),
                (
                    "valid_history_count",
                    JsonValue::usize(r.valid_history_count),
                ),
            ])
            .to_pretty_string()
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-quota-delta-patch-store\",\n");
            out.push_str("    action: \"inspect\",\n");
            out.push_str("    status: \"ok\",\n");
            let _ = writeln!(out, "    exit_code: {EXIT_OK},");
            out.push_str("    store_dir: ");
            write_ron_str(&mut out, &r.store_dir);
            out.push_str(",\n    integrity_status: ");
            write_ron_str(&mut out, r.integrity_status.as_str());
            let _ = writeln!(out, ",\n    active_present: {},", r.active_present);
            let _ = writeln!(out, "    active_valid: {},", r.active_valid);
            let _ = writeln!(out, "    backup_present: {},", r.backup_present);
            let _ = writeln!(out, "    valid_history_count: {},", r.valid_history_count);
            let _ = writeln!(
                out,
                "    corrupted_history_count: {},",
                r.corrupted_history_count
            );
            let _ = writeln!(out, "    quarantine_count: {},", r.quarantine_files.len());
            let _ = writeln!(
                out,
                "    leftover_tmp_count: {},",
                r.leftover_tmp_files.len()
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_verify_report(
    r: &ModSandboxQuotaDeltaPatchStoreVerifyReport,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.verified { "ok" } else { "failed" };
    let exit_code = if r.verified {
        EXIT_OK
    } else {
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_VERIFY_FAILED
    };
    match format {
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "mod-sandbox-quota-delta-patch-store verify: status={status} verified={} strict={} store_dir={}",
                    r.verified, r.strict, r.store_dir
                ),
                format!(
                    "files: valid={} failed={} leftover_tmp={} quarantine={}",
                    r.valid_file_count,
                    r.failed_file_count,
                    r.leftover_tmp_files.len(),
                    r.quarantine_files.len()
                ),
            ];
            for c in &r.checks {
                if !c.valid {
                    lines.push(format!(
                        "check_failed: role={} path={} error={}",
                        c.role,
                        c.relative_path,
                        c.error.as_deref().unwrap_or("unknown")
                    ));
                }
            }
            for v in &r.strict_violations {
                lines.push(format!("strict_violation: {v}"));
            }
            lines.push(format!("report_blake3: {}", r.report_blake3_hex));
            lines.join("\n")
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Json => {
            let checks_json = JsonValue::Array(
                r.checks
                    .iter()
                    .map(|c| {
                        JsonValue::object([
                            (
                                "content_blake3_hex",
                                c.content_blake3_hex
                                    .as_ref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            (
                                "error",
                                c.error.as_ref().map_or(JsonValue::Null, JsonValue::string),
                            ),
                            (
                                "patch_id",
                                c.patch_id
                                    .as_ref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            (
                                "payload_blake3_hex",
                                c.payload_blake3_hex
                                    .as_ref()
                                    .map_or(JsonValue::Null, JsonValue::string),
                            ),
                            ("relative_path", JsonValue::string(&c.relative_path)),
                            ("role", JsonValue::string(&c.role)),
                            (
                                "snapshot_seq",
                                c.snapshot_seq.map_or(JsonValue::Null, JsonValue::U64),
                            ),
                            ("valid", JsonValue::Bool(c.valid)),
                        ])
                    })
                    .collect(),
            );
            JsonValue::object([
                ("action", JsonValue::string("verify")),
                ("checks", checks_json),
                (
                    "command",
                    JsonValue::string("mod-sandbox-quota-delta-patch-store"),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("failed_file_count", JsonValue::usize(r.failed_file_count)),
                (
                    "leftover_tmp_files",
                    JsonValue::Array(r.leftover_tmp_files.iter().map(JsonValue::string).collect()),
                ),
                (
                    "quarantine_files",
                    JsonValue::Array(r.quarantine_files.iter().map(JsonValue::string).collect()),
                ),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&r.store_dir)),
                ("strict", JsonValue::Bool(r.strict)),
                (
                    "strict_violations",
                    JsonValue::Array(r.strict_violations.iter().map(JsonValue::string).collect()),
                ),
                (
                    "target_seq",
                    r.target_seq.map_or(JsonValue::Null, JsonValue::U64),
                ),
                ("valid_file_count", JsonValue::usize(r.valid_file_count)),
                ("verified", JsonValue::Bool(r.verified)),
            ])
            .to_pretty_string()
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-quota-delta-patch-store\",\n");
            out.push_str("    action: \"verify\",\n");
            let _ = writeln!(out, "    status: \"{status}\",");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    strict: {},", r.strict);
            let _ = writeln!(out, "    verified: {},", r.verified);
            let _ = writeln!(out, "    valid_file_count: {},", r.valid_file_count);
            let _ = writeln!(out, "    failed_file_count: {},", r.failed_file_count);
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_diff_report(
    r: &ModSandboxQuotaDeltaPatchStoreDiffReport,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.gate_passed { "ok" } else { "failed" };
    let exit_code = if r.gate_passed {
        EXIT_OK
    } else {
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    match format {
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "mod-sandbox-quota-delta-patch-store diff: status={status} from_seq={} to_seq={} changed={} changes={}",
                    r.diff.from_seq,
                    r.diff.to_seq,
                    r.changed,
                    r.diff.total_change_count()
                ),
                format!(
                    "metrics: removed={} privilege_escalations={} locked_changes={} audit={}->{} regressed={}",
                    r.removed_change_count,
                    r.privilege_escalation_count,
                    r.locked_change_count,
                    r.from_audit_status.as_str(),
                    r.to_audit_status.as_str(),
                    r.audit_regressed
                ),
            ];
            for e in &r.diff.quota_delta_changes {
                lines.push(format!(
                    "change: mod_id={} kind={} from_op={} to_op={} tier_changed={} limits_changed={} privilege_escalated={} locked_touched={}",
                    e.mod_id,
                    e.change.as_str(),
                    e.from_op.map_or("None", ModSandboxQuotaDeltaOpKind::as_str),
                    e.to_op.map_or("None", ModSandboxQuotaDeltaOpKind::as_str),
                    e.tier_changed,
                    e.limits_changed,
                    e.privilege_escalated,
                    e.locked_entry_touched
                ));
            }
            for v in &r.gate_violations {
                lines.push(format!("gate_violation: {v}"));
            }
            lines.push(format!("diff_blake3: {}", r.diff.diff_blake3_hex));
            lines.push(format!("report_blake3: {}", r.report_blake3_hex));
            lines.join("\n")
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Json => {
            let changes_json = JsonValue::Array(
                r.diff
                    .quota_delta_changes
                    .iter()
                    .map(|e| {
                        JsonValue::object([
                            ("change", JsonValue::string(e.change.as_str())),
                            (
                                "from_op",
                                e.from_op
                                    .map_or(JsonValue::Null, |op| JsonValue::string(op.as_str())),
                            ),
                            ("limits_changed", JsonValue::Bool(e.limits_changed)),
                            (
                                "lock_policy_changed",
                                JsonValue::Bool(e.lock_policy_changed),
                            ),
                            (
                                "locked_entry_touched",
                                JsonValue::Bool(e.locked_entry_touched),
                            ),
                            ("mod_id", JsonValue::string(&e.mod_id)),
                            (
                                "privilege_escalated",
                                JsonValue::Bool(e.privilege_escalated),
                            ),
                            ("tier_changed", JsonValue::Bool(e.tier_changed)),
                            (
                                "to_op",
                                e.to_op
                                    .map_or(JsonValue::Null, |op| JsonValue::string(op.as_str())),
                            ),
                        ])
                    })
                    .collect(),
            );
            JsonValue::object([
                ("action", JsonValue::string("diff")),
                ("audit_regressed", JsonValue::Bool(r.audit_regressed)),
                (
                    "audit_status_changed",
                    JsonValue::Bool(r.diff.audit_status_changed),
                ),
                (
                    "base_catalog_changed",
                    JsonValue::Bool(r.diff.base_catalog_changed),
                ),
                ("changed", JsonValue::Bool(r.changed)),
                (
                    "command",
                    JsonValue::string("mod-sandbox-quota-delta-patch-store"),
                ),
                (
                    "diff_blake3_hex",
                    JsonValue::string(&r.diff.diff_blake3_hex),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                (
                    "from_audit_status",
                    JsonValue::string(r.from_audit_status.as_str()),
                ),
                ("from_patch_id", JsonValue::string(&r.diff.from_patch_id)),
                ("from_seq", JsonValue::U64(r.diff.from_seq)),
                ("gate_passed", JsonValue::Bool(r.gate_passed)),
                (
                    "gate_violations",
                    JsonValue::Array(r.gate_violations.iter().map(JsonValue::string).collect()),
                ),
                (
                    "locked_change_count",
                    JsonValue::usize(r.locked_change_count),
                ),
                (
                    "privilege_escalation_count",
                    JsonValue::usize(r.privilege_escalation_count),
                ),
                ("quota_delta_changes", changes_json),
                (
                    "removed_change_count",
                    JsonValue::usize(r.removed_change_count),
                ),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&r.store_dir)),
                (
                    "target_catalog_changed",
                    JsonValue::Bool(r.diff.target_catalog_changed),
                ),
                (
                    "to_audit_status",
                    JsonValue::string(r.to_audit_status.as_str()),
                ),
                ("to_patch_id", JsonValue::string(&r.diff.to_patch_id)),
                ("to_seq", JsonValue::U64(r.diff.to_seq)),
            ])
            .to_pretty_string()
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-quota-delta-patch-store\",\n");
            out.push_str("    action: \"diff\",\n");
            let _ = writeln!(out, "    status: \"{status}\",");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    from_seq: {},", r.diff.from_seq);
            let _ = writeln!(out, "    to_seq: {},", r.diff.to_seq);
            let _ = writeln!(out, "    changed: {},", r.changed);
            let _ = writeln!(out, "    gate_passed: {},", r.gate_passed);
            out.push_str("    diff_blake3_hex: ");
            write_ron_str(&mut out, &r.diff.diff_blake3_hex);
            out.push_str(",\n    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_audit_report(
    r: &ModSandboxQuotaDeltaPatchStoreAuditReport,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.policy_gate_passed { "ok" } else { "failed" };
    let exit_code = if r.policy_gate_passed {
        EXIT_OK
    } else {
        EXIT_MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    match format {
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Text => {
            let mut lines = vec![
                format!(
                    "mod-sandbox-quota-delta-patch-store audit: status={status} gate_passed={} active_seq={} audit={}",
                    r.policy_gate_passed,
                    r.active_summary.snapshot_seq,
                    r.active_summary.audit_status.as_str()
                ),
                format!(
                    "summary: patch_id={} deltas={} escalations={} locked_mod={} locked_rem={} history={} transitions={}",
                    r.active_summary.patch_id,
                    r.active_summary.total_deltas,
                    r.active_summary.privilege_escalations,
                    r.active_summary.locked_entries_modified,
                    r.active_summary.locked_entries_removed,
                    r.history_count,
                    r.transitions.len()
                ),
            ];
            for v in &r.gate_violations {
                lines.push(format!("gate_violation: {v}"));
            }
            lines.push(format!("report_blake3: {}", r.report_blake3_hex));
            lines.join("\n")
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Json => {
            let transitions_json = JsonValue::Array(
                r.transitions
                    .iter()
                    .map(|t| {
                        JsonValue::object([
                            ("audit_regressed", JsonValue::Bool(t.audit_regressed)),
                            ("diff_blake3_hex", JsonValue::string(&t.diff_blake3_hex)),
                            ("from_patch_id", JsonValue::string(&t.from_patch_id)),
                            ("from_seq", JsonValue::U64(t.from_seq)),
                            ("to_patch_id", JsonValue::string(&t.to_patch_id)),
                            ("to_seq", JsonValue::U64(t.to_seq)),
                            ("total_changes", JsonValue::usize(t.total_changes)),
                        ])
                    })
                    .collect(),
            );
            JsonValue::object([
                ("action", JsonValue::string("audit")),
                ("active_summary", summary_to_json(&r.active_summary)),
                (
                    "command",
                    JsonValue::string("mod-sandbox-quota-delta-patch-store"),
                ),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                (
                    "gate_violations",
                    JsonValue::Array(r.gate_violations.iter().map(JsonValue::string).collect()),
                ),
                ("history_count", JsonValue::usize(r.history_count)),
                ("policy_gate_passed", JsonValue::Bool(r.policy_gate_passed)),
                ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string(status)),
                ("store_dir", JsonValue::string(&r.store_dir)),
                ("transitions", transitions_json),
            ])
            .to_pretty_string()
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-quota-delta-patch-store\",\n");
            out.push_str("    action: \"audit\",\n");
            let _ = writeln!(out, "    status: \"{status}\",");
            let _ = writeln!(out, "    exit_code: {exit_code},");
            let _ = writeln!(out, "    policy_gate_passed: {},", r.policy_gate_passed);
            let _ = writeln!(out, "    history_count: {},", r.history_count);
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

fn render_prune_report(
    r: &ModSandboxQuotaDeltaPatchStorePruneReport,
    format: ModSandboxQuotaDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Text => {
            let lines = [
                format!(
                    "mod-sandbox-quota-delta-patch-store prune: status=ok dry_run={} store_dir={}",
                    r.dry_run, r.store_dir
                ),
                format!(
                    "pruned: history={} quarantine={} tmp={} retained_history={} retained_quarantine={}",
                    r.pruned_history_files.len(),
                    r.pruned_quarantine_files.len(),
                    r.cleaned_tmp_files.len(),
                    r.retained_history_count,
                    r.retained_quarantine_count
                ),
                format!("report_blake3: {}", r.report_blake3_hex),
            ];
            lines.join("\n")
        }
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Json => JsonValue::object([
            ("action", JsonValue::string("prune")),
            (
                "cleaned_tmp_files",
                JsonValue::Array(r.cleaned_tmp_files.iter().map(JsonValue::string).collect()),
            ),
            (
                "command",
                JsonValue::string("mod-sandbox-quota-delta-patch-store"),
            ),
            ("dry_run", JsonValue::Bool(r.dry_run)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("max_history", JsonValue::usize(r.max_history)),
            ("max_quarantine", JsonValue::usize(r.max_quarantine)),
            (
                "protected_active_seq",
                r.protected_active_seq
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "pruned_history_files",
                JsonValue::Array(
                    r.pruned_history_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "pruned_quarantine_files",
                JsonValue::Array(
                    r.pruned_quarantine_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            ("report_blake3_hex", JsonValue::string(&r.report_blake3_hex)),
            (
                "retained_history_count",
                JsonValue::usize(r.retained_history_count),
            ),
            (
                "retained_quarantine_count",
                JsonValue::usize(r.retained_quarantine_count),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("store_dir", JsonValue::string(&r.store_dir)),
        ])
        .to_pretty_string(),
        ModSandboxQuotaDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            out.push_str("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_SANDBOX_QUOTA_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            out.push_str("    command: \"mod-sandbox-quota-delta-patch-store\",\n");
            out.push_str("    action: \"prune\",\n");
            out.push_str("    status: \"ok\",\n");
            let _ = writeln!(out, "    exit_code: {EXIT_OK},");
            let _ = writeln!(out, "    dry_run: {},", r.dry_run);
            let _ = writeln!(
                out,
                "    retained_history_count: {},",
                r.retained_history_count
            );
            let _ = writeln!(
                out,
                "    retained_quarantine_count: {},",
                r.retained_quarantine_count
            );
            out.push_str("    report_blake3_hex: ");
            write_ron_str(&mut out, &r.report_blake3_hex);
            out.push_str(",\n)");
            out
        }
    }
}

// ============================================================================
// 规范 RON 序列化（与 `unbound-engine-persist` 兼容）
// ============================================================================

fn write_ron_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("    ");
    }
}

fn write_quota_entry_ron(out: &mut String, e: &ModSandboxQuotaEntry, indent: usize) {
    out.push_str("(\n");
    write_indent(out, indent + 1);
    out.push_str("mod_id: ");
    write_ron_str(out, &e.mod_id);
    out.push_str(",\n");
    write_indent(out, indent + 1);
    let _ = writeln!(out, "tier: {},", e.tier.as_str());
    write_indent(out, indent + 1);
    out.push_str("limits: (\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "max_memory_bytes: {},", e.limits.max_memory_bytes);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "max_cpu_budget_us: {},", e.limits.max_cpu_budget_us);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "max_frame_slice_us: {},", e.limits.max_frame_slice_us);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "max_file_handles: {},", e.limits.max_file_handles);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "max_asset_cache_bytes: {},",
        e.limits.max_asset_cache_bytes
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "max_rate_ops_per_sec: {},",
        e.limits.max_rate_ops_per_sec
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "warning_threshold_bps: {},",
        e.limits.warning_threshold_bps
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "require_content_digest: {},",
        e.limits.require_content_digest
    );
    write_indent(out, indent + 1);
    out.push_str("),\n");
    write_indent(out, indent + 1);
    let _ = writeln!(out, "lock_policy: {},", e.lock_policy.as_str());
    write_indent(out, indent + 1);
    if e.allowed_mount_domains.is_empty() {
        out.push_str("allowed_mount_domains: [],\n");
    } else {
        out.push_str("allowed_mount_domains: [\n");
        for d in &e.allowed_mount_domains {
            write_indent(out, indent + 2);
            write_ron_str(out, d);
            out.push_str(",\n");
        }
        write_indent(out, indent + 1);
        out.push_str("],\n");
    }
    write_indent(out, indent + 1);
    if e.denied_extensions.is_empty() {
        out.push_str("denied_extensions: [],\n");
    } else {
        out.push_str("denied_extensions: [\n");
        for ext in &e.denied_extensions {
            write_indent(out, indent + 2);
            write_ron_str(out, ext);
            out.push_str(",\n");
        }
        write_indent(out, indent + 1);
        out.push_str("],\n");
    }
    write_indent(out, indent + 1);
    out.push_str("notes: ");
    write_ron_str(out, &e.notes);
    out.push_str(",\n");
    write_indent(out, indent);
    out.push(')');
}

fn write_snapshot_ron(s: &ModSandboxQuotaDeltaPatchSnapshot, out: &mut String) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", s.schema_version);
    let _ = writeln!(out, "    snapshot_seq: {},", s.snapshot_seq);
    let _ = writeln!(
        out,
        "    logical_patch_version: {},",
        s.logical_patch_version
    );
    out.push_str("    patch_id: ");
    write_ron_str(out, &s.patch_id);
    out.push_str(",\n    base_profile_id: ");
    write_ron_str(out, &s.base_profile_id);
    out.push_str(",\n    target_profile_id: ");
    write_ron_str(out, &s.target_profile_id);
    out.push_str(",\n    base_catalog_blake3_hex: ");
    write_ron_str(out, &s.base_catalog_blake3_hex);
    out.push_str(",\n    target_catalog_blake3_hex: ");
    write_ron_str(out, &s.target_catalog_blake3_hex);
    out.push_str(",\n");

    if s.quota_deltas.is_empty() {
        out.push_str("    quota_deltas: [],\n");
    } else {
        out.push_str("    quota_deltas: [\n");
        for d in &s.quota_deltas {
            out.push_str("        (\n");
            out.push_str("            mod_id: ");
            write_ron_str(out, &d.mod_id);
            let _ = writeln!(out, ",\n            op: {},", d.op.as_str());
            match d.base_entry.as_ref() {
                None => out.push_str("            base_entry: None,\n"),
                Some(entry) => {
                    out.push_str("            base_entry: Some(");
                    write_quota_entry_ron(out, entry, 3);
                    out.push_str("),\n");
                }
            }
            match d.target_entry.as_ref() {
                None => out.push_str("            target_entry: None,\n"),
                Some(entry) => {
                    out.push_str("            target_entry: Some(");
                    write_quota_entry_ron(out, entry, 3);
                    out.push_str("),\n");
                }
            }
            out.push_str("        ),\n");
        }
        out.push_str("    ],\n");
    }

    out.push_str("    stats: (\n");
    let _ = writeln!(out, "        entries_added: {},", s.stats.entries_added);
    let _ = writeln!(
        out,
        "        entries_modified: {},",
        s.stats.entries_modified
    );
    let _ = writeln!(out, "        entries_removed: {},", s.stats.entries_removed);
    let _ = writeln!(
        out,
        "        privilege_escalations: {},",
        s.stats.privilege_escalations
    );
    let _ = writeln!(
        out,
        "        quota_tightenings: {},",
        s.stats.quota_tightenings
    );
    let _ = writeln!(
        out,
        "        locked_entries_modified: {},",
        s.stats.locked_entries_modified
    );
    let _ = writeln!(
        out,
        "        locked_entries_removed: {},",
        s.stats.locked_entries_removed
    );
    let _ = writeln!(
        out,
        "        profile_id_changed: {},",
        s.stats.profile_id_changed
    );
    let _ = writeln!(
        out,
        "        base_total_memory_bytes: {},",
        s.stats.base_total_memory_bytes
    );
    let _ = writeln!(
        out,
        "        target_total_memory_bytes: {},",
        s.stats.target_total_memory_bytes
    );
    let _ = writeln!(
        out,
        "        net_memory_bytes_delta: {},",
        s.stats.net_memory_bytes_delta
    );
    out.push_str("    ),\n");

    out.push_str("    preflight_audit: (\n");
    let _ = writeln!(
        out,
        "        status: {},",
        s.preflight_audit.status.as_str()
    );
    if s.preflight_audit.findings.is_empty() {
        out.push_str("        findings: [],\n");
    } else {
        out.push_str("        findings: [\n");
        for f in &s.preflight_audit.findings {
            out.push_str("            (\n");
            out.push_str("                code: ");
            write_ron_str(out, &f.code);
            let _ = writeln!(out, ",\n                severity: {},", f.severity.as_str());
            out.push_str("                target_mod_id: ");
            write_ron_str(out, &f.target_mod_id);
            out.push_str(",\n                detail: ");
            write_ron_str(out, &f.detail);
            out.push_str(",\n            ),\n");
        }
        out.push_str("        ],\n");
    }
    out.push_str("    ),\n");

    if s.tags.is_empty() {
        out.push_str("    tags: [],\n");
    } else {
        out.push_str("    tags: [\n");
        for tag in &s.tags {
            out.push_str("        ");
            write_ron_str(out, tag);
            out.push_str(",\n");
        }
        out.push_str("    ],\n");
    }

    if s.metadata.is_empty() {
        out.push_str("    metadata: {},\n");
    } else {
        out.push_str("    metadata: {\n");
        for (k, v) in &s.metadata {
            out.push_str("        ");
            write_ron_str(out, k);
            out.push_str(": ");
            write_ron_str(out, v);
            out.push_str(",\n");
        }
        out.push_str("    },\n");
    }

    out.push_str("    payload_blake3_hex: ");
    write_ron_str(out, &s.payload_blake3_hex);
    out.push_str(",\n    content_blake3_hex: ");
    write_ron_str(out, &s.content_blake3_hex);
    out.push_str(",\n)\n");
}

// ============================================================================
// 严格 RON 解析器（拒绝未知字段、浮点数与超深嵌套）
// ============================================================================

enum RonValue {
    Ident(String),
    EnumTuple(String, Vec<RonValue>),
    Int(i128),
    Str(String),
    List(Vec<RonValue>),
    Struct(BTreeMap<String, RonValue>),
    Map(Vec<(RonValue, RonValue)>),
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    context: &'a str,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str, context: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            context,
        }
    }

    fn err(&self, msg: impl Into<String>) -> String {
        format!("{} (byte {}): {}", self.context, self.pos, msg.into())
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'/'
            {
                self.pos += 2;
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'*'
            {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/' {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(self.err("unterminated block comment"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), String> {
        self.skip_ws_and_comments()?;
        if self.pos < self.src.len() {
            return Err(self.err("unexpected trailing content after RON root value"));
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<RonValue, String> {
        if depth > MAX_MOD_SANDBOX_QUOTA_DELTA_PATCH_RON_DEPTH {
            return Err(self.err(format!(
                "RON nesting depth exceeds maximum {MAX_MOD_SANDBOX_QUOTA_DELTA_PATCH_RON_DEPTH}"
            )));
        }
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected end of RON input"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::Str),
            b'[' => self.parse_list(depth + 1),
            b'{' => self.parse_map(depth + 1),
            b'(' => self.parse_struct(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_int(),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'(') {
                    let saved = self.pos;
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                    let is_named_struct = self.looks_like_struct_fields();
                    self.pos = saved;
                    if is_named_struct {
                        self.parse_struct(depth + 1)
                    } else {
                        self.pos += 1;
                        let mut args = Vec::new();
                        loop {
                            self.skip_ws_and_comments()?;
                            if self.peek() == Some(b')') {
                                self.pos += 1;
                                break;
                            }
                            args.push(self.parse_value(depth + 1)?);
                            self.skip_ws_and_comments()?;
                            if self.peek() == Some(b',') {
                                self.pos += 1;
                            } else if self.peek() == Some(b')') {
                                self.pos += 1;
                                break;
                            } else {
                                return Err(self.err("expected `,` or `)` in RON tuple variant"));
                            }
                        }
                        Ok(RonValue::EnumTuple(ident, args))
                    }
                } else {
                    Ok(RonValue::Ident(ident))
                }
            }
            other => Err(self.err(format!(
                "unexpected byte `{}` while parsing RON value",
                other as char
            ))),
        }
    }

    fn looks_like_struct_fields(&self) -> bool {
        let mut p = self.pos;
        if p >= self.src.len() {
            return false;
        }
        if self.src[p] == b')' {
            return false;
        }
        if !(self.src[p].is_ascii_alphabetic() || self.src[p] == b'_') {
            return false;
        }
        while p < self.src.len() && (self.src[p].is_ascii_alphanumeric() || self.src[p] == b'_') {
            p += 1;
        }
        while p < self.src.len() && self.src[p].is_ascii_whitespace() {
            p += 1;
        }
        p < self.src.len() && self.src[p] == b':'
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err("expected RON identifier"));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|e| self.err(format!("invalid utf8 identifier: {e}")))
    }

    fn parse_int(&mut self) -> Result<RonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_digit() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self
            .peek()
            .is_some_and(|c| c == b'.' || c == b'e' || c == b'E')
        {
            return Err(self.err("floating-point numbers are not allowed"));
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| self.err(format!("invalid utf8 number: {e}")))?;
        let cleaned = raw.replace('_', "");
        cleaned
            .parse::<i128>()
            .map(RonValue::Int)
            .map_err(|_| self.err(format!("invalid integer `{raw}`")))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.src.len() {
                    return Err(self.err("unterminated escape sequence"));
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(self.err("expected `{` in unicode escape"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(self.err("unterminated unicode escape"));
                        }
                        let hex = std::str::from_utf8(&self.src[hex_start..self.pos])
                            .map_err(|e| self.err(format!("invalid utf8 unicode escape: {e}")))?;
                        self.pos += 1;
                        let cp = u32::from_str_radix(hex, 16)
                            .map_err(|_| self.err(format!("invalid unicode hex `{hex}`")))?;
                        let ch = char::from_u32(cp)
                            .ok_or_else(|| self.err(format!("invalid unicode scalar `{hex}`")))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(
                            self.err(format!("unsupported RON escape `\\{}`", other as char))
                        );
                    }
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.src[start..])
                    .map_err(|e| self.err(format!("invalid utf8 in string: {e}")))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("unexpected end of utf8 char"))?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err(self.err("unterminated RON string literal"))
    }

    fn parse_list(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            } else {
                return Err(self.err("expected `,` or `]` in RON list"));
            }
        }
    }

    fn parse_map(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1;
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(entries));
            }
            let key = self.parse_value(depth)?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(self.err("expected `:` in RON map"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(entries));
            } else {
                return Err(self.err("expected `,` or `}` in RON map"));
            }
        }
    }

    fn parse_struct(&mut self, depth: usize) -> Result<RonValue, String> {
        self.pos += 1;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Struct(fields));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(self.err(format!("expected `:` after struct field `{key}`")));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate struct field `{key}`")));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RonValue::Struct(fields));
            } else {
                return Err(self.err("expected `,` or `)` in RON struct"));
            }
        }
    }
}

fn ron_expect_struct<'a>(
    v: &'a RonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    match v {
        RonValue::Struct(m) => Ok(m),
        _ => Err(format!("{context}: expected RON struct")),
    }
}

fn ron_check_allowed_keys(
    map: &BTreeMap<String, RonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{context}: unknown field `{key}`"));
        }
    }
    Ok(())
}

fn ron_req<'a>(
    map: &'a BTreeMap<String, RonValue>,
    key: &str,
    context: &str,
) -> Result<&'a RonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("{context}: missing required field `{key}`"))
}

fn ron_str(v: &RonValue, context: &str) -> Result<String, String> {
    match v {
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{context}: expected string")),
    }
}

fn ron_ident(v: &RonValue, context: &str) -> Result<String, String> {
    match v {
        RonValue::Ident(s) => Ok(s.clone()),
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{context}: expected enum identifier")),
    }
}

fn ron_bool(v: &RonValue, context: &str) -> Result<bool, String> {
    match v {
        RonValue::Ident(s) if s == "true" => Ok(true),
        RonValue::Ident(s) if s == "false" => Ok(false),
        _ => Err(format!("{context}: expected boolean")),
    }
}

fn ron_u32(v: &RonValue, context: &str) -> Result<u32, String> {
    match v {
        RonValue::Int(n) => {
            u32::try_from(*n).map_err(|_| format!("{context}: integer {n} out of u32 range"))
        }
        _ => Err(format!("{context}: expected u32 integer")),
    }
}

fn ron_u64(v: &RonValue, context: &str) -> Result<u64, String> {
    match v {
        RonValue::Int(n) => {
            u64::try_from(*n).map_err(|_| format!("{context}: integer {n} out of u64 range"))
        }
        _ => Err(format!("{context}: expected u64 integer")),
    }
}

fn ron_i64(v: &RonValue, context: &str) -> Result<i64, String> {
    match v {
        RonValue::Int(n) => {
            i64::try_from(*n).map_err(|_| format!("{context}: integer {n} out of i64 range"))
        }
        _ => Err(format!("{context}: expected i64 integer")),
    }
}

fn ron_list<'a>(v: &'a RonValue, context: &str) -> Result<&'a [RonValue], String> {
    match v {
        RonValue::List(items) => Ok(items.as_slice()),
        _ => Err(format!("{context}: expected list")),
    }
}

fn ron_string_set(v: &RonValue, context: &str) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    for item in ron_list(v, context)? {
        set.insert(ron_str(item, context)?);
    }
    Ok(set)
}

fn ron_string_map(v: &RonValue, context: &str) -> Result<BTreeMap<String, String>, String> {
    match v {
        RonValue::Map(entries) => {
            let mut map = BTreeMap::new();
            for (k, val) in entries {
                let key = ron_str(k, context)?;
                let value = ron_str(val, context)?;
                if map.insert(key.clone(), value).is_some() {
                    return Err(format!("{context}: duplicate map key `{key}`"));
                }
            }
            Ok(map)
        }
        _ => Err(format!("{context}: expected map")),
    }
}

fn decode_limits_from_ron(v: &RonValue, context: &str) -> Result<ModSandboxQuotaLimits, String> {
    let m = ron_expect_struct(v, context)?;
    ron_check_allowed_keys(
        m,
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
    Ok(ModSandboxQuotaLimits {
        max_memory_bytes: ron_u64(ron_req(m, "max_memory_bytes", context)?, context)?,
        max_cpu_budget_us: ron_u64(ron_req(m, "max_cpu_budget_us", context)?, context)?,
        max_frame_slice_us: ron_u64(ron_req(m, "max_frame_slice_us", context)?, context)?,
        max_file_handles: ron_u32(ron_req(m, "max_file_handles", context)?, context)?,
        max_asset_cache_bytes: ron_u64(ron_req(m, "max_asset_cache_bytes", context)?, context)?,
        max_rate_ops_per_sec: ron_u64(ron_req(m, "max_rate_ops_per_sec", context)?, context)?,
        warning_threshold_bps: ron_u32(ron_req(m, "warning_threshold_bps", context)?, context)?,
        require_content_digest: ron_bool(ron_req(m, "require_content_digest", context)?, context)?,
    })
}

fn decode_entry_from_ron(v: &RonValue, context: &str) -> Result<ModSandboxQuotaEntry, String> {
    let m = ron_expect_struct(v, context)?;
    ron_check_allowed_keys(
        m,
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
    Ok(ModSandboxQuotaEntry {
        mod_id: ron_str(ron_req(m, "mod_id", context)?, context)?,
        tier: ModSandboxQuotaTier::parse_str(&ron_ident(ron_req(m, "tier", context)?, context)?)?,
        limits: decode_limits_from_ron(ron_req(m, "limits", context)?, context)?,
        lock_policy: ModSandboxQuotaLockPolicy::parse_str(&ron_ident(
            ron_req(m, "lock_policy", context)?,
            context,
        )?)?,
        allowed_mount_domains: ron_string_set(
            ron_req(m, "allowed_mount_domains", context)?,
            context,
        )?,
        denied_extensions: ron_string_set(ron_req(m, "denied_extensions", context)?, context)?,
        notes: ron_str(ron_req(m, "notes", context)?, context)?,
    })
}

fn decode_opt_entry_from_ron(
    v: &RonValue,
    context: &str,
) -> Result<Option<ModSandboxQuotaEntry>, String> {
    match v {
        RonValue::Ident(s) if s == "None" => Ok(None),
        RonValue::EnumTuple(name, args) if name == "Some" && args.len() == 1 => {
            decode_entry_from_ron(&args[0], context).map(Some)
        }
        RonValue::Struct(_) => decode_entry_from_ron(v, context).map(Some),
        _ => Err(format!("{context}: expected `None` or `Some(...)`")),
    }
}

fn decode_snapshot_from_ron(
    root: &RonValue,
    context: &str,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, String> {
    let m = ron_expect_struct(root, context)?;
    ron_check_allowed_keys(
        m,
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
    for item in ron_list(ron_req(m, "quota_deltas", context)?, context)? {
        let dm = ron_expect_struct(item, context)?;
        ron_check_allowed_keys(dm, &["mod_id", "op", "base_entry", "target_entry"], context)?;
        quota_deltas.push(ModSandboxQuotaEntryDelta {
            mod_id: ron_str(ron_req(dm, "mod_id", context)?, context)?,
            op: ModSandboxQuotaDeltaOpKind::parse_str(&ron_ident(
                ron_req(dm, "op", context)?,
                context,
            )?)?,
            base_entry: decode_opt_entry_from_ron(ron_req(dm, "base_entry", context)?, context)?,
            target_entry: decode_opt_entry_from_ron(
                ron_req(dm, "target_entry", context)?,
                context,
            )?,
        });
    }

    let sm = ron_expect_struct(ron_req(m, "stats", context)?, context)?;
    ron_check_allowed_keys(
        sm,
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
        entries_added: ron_u64(ron_req(sm, "entries_added", context)?, context)?,
        entries_modified: ron_u64(ron_req(sm, "entries_modified", context)?, context)?,
        entries_removed: ron_u64(ron_req(sm, "entries_removed", context)?, context)?,
        privilege_escalations: ron_u64(ron_req(sm, "privilege_escalations", context)?, context)?,
        quota_tightenings: ron_u64(ron_req(sm, "quota_tightenings", context)?, context)?,
        locked_entries_modified: ron_u64(
            ron_req(sm, "locked_entries_modified", context)?,
            context,
        )?,
        locked_entries_removed: ron_u64(ron_req(sm, "locked_entries_removed", context)?, context)?,
        profile_id_changed: ron_bool(ron_req(sm, "profile_id_changed", context)?, context)?,
        base_total_memory_bytes: ron_u64(
            ron_req(sm, "base_total_memory_bytes", context)?,
            context,
        )?,
        target_total_memory_bytes: ron_u64(
            ron_req(sm, "target_total_memory_bytes", context)?,
            context,
        )?,
        net_memory_bytes_delta: ron_i64(ron_req(sm, "net_memory_bytes_delta", context)?, context)?,
    };

    let am = ron_expect_struct(ron_req(m, "preflight_audit", context)?, context)?;
    ron_check_allowed_keys(am, &["status", "findings"], context)?;
    let mut findings = Vec::new();
    for f in ron_list(ron_req(am, "findings", context)?, context)? {
        let fm = ron_expect_struct(f, context)?;
        ron_check_allowed_keys(
            fm,
            &["code", "severity", "target_mod_id", "detail"],
            context,
        )?;
        findings.push(ModSandboxQuotaDeltaAuditFinding {
            code: ron_str(ron_req(fm, "code", context)?, context)?,
            severity: ModSandboxQuotaDeltaAuditStatus::parse_str(&ron_ident(
                ron_req(fm, "severity", context)?,
                context,
            )?)?,
            target_mod_id: ron_str(ron_req(fm, "target_mod_id", context)?, context)?,
            detail: ron_str(ron_req(fm, "detail", context)?, context)?,
        });
    }
    let preflight_audit = ModSandboxQuotaDeltaPreflightAudit {
        status: ModSandboxQuotaDeltaAuditStatus::parse_str(&ron_ident(
            ron_req(am, "status", context)?,
            context,
        )?)?,
        findings,
    };

    Ok(ModSandboxQuotaDeltaPatchSnapshot {
        schema_version: ron_u32(ron_req(m, "schema_version", context)?, context)?,
        snapshot_seq: ron_u64(ron_req(m, "snapshot_seq", context)?, context)?,
        logical_patch_version: ron_u64(ron_req(m, "logical_patch_version", context)?, context)?,
        patch_id: ron_str(ron_req(m, "patch_id", context)?, context)?,
        base_profile_id: ron_str(ron_req(m, "base_profile_id", context)?, context)?,
        target_profile_id: ron_str(ron_req(m, "target_profile_id", context)?, context)?,
        base_catalog_blake3_hex: ron_str(ron_req(m, "base_catalog_blake3_hex", context)?, context)?,
        target_catalog_blake3_hex: ron_str(
            ron_req(m, "target_catalog_blake3_hex", context)?,
            context,
        )?,
        quota_deltas,
        stats,
        preflight_audit,
        tags: ron_string_set(ron_req(m, "tags", context)?, context)?,
        metadata: ron_string_map(ron_req(m, "metadata", context)?, context)?,
        payload_blake3_hex: ron_str(ron_req(m, "payload_blake3_hex", context)?, context)?,
        content_blake3_hex: ron_str(ron_req(m, "content_blake3_hex", context)?, context)?,
    })
}

// ============================================================================
// 严格 JSON 快照解码器（支持读取 `unbound-engine-persist` 导出的 JSON 快照）
// ============================================================================

fn json_check_allowed_keys(
    map: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{context}: unknown field `{key}`"));
        }
    }
    Ok(())
}

fn json_req<'a>(
    map: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    context: &str,
) -> Result<&'a ParsedJson, String> {
    map.get(key)
        .ok_or_else(|| format!("{context}: missing required field `{key}`"))
}

fn json_u32(v: &ParsedJson, context: &str) -> Result<u32, String> {
    let raw = v.as_u64().map_err(|e| format!("{context}: {e}"))?;
    u32::try_from(raw).map_err(|_| format!("{context}: integer {raw} out of u32 range"))
}

fn json_string_set(v: &ParsedJson, context: &str) -> Result<BTreeSet<String>, String> {
    let arr = v.as_array().map_err(|e| format!("{context}: {e}"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        set.insert(
            item.as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
        );
    }
    Ok(set)
}

fn json_string_map(v: &ParsedJson, context: &str) -> Result<BTreeMap<String, String>, String> {
    let obj = v.as_object().map_err(|e| format!("{context}: {e}"))?;
    let mut map = BTreeMap::new();
    for (k, val) in obj {
        map.insert(
            k.clone(),
            val.as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
        );
    }
    Ok(map)
}

fn decode_limits_from_json(v: &ParsedJson, context: &str) -> Result<ModSandboxQuotaLimits, String> {
    let m = v.as_object().map_err(|e| format!("{context}: {e}"))?;
    json_check_allowed_keys(
        m,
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
    Ok(ModSandboxQuotaLimits {
        max_memory_bytes: json_req(m, "max_memory_bytes", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        max_cpu_budget_us: json_req(m, "max_cpu_budget_us", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        max_frame_slice_us: json_req(m, "max_frame_slice_us", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        max_file_handles: json_u32(json_req(m, "max_file_handles", context)?, context)?,
        max_asset_cache_bytes: json_req(m, "max_asset_cache_bytes", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        max_rate_ops_per_sec: json_req(m, "max_rate_ops_per_sec", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        warning_threshold_bps: json_u32(json_req(m, "warning_threshold_bps", context)?, context)?,
        require_content_digest: json_req(m, "require_content_digest", context)?
            .as_bool()
            .map_err(|e| format!("{context}: {e}"))?,
    })
}

fn decode_opt_entry_from_json(
    v: &ParsedJson,
    context: &str,
) -> Result<Option<ModSandboxQuotaEntry>, String> {
    if matches!(v, ParsedJson::Null) {
        return Ok(None);
    }
    let m = v.as_object().map_err(|e| format!("{context}: {e}"))?;
    json_check_allowed_keys(
        m,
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
    Ok(Some(ModSandboxQuotaEntry {
        mod_id: json_req(m, "mod_id", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        tier: ModSandboxQuotaTier::parse_str(
            json_req(m, "tier", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?,
        )?,
        limits: decode_limits_from_json(json_req(m, "limits", context)?, context)?,
        lock_policy: ModSandboxQuotaLockPolicy::parse_str(
            json_req(m, "lock_policy", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?,
        )?,
        allowed_mount_domains: json_string_set(
            json_req(m, "allowed_mount_domains", context)?,
            context,
        )?,
        denied_extensions: json_string_set(json_req(m, "denied_extensions", context)?, context)?,
        notes: json_req(m, "notes", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
    }))
}

fn decode_snapshot_from_json(
    root: &ParsedJson,
    context: &str,
) -> Result<ModSandboxQuotaDeltaPatchSnapshot, String> {
    let m = root.as_object().map_err(|e| format!("{context}: {e}"))?;
    json_check_allowed_keys(
        m,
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
    for item in json_req(m, "quota_deltas", context)?
        .as_array()
        .map_err(|e| format!("{context}: {e}"))?
    {
        let dm = item.as_object().map_err(|e| format!("{context}: {e}"))?;
        json_check_allowed_keys(dm, &["mod_id", "op", "base_entry", "target_entry"], context)?;
        quota_deltas.push(ModSandboxQuotaEntryDelta {
            mod_id: json_req(dm, "mod_id", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
            op: ModSandboxQuotaDeltaOpKind::parse_str(
                json_req(dm, "op", context)?
                    .as_str()
                    .map_err(|e| format!("{context}: {e}"))?,
            )?,
            base_entry: decode_opt_entry_from_json(json_req(dm, "base_entry", context)?, context)?,
            target_entry: decode_opt_entry_from_json(
                json_req(dm, "target_entry", context)?,
                context,
            )?,
        });
    }

    let sm = json_req(m, "stats", context)?
        .as_object()
        .map_err(|e| format!("{context}: {e}"))?;
    json_check_allowed_keys(
        sm,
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
        entries_added: json_req(sm, "entries_added", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        entries_modified: json_req(sm, "entries_modified", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        entries_removed: json_req(sm, "entries_removed", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        privilege_escalations: json_req(sm, "privilege_escalations", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        quota_tightenings: json_req(sm, "quota_tightenings", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        locked_entries_modified: json_req(sm, "locked_entries_modified", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        locked_entries_removed: json_req(sm, "locked_entries_removed", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        profile_id_changed: json_req(sm, "profile_id_changed", context)?
            .as_bool()
            .map_err(|e| format!("{context}: {e}"))?,
        base_total_memory_bytes: json_req(sm, "base_total_memory_bytes", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        target_total_memory_bytes: json_req(sm, "target_total_memory_bytes", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        net_memory_bytes_delta: json_req(sm, "net_memory_bytes_delta", context)?
            .as_i64()
            .map_err(|e| format!("{context}: {e}"))?,
    };

    let am = json_req(m, "preflight_audit", context)?
        .as_object()
        .map_err(|e| format!("{context}: {e}"))?;
    json_check_allowed_keys(am, &["status", "findings"], context)?;
    let mut findings = Vec::new();
    for f in json_req(am, "findings", context)?
        .as_array()
        .map_err(|e| format!("{context}: {e}"))?
    {
        let fm = f.as_object().map_err(|e| format!("{context}: {e}"))?;
        json_check_allowed_keys(
            fm,
            &["code", "severity", "target_mod_id", "detail"],
            context,
        )?;
        findings.push(ModSandboxQuotaDeltaAuditFinding {
            code: json_req(fm, "code", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
            severity: ModSandboxQuotaDeltaAuditStatus::parse_str(
                json_req(fm, "severity", context)?
                    .as_str()
                    .map_err(|e| format!("{context}: {e}"))?,
            )?,
            target_mod_id: json_req(fm, "target_mod_id", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
            detail: json_req(fm, "detail", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?
                .to_owned(),
        });
    }
    let preflight_audit = ModSandboxQuotaDeltaPreflightAudit {
        status: ModSandboxQuotaDeltaAuditStatus::parse_str(
            json_req(am, "status", context)?
                .as_str()
                .map_err(|e| format!("{context}: {e}"))?,
        )?,
        findings,
    };

    Ok(ModSandboxQuotaDeltaPatchSnapshot {
        schema_version: json_u32(json_req(m, "schema_version", context)?, context)?,
        snapshot_seq: json_req(m, "snapshot_seq", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        logical_patch_version: json_req(m, "logical_patch_version", context)?
            .as_u64()
            .map_err(|e| format!("{context}: {e}"))?,
        patch_id: json_req(m, "patch_id", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        base_profile_id: json_req(m, "base_profile_id", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        target_profile_id: json_req(m, "target_profile_id", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        base_catalog_blake3_hex: json_req(m, "base_catalog_blake3_hex", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        target_catalog_blake3_hex: json_req(m, "target_catalog_blake3_hex", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        quota_deltas,
        stats,
        preflight_audit,
        tags: json_string_set(json_req(m, "tags", context)?, context)?,
        metadata: json_string_map(json_req(m, "metadata", context)?, context)?,
        payload_blake3_hex: json_req(m, "payload_blake3_hex", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
        content_blake3_hex: json_req(m, "content_blake3_hex", context)?
            .as_str()
            .map_err(|e| format!("{context}: {e}"))?
            .to_owned(),
    })
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn digest_of(seed: &str) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(seed.as_bytes());
        hash_to_hex(&h.finalize())
    }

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
            BTreeSet::from([String::from("mods")]),
            BTreeSet::from([String::from("dll"), String::from("exe")]),
            "unit test quota",
        )
        .expect("valid quota entry")
    }

    fn sample_snapshot(seq: u64, memory_bytes: u64) -> ModSandboxQuotaDeltaPatchSnapshot {
        let mut limits = ModSandboxQuotaLimits::standard_preset();
        limits.max_memory_bytes = memory_bytes;
        let entry = sample_entry(
            "community.balance",
            ModSandboxQuotaTier::Standard,
            limits,
            ModSandboxQuotaLockPolicy::Unlocked,
        );
        let delta = ModSandboxQuotaEntryDelta::new(
            "community.balance",
            ModSandboxQuotaDeltaOpKind::Add,
            None,
            Some(entry),
        )
        .expect("valid delta");
        ModSandboxQuotaDeltaPatchSnapshot::build(ModSandboxQuotaDeltaPatchBuildParams {
            snapshot_seq: seq,
            logical_patch_version: seq,
            patch_id: format!("quota-patch-v{seq}"),
            base_profile_id: String::from("default-sandbox"),
            target_profile_id: String::from("default-sandbox"),
            base_catalog_blake3_hex: digest_of(&format!("base-{seq}")),
            target_catalog_blake3_hex: digest_of(&format!("target-{seq}")),
            quota_deltas: vec![delta],
            extra_audit_findings: Vec::new(),
            tags: BTreeSet::from([String::from("spec-293")]),
            metadata: BTreeMap::from([(String::from("channel"), String::from("stable"))]),
        })
        .expect("build snapshot")
    }

    #[test]
    fn ron_roundtrip_and_dual_blake3_determinism() {
        let snap_a = sample_snapshot(1, 128 * 1024 * 1024);
        let snap_b = sample_snapshot(1, 128 * 1024 * 1024);
        assert_eq!(snap_a, snap_b);
        assert_eq!(snap_a.payload_blake3_hex, snap_b.payload_blake3_hex);
        assert_eq!(snap_a.content_blake3_hex, snap_b.content_blake3_hex);

        let ron_text =
            to_canonical_mod_sandbox_quota_delta_patch_ron(&snap_a).expect("encode canonical ron");
        let decoded = parse_mod_sandbox_quota_delta_patch_snapshot_str(&ron_text, "roundtrip")
            .expect("decode canonical ron");
        assert_eq!(decoded, snap_a);
    }

    #[test]
    fn rejects_unknown_fields_floats_zero_values_and_hard_ceiling_overflow() {
        let snap = sample_snapshot(1, 128 * 1024 * 1024);
        let ron_text = to_canonical_mod_sandbox_quota_delta_patch_ron(&snap).expect("encode ron");

        let unknown_ron = ron_text.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    evil_extra: 42,",
            1,
        );
        let err = parse_mod_sandbox_quota_delta_patch_snapshot_str(&unknown_ron, "unknown")
            .expect_err("unknown field must fail");
        assert!(err.contains("unknown field `evil_extra`"), "{err}");

        let float_ron = ron_text.replacen("snapshot_seq: 1,", "snapshot_seq: 1.5,", 1);
        let err = parse_mod_sandbox_quota_delta_patch_snapshot_str(&float_ron, "float")
            .expect_err("float must fail");
        assert!(
            err.contains("floating-point numbers are not allowed"),
            "{err}"
        );

        let mut zero_limits = ModSandboxQuotaLimits::standard_preset();
        zero_limits.max_memory_bytes = 0;
        assert!(zero_limits.validate("mod.zero").is_err());

        let mut overflow_limits = ModSandboxQuotaLimits::standard_preset();
        overflow_limits.max_memory_bytes = MOD_SANDBOX_QUOTA_HARD_MAX_MEMORY_BYTES + 1;
        assert!(overflow_limits.validate("mod.overflow").is_err());

        let mut inverted_limits = ModSandboxQuotaLimits::standard_preset();
        inverted_limits.max_cpu_budget_us = 2_000;
        inverted_limits.max_frame_slice_us = 4_000;
        let err = inverted_limits
            .validate("mod.inverted")
            .expect_err("frame_slice > cpu_budget must fail");
        assert!(err.contains("max_frame_slice_us"), "{err}");
    }

    #[test]
    fn detects_privilege_escalation_and_locked_mutation_in_stats_and_diff() {
        let base_entry = sample_entry(
            "core.security",
            ModSandboxQuotaTier::Strict,
            ModSandboxQuotaLimits::strict_preset(),
            ModSandboxQuotaLockPolicy::LockCeiling,
        );
        let mut escalated_limits = ModSandboxQuotaLimits::strict_preset();
        escalated_limits.max_memory_bytes *= 2;
        let target_entry = sample_entry(
            "core.security",
            ModSandboxQuotaTier::Elevated,
            escalated_limits,
            ModSandboxQuotaLockPolicy::Unlocked,
        );
        let delta = ModSandboxQuotaEntryDelta::new(
            "core.security",
            ModSandboxQuotaDeltaOpKind::Modify,
            Some(base_entry),
            Some(target_entry),
        )
        .expect("modify delta");

        let snap1 = sample_snapshot(1, 64 * 1024 * 1024);
        let snap2 =
            ModSandboxQuotaDeltaPatchSnapshot::build(ModSandboxQuotaDeltaPatchBuildParams {
                snapshot_seq: 2,
                logical_patch_version: 2,
                patch_id: String::from("quota-patch-v2"),
                base_profile_id: String::from("default-sandbox"),
                target_profile_id: String::from("default-sandbox"),
                base_catalog_blake3_hex: digest_of("base-2"),
                target_catalog_blake3_hex: digest_of("target-2"),
                quota_deltas: vec![delta],
                extra_audit_findings: Vec::new(),
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            })
            .expect("build snap2");

        assert_eq!(snap2.stats.privilege_escalations, 1);
        assert_eq!(snap2.stats.locked_entries_modified, 1);
        assert_eq!(
            snap2.preflight_audit.status,
            ModSandboxQuotaDeltaAuditStatus::Warning
        );

        let diff = compute_mod_sandbox_quota_delta_patch_diff(&snap1, &snap2).expect("diff");
        assert!(!diff.is_empty());
        assert!(diff.audit_status_changed);
        assert!(
            diff.quota_delta_changes
                .iter()
                .any(|e| e.mod_id == "core.security"
                    && e.privilege_escalated
                    && e.locked_entry_touched)
        );
    }

    #[test]
    fn history_file_name_roundtrip_and_usage_text() {
        let name = mod_sandbox_quota_delta_patch_history_file_name(42);
        assert_eq!(
            parse_mod_sandbox_quota_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_mod_sandbox_quota_delta_patch_history_sequence(
                "seq_0.mod_sandbox_quota_patch.ron"
            ),
            None
        );
        let usage = mod_sandbox_quota_delta_patch_store_usage_text();
        assert!(usage.contains("mod-sandbox-quota-delta-patch-store"));
        assert!(usage.contains("120"));
        assert!(usage.contains("121"));
        assert!(usage.contains("122"));
    }
}
