//! Mod 配置档增量补丁存储（`ModProfileDeltaPatchStore`）离线校验、对比、审计与安全清理 CLI（Spec #293）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与序列化；
//! - 与 Persist 层 `mod_profile_delta_patch_store.rs`（PR #575）的数据模型、双层 BLAKE3 摘要域、
//!   规范 RON 序列化、历史文件命名与校验语义逐字节对齐；
//! - 确定性：零浮点运算、零墙钟时间、全量 `BTreeMap`/`BTreeSet` 字典序输出；
//! - 支持 `inspect` / `verify` / `diff` / `audit` / `prune` 子命令、`text|json|ron` 输出格式与 `--out` 原子落盘。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::HubError;
use crate::json::ParsedJson;

/// Hub 离线 Mod 配置档增量补丁存储 CLI JSON 输出协议版本。
pub const MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// Mod 配置档增量补丁快照 Schema 版本（与 Persist 层对齐）。
pub const MOD_PROFILE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储目录名。
pub const MOD_PROFILE_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_profile_delta_patches";
/// 当前生效补丁文件名。
pub const MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME: &str = "active_mod_profile_delta_patch.ron";
/// 历史补丁子目录名。
pub const MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 隔离区子目录名。
pub const MOD_PROFILE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 补丁文件扩展名。
pub const MOD_PROFILE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 临时文件后缀。
pub const MOD_PROFILE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 备份文件后缀。
pub const MOD_PROFILE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离损坏文件后缀。
pub const MOD_PROFILE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认历史保留数量。
pub const MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史保留上限。
pub const MOD_PROFILE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离保留数量。
pub const MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离保留上限。
pub const MOD_PROFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单个补丁文件最大允许字节数（4 MiB）。
pub const MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单次配置档集合最大允许配置档数量。
pub const MOD_PROFILE_DELTA_PATCH_MAX_PROFILES: usize = 128;
/// 单个配置档最大允许 Mod 数量。
pub const MOD_PROFILE_DELTA_PATCH_MAX_MODS_PER_PROFILE: usize = 256;
/// 单次补丁最大允许增量变更总数。
pub const MOD_PROFILE_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单次补丁最大允许预检审计条目数。
pub const MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 标识符最小长度。
pub const MOD_PROFILE_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 标识符最大长度。
pub const MOD_PROFILE_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 文本说明最大长度。
pub const MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN: usize = 256;

/// 基线集合摘要域前缀（与 Persist 层对齐）。
pub const MOD_PROFILE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_profile_set_baseline.v1\0";
/// 补丁内层载荷摘要域前缀（与 Persist 层对齐）。
pub const MOD_PROFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_profile_delta_patch.payload.v1\0";
/// 补丁完整快照摘要域前缀（与 Persist 层对齐）。
pub const MOD_PROFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_profile_delta_patch.snapshot.v1\0";
/// 补丁差异摘要域前缀（与 Persist 层对齐）。
pub const MOD_PROFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_profile_delta_patch.diff.v1\0";

const MOD_PROFILE_ID_MIN_LEN: usize = 1;
const MOD_PROFILE_ID_MAX_LEN: usize = 64;
const MOD_ID_MIN_LEN: usize = 2;
const MOD_ID_MAX_LEN: usize = 64;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const MAX_RON_NESTING_DEPTH: usize = 64;

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModProfileDeltaPatchStoreOutputFormat {
    /// 人类可读文本格式。
    Text,
    /// 确定性 JSON 格式。
    Json,
    /// 规范 RON 格式。
    Ron,
}

impl ModProfileDeltaPatchStoreOutputFormat {
    /// 返回稳定小写格式名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

/// 配置档保护级别（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModProfileDeltaProtectionPolicy {
    /// 标准可编辑配置档。
    Standard,
    /// 锁定配置档。
    Locked,
    /// 系统默认配置档。
    SystemDefault,
}

impl ModProfileDeltaProtectionPolicy {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::SystemDefault => "SystemDefault",
        }
    }

    /// 是否属于受保护配置档。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::SystemDefault)
    }

    /// 从名称解析。
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "Locked" => Ok(Self::Locked),
            "SystemDefault" => Ok(Self::SystemDefault),
            other => Err(format!(
                "unknown ModProfileDeltaProtectionPolicy variant '{other}'"
            )),
        }
    }
}

/// 配置档增量操作类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModProfileDeltaOpKind {
    /// 新增配置档。
    Add,
    /// 更新配置档。
    Update,
    /// 移除配置档。
    Remove,
}

impl ModProfileDeltaOpKind {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModProfileDeltaOpKind variant '{other}'")),
        }
    }
}

/// 核心 Mod 策略变更类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModProfileCoreModChangeKind {
    /// 加入核心 Mod 集合。
    Add,
    /// 移出核心 Mod 集合。
    Remove,
}

impl ModProfileCoreModChangeKind {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            other => Err(format!(
                "unknown ModProfileCoreModChangeKind variant '{other}'"
            )),
        }
    }
}

/// 预检审计结论（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModProfileDeltaPreflightVerdict {
    /// 放行通过。
    Approved,
    /// 存在告警。
    Warning,
    /// 阻断拒绝。
    Blocked,
}

impl ModProfileDeltaPreflightVerdict {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unknown ModProfileDeltaPreflightVerdict variant '{other}'"
            )),
        }
    }
}

/// 预检审计发现严重级别（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModProfileDeltaAuditSeverity {
    /// 提示信息。
    Info,
    /// 告警。
    Warning,
    /// 阻断。
    Blocked,
}

impl ModProfileDeltaAuditSeverity {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unknown ModProfileDeltaAuditSeverity variant '{other}'"
            )),
        }
    }
}

/// 补丁差异条目类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModProfileDeltaPatchDiffKind {
    /// 新增。
    Added,
    /// 删除。
    Removed,
    /// 修改。
    Modified,
}

impl ModProfileDeltaPatchDiffKind {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

/// 标量指针（默认/活跃配置档）变更（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileScalarDelta {
    /// 变更前配置档 ID。
    pub before: String,
    /// 变更后配置档 ID。
    pub after: String,
}

/// 单个配置档内的 Mod 条目镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaModEntry {
    /// Mod 标识符。
    pub mod_id: String,
    /// 是否启用。
    pub enabled: bool,
    /// 是否固定。
    pub pinned: bool,
    /// 加载优先级（同一配置档内唯一）。
    pub priority: u32,
    /// 声明版本（SemVer）。
    pub declared_version: Option<String>,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 配置覆盖键值表。
    pub config_overrides: BTreeMap<String, String>,
}

/// 单个配置档记录镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaProfileRecord {
    /// 配置档标识符。
    pub profile_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 说明文本。
    pub description: String,
    /// 保护策略。
    pub protection: ModProfileDeltaProtectionPolicy,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据。
    pub metadata: BTreeMap<String, String>,
    /// Mod 列表（键必须等于 `entry.mod_id`）。
    pub mods: BTreeMap<String, ModProfileDeltaModEntry>,
}

/// 单个配置档的增量变更（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaProfileChange {
    /// 配置档标识符。
    pub profile_id: String,
    /// 变更类型。
    pub kind: ModProfileDeltaOpKind,
    /// 变更前配置档快照。
    pub before: Option<ModProfileDeltaProfileRecord>,
    /// 变更后配置档快照。
    pub after: Option<ModProfileDeltaProfileRecord>,
}

/// 核心 Mod 集合增量变更（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaCoreModChange {
    /// Mod 标识符。
    pub mod_id: String,
    /// 变更类型。
    pub kind: ModProfileCoreModChangeKind,
}

/// 预检审计发现条目（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaAuditFinding {
    /// 规则编码。
    pub code: String,
    /// 严重级别。
    pub severity: ModProfileDeltaAuditSeverity,
    /// 命中目标。
    pub target: String,
    /// 说明信息。
    pub message: String,
}

/// 预检审计结果（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPreflightAudit {
    /// 总体结论。
    pub verdict: ModProfileDeltaPreflightVerdict,
    /// 审计发现列表。
    pub findings: Vec<ModProfileDeltaAuditFinding>,
}

/// 增量补丁变更统计（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStats {
    /// 新增配置档数。
    pub profile_added: u32,
    /// 更新配置档数。
    pub profile_updated: u32,
    /// 移除配置档数。
    pub profile_removed: u32,
    /// 新增核心 Mod 数。
    pub core_mod_added: u32,
    /// 移除核心 Mod 数。
    pub core_mod_removed: u32,
    /// 默认配置档指针是否变更。
    pub default_profile_changed: bool,
    /// 活跃配置档指针是否变更。
    pub active_profile_changed: bool,
    /// 总变更数。
    pub total_changes: u32,
}

/// Mod 配置档增量补丁快照（与 Persist 层 `ModProfileDeltaPatchSnapshot` 逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchSnapshot {
    /// Schema 版本（当前为 1）。
    pub schema_version: u32,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 递增序号（>= 1）。
    pub sequence: u64,
    /// 工作区标识符。
    pub workspace_id: String,
    /// 基线修订号（>= 1）。
    pub base_revision: u64,
    /// 目标修订号（>= 1）。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 摘要（64 位小写 hex）。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 摘要（64 位小写 hex）。
    pub target_snapshot_blake3_hex: String,
    /// 上一条补丁快照 BLAKE3 摘要（创世补丁为 `None`）。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 提交作者。
    pub author: String,
    /// 变更说明。
    pub reason: String,
    /// 默认配置档指针变更。
    pub default_profile_delta: Option<ModProfileScalarDelta>,
    /// 活跃配置档指针变更。
    pub active_profile_delta: Option<ModProfileScalarDelta>,
    /// 配置档增量变更映射。
    pub profile_deltas: BTreeMap<String, ModProfileDeltaProfileChange>,
    /// 核心 Mod 策略变更映射。
    pub core_mod_deltas: BTreeMap<String, ModProfileDeltaCoreModChange>,
    /// 审批备注映射。
    pub approval_notes: BTreeMap<String, String>,
    /// 统计摘要。
    pub stats: ModProfileDeltaPatchStats,
    /// 预检审计结果。
    pub preflight_audit: ModProfileDeltaPreflightAudit,
    /// 内层载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 外层完整快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 构建合法补丁快照的入参（供离线工具与测试构建使用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchBuildParams {
    /// 补丁 ID。
    pub patch_id: String,
    /// 序号（>= 1）。
    pub sequence: u64,
    /// 工作区 ID。
    pub workspace_id: String,
    /// 基线修订号（>= 1）。
    pub base_revision: u64,
    /// 目标修订号（>= 1）。
    pub target_revision: u64,
    /// 基线快照摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照摘要。
    pub target_snapshot_blake3_hex: String,
    /// 前驱补丁快照摘要。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 提交作者。
    pub author: String,
    /// 变更说明。
    pub reason: String,
    /// 默认配置档指针变更。
    pub default_profile_delta: Option<ModProfileScalarDelta>,
    /// 活跃配置档指针变更。
    pub active_profile_delta: Option<ModProfileScalarDelta>,
    /// 配置档增量映射。
    pub profile_deltas: BTreeMap<String, ModProfileDeltaProfileChange>,
    /// 核心 Mod 增量映射。
    pub core_mod_deltas: BTreeMap<String, ModProfileDeltaCoreModChange>,
    /// 审批备注。
    pub approval_notes: BTreeMap<String, String>,
    /// 预检审计结果。
    pub preflight_audit: ModProfileDeltaPreflightAudit,
}

impl ModProfileDeltaPatchSnapshot {
    /// 基于入参自动计算统计与双层 BLAKE3 摘要并校验合法性。
    pub fn build(params: ModProfileDeltaPatchBuildParams) -> Result<Self, String> {
        let stats = compute_patch_stats(
            params.default_profile_delta.as_ref(),
            params.active_profile_delta.as_ref(),
            &params.profile_deltas,
            &params.core_mod_deltas,
        );
        let mut snap = Self {
            schema_version: MOD_PROFILE_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: params.previous_snapshot_blake3_hex,
            author: params.author,
            reason: params.reason,
            default_profile_delta: params.default_profile_delta,
            active_profile_delta: params.active_profile_delta,
            profile_deltas: params.profile_deltas,
            core_mod_deltas: params.core_mod_deltas,
            approval_notes: params.approval_notes,
            stats,
            preflight_audit: params.preflight_audit,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snap.payload_blake3_hex = snap.compute_payload_blake3_hex();
        snap.content_blake3_hex = snap.compute_content_blake3_hex();
        snap.validate()?;
        Ok(snap)
    }

    /// 计算内层载荷域分离 BLAKE3 摘要（与 Persist 层 `PayloadDigestView` 逐字节对齐）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let canonical = serialize_payload_digest_view_ron(self);
        compute_domain_digest_hex(
            MOD_PROFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
            canonical.as_bytes(),
        )
    }

    /// 计算外层完整快照域分离 BLAKE3 摘要（与 Persist 层 `SnapshotDigestView` 逐字节对齐）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let canonical = serialize_snapshot_digest_view_ron(self);
        compute_domain_digest_hex(
            MOD_PROFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
            canonical.as_bytes(),
        )
    }

    /// 校验快照全部结构、边界、统计与双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "payload_blake3_hex mismatch: expected {expected_payload}, got {}",
                self.payload_blake3_hex
            ));
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "content_blake3_hex mismatch: expected {expected_content}, got {}",
                self.content_blake3_hex
            ));
        }
        Ok(())
    }

    /// 校验除摘要外的全部字段与统计一致性。
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != MOD_PROFILE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, MOD_PROFILE_DELTA_PATCH_SCHEMA_VERSION
            ));
        }
        validate_identifier("patch_id", &self.patch_id)?;
        if self.sequence == 0 {
            return Err(String::from("sequence must be >= 1"));
        }
        validate_identifier("workspace_id", &self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(String::from("base_revision must be >= 1"));
        }
        if self.target_revision == 0 {
            return Err(String::from("target_revision must be >= 1"));
        }
        validate_digest_hex("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_digest_hex(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_digest_hex("previous_snapshot_blake3_hex", prev)?;
        }
        validate_required_text("author", &self.author)?;
        validate_required_text("reason", &self.reason)?;

        if let Some(delta) = &self.default_profile_delta {
            validate_scalar_delta("default_profile_delta", delta)?;
        }
        if let Some(delta) = &self.active_profile_delta {
            validate_scalar_delta("active_profile_delta", delta)?;
        }

        let total_deltas = self
            .profile_deltas
            .len()
            .saturating_add(self.core_mod_deltas.len())
            .saturating_add(usize::from(self.default_profile_delta.is_some()))
            .saturating_add(usize::from(self.active_profile_delta.is_some()));
        if total_deltas > MOD_PROFILE_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "delta count {total_deltas} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_DELTAS}"
            ));
        }
        if self.profile_deltas.len() > MOD_PROFILE_DELTA_PATCH_MAX_PROFILES {
            return Err(format!(
                "profile_deltas count {} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_PROFILES}",
                self.profile_deltas.len()
            ));
        }

        for (key, change) in &self.profile_deltas {
            if key != &change.profile_id {
                return Err(format!(
                    "profile_deltas key '{key}' does not match profile_id '{}'",
                    change.profile_id
                ));
            }
            validate_profile_change(change)?;
        }

        for (key, change) in &self.core_mod_deltas {
            if key != &change.mod_id {
                return Err(format!(
                    "core_mod_deltas key '{key}' does not match mod_id '{}'",
                    change.mod_id
                ));
            }
            validate_mod_id(&change.mod_id)?;
        }

        validate_metadata_map("approval_notes", &self.approval_notes)?;
        validate_preflight_audit(&self.preflight_audit)?;

        let expected_stats = compute_patch_stats(
            self.default_profile_delta.as_ref(),
            self.active_profile_delta.as_ref(),
            &self.profile_deltas,
            &self.core_mod_deltas,
        );
        if self.stats != expected_stats {
            return Err(format!(
                "stats mismatch: expected total_changes={}, got total_changes={}",
                expected_stats.total_changes, self.stats.total_changes
            ));
        }

        Ok(())
    }

    /// 检查是否触及受保护配置档（`Locked` / `SystemDefault`）。
    #[must_use]
    pub fn touched_protected_profiles(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (profile_id, change) in &self.profile_deltas {
            let before_prot = change
                .before
                .as_ref()
                .is_some_and(|r| r.protection.is_protected());
            let after_prot = change
                .after
                .as_ref()
                .is_some_and(|r| r.protection.is_protected());
            if before_prot || after_prot {
                out.push(profile_id.clone());
            }
        }
        out
    }

    /// 生成轻量摘要。
    #[must_use]
    pub fn summary(&self) -> ModProfileDeltaPatchSummary {
        ModProfileDeltaPatchSummary {
            schema_version: self.schema_version,
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: self.base_snapshot_blake3_hex.clone(),
            target_snapshot_blake3_hex: self.target_snapshot_blake3_hex.clone(),
            previous_snapshot_blake3_hex: self.previous_snapshot_blake3_hex.clone(),
            author: self.author.clone(),
            reason: self.reason.clone(),
            profile_delta_count: self.profile_deltas.len(),
            core_mod_delta_count: self.core_mod_deltas.len(),
            default_profile_changed: self.default_profile_delta.is_some(),
            active_profile_changed: self.active_profile_delta.is_some(),
            total_changes: self.stats.total_changes,
            approval_note_count: self.approval_notes.len(),
            preflight_verdict: self.preflight_audit.verdict,
            audit_finding_count: self.preflight_audit.findings.len(),
            protected_profiles_touched: self.touched_protected_profiles(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 生成规范历史文件名（`seq_{sequence:020}.ron`，与 Persist 层对齐）。
#[must_use]
pub fn mod_profile_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}.{MOD_PROFILE_DELTA_PATCH_FILE_EXTENSION}")
}

/// 解析规范历史文件名中的序号。
#[must_use]
pub fn parse_mod_profile_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let stem = file_name.strip_suffix(".ron")?;
    let digits = stem.strip_prefix("seq_")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()
}

/// 将补丁快照按 Persist 布局写入指定存储目录（同时写入 active 与对应历史文件，用于离线工具与测试）。
pub fn save_mod_profile_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &ModProfileDeltaPatchSnapshot,
) -> Result<PathBuf, String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME);
    fs::create_dir_all(&history_dir)
        .map_err(|err| format!("failed to create {}: {err}", history_dir.display()))?;
    let mut ron = serialize_snapshot_to_canonical_ron(snapshot);
    ron.push('\n');

    let history_path =
        history_dir.join(mod_profile_delta_patch_history_file_name(snapshot.sequence));
    write_file_atomic(&history_path, ron.as_bytes())?;

    let active_path = store_dir.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    write_file_atomic(&active_path, ron.as_bytes())?;
    Ok(active_path)
}

/// 计算补丁统计摘要（与 Persist 层一致）。
#[must_use]
pub fn compute_patch_stats(
    default_profile_delta: Option<&ModProfileScalarDelta>,
    active_profile_delta: Option<&ModProfileScalarDelta>,
    profile_deltas: &BTreeMap<String, ModProfileDeltaProfileChange>,
    core_mod_deltas: &BTreeMap<String, ModProfileDeltaCoreModChange>,
) -> ModProfileDeltaPatchStats {
    let mut profile_added: u32 = 0;
    let mut profile_updated: u32 = 0;
    let mut profile_removed: u32 = 0;
    for change in profile_deltas.values() {
        match change.kind {
            ModProfileDeltaOpKind::Add => profile_added = profile_added.saturating_add(1),
            ModProfileDeltaOpKind::Update => profile_updated = profile_updated.saturating_add(1),
            ModProfileDeltaOpKind::Remove => profile_removed = profile_removed.saturating_add(1),
        }
    }

    let mut core_mod_added: u32 = 0;
    let mut core_mod_removed: u32 = 0;
    for change in core_mod_deltas.values() {
        match change.kind {
            ModProfileCoreModChangeKind::Add => core_mod_added = core_mod_added.saturating_add(1),
            ModProfileCoreModChangeKind::Remove => {
                core_mod_removed = core_mod_removed.saturating_add(1);
            }
        }
    }

    let default_profile_changed = default_profile_delta.is_some();
    let active_profile_changed = active_profile_delta.is_some();
    let total_changes = profile_added
        .saturating_add(profile_updated)
        .saturating_add(profile_removed)
        .saturating_add(core_mod_added)
        .saturating_add(core_mod_removed)
        .saturating_add(u32::from(default_profile_changed))
        .saturating_add(u32::from(active_profile_changed));

    ModProfileDeltaPatchStats {
        profile_added,
        profile_updated,
        profile_removed,
        core_mod_added,
        core_mod_removed,
        default_profile_changed,
        active_profile_changed,
        total_changes,
    }
}

/// 域分离 BLAKE3 摘要计算（`domain || (len as u64).to_le_bytes() || bytes`）。
#[must_use]
pub fn compute_domain_digest_hex(domain: &[u8], canonical_bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.write_bytes(&len_u64.to_le_bytes());
    hasher.write_bytes(canonical_bytes);
    hash_to_hex(&hasher.finalize())
}

// ============================================================================
// 校验规则（与 Persist 层逐条对齐）
// ============================================================================

fn validate_identifier(field: &str, value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() < MOD_PROFILE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > MOD_PROFILE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(format!(
            "{field} '{value}' length must be within {MOD_PROFILE_DELTA_PATCH_MIN_ID_LEN}..={MOD_PROFILE_DELTA_PATCH_MAX_ID_LEN} bytes"
        ));
    }
    if value.contains("..") || value.contains('/') || value.contains('\\') || value.contains('\0') {
        return Err(format!(
            "{field} '{value}' must not contain path traversal or separator characters"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "{field} '{value}' must start with a lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "{field} '{value}' contains invalid character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

fn validate_profile_id(profile_id: &str) -> Result<(), String> {
    let bytes = profile_id.as_bytes();
    if bytes.len() < MOD_PROFILE_ID_MIN_LEN || bytes.len() > MOD_PROFILE_ID_MAX_LEN {
        return Err(format!(
            "profile_id '{profile_id}' length must be within {MOD_PROFILE_ID_MIN_LEN}..={MOD_PROFILE_ID_MAX_LEN} bytes"
        ));
    }
    if profile_id.contains("..")
        || profile_id.contains('/')
        || profile_id.contains('\\')
        || profile_id.contains('\0')
    {
        return Err(format!(
            "profile_id '{profile_id}' must not contain path traversal or separator characters"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "profile_id '{profile_id}' must start with a lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(format!(
            "profile_id '{profile_id}' allowed characters are lowercase ASCII [a-z0-9_-]"
        ));
    }
    Ok(())
}

fn validate_mod_id(id: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(format!(
            "mod_id '{id}' length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "mod_id '{id}' must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "mod_id '{id}' contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

fn validate_mod_version(version: &str) -> Result<(), String> {
    if version.is_empty() || version.len() > 64 {
        return Err(format!("mod version '{version}' must be 1..=64 bytes"));
    }
    let (without_build, build_meta) = match version.split_once('+') {
        Some((head, build)) => (head, Some(build)),
        None => (version, None),
    };
    let (core, pre_release) = match without_build.split_once('-') {
        Some((head, pre)) => (head, Some(pre)),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return Err(format!("mod version '{version}' missing major segment"));
    };
    let Some(minor) = parts.next() else {
        return Err(format!("mod version '{version}' missing minor segment"));
    };
    let Some(patch) = parts.next() else {
        return Err(format!("mod version '{version}' missing patch segment"));
    };
    if parts.next().is_some() {
        return Err(format!(
            "mod version '{version}' has more than 3 core SemVer segments"
        ));
    }
    for seg in [major, minor, patch] {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "mod version '{version}' has non-numeric core segment '{seg}'"
            ));
        }
        if seg.len() > 1 && seg.starts_with('0') {
            return Err(format!(
                "mod version '{version}' has leading zero in core segment '{seg}'"
            ));
        }
        if seg.parse::<u64>().is_err() {
            return Err(format!(
                "mod version '{version}' core segment '{seg}' overflows u64"
            ));
        }
    }
    if let Some(pre) = pre_release {
        validate_semver_suffix(version, pre, "pre-release")?;
    }
    if let Some(build) = build_meta {
        validate_semver_suffix(version, build, "build metadata")?;
    }
    Ok(())
}

fn validate_semver_suffix(version: &str, suffix: &str, label: &str) -> Result<(), String> {
    if suffix.is_empty() {
        return Err(format!("mod version '{version}' has empty {label} suffix"));
    }
    for ident in suffix.split('.') {
        if ident.is_empty()
            || !ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "mod version '{version}' has invalid {label} identifier '{ident}'"
            ));
        }
    }
    Ok(())
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "{field} must be a 64-character lowercase hexadecimal digest, got '{value}'"
        ));
    }
    Ok(())
}

fn validate_required_text(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(format!(
            "{field} length must be within 1..={MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN} bytes"
        ));
    }
    if value.trim() != value {
        return Err(format!(
            "{field} must not have leading or trailing whitespace"
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

fn validate_optional_text(field: &str, value: &str) -> Result<(), String> {
    if value.len() > MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(format!(
            "{field} length exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN} bytes"
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

fn validate_tags(field: &str, tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "{field} count {} exceeds maximum {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN {
            return Err(format!(
                "{field} entry '{tag}' length must be within 1..={MAX_TAG_LEN}"
            ));
        }
        if tag.trim() != tag {
            return Err(format!(
                "{field} entry '{tag}' must not have leading/trailing whitespace"
            ));
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(format!(
                "{field} entry '{tag}' contains unsupported character"
            ));
        }
    }
    Ok(())
}

fn validate_config_overrides(field: &str, map: &BTreeMap<String, String>) -> Result<(), String> {
    if map.len() > MAX_KV_COUNT {
        return Err(format!(
            "{field} count {} exceeds maximum {MAX_KV_COUNT}",
            map.len()
        ));
    }
    for (k, v) in map {
        if k.is_empty() || k.len() > MAX_KV_KEY_LEN {
            return Err(format!(
                "{field} key '{k}' length must be within 1..={MAX_KV_KEY_LEN}"
            ));
        }
        if k.starts_with('.') || k.ends_with('.') || k.contains("..") {
            return Err(format!(
                "{field} key '{k}' must not start/end with '.' or contain '..'"
            ));
        }
        if !k
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        {
            return Err(format!(
                "{field} key '{k}' contains unsupported character (allowed: [a-z0-9._-])"
            ));
        }
        if v.len() > MAX_KV_VALUE_LEN {
            return Err(format!(
                "{field} value for '{k}' exceeds maximum {MAX_KV_VALUE_LEN} bytes"
            ));
        }
        if v.chars().any(char::is_control) {
            return Err(format!(
                "{field} value for '{k}' must not contain control characters"
            ));
        }
    }
    Ok(())
}

fn validate_metadata_map(field: &str, map: &BTreeMap<String, String>) -> Result<(), String> {
    if map.len() > MAX_KV_COUNT {
        return Err(format!(
            "{field} count {} exceeds maximum {MAX_KV_COUNT}",
            map.len()
        ));
    }
    for (k, v) in map {
        if k.is_empty() || k.len() > MAX_KV_KEY_LEN {
            return Err(format!(
                "{field} key '{k}' length must be within 1..={MAX_KV_KEY_LEN}"
            ));
        }
        if k.trim() != k || k.chars().any(char::is_control) {
            return Err(format!(
                "{field} key '{k}' must be trimmed and contain no control characters"
            ));
        }
        if v.len() > MAX_KV_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(format!(
                "{field} value for '{k}' exceeds {MAX_KV_VALUE_LEN} bytes or contains control characters"
            ));
        }
    }
    Ok(())
}

fn validate_scalar_delta(field: &str, delta: &ModProfileScalarDelta) -> Result<(), String> {
    validate_profile_id(&delta.before)?;
    validate_profile_id(&delta.after)?;
    if delta.before == delta.after {
        return Err(format!(
            "{field} before and after must differ ('{}')",
            delta.before
        ));
    }
    Ok(())
}

fn validate_profile_record(record: &ModProfileDeltaProfileRecord) -> Result<(), String> {
    validate_profile_id(&record.profile_id)?;
    validate_required_text("profile.display_name", &record.display_name)?;
    validate_optional_text("profile.description", &record.description)?;
    validate_tags("profile.tags", &record.tags)?;
    validate_metadata_map("profile.metadata", &record.metadata)?;
    if record.mods.len() > MOD_PROFILE_DELTA_PATCH_MAX_MODS_PER_PROFILE {
        return Err(format!(
            "profile '{}' mod count {} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_MODS_PER_PROFILE}",
            record.profile_id,
            record.mods.len()
        ));
    }
    let mut seen_priorities = BTreeSet::new();
    for (key, entry) in &record.mods {
        if key != &entry.mod_id {
            return Err(format!(
                "profile '{}' mods key '{key}' does not match mod_id '{}'",
                record.profile_id, entry.mod_id
            ));
        }
        validate_mod_id(&entry.mod_id)?;
        if let Some(ver) = &entry.declared_version {
            validate_mod_version(ver)?;
        }
        validate_tags("mod.tags", &entry.tags)?;
        validate_config_overrides("mod.config_overrides", &entry.config_overrides)?;
        if !seen_priorities.insert(entry.priority) {
            return Err(format!(
                "profile '{}' has duplicate mod priority {}",
                record.profile_id, entry.priority
            ));
        }
    }
    Ok(())
}

fn validate_profile_change(change: &ModProfileDeltaProfileChange) -> Result<(), String> {
    validate_profile_id(&change.profile_id)?;
    match change.kind {
        ModProfileDeltaOpKind::Add => {
            if change.before.is_some() {
                return Err(format!(
                    "profile_deltas['{}'] kind=Add must have before=None",
                    change.profile_id
                ));
            }
            let Some(after) = &change.after else {
                return Err(format!(
                    "profile_deltas['{}'] kind=Add must have after=Some",
                    change.profile_id
                ));
            };
            if after.profile_id != change.profile_id {
                return Err(format!(
                    "profile_deltas['{}'] after.profile_id '{}' mismatch",
                    change.profile_id, after.profile_id
                ));
            }
            validate_profile_record(after)?;
        }
        ModProfileDeltaOpKind::Update => {
            let Some(before) = &change.before else {
                return Err(format!(
                    "profile_deltas['{}'] kind=Update must have before=Some",
                    change.profile_id
                ));
            };
            let Some(after) = &change.after else {
                return Err(format!(
                    "profile_deltas['{}'] kind=Update must have after=Some",
                    change.profile_id
                ));
            };
            if before.profile_id != change.profile_id || after.profile_id != change.profile_id {
                return Err(format!(
                    "profile_deltas['{}'] before/after profile_id mismatch",
                    change.profile_id
                ));
            }
            validate_profile_record(before)?;
            validate_profile_record(after)?;
            if before == after {
                return Err(format!(
                    "profile_deltas['{}'] kind=Update before and after must differ",
                    change.profile_id
                ));
            }
        }
        ModProfileDeltaOpKind::Remove => {
            if change.after.is_some() {
                return Err(format!(
                    "profile_deltas['{}'] kind=Remove must have after=None",
                    change.profile_id
                ));
            }
            let Some(before) = &change.before else {
                return Err(format!(
                    "profile_deltas['{}'] kind=Remove must have before=Some",
                    change.profile_id
                ));
            };
            if before.profile_id != change.profile_id {
                return Err(format!(
                    "profile_deltas['{}'] before.profile_id '{}' mismatch",
                    change.profile_id, before.profile_id
                ));
            }
            validate_profile_record(before)?;
        }
    }
    Ok(())
}

fn validate_preflight_audit(audit: &ModProfileDeltaPreflightAudit) -> Result<(), String> {
    if audit.findings.len() > MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
        return Err(format!(
            "preflight_audit findings count {} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS}",
            audit.findings.len()
        ));
    }
    for finding in &audit.findings {
        validate_required_text("audit_finding.code", &finding.code)?;
        validate_required_text("audit_finding.target", &finding.target)?;
        validate_required_text("audit_finding.message", &finding.message)?;
    }
    Ok(())
}

// ============================================================================
// CLI 报告数据结构
// ============================================================================

/// 存储完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModProfileDeltaPatchStoreIntegrityStatus {
    /// 完全健康。
    Healthy,
    /// 空存储目录（尚无活跃或历史快照）。
    Empty,
    /// 存在损坏、校验失败或严重冲突。
    Corrupted,
    /// 存在非致命告警（如隔离文件或残留临时/备份文件）。
    Degraded,
}

impl ModProfileDeltaPatchStoreIntegrityStatus {
    /// 返回稳定小写状态名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Corrupted => "corrupted",
            Self::Degraded => "degraded",
        }
    }
}

/// 单个补丁快照的轻量摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchSummary {
    /// Schema 版本。
    pub schema_version: u32,
    /// 补丁 ID。
    pub patch_id: String,
    /// 序号。
    pub sequence: u64,
    /// 工作区 ID。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 基线快照摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照摘要。
    pub target_snapshot_blake3_hex: String,
    /// 前驱快照摘要。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 提交作者。
    pub author: String,
    /// 变更说明。
    pub reason: String,
    /// 配置档增量数量。
    pub profile_delta_count: usize,
    /// 核心 Mod 变更数量。
    pub core_mod_delta_count: usize,
    /// 默认配置档指针是否变更。
    pub default_profile_changed: bool,
    /// 活跃配置档指针是否变更。
    pub active_profile_changed: bool,
    /// 总变更数。
    pub total_changes: u32,
    /// 审批备注数量。
    pub approval_note_count: usize,
    /// 预检审计结论。
    pub preflight_verdict: ModProfileDeltaPreflightVerdict,
    /// 预检发现条目数。
    pub audit_finding_count: usize,
    /// 涉及的受保护配置档 ID 列表。
    pub protected_profiles_touched: Vec<String>,
    /// 内层载荷摘要。
    pub payload_blake3_hex: String,
    /// 外层快照摘要。
    pub content_blake3_hex: String,
}

/// 历史条目检视项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreHistoryItem {
    /// 文件名。
    pub file_name: String,
    /// 文件名中解析出的序号（若符合命名规范）。
    pub file_sequence: Option<u64>,
    /// 字节大小。
    pub size_bytes: u64,
    /// 校验是否通过。
    pub ok: bool,
    /// 快照摘要（合法时存在）。
    pub summary: Option<ModProfileDeltaPatchSummary>,
    /// 失败原因（损坏时存在）。
    pub error: Option<String>,
}

/// 单文件校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreFileCheck {
    /// 文件角色（`active` / `history`）。
    pub role: String,
    /// 相对路径或文件名。
    pub file_name: String,
    /// 字节大小。
    pub size_bytes: u64,
    /// 是否通过校验。
    pub ok: bool,
    /// 快照序号（解析成功时）。
    pub sequence: Option<u64>,
    /// 补丁 ID（解析成功时）。
    pub patch_id: Option<String>,
    /// 内容摘要（解析成功时）。
    pub content_blake3_hex: Option<String>,
    /// 错误说明（失败时）。
    pub error: Option<String>,
}

/// `inspect` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreInspectOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: ModProfileDeltaPatchStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `inspect` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreInspectReport {
    /// 存储目录路径。
    pub store_dir: String,
    /// 完整性状态。
    pub status: ModProfileDeltaPatchStoreIntegrityStatus,
    /// 活跃快照是否存在。
    pub active_exists: bool,
    /// 活跃快照校验是否通过。
    pub active_ok: bool,
    /// 活跃快照摘要。
    pub active_summary: Option<ModProfileDeltaPatchSummary>,
    /// 活跃快照错误信息。
    pub active_error: Option<String>,
    /// 历史条目列表（按序号/文件名有序）。
    pub history: Vec<ModProfileDeltaPatchStoreHistoryItem>,
    /// 隔离区文件列表。
    pub quarantine_files: Vec<String>,
    /// 残留临时文件列表。
    pub temp_files: Vec<String>,
    /// 残留备份文件列表。
    pub backup_files: Vec<String>,
    /// 告警列表。
    pub warnings: Vec<String>,
}

/// `verify` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreVerifyOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 严格模式（启用链校验、连续序号、隔离/临时文件零容忍）。
    pub strict: bool,
    /// 要求必须存在合法的活跃快照。
    pub require_active: bool,
    /// 要求历史序号严格连续递增。
    pub require_contiguous_sequence: bool,
    /// 要求 `previous_snapshot_blake3_hex` 链连续闭合。
    pub require_chain: bool,
    /// 输出格式。
    pub format: ModProfileDeltaPatchStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `verify` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreVerifyReport {
    /// 存储目录路径。
    pub store_dir: String,
    /// 是否全部通过。
    pub ok: bool,
    /// 完整性状态。
    pub status: ModProfileDeltaPatchStoreIntegrityStatus,
    /// 检查文件总数。
    pub checked_files: usize,
    /// 通过文件数。
    pub passed_files: usize,
    /// 失败文件数。
    pub failed_files: usize,
    /// 各文件明细。
    pub file_checks: Vec<ModProfileDeltaPatchStoreFileCheck>,
    /// 隔离区文件数。
    pub quarantine_count: usize,
    /// 残留临时文件数。
    pub temp_file_count: usize,
    /// 残留备份文件数。
    pub backup_file_count: usize,
    /// 校验失败项列表。
    pub errors: Vec<String>,
    /// 告警列表。
    pub warnings: Vec<String>,
}

/// 补丁对比差异项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchDiffEntry {
    /// 差异键（如 `profile_deltas.default`、`core_mod_deltas.base`）。
    pub key: String,
    /// 差异类型。
    pub kind: ModProfileDeltaPatchDiffKind,
    /// 来源侧描述。
    pub before: Option<String>,
    /// 目标侧描述。
    pub after: Option<String>,
}

/// `diff` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreDiffOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 起点（序号或文件路径；为空则自动选倒数第二条或最早历史）。
    pub from: Option<String>,
    /// 终点（序号或文件路径；为空则自动选活跃快照或最新历史）。
    pub to: Option<String>,
    /// 触及受保护配置档变更时判定违规。
    pub fail_on_protected_change: bool,
    /// 触及核心 Mod 策略变更时判定违规。
    pub fail_on_core_mod_change: bool,
    /// 触及默认/活跃配置档指针变更时判定违规。
    pub fail_on_pointer_change: bool,
    /// 目标快照预检为 `Blocked` 时判定违规。
    pub fail_on_blocked: bool,
    /// 输出格式。
    pub format: ModProfileDeltaPatchStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreDiffReport {
    /// 存储目录路径。
    pub store_dir: String,
    /// 起点序号。
    pub from_sequence: u64,
    /// 终点序号。
    pub to_sequence: u64,
    /// 起点补丁 ID。
    pub from_patch_id: String,
    /// 终点补丁 ID。
    pub to_patch_id: String,
    /// 起点内容摘要。
    pub from_content_blake3_hex: String,
    /// 终点内容摘要。
    pub to_content_blake3_hex: String,
    /// 差异条目列表（按键字典序）。
    pub entries: Vec<ModProfileDeltaPatchDiffEntry>,
    /// 差异域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
    /// 策略门禁是否通过。
    pub policy_ok: bool,
    /// 命中的策略违规列表。
    pub policy_violations: Vec<String>,
}

/// `audit` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreAuditOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 严格模式（告警视同违规、敏感变更需审批备注）。
    pub strict: bool,
    /// 单补丁最大变更数阈值。
    pub max_deltas: usize,
    /// 单补丁最大预检发现数阈值。
    pub max_findings: usize,
    /// 允许 `Warning` 预检结论。
    pub allow_warning: bool,
    /// 允许 `Blocked` 预检结论。
    pub allow_blocked: bool,
    /// 允许受保护配置档变更。
    pub allow_protected_change: bool,
    /// 允许核心 Mod 策略变更。
    pub allow_core_mod_change: bool,
    /// 允许默认/活跃配置档指针变更。
    pub allow_pointer_change: bool,
    /// 要求所有补丁或敏感变更具备审批备注。
    pub require_approval_notes: bool,
    /// 输出格式。
    pub format: ModProfileDeltaPatchStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// 审计链相邻跃迁摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreAuditTransition {
    /// 前驱序号。
    pub from_sequence: u64,
    /// 当前序号。
    pub to_sequence: u64,
    /// 前驱补丁 ID。
    pub from_patch_id: String,
    /// 当前补丁 ID。
    pub to_patch_id: String,
    /// `previous_snapshot_blake3_hex` 是否精确链接到前驱 `content_blake3_hex`。
    pub chain_linked: bool,
    /// 工作区是否保持一致。
    pub workspace_consistent: bool,
    /// 差异条目数。
    pub diff_entry_count: usize,
    /// 差异摘要。
    pub diff_blake3_hex: String,
}

/// `audit` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreAuditReport {
    /// 存储目录路径。
    pub store_dir: String,
    /// 审计是否通过。
    pub ok: bool,
    /// 审计快照总数。
    pub audited_snapshots: usize,
    /// 链跃迁明细。
    pub transitions: Vec<ModProfileDeltaPatchStoreAuditTransition>,
    /// 违规列表。
    pub violations: Vec<String>,
    /// 告警列表。
    pub warnings: Vec<String>,
}

/// `prune` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStorePruneOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 保留的历史快照数量。
    pub keep_history: usize,
    /// 保留的隔离文件数量。
    pub keep_quarantine: usize,
    /// 是否清理 `.tmp` 临时文件。
    pub remove_temp: bool,
    /// 是否清理 `.bak` 备份文件。
    pub remove_backup: bool,
    /// 是否为演练模式（默认 `true`，传 `--apply` 时为 `false`）。
    pub dry_run: bool,
    /// 输出格式。
    pub format: ModProfileDeltaPatchStoreOutputFormat,
    /// 可选输出文件路径。
    pub out_path: Option<PathBuf>,
}

/// `prune` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStorePruneReport {
    /// 存储目录路径。
    pub store_dir: String,
    /// 是否为演练模式。
    pub dry_run: bool,
    /// 保留的历史文件列表。
    pub kept_history: Vec<String>,
    /// 计划或已删除的历史文件列表。
    pub pruned_history: Vec<String>,
    /// 保留的隔离文件列表。
    pub kept_quarantine: Vec<String>,
    /// 计划或已删除的隔离文件列表。
    pub pruned_quarantine: Vec<String>,
    /// 计划或已删除的临时/备份文件列表。
    pub pruned_artifacts: Vec<String>,
    /// 实际删除的文件总数（演练模式为 0）。
    pub removed_count: usize,
    /// 计划删除的总字节数。
    pub reclaimed_bytes: u64,
}

// ============================================================================
// 核心离线子命令实现
// ============================================================================

/// 执行 `inspect` 子命令。
pub fn inspect_mod_profile_delta_patch_store_cli(
    options: &ModProfileDeltaPatchStoreInspectOptions,
) -> Result<ModProfileDeltaPatchStoreInspectReport, String> {
    let store_dir = &options.store_dir;
    if !store_dir.exists() {
        return Err(format!(
            "store directory does not exist: {}",
            store_dir.display()
        ));
    }
    if !store_dir.is_dir() {
        return Err(format!(
            "store path is not a directory: {}",
            store_dir.display()
        ));
    }

    let active_path = store_dir.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_exists = active_path.is_file();
    let mut active_ok = false;
    let mut active_summary = None;
    let mut active_error = None;
    let mut warnings = Vec::new();

    if active_exists {
        match load_and_validate_snapshot_file(&active_path) {
            Ok((snap, _)) => {
                active_ok = true;
                active_summary = Some(snap.summary());
            }
            Err(err) => {
                active_error = Some(err);
            }
        }
    }

    let mut history = Vec::new();
    let history_dir = store_dir.join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME);
    if history_dir.is_dir() {
        let mut names = list_dir_file_names(&history_dir)?;
        names.sort();
        for name in names {
            if !name.ends_with(".ron") && !name.ends_with(".json") {
                continue;
            }
            let path = history_dir.join(&name);
            let size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let file_sequence = parse_mod_profile_delta_patch_history_sequence(&name);
            match load_and_validate_snapshot_file(&path) {
                Ok((snap, _)) => {
                    if let Some(seq) = file_sequence
                        && seq != snap.sequence
                    {
                        history.push(ModProfileDeltaPatchStoreHistoryItem {
                            file_name: name,
                            file_sequence,
                            size_bytes,
                            ok: false,
                            summary: Some(snap.summary()),
                            error: Some(format!(
                                "filename sequence {seq} does not match snapshot.sequence {}",
                                snap.sequence
                            )),
                        });
                    } else {
                        history.push(ModProfileDeltaPatchStoreHistoryItem {
                            file_name: name,
                            file_sequence,
                            size_bytes,
                            ok: true,
                            summary: Some(snap.summary()),
                            error: None,
                        });
                    }
                }
                Err(err) => {
                    history.push(ModProfileDeltaPatchStoreHistoryItem {
                        file_name: name,
                        file_sequence,
                        size_bytes,
                        ok: false,
                        summary: None,
                        error: Some(err),
                    });
                }
            }
        }
    }

    let quarantine_files = list_quarantine_files(store_dir)?;
    let (temp_files, backup_files) = list_temp_and_backup_files(store_dir)?;

    if !quarantine_files.is_empty() {
        warnings.push(format!(
            "quarantine directory contains {} file(s)",
            quarantine_files.len()
        ));
    }
    if !temp_files.is_empty() {
        warnings.push(format!(
            "store contains {} leftover temporary file(s)",
            temp_files.len()
        ));
    }
    if !backup_files.is_empty() {
        warnings.push(format!(
            "store contains {} leftover backup file(s)",
            backup_files.len()
        ));
    }

    let any_corrupt = (active_exists && !active_ok) || history.iter().any(|h| !h.ok);
    let status = if any_corrupt {
        ModProfileDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !active_exists && history.is_empty() {
        ModProfileDeltaPatchStoreIntegrityStatus::Empty
    } else if !warnings.is_empty() {
        ModProfileDeltaPatchStoreIntegrityStatus::Degraded
    } else {
        ModProfileDeltaPatchStoreIntegrityStatus::Healthy
    };

    Ok(ModProfileDeltaPatchStoreInspectReport {
        store_dir: store_dir.display().to_string(),
        status,
        active_exists,
        active_ok,
        active_summary,
        active_error,
        history,
        quarantine_files,
        temp_files,
        backup_files,
        warnings,
    })
}

/// 执行 `verify` 子命令。
pub fn verify_mod_profile_delta_patch_store_cli(
    options: &ModProfileDeltaPatchStoreVerifyOptions,
) -> Result<ModProfileDeltaPatchStoreVerifyReport, String> {
    let store_dir = &options.store_dir;
    if !store_dir.exists() {
        return Err(format!(
            "store directory does not exist: {}",
            store_dir.display()
        ));
    }
    if !store_dir.is_dir() {
        return Err(format!(
            "store path is not a directory: {}",
            store_dir.display()
        ));
    }

    let mut file_checks = Vec::new();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    let active_path = store_dir.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let mut active_snap: Option<ModProfileDeltaPatchSnapshot> = None;
    if active_path.is_file() {
        let size_bytes = fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
        match load_and_validate_snapshot_file(&active_path) {
            Ok((snap, _)) => {
                file_checks.push(ModProfileDeltaPatchStoreFileCheck {
                    role: String::from("active"),
                    file_name: String::from(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME),
                    size_bytes,
                    ok: true,
                    sequence: Some(snap.sequence),
                    patch_id: Some(snap.patch_id.clone()),
                    content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                    error: None,
                });
                active_snap = Some(snap);
            }
            Err(err) => {
                errors.push(format!("active snapshot invalid: {err}"));
                file_checks.push(ModProfileDeltaPatchStoreFileCheck {
                    role: String::from("active"),
                    file_name: String::from(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME),
                    size_bytes,
                    ok: false,
                    sequence: None,
                    patch_id: None,
                    content_blake3_hex: None,
                    error: Some(err),
                });
            }
        }
    } else if options.require_active {
        errors.push(format!(
            "required active snapshot missing: {}",
            active_path.display()
        ));
    }

    let history_dir = store_dir.join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut valid_history: BTreeMap<u64, ModProfileDeltaPatchSnapshot> = BTreeMap::new();
    if history_dir.is_dir() {
        let mut names = list_dir_file_names(&history_dir)?;
        names.sort();
        for name in names {
            if !name.ends_with(".ron") && !name.ends_with(".json") {
                continue;
            }
            let path = history_dir.join(&name);
            let size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let parsed_seq = parse_mod_profile_delta_patch_history_sequence(&name);
            match load_and_validate_snapshot_file(&path) {
                Ok((snap, _)) => {
                    let mut file_err = None;
                    if let Some(expected_seq) = parsed_seq {
                        if expected_seq != snap.sequence {
                            file_err = Some(format!(
                                "history file '{name}' sequence {expected_seq} != snapshot.sequence {}",
                                snap.sequence
                            ));
                        }
                    } else if options.strict {
                        file_err = Some(format!(
                            "history file '{name}' does not match canonical naming seq_<20digits>.ron"
                        ));
                    }
                    if file_err.is_none() && valid_history.contains_key(&snap.sequence) {
                        file_err = Some(format!(
                            "duplicate history sequence {} in '{name}'",
                            snap.sequence
                        ));
                    }
                    if let Some(err_msg) = file_err {
                        errors.push(err_msg.clone());
                        file_checks.push(ModProfileDeltaPatchStoreFileCheck {
                            role: String::from("history"),
                            file_name: name,
                            size_bytes,
                            ok: false,
                            sequence: Some(snap.sequence),
                            patch_id: Some(snap.patch_id.clone()),
                            content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                            error: Some(err_msg),
                        });
                    } else {
                        file_checks.push(ModProfileDeltaPatchStoreFileCheck {
                            role: String::from("history"),
                            file_name: name,
                            size_bytes,
                            ok: true,
                            sequence: Some(snap.sequence),
                            patch_id: Some(snap.patch_id.clone()),
                            content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                            error: None,
                        });
                        valid_history.insert(snap.sequence, snap);
                    }
                }
                Err(err) => {
                    errors.push(format!("history file '{name}' invalid: {err}"));
                    file_checks.push(ModProfileDeltaPatchStoreFileCheck {
                        role: String::from("history"),
                        file_name: name,
                        size_bytes,
                        ok: false,
                        sequence: parsed_seq,
                        patch_id: None,
                        content_blake3_hex: None,
                        error: Some(err),
                    });
                }
            }
        }
    }

    if let (Some(active), Some((&latest_seq, latest_hist))) =
        (&active_snap, valid_history.last_key_value())
        && (active.sequence != latest_seq
            || active.content_blake3_hex != latest_hist.content_blake3_hex)
    {
        errors.push(format!(
            "active snapshot (seq={}, digest={}) diverges from latest history (seq={}, digest={})",
            active.sequence, active.content_blake3_hex, latest_seq, latest_hist.content_blake3_hex
        ));
    }

    let check_contiguous = options.strict || options.require_contiguous_sequence;
    let check_chain = options.strict || options.require_chain;
    let mut prev_entry: Option<(u64, &ModProfileDeltaPatchSnapshot)> = None;
    for (&seq, snap) in &valid_history {
        if let Some((prev_seq, prev_snap)) = prev_entry {
            if check_contiguous && seq != prev_seq.saturating_add(1) {
                errors.push(format!(
                    "non-contiguous history sequence: expected {}, got {seq}",
                    prev_seq.saturating_add(1)
                ));
            }
            if check_chain {
                match &snap.previous_snapshot_blake3_hex {
                    Some(prev_hex) if prev_hex == &prev_snap.content_blake3_hex => {}
                    Some(prev_hex) => {
                        errors.push(format!(
                            "chain break at sequence {seq}: previous_snapshot_blake3_hex={prev_hex}, expected {}",
                            prev_snap.content_blake3_hex
                        ));
                    }
                    None => {
                        errors.push(format!(
                            "chain break at sequence {seq}: previous_snapshot_blake3_hex is None (expected {})",
                            prev_snap.content_blake3_hex
                        ));
                    }
                }
            }
        }
        prev_entry = Some((seq, snap));
    }

    let quarantine_files = list_quarantine_files(store_dir)?;
    let (temp_files, backup_files) = list_temp_and_backup_files(store_dir)?;

    if !quarantine_files.is_empty() {
        let msg = format!(
            "quarantine directory contains {} file(s)",
            quarantine_files.len()
        );
        if options.strict {
            errors.push(msg);
        } else {
            warnings.push(msg);
        }
    }
    if !temp_files.is_empty() {
        let msg = format!(
            "store contains {} leftover temporary file(s)",
            temp_files.len()
        );
        if options.strict {
            errors.push(msg);
        } else {
            warnings.push(msg);
        }
    }
    if !backup_files.is_empty() {
        let msg = format!(
            "store contains {} leftover backup file(s)",
            backup_files.len()
        );
        if options.strict {
            errors.push(msg);
        } else {
            warnings.push(msg);
        }
    }

    let checked_files = file_checks.len();
    let passed_files = file_checks.iter().filter(|c| c.ok).count();
    let failed_files = checked_files.saturating_sub(passed_files);
    let ok = errors.is_empty();
    let status = if !ok {
        ModProfileDeltaPatchStoreIntegrityStatus::Corrupted
    } else if checked_files == 0 {
        ModProfileDeltaPatchStoreIntegrityStatus::Empty
    } else if !warnings.is_empty() {
        ModProfileDeltaPatchStoreIntegrityStatus::Degraded
    } else {
        ModProfileDeltaPatchStoreIntegrityStatus::Healthy
    };

    Ok(ModProfileDeltaPatchStoreVerifyReport {
        store_dir: store_dir.display().to_string(),
        ok,
        status,
        checked_files,
        passed_files,
        failed_files,
        file_checks,
        quarantine_count: quarantine_files.len(),
        temp_file_count: temp_files.len(),
        backup_file_count: backup_files.len(),
        errors,
        warnings,
    })
}

/// 计算两条补丁快照间的确定性差异与域分离 BLAKE3 摘要。
#[must_use]
pub fn compute_mod_profile_delta_patch_diff(
    from: &ModProfileDeltaPatchSnapshot,
    to: &ModProfileDeltaPatchSnapshot,
) -> (Vec<ModProfileDeltaPatchDiffEntry>, String) {
    let mut entries = Vec::new();

    diff_opt_field(
        &mut entries,
        "default_profile_delta",
        from.default_profile_delta
            .as_ref()
            .map(|d| format!("{}->{}", d.before, d.after)),
        to.default_profile_delta
            .as_ref()
            .map(|d| format!("{}->{}", d.before, d.after)),
    );
    diff_opt_field(
        &mut entries,
        "active_profile_delta",
        from.active_profile_delta
            .as_ref()
            .map(|d| format!("{}->{}", d.before, d.after)),
        to.active_profile_delta
            .as_ref()
            .map(|d| format!("{}->{}", d.before, d.after)),
    );

    let profile_keys: BTreeSet<&str> = from
        .profile_deltas
        .keys()
        .chain(to.profile_deltas.keys())
        .map(String::as_str)
        .collect();
    for key in profile_keys {
        let lhs = from.profile_deltas.get(key);
        let rhs = to.profile_deltas.get(key);
        match (lhs, rhs) {
            (None, Some(r)) => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("profile_deltas.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Added,
                before: None,
                after: Some(describe_profile_change(r)),
            }),
            (Some(l), None) => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("profile_deltas.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Removed,
                before: Some(describe_profile_change(l)),
                after: None,
            }),
            (Some(l), Some(r)) if l != r => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("profile_deltas.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Modified,
                before: Some(describe_profile_change(l)),
                after: Some(describe_profile_change(r)),
            }),
            _ => {}
        }
    }

    let core_keys: BTreeSet<&str> = from
        .core_mod_deltas
        .keys()
        .chain(to.core_mod_deltas.keys())
        .map(String::as_str)
        .collect();
    for key in core_keys {
        let lhs = from.core_mod_deltas.get(key);
        let rhs = to.core_mod_deltas.get(key);
        match (lhs, rhs) {
            (None, Some(r)) => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("core_mod_deltas.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Added,
                before: None,
                after: Some(r.kind.as_str().to_owned()),
            }),
            (Some(l), None) => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("core_mod_deltas.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Removed,
                before: Some(l.kind.as_str().to_owned()),
                after: None,
            }),
            (Some(l), Some(r)) if l != r => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("core_mod_deltas.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Modified,
                before: Some(l.kind.as_str().to_owned()),
                after: Some(r.kind.as_str().to_owned()),
            }),
            _ => {}
        }
    }

    let note_keys: BTreeSet<&str> = from
        .approval_notes
        .keys()
        .chain(to.approval_notes.keys())
        .map(String::as_str)
        .collect();
    for key in note_keys {
        let lhs = from.approval_notes.get(key);
        let rhs = to.approval_notes.get(key);
        match (lhs, rhs) {
            (None, Some(r)) => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("approval_notes.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Added,
                before: None,
                after: Some(r.clone()),
            }),
            (Some(l), None) => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("approval_notes.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Removed,
                before: Some(l.clone()),
                after: None,
            }),
            (Some(l), Some(r)) if l != r => entries.push(ModProfileDeltaPatchDiffEntry {
                key: format!("approval_notes.{key}"),
                kind: ModProfileDeltaPatchDiffKind::Modified,
                before: Some(l.clone()),
                after: Some(r.clone()),
            }),
            _ => {}
        }
    }

    if from.preflight_audit.verdict != to.preflight_audit.verdict {
        entries.push(ModProfileDeltaPatchDiffEntry {
            key: String::from("preflight_audit.verdict"),
            kind: ModProfileDeltaPatchDiffKind::Modified,
            before: Some(from.preflight_audit.verdict.as_str().to_owned()),
            after: Some(to.preflight_audit.verdict.as_str().to_owned()),
        });
    }

    entries.sort_by(|a, b| a.key.cmp(&b.key));
    let canonical = serialize_diff_hash_view_ron(
        from.sequence,
        to.sequence,
        &from.patch_id,
        &to.patch_id,
        &entries,
    );
    let diff_blake3_hex = compute_domain_digest_hex(
        MOD_PROFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        canonical.as_bytes(),
    );
    (entries, diff_blake3_hex)
}

fn diff_opt_field(
    entries: &mut Vec<ModProfileDeltaPatchDiffEntry>,
    key: &str,
    lhs: Option<String>,
    rhs: Option<String>,
) {
    match (lhs, rhs) {
        (None, Some(r)) => entries.push(ModProfileDeltaPatchDiffEntry {
            key: key.to_owned(),
            kind: ModProfileDeltaPatchDiffKind::Added,
            before: None,
            after: Some(r),
        }),
        (Some(l), None) => entries.push(ModProfileDeltaPatchDiffEntry {
            key: key.to_owned(),
            kind: ModProfileDeltaPatchDiffKind::Removed,
            before: Some(l),
            after: None,
        }),
        (Some(l), Some(r)) if l != r => entries.push(ModProfileDeltaPatchDiffEntry {
            key: key.to_owned(),
            kind: ModProfileDeltaPatchDiffKind::Modified,
            before: Some(l),
            after: Some(r),
        }),
        _ => {}
    }
}

fn describe_profile_change(change: &ModProfileDeltaProfileChange) -> String {
    let before_mods = change.before.as_ref().map_or(0, |r| r.mods.len());
    let after_mods = change.after.as_ref().map_or(0, |r| r.mods.len());
    let protection = change
        .after
        .as_ref()
        .or(change.before.as_ref())
        .map_or("Standard", |r| r.protection.as_str());
    format!(
        "kind={},protection={protection},mods={before_mods}->{after_mods}",
        change.kind.as_str()
    )
}

/// 执行 `diff` 子命令。
pub fn diff_mod_profile_delta_patch_store_cli(
    options: &ModProfileDeltaPatchStoreDiffOptions,
) -> Result<ModProfileDeltaPatchStoreDiffReport, String> {
    let (from_snap, to_snap) = resolve_diff_pair(
        &options.store_dir,
        options.from.as_deref(),
        options.to.as_deref(),
    )?;

    let (entries, diff_blake3_hex) = compute_mod_profile_delta_patch_diff(&from_snap, &to_snap);
    let mut policy_violations = Vec::new();

    if options.fail_on_protected_change {
        let protected = to_snap.touched_protected_profiles();
        if !protected.is_empty() {
            policy_violations.push(format!(
                "target patch '{}' touches protected profile(s): {}",
                to_snap.patch_id,
                protected.join(", ")
            ));
        }
    }
    if options.fail_on_core_mod_change && !to_snap.core_mod_deltas.is_empty() {
        policy_violations.push(format!(
            "target patch '{}' modifies {} core mod(s)",
            to_snap.patch_id,
            to_snap.core_mod_deltas.len()
        ));
    }
    if options.fail_on_pointer_change
        && (to_snap.default_profile_delta.is_some() || to_snap.active_profile_delta.is_some())
    {
        policy_violations.push(format!(
            "target patch '{}' changes default/active profile pointer",
            to_snap.patch_id
        ));
    }
    if options.fail_on_blocked
        && to_snap.preflight_audit.verdict == ModProfileDeltaPreflightVerdict::Blocked
    {
        policy_violations.push(format!(
            "target patch '{}' has Blocked preflight verdict",
            to_snap.patch_id
        ));
    }

    Ok(ModProfileDeltaPatchStoreDiffReport {
        store_dir: options.store_dir.display().to_string(),
        from_sequence: from_snap.sequence,
        to_sequence: to_snap.sequence,
        from_patch_id: from_snap.patch_id,
        to_patch_id: to_snap.patch_id,
        from_content_blake3_hex: from_snap.content_blake3_hex,
        to_content_blake3_hex: to_snap.content_blake3_hex,
        entries,
        diff_blake3_hex,
        policy_ok: policy_violations.is_empty(),
        policy_violations,
    })
}

fn resolve_diff_pair(
    store_dir: &Path,
    from_spec: Option<&str>,
    to_spec: Option<&str>,
) -> Result<(ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchSnapshot), String> {
    if let (Some(f), Some(t)) = (from_spec, to_spec) {
        let from_snap = resolve_single_snapshot(store_dir, f)?;
        let to_snap = resolve_single_snapshot(store_dir, t)?;
        return Ok((from_snap, to_snap));
    }

    let history = load_valid_history_ordered(store_dir)?;
    let active_path = store_dir.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active = if active_path.is_file() {
        Some(load_and_validate_snapshot_file(&active_path)?.0)
    } else {
        None
    };

    let to_snap = match to_spec {
        Some(spec) => resolve_single_snapshot(store_dir, spec)?,
        None => {
            if let Some(act) = active {
                act
            } else if let Some((_, last)) = history.last_key_value() {
                last.clone()
            } else {
                return Err(String::from(
                    "store contains no snapshots to diff (provide --from and --to)",
                ));
            }
        }
    };

    let from_snap = match from_spec {
        Some(spec) => resolve_single_snapshot(store_dir, spec)?,
        None => {
            if let Some((_, prev)) = history.range(..to_snap.sequence).next_back() {
                prev.clone()
            } else if let Some((_, first)) = history.first_key_value() {
                first.clone()
            } else {
                to_snap.clone()
            }
        }
    };

    Ok((from_snap, to_snap))
}

fn resolve_single_snapshot(
    store_dir: &Path,
    spec: &str,
) -> Result<ModProfileDeltaPatchSnapshot, String> {
    if spec == "active" {
        let active_path = store_dir.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
        return Ok(load_and_validate_snapshot_file(&active_path)?.0);
    }
    if let Ok(seq) = spec.parse::<u64>() {
        let hist_path = store_dir
            .join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_profile_delta_patch_history_file_name(seq));
        if hist_path.is_file() {
            return Ok(load_and_validate_snapshot_file(&hist_path)?.0);
        }
        return Err(format!(
            "history snapshot for sequence {seq} not found at {}",
            hist_path.display()
        ));
    }
    let path = Path::new(spec);
    if path.is_file() {
        return Ok(load_and_validate_snapshot_file(path)?.0);
    }
    let rel = store_dir.join(spec);
    if rel.is_file() {
        return Ok(load_and_validate_snapshot_file(&rel)?.0);
    }
    Err(format!("unable to resolve snapshot specifier '{spec}'"))
}

/// 执行 `audit` 子命令。
pub fn audit_mod_profile_delta_patch_store_cli(
    options: &ModProfileDeltaPatchStoreAuditOptions,
) -> Result<ModProfileDeltaPatchStoreAuditReport, String> {
    let store_dir = &options.store_dir;
    if !store_dir.exists() || !store_dir.is_dir() {
        return Err(format!(
            "store directory does not exist or is not a directory: {}",
            store_dir.display()
        ));
    }

    let mut ordered = load_valid_history_ordered(store_dir)?;
    let active_path = store_dir.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let (active, _) = load_and_validate_snapshot_file(&active_path)?;
        ordered.entry(active.sequence).or_insert(active);
    }

    let mut violations = Vec::new();
    let mut warnings = Vec::new();
    let mut transitions = Vec::new();

    if ordered.is_empty() {
        warnings.push(String::from("store contains no snapshots to audit"));
    }

    let mut prev: Option<&ModProfileDeltaPatchSnapshot> = None;
    for snap in ordered.values() {
        if snap.preflight_audit.verdict == ModProfileDeltaPreflightVerdict::Blocked
            && !options.allow_blocked
        {
            violations.push(format!(
                "seq {} ('{}'): preflight verdict is Blocked",
                snap.sequence, snap.patch_id
            ));
        }
        if snap.preflight_audit.verdict == ModProfileDeltaPreflightVerdict::Warning
            && !options.allow_warning
        {
            let msg = format!(
                "seq {} ('{}'): preflight verdict is Warning",
                snap.sequence, snap.patch_id
            );
            if options.strict {
                violations.push(msg);
            } else {
                warnings.push(msg);
            }
        }
        if usize::try_from(snap.stats.total_changes).unwrap_or(usize::MAX) > options.max_deltas {
            violations.push(format!(
                "seq {} ('{}'): total_changes {} exceeds max_deltas {}",
                snap.sequence, snap.patch_id, snap.stats.total_changes, options.max_deltas
            ));
        }
        if snap.preflight_audit.findings.len() > options.max_findings {
            violations.push(format!(
                "seq {} ('{}'): audit findings {} exceeds max_findings {}",
                snap.sequence,
                snap.patch_id,
                snap.preflight_audit.findings.len(),
                options.max_findings
            ));
        }

        let protected = snap.touched_protected_profiles();
        let has_sensitive = !protected.is_empty()
            || !snap.core_mod_deltas.is_empty()
            || snap.default_profile_delta.is_some()
            || snap.active_profile_delta.is_some();

        if !protected.is_empty() && !options.allow_protected_change {
            violations.push(format!(
                "seq {} ('{}'): touches protected profile(s) [{}]",
                snap.sequence,
                snap.patch_id,
                protected.join(", ")
            ));
        }
        if !snap.core_mod_deltas.is_empty() && !options.allow_core_mod_change {
            violations.push(format!(
                "seq {} ('{}'): modifies {} core mod(s)",
                snap.sequence,
                snap.patch_id,
                snap.core_mod_deltas.len()
            ));
        }
        if (snap.default_profile_delta.is_some() || snap.active_profile_delta.is_some())
            && !options.allow_pointer_change
        {
            violations.push(format!(
                "seq {} ('{}'): modifies default/active profile pointer",
                snap.sequence, snap.patch_id
            ));
        }
        if (options.require_approval_notes || (options.strict && has_sensitive))
            && snap.approval_notes.is_empty()
        {
            violations.push(format!(
                "seq {} ('{}'): missing required approval_notes",
                snap.sequence, snap.patch_id
            ));
        }

        if let Some(prev_snap) = prev {
            let chain_linked = snap
                .previous_snapshot_blake3_hex
                .as_deref()
                .is_some_and(|h| h == prev_snap.content_blake3_hex);
            let workspace_consistent = snap.workspace_id == prev_snap.workspace_id;
            let (entries, diff_hex) = compute_mod_profile_delta_patch_diff(prev_snap, snap);
            if !chain_linked {
                violations.push(format!(
                    "chain break from seq {} to seq {}: previous_snapshot_blake3_hex mismatch",
                    prev_snap.sequence, snap.sequence
                ));
            }
            if !workspace_consistent {
                violations.push(format!(
                    "workspace drift from seq {} ('{}') to seq {} ('{}')",
                    prev_snap.sequence, prev_snap.workspace_id, snap.sequence, snap.workspace_id
                ));
            }
            transitions.push(ModProfileDeltaPatchStoreAuditTransition {
                from_sequence: prev_snap.sequence,
                to_sequence: snap.sequence,
                from_patch_id: prev_snap.patch_id.clone(),
                to_patch_id: snap.patch_id.clone(),
                chain_linked,
                workspace_consistent,
                diff_entry_count: entries.len(),
                diff_blake3_hex: diff_hex,
            });
        }
        prev = Some(snap);
    }

    Ok(ModProfileDeltaPatchStoreAuditReport {
        store_dir: store_dir.display().to_string(),
        ok: violations.is_empty(),
        audited_snapshots: ordered.len(),
        transitions,
        violations,
        warnings,
    })
}

/// 执行 `prune` 子命令（默认演练模式，传 `dry_run = false` 时执行实际删除）。
pub fn prune_mod_profile_delta_patch_store_cli(
    options: &ModProfileDeltaPatchStorePruneOptions,
) -> Result<ModProfileDeltaPatchStorePruneReport, String> {
    if options.keep_history > MOD_PROFILE_DELTA_PATCH_MAX_HISTORY_LIMIT {
        return Err(format!(
            "keep_history {} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_HISTORY_LIMIT}",
            options.keep_history
        ));
    }
    if options.keep_quarantine > MOD_PROFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(format!(
            "keep_quarantine {} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT}",
            options.keep_quarantine
        ));
    }

    let store_dir = &options.store_dir;
    if !store_dir.exists() || !store_dir.is_dir() {
        return Err(format!(
            "store directory does not exist or is not a directory: {}",
            store_dir.display()
        ));
    }

    let active_path = store_dir.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_sequence = if active_path.is_file() {
        load_and_validate_snapshot_file(&active_path)
            .ok()
            .map(|(s, _)| s.sequence)
    } else {
        None
    };

    let mut kept_history = Vec::new();
    let mut pruned_history = Vec::new();
    let mut reclaimed_bytes: u64 = 0;
    let mut removed_count: usize = 0;

    let history_dir = store_dir.join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME);
    if history_dir.is_dir() {
        let mut names = list_dir_file_names(&history_dir)?;
        names.sort();
        let ron_names: Vec<String> = names
            .into_iter()
            .filter(|n| n.ends_with(".ron") || n.ends_with(".json"))
            .collect();
        let total = ron_names.len();
        let drop_count = total.saturating_sub(options.keep_history);
        for (idx, name) in ron_names.into_iter().enumerate() {
            let is_active_seq = active_sequence.is_some_and(|seq| {
                parse_mod_profile_delta_patch_history_sequence(&name) == Some(seq)
            });
            if idx < drop_count && !is_active_seq {
                let path = history_dir.join(&name);
                let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                reclaimed_bytes = reclaimed_bytes.saturating_add(size);
                if !options.dry_run {
                    fs::remove_file(&path)
                        .map_err(|err| format!("failed to remove {}: {err}", path.display()))?;
                    removed_count = removed_count.saturating_add(1);
                }
                pruned_history.push(name);
            } else {
                kept_history.push(name);
            }
        }
    }

    let mut kept_quarantine = Vec::new();
    let mut pruned_quarantine = Vec::new();
    let quarantine_dir = store_dir.join(MOD_PROFILE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    if quarantine_dir.is_dir() {
        let mut names = list_dir_file_names(&quarantine_dir)?;
        names.sort();
        let drop_count = names.len().saturating_sub(options.keep_quarantine);
        for (idx, name) in names.into_iter().enumerate() {
            if idx < drop_count {
                let path = quarantine_dir.join(&name);
                let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                reclaimed_bytes = reclaimed_bytes.saturating_add(size);
                if !options.dry_run {
                    fs::remove_file(&path)
                        .map_err(|err| format!("failed to remove {}: {err}", path.display()))?;
                    removed_count = removed_count.saturating_add(1);
                }
                pruned_quarantine.push(name);
            } else {
                kept_quarantine.push(name);
            }
        }
    }

    let mut pruned_artifacts = Vec::new();
    let (temp_files, backup_files) = list_temp_and_backup_files(store_dir)?;
    if options.remove_temp {
        for rel in temp_files {
            let path = store_dir.join(&rel);
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            reclaimed_bytes = reclaimed_bytes.saturating_add(size);
            if !options.dry_run {
                fs::remove_file(&path)
                    .map_err(|err| format!("failed to remove {}: {err}", path.display()))?;
                removed_count = removed_count.saturating_add(1);
            }
            pruned_artifacts.push(rel);
        }
    }
    if options.remove_backup {
        for rel in backup_files {
            let path = store_dir.join(&rel);
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            reclaimed_bytes = reclaimed_bytes.saturating_add(size);
            if !options.dry_run {
                fs::remove_file(&path)
                    .map_err(|err| format!("failed to remove {}: {err}", path.display()))?;
                removed_count = removed_count.saturating_add(1);
            }
            pruned_artifacts.push(rel);
        }
    }

    Ok(ModProfileDeltaPatchStorePruneReport {
        store_dir: store_dir.display().to_string(),
        dry_run: options.dry_run,
        kept_history,
        pruned_history,
        kept_quarantine,
        pruned_quarantine,
        pruned_artifacts,
        removed_count,
        reclaimed_bytes,
    })
}

// ============================================================================
// 顶层子命令路由与参数解析
// ============================================================================

/// Hub 顶层 `mod-profile-delta-patch-store` 子命令入口。
pub fn run_mod_profile_delta_patch_store_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some((action, rest)) = args.split_first() else {
        return Err(io_format_err(
            "MOD_PROFILE_DELTA_PATCH_STORE_USAGE",
            ModProfileDeltaPatchStoreOutputFormat::Text,
            &subcommand_usage_text(),
        ));
    };

    match action.as_str() {
        "-h" | "--help" | "help" => Ok(subcommand_usage_text()),
        "inspect" => run_inspect_cli(rest),
        "verify" => run_verify_cli(rest),
        "diff" => run_diff_cli(rest),
        "audit" => run_audit_cli(rest),
        "prune" => run_prune_cli(rest),
        other => Err(io_format_err(
            "MOD_PROFILE_DELTA_PATCH_STORE_UNKNOWN_ACTION",
            ModProfileDeltaPatchStoreOutputFormat::Text,
            &format!(
                "unknown mod-profile-delta-patch-store action '{other}'\n\n{}",
                subcommand_usage_text()
            ),
        )),
    }
}

fn subcommand_usage_text() -> String {
    String::from(
        "Usage:\n  \
unbound-engine-hub mod-profile-delta-patch-store inspect <store_dir> [--format text|json|ron | --json | --ron] [--out <path>]\n  \
unbound-engine-hub mod-profile-delta-patch-store verify <store_dir> [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--format text|json|ron | --json | --ron] [--out <path>]\n  \
unbound-engine-hub mod-profile-delta-patch-store diff <store_dir> [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-protected-change] [--fail-on-core-mod-change] [--fail-on-pointer-change] [--fail-on-blocked] [--format text|json|ron | --json | --ron] [--out <path>]\n  \
unbound-engine-hub mod-profile-delta-patch-store audit <store_dir> [--strict] [--max-deltas <n>] [--max-findings <n>] [--allow-warning] [--allow-blocked] [--allow-protected-change] [--allow-core-mod-change] [--allow-pointer-change] [--require-approval-notes] [--format text|json|ron | --json | --ron] [--out <path>]\n  \
unbound-engine-hub mod-profile-delta-patch-store prune <store_dir> [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron | --json | --ron] [--out <path>]",
    )
}

fn parse_format_value(raw: &str) -> Result<ModProfileDeltaPatchStoreOutputFormat, String> {
    match raw {
        "text" => Ok(ModProfileDeltaPatchStoreOutputFormat::Text),
        "json" => Ok(ModProfileDeltaPatchStoreOutputFormat::Json),
        "ron" => Ok(ModProfileDeltaPatchStoreOutputFormat::Ron),
        other => Err(format!(
            "unsupported --format '{other}' (expected text, json, or ron)"
        )),
    }
}

fn run_inspect_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = ModProfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => format = ModProfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModProfileDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--format requires a value",
                    ));
                };
                format = parse_format_value(val).map_err(|e| {
                    io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR", format, &e)
                })?;
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--out requires a path",
                    ));
                };
                out_path = Some(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(io_format_err(
                    "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                    format,
                    &format!("unknown flag for inspect: '{flag}'"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("unexpected extra positional argument: '{positional}'"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(io_format_err(
            "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
            format,
            "missing required <store_dir> argument",
        ));
    };

    let options = ModProfileDeltaPatchStoreInspectOptions {
        store_dir,
        format,
        out_path: out_path.clone(),
    };
    let report = inspect_mod_profile_delta_patch_store_cli(&options)
        .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    let rendered = render_inspect_report(&report, format);
    if let Some(path) = &out_path {
        write_file_atomic(path, rendered.as_bytes())
            .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    }
    Ok(rendered)
}

fn run_verify_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut require_active = false;
    let mut require_contiguous_sequence = false;
    let mut require_chain = false;
    let mut format = ModProfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--strict" => strict = true,
            "--require-active" => require_active = true,
            "--require-contiguous-sequence" => require_contiguous_sequence = true,
            "--require-chain" => require_chain = true,
            "--json" => format = ModProfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModProfileDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--format requires a value",
                    ));
                };
                format = parse_format_value(val).map_err(|e| {
                    io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR", format, &e)
                })?;
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--out requires a path",
                    ));
                };
                out_path = Some(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(io_format_err(
                    "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                    format,
                    &format!("unknown flag for verify: '{flag}'"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("unexpected extra positional argument: '{positional}'"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(io_format_err(
            "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
            format,
            "missing required <store_dir> argument",
        ));
    };

    let options = ModProfileDeltaPatchStoreVerifyOptions {
        store_dir,
        strict,
        require_active,
        require_contiguous_sequence,
        require_chain,
        format,
        out_path: out_path.clone(),
    };
    let report = verify_mod_profile_delta_patch_store_cli(&options)
        .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    let rendered = render_verify_report(&report, format);
    if let Some(path) = &out_path {
        write_file_atomic(path, rendered.as_bytes())
            .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    }
    if !report.ok {
        return Err(HubError::ModProfileDeltaPatchStoreVerifyFailed {
            code: "MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }
    Ok(rendered)
}

fn run_diff_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut fail_on_protected_change = false;
    let mut fail_on_core_mod_change = false;
    let mut fail_on_pointer_change = false;
    let mut fail_on_blocked = false;
    let mut format = ModProfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--from requires a value",
                    ));
                };
                from = Some(val.clone());
            }
            "--to" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--to requires a value",
                    ));
                };
                to = Some(val.clone());
            }
            "--fail-on-protected-change" => fail_on_protected_change = true,
            "--fail-on-core-mod-change" => fail_on_core_mod_change = true,
            "--fail-on-pointer-change" => fail_on_pointer_change = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--json" => format = ModProfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModProfileDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--format requires a value",
                    ));
                };
                format = parse_format_value(val).map_err(|e| {
                    io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR", format, &e)
                })?;
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--out requires a path",
                    ));
                };
                out_path = Some(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(io_format_err(
                    "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                    format,
                    &format!("unknown flag for diff: '{flag}'"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("unexpected extra positional argument: '{positional}'"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(io_format_err(
            "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
            format,
            "missing required <store_dir> argument",
        ));
    };

    let options = ModProfileDeltaPatchStoreDiffOptions {
        store_dir,
        from,
        to,
        fail_on_protected_change,
        fail_on_core_mod_change,
        fail_on_pointer_change,
        fail_on_blocked,
        format,
        out_path: out_path.clone(),
    };
    let report = diff_mod_profile_delta_patch_store_cli(&options)
        .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_DIFF_ERROR", format, &e))?;
    let rendered = render_diff_report(&report, format);
    if let Some(path) = &out_path {
        write_file_atomic(path, rendered.as_bytes())
            .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    }
    if !report.policy_ok {
        return Err(HubError::ModProfileDeltaPatchStoreAuditViolation {
            code: "MOD_PROFILE_DELTA_PATCH_STORE_DIFF_POLICY_VIOLATION",
            report: rendered,
        });
    }
    Ok(rendered)
}

fn run_audit_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut max_deltas = MOD_PROFILE_DELTA_PATCH_MAX_DELTAS;
    let mut max_findings = MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS;
    let mut allow_warning = false;
    let mut allow_blocked = false;
    let mut allow_protected_change = false;
    let mut allow_core_mod_change = false;
    let mut allow_pointer_change = false;
    let mut require_approval_notes = false;
    let mut format = ModProfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--strict" => strict = true,
            "--allow-warning" => allow_warning = true,
            "--allow-blocked" => allow_blocked = true,
            "--allow-protected-change" => allow_protected_change = true,
            "--allow-core-mod-change" => allow_core_mod_change = true,
            "--allow-pointer-change" => allow_pointer_change = true,
            "--require-approval-notes" => require_approval_notes = true,
            "--max-deltas" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--max-deltas requires a number",
                    ));
                };
                max_deltas = val.parse::<usize>().map_err(|_| {
                    io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("invalid --max-deltas value '{val}'"),
                    )
                })?;
            }
            "--max-findings" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--max-findings requires a number",
                    ));
                };
                max_findings = val.parse::<usize>().map_err(|_| {
                    io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("invalid --max-findings value '{val}'"),
                    )
                })?;
            }
            "--json" => format = ModProfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModProfileDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--format requires a value",
                    ));
                };
                format = parse_format_value(val).map_err(|e| {
                    io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR", format, &e)
                })?;
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--out requires a path",
                    ));
                };
                out_path = Some(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(io_format_err(
                    "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                    format,
                    &format!("unknown flag for audit: '{flag}'"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("unexpected extra positional argument: '{positional}'"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(io_format_err(
            "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
            format,
            "missing required <store_dir> argument",
        ));
    };

    let verify_report =
        verify_mod_profile_delta_patch_store_cli(&ModProfileDeltaPatchStoreVerifyOptions {
            store_dir: store_dir.clone(),
            strict: false,
            require_active: false,
            require_contiguous_sequence: false,
            require_chain: false,
            format,
            out_path: None,
        })
        .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    if !verify_report.ok {
        let rendered = render_verify_report(&verify_report, format);
        if let Some(path) = &out_path {
            write_file_atomic(path, rendered.as_bytes())
                .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
        }
        return Err(HubError::ModProfileDeltaPatchStoreVerifyFailed {
            code: "MOD_PROFILE_DELTA_PATCH_STORE_VERIFY_FAILED",
            report: rendered,
        });
    }

    let options = ModProfileDeltaPatchStoreAuditOptions {
        store_dir,
        strict,
        max_deltas,
        max_findings,
        allow_warning,
        allow_blocked,
        allow_protected_change,
        allow_core_mod_change,
        allow_pointer_change,
        require_approval_notes,
        format,
        out_path: out_path.clone(),
    };
    let report = audit_mod_profile_delta_patch_store_cli(&options)
        .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    let rendered = render_audit_report(&report, format);
    if let Some(path) = &out_path {
        write_file_atomic(path, rendered.as_bytes())
            .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    }
    if !report.ok {
        return Err(HubError::ModProfileDeltaPatchStoreAuditViolation {
            code: "MOD_PROFILE_DELTA_PATCH_STORE_AUDIT_VIOLATION",
            report: rendered,
        });
    }
    Ok(rendered)
}

fn run_prune_cli(args: &[String]) -> Result<String, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut keep_history = MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut keep_quarantine = MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut remove_temp = false;
    let mut remove_backup = false;
    let mut dry_run = true;
    let mut format = ModProfileDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keep-history" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--keep-history requires a number",
                    ));
                };
                keep_history = val.parse::<usize>().map_err(|_| {
                    io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("invalid --keep-history value '{val}'"),
                    )
                })?;
            }
            "--keep-quarantine" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--keep-quarantine requires a number",
                    ));
                };
                keep_quarantine = val.parse::<usize>().map_err(|_| {
                    io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("invalid --keep-quarantine value '{val}'"),
                    )
                })?;
            }
            "--remove-temp" => remove_temp = true,
            "--remove-backup" => remove_backup = true,
            "--apply" => dry_run = false,
            "--dry-run" => dry_run = true,
            "--json" => format = ModProfileDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModProfileDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--format requires a value",
                    ));
                };
                format = parse_format_value(val).map_err(|e| {
                    io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR", format, &e)
                })?;
            }
            "--out" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        "--out requires a path",
                    ));
                };
                out_path = Some(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(io_format_err(
                    "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                    format,
                    &format!("unknown flag for prune: '{flag}'"),
                ));
            }
            positional => {
                if store_dir.is_some() {
                    return Err(io_format_err(
                        "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
                        format,
                        &format!("unexpected extra positional argument: '{positional}'"),
                    ));
                }
                store_dir = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(io_format_err(
            "MOD_PROFILE_DELTA_PATCH_STORE_ARG_ERROR",
            format,
            "missing required <store_dir> argument",
        ));
    };

    let options = ModProfileDeltaPatchStorePruneOptions {
        store_dir,
        keep_history,
        keep_quarantine,
        remove_temp,
        remove_backup,
        dry_run,
        format,
        out_path: out_path.clone(),
    };
    let report = prune_mod_profile_delta_patch_store_cli(&options)
        .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    let rendered = render_prune_report(&report, format);
    if let Some(path) = &out_path {
        write_file_atomic(path, rendered.as_bytes())
            .map_err(|e| io_format_err("MOD_PROFILE_DELTA_PATCH_STORE_IO_ERROR", format, &e))?;
    }
    Ok(rendered)
}

fn io_format_err(
    code: &'static str,
    format: ModProfileDeltaPatchStoreOutputFormat,
    message: &str,
) -> HubError {
    let report = match format {
        ModProfileDeltaPatchStoreOutputFormat::Json => format!(
            "{{\"schema_version\":{MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\"ok\":false,\"error_code\":\"{}\",\"message\":\"{}\"}}",
            escape_json(code),
            escape_json(message),
        ),
        ModProfileDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    schema_version: {MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    ok: false,\n    error_code: \"{}\",\n    message: \"{}\",\n)",
            escape_ron_str(code),
            escape_ron_str(message),
        ),
        ModProfileDeltaPatchStoreOutputFormat::Text => format!("error[{code}]: {message}"),
    };
    HubError::ModProfileDeltaPatchStoreIoOrFormatError { code, report }
}

// ============================================================================
// 文件读取与原子落盘
// ============================================================================

fn load_and_validate_snapshot_file(
    path: &Path,
) -> Result<(ModProfileDeltaPatchSnapshot, u64), String> {
    let meta =
        fs::metadata(path).map_err(|err| format!("failed to stat {}: {err}", path.display()))?;
    let size = meta.len();
    if usize::try_from(size).unwrap_or(usize::MAX) > MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file {} size {size} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES} bytes",
            path.display()
        ));
    }
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|err| format!("file {} is not valid UTF-8: {err}", path.display()))?;
    let trimmed = text.trim_start();
    let snap = if trimmed.starts_with('{') {
        parse_snapshot_from_json(text)?
    } else {
        parse_snapshot_from_ron(text)?
    };
    snap.validate()?;
    Ok((snap, size))
}

fn load_valid_history_ordered(
    store_dir: &Path,
) -> Result<BTreeMap<u64, ModProfileDeltaPatchSnapshot>, String> {
    let mut out = BTreeMap::new();
    let history_dir = store_dir.join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME);
    if !history_dir.is_dir() {
        return Ok(out);
    }
    let mut names = list_dir_file_names(&history_dir)?;
    names.sort();
    for name in names {
        if !name.ends_with(".ron") && !name.ends_with(".json") {
            continue;
        }
        let path = history_dir.join(&name);
        let (snap, _) = load_and_validate_snapshot_file(&path)?;
        out.insert(snap.sequence, snap);
    }
    Ok(out)
}

fn list_dir_file_names(dir: &Path) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read dir {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed to read dir entry: {err}"))?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            out.push(name.to_owned());
        }
    }
    Ok(out)
}

fn list_quarantine_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let qdir = store_dir.join(MOD_PROFILE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    if !qdir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names = list_dir_file_names(&qdir)?;
    names.sort();
    Ok(names)
}

fn list_temp_and_backup_files(store_dir: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let mut temps = Vec::new();
    let mut backups = Vec::new();
    let subdirs = [
        ("", store_dir.to_path_buf()),
        (
            MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME,
            store_dir.join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME),
        ),
    ];
    for (prefix, dir) in subdirs {
        if !dir.is_dir() {
            continue;
        }
        for name in list_dir_file_names(&dir)? {
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if name.ends_with(MOD_PROFILE_DELTA_PATCH_TEMP_SUFFIX) || name.contains(".tmp.") {
                temps.push(rel);
            } else if name.ends_with(MOD_PROFILE_DELTA_PATCH_BACKUP_SUFFIX) {
                backups.push(rel);
            }
        }
    }
    temps.sort();
    backups.sort();
    Ok((temps, backups))
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create parent dir {}: {err}", parent.display()))?;
    }
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output path: {}", target.display()))?;
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let mut file = fs::File::create(&tmp_path)
        .map_err(|err| format!("failed to create temp file {}: {err}", tmp_path.display()))?;
    file.write_all(bytes)
        .map_err(|err| format!("failed to write temp file {}: {err}", tmp_path.display()))?;
    file.sync_all()
        .map_err(|err| format!("failed to sync temp file {}: {err}", tmp_path.display()))?;
    drop(file);

    fs::rename(&tmp_path, target).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to rename {} -> {}: {err}",
            tmp_path.display(),
            target.display()
        )
    })
}

// ============================================================================
// 规范 RON 序列化（与 Persist 层 canonical_pretty_config 逐字节对齐）
// ============================================================================

/// 将补丁快照序列化为规范 LF RON 字符串（无末尾换行，与 `ron::ser::to_string_pretty` 对齐）。
#[must_use]
pub fn serialize_snapshot_to_canonical_ron(snap: &ModProfileDeltaPatchSnapshot) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(out, "    patch_id: \"{}\",", escape_ron_str(&snap.patch_id));
    let _ = writeln!(out, "    sequence: {},", snap.sequence);
    let _ = writeln!(
        out,
        "    workspace_id: \"{}\",",
        escape_ron_str(&snap.workspace_id)
    );
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(
        out,
        "    base_snapshot_blake3_hex: \"{}\",",
        escape_ron_str(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_snapshot_blake3_hex: \"{}\",",
        escape_ron_str(&snap.target_snapshot_blake3_hex)
    );
    write_ron_opt_str_field(
        &mut out,
        1,
        "previous_snapshot_blake3_hex",
        snap.previous_snapshot_blake3_hex.as_deref(),
    );
    let _ = writeln!(out, "    author: \"{}\",", escape_ron_str(&snap.author));
    let _ = writeln!(out, "    reason: \"{}\",", escape_ron_str(&snap.reason));
    write_ron_opt_scalar_delta_field(
        &mut out,
        1,
        "default_profile_delta",
        snap.default_profile_delta.as_ref(),
    );
    write_ron_opt_scalar_delta_field(
        &mut out,
        1,
        "active_profile_delta",
        snap.active_profile_delta.as_ref(),
    );
    write_ron_profile_deltas_field(&mut out, 1, &snap.profile_deltas);
    write_ron_core_mod_deltas_field(&mut out, 1, &snap.core_mod_deltas);
    write_ron_string_map_field(&mut out, 1, "approval_notes", &snap.approval_notes);
    write_ron_stats_field(&mut out, 1, &snap.stats);
    write_ron_preflight_audit_field(&mut out, 1, &snap.preflight_audit);
    let _ = writeln!(
        out,
        "    payload_blake3_hex: \"{}\",",
        escape_ron_str(&snap.payload_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    content_blake3_hex: \"{}\",",
        escape_ron_str(&snap.content_blake3_hex)
    );
    out.push(')');
    out
}

fn serialize_payload_digest_view_ron(snap: &ModProfileDeltaPatchSnapshot) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(
        out,
        "    workspace_id: \"{}\",",
        escape_ron_str(&snap.workspace_id)
    );
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(
        out,
        "    base_snapshot_blake3_hex: \"{}\",",
        escape_ron_str(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_snapshot_blake3_hex: \"{}\",",
        escape_ron_str(&snap.target_snapshot_blake3_hex)
    );
    write_ron_opt_scalar_delta_field(
        &mut out,
        1,
        "default_profile_delta",
        snap.default_profile_delta.as_ref(),
    );
    write_ron_opt_scalar_delta_field(
        &mut out,
        1,
        "active_profile_delta",
        snap.active_profile_delta.as_ref(),
    );
    write_ron_profile_deltas_field(&mut out, 1, &snap.profile_deltas);
    write_ron_core_mod_deltas_field(&mut out, 1, &snap.core_mod_deltas);
    out.push(')');
    out
}

fn serialize_snapshot_digest_view_ron(snap: &ModProfileDeltaPatchSnapshot) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(out, "    patch_id: \"{}\",", escape_ron_str(&snap.patch_id));
    let _ = writeln!(out, "    sequence: {},", snap.sequence);
    let _ = writeln!(
        out,
        "    workspace_id: \"{}\",",
        escape_ron_str(&snap.workspace_id)
    );
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(
        out,
        "    base_snapshot_blake3_hex: \"{}\",",
        escape_ron_str(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_snapshot_blake3_hex: \"{}\",",
        escape_ron_str(&snap.target_snapshot_blake3_hex)
    );
    write_ron_opt_str_field(
        &mut out,
        1,
        "previous_snapshot_blake3_hex",
        snap.previous_snapshot_blake3_hex.as_deref(),
    );
    let _ = writeln!(out, "    author: \"{}\",", escape_ron_str(&snap.author));
    let _ = writeln!(out, "    reason: \"{}\",", escape_ron_str(&snap.reason));
    write_ron_opt_scalar_delta_field(
        &mut out,
        1,
        "default_profile_delta",
        snap.default_profile_delta.as_ref(),
    );
    write_ron_opt_scalar_delta_field(
        &mut out,
        1,
        "active_profile_delta",
        snap.active_profile_delta.as_ref(),
    );
    write_ron_profile_deltas_field(&mut out, 1, &snap.profile_deltas);
    write_ron_core_mod_deltas_field(&mut out, 1, &snap.core_mod_deltas);
    write_ron_string_map_field(&mut out, 1, "approval_notes", &snap.approval_notes);
    write_ron_stats_field(&mut out, 1, &snap.stats);
    write_ron_preflight_audit_field(&mut out, 1, &snap.preflight_audit);
    let _ = writeln!(
        out,
        "    payload_blake3_hex: \"{}\",",
        escape_ron_str(&snap.payload_blake3_hex)
    );
    out.push(')');
    out
}

fn serialize_diff_hash_view_ron(
    from_sequence: u64,
    to_sequence: u64,
    from_patch_id: &str,
    to_patch_id: &str,
    entries: &[ModProfileDeltaPatchDiffEntry],
) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("(\n");
    let _ = writeln!(out, "    from_sequence: {from_sequence},");
    let _ = writeln!(out, "    to_sequence: {to_sequence},");
    let _ = writeln!(
        out,
        "    from_patch_id: \"{}\",",
        escape_ron_str(from_patch_id)
    );
    let _ = writeln!(out, "    to_patch_id: \"{}\",", escape_ron_str(to_patch_id));
    if entries.is_empty() {
        out.push_str("    entries: [],\n");
    } else {
        out.push_str("    entries: [\n");
        for entry in entries {
            out.push_str("        (\n");
            let _ = writeln!(out, "            key: \"{}\",", escape_ron_str(&entry.key));
            let _ = writeln!(out, "            kind: {},", entry.kind.as_str());
            write_ron_opt_str_field(&mut out, 3, "before", entry.before.as_deref());
            write_ron_opt_str_field(&mut out, 3, "after", entry.after.as_deref());
            out.push_str("        ),\n");
        }
        out.push_str("    ],\n");
    }
    out.push(')');
    out
}

fn push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("    ");
    }
}

fn write_ron_opt_str_field(out: &mut String, indent: usize, field: &str, value: Option<&str>) {
    push_indent(out, indent);
    match value {
        Some(v) => {
            let _ = writeln!(out, "{field}: Some(\"{}\"),", escape_ron_str(v));
        }
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
    }
}

fn write_ron_opt_scalar_delta_field(
    out: &mut String,
    indent: usize,
    field: &str,
    value: Option<&ModProfileScalarDelta>,
) {
    push_indent(out, indent);
    match value {
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
        Some(d) => {
            let _ = writeln!(out, "{field}: Some((");
            push_indent(out, indent + 1);
            let _ = writeln!(out, "before: \"{}\",", escape_ron_str(&d.before));
            push_indent(out, indent + 1);
            let _ = writeln!(out, "after: \"{}\",", escape_ron_str(&d.after));
            push_indent(out, indent);
            out.push_str(")),\n");
        }
    }
}

fn write_ron_string_set_field(
    out: &mut String,
    indent: usize,
    field: &str,
    set: &BTreeSet<String>,
) {
    push_indent(out, indent);
    if set.is_empty() {
        let _ = writeln!(out, "{field}: [],");
    } else {
        let _ = writeln!(out, "{field}: [");
        for item in set {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "\"{}\",", escape_ron_str(item));
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }
}

fn write_ron_string_map_field(
    out: &mut String,
    indent: usize,
    field: &str,
    map: &BTreeMap<String, String>,
) {
    push_indent(out, indent);
    if map.is_empty() {
        let _ = writeln!(out, "{field}: {{}},");
    } else {
        let _ = writeln!(out, "{field}: {{");
        for (k, v) in map {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "\"{}\": \"{}\",", escape_ron_str(k), escape_ron_str(v));
        }
        push_indent(out, indent);
        out.push_str("},\n");
    }
}

fn write_ron_profile_record_body(
    out: &mut String,
    indent: usize,
    rec: &ModProfileDeltaProfileRecord,
) {
    push_indent(out, indent);
    let _ = writeln!(out, "profile_id: \"{}\",", escape_ron_str(&rec.profile_id));
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "display_name: \"{}\",",
        escape_ron_str(&rec.display_name)
    );
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "description: \"{}\",",
        escape_ron_str(&rec.description)
    );
    push_indent(out, indent);
    let _ = writeln!(out, "protection: {},", rec.protection.as_str());
    write_ron_string_set_field(out, indent, "tags", &rec.tags);
    write_ron_string_map_field(out, indent, "metadata", &rec.metadata);
    push_indent(out, indent);
    if rec.mods.is_empty() {
        out.push_str("mods: {},\n");
    } else {
        out.push_str("mods: {\n");
        for (k, m) in &rec.mods {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "\"{}\": (", escape_ron_str(k));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "mod_id: \"{}\",", escape_ron_str(&m.mod_id));
            push_indent(out, indent + 2);
            let _ = writeln!(out, "enabled: {},", m.enabled);
            push_indent(out, indent + 2);
            let _ = writeln!(out, "pinned: {},", m.pinned);
            push_indent(out, indent + 2);
            let _ = writeln!(out, "priority: {},", m.priority);
            write_ron_opt_str_field(
                out,
                indent + 2,
                "declared_version",
                m.declared_version.as_deref(),
            );
            write_ron_string_set_field(out, indent + 2, "tags", &m.tags);
            write_ron_string_map_field(out, indent + 2, "config_overrides", &m.config_overrides);
            push_indent(out, indent + 1);
            out.push_str("),\n");
        }
        push_indent(out, indent);
        out.push_str("},\n");
    }
}

fn write_ron_opt_profile_record_field(
    out: &mut String,
    indent: usize,
    field: &str,
    rec: Option<&ModProfileDeltaProfileRecord>,
) {
    push_indent(out, indent);
    match rec {
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
        Some(r) => {
            let _ = writeln!(out, "{field}: Some((");
            write_ron_profile_record_body(out, indent + 1, r);
            push_indent(out, indent);
            out.push_str(")),\n");
        }
    }
}

fn write_ron_profile_deltas_field(
    out: &mut String,
    indent: usize,
    deltas: &BTreeMap<String, ModProfileDeltaProfileChange>,
) {
    push_indent(out, indent);
    if deltas.is_empty() {
        out.push_str("profile_deltas: {},\n");
        return;
    }
    out.push_str("profile_deltas: {\n");
    for (k, d) in deltas {
        push_indent(out, indent + 1);
        let _ = writeln!(out, "\"{}\": (", escape_ron_str(k));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "profile_id: \"{}\",", escape_ron_str(&d.profile_id));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "kind: {},", d.kind.as_str());
        write_ron_opt_profile_record_field(out, indent + 2, "before", d.before.as_ref());
        write_ron_opt_profile_record_field(out, indent + 2, "after", d.after.as_ref());
        push_indent(out, indent + 1);
        out.push_str("),\n");
    }
    push_indent(out, indent);
    out.push_str("},\n");
}

fn write_ron_core_mod_deltas_field(
    out: &mut String,
    indent: usize,
    deltas: &BTreeMap<String, ModProfileDeltaCoreModChange>,
) {
    push_indent(out, indent);
    if deltas.is_empty() {
        out.push_str("core_mod_deltas: {},\n");
        return;
    }
    out.push_str("core_mod_deltas: {\n");
    for (k, d) in deltas {
        push_indent(out, indent + 1);
        let _ = writeln!(out, "\"{}\": (", escape_ron_str(k));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "mod_id: \"{}\",", escape_ron_str(&d.mod_id));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "kind: {},", d.kind.as_str());
        push_indent(out, indent + 1);
        out.push_str("),\n");
    }
    push_indent(out, indent);
    out.push_str("},\n");
}

fn write_ron_stats_field(out: &mut String, indent: usize, stats: &ModProfileDeltaPatchStats) {
    push_indent(out, indent);
    out.push_str("stats: (\n");
    push_indent(out, indent + 1);
    let _ = writeln!(out, "profile_added: {},", stats.profile_added);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "profile_updated: {},", stats.profile_updated);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "profile_removed: {},", stats.profile_removed);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "core_mod_added: {},", stats.core_mod_added);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "core_mod_removed: {},", stats.core_mod_removed);
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "default_profile_changed: {},",
        stats.default_profile_changed
    );
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "active_profile_changed: {},",
        stats.active_profile_changed
    );
    push_indent(out, indent + 1);
    let _ = writeln!(out, "total_changes: {},", stats.total_changes);
    push_indent(out, indent);
    out.push_str("),\n");
}

fn write_ron_preflight_audit_field(
    out: &mut String,
    indent: usize,
    audit: &ModProfileDeltaPreflightAudit,
) {
    push_indent(out, indent);
    out.push_str("preflight_audit: (\n");
    push_indent(out, indent + 1);
    let _ = writeln!(out, "verdict: {},", audit.verdict.as_str());
    push_indent(out, indent + 1);
    if audit.findings.is_empty() {
        out.push_str("findings: [],\n");
    } else {
        out.push_str("findings: [\n");
        for f in &audit.findings {
            push_indent(out, indent + 2);
            out.push_str("(\n");
            push_indent(out, indent + 3);
            let _ = writeln!(out, "code: \"{}\",", escape_ron_str(&f.code));
            push_indent(out, indent + 3);
            let _ = writeln!(out, "severity: {},", f.severity.as_str());
            push_indent(out, indent + 3);
            let _ = writeln!(out, "target: \"{}\",", escape_ron_str(&f.target));
            push_indent(out, indent + 3);
            let _ = writeln!(out, "message: \"{}\",", escape_ron_str(&f.message));
            push_indent(out, indent + 2);
            out.push_str("),\n");
        }
        push_indent(out, indent + 1);
        out.push_str("],\n");
    }
    push_indent(out, indent);
    out.push_str("),\n");
}

fn escape_ron_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

// ============================================================================
// 严格离线 RON 解析器（拒绝未知字段、重复键、超深嵌套、非有限浮点）
// ============================================================================

/// 从 RON 文本离线解析 `ModProfileDeltaPatchSnapshot`。
pub fn parse_snapshot_from_ron(input: &str) -> Result<ModProfileDeltaPatchSnapshot, String> {
    if input.len() > MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload length {} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let mut parser = RonParser::new(input);
    let snap = parser.parse_snapshot()?;
    parser.skip_ws_and_comments()?;
    if !parser.is_eof() {
        return Err(format!("unexpected trailing tokens at byte {}", parser.pos));
    }
    Ok(snap)
}

struct RonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth {} exceeds maximum {MAX_RON_NESTING_DEPTH}",
                self.depth
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos + 1 < self.bytes.len() && self.bytes[self.pos] == b'/' {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut nesting = 1_usize;
                    while self.pos + 1 < self.bytes.len() && nesting > 0 {
                        if self.bytes[self.pos] == b'/' && self.bytes[self.pos + 1] == b'*' {
                            nesting += 1;
                            self.pos += 2;
                        } else if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                            nesting -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    if nesting != 0 {
                        return Err(String::from("unterminated RON block comment"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws_and_comments()?;
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at byte {}, found '{}'",
                char::from(expected),
                self.pos,
                char::from(b)
            )),
            None => Err(format!("expected '{}' at EOF", char::from(expected))),
        }
    }

    fn consume_optional_comma(&mut self) -> Result<bool, String> {
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b',') {
            self.pos += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn parse_ident(&mut self) -> Result<&'a str, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        match self.peek() {
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => {
                self.pos += 1;
            }
            _ => {
                return Err(format!("expected identifier at byte {}", self.pos));
            }
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let ident = &self.src[start..self.pos];
        if ident.eq_ignore_ascii_case("nan")
            || ident.eq_ignore_ascii_case("inf")
            || ident.eq_ignore_ascii_case("infinity")
        {
            return Err(format!("non-finite float token '{ident}' is forbidden"));
        }
        Ok(ident)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        if self.peek() != Some(b'"') {
            return Err(format!("expected string literal at byte {}", self.pos));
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
                if self.pos >= self.bytes.len() {
                    return Err(String::from("unterminated escape sequence in RON string"));
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'\'' => out.push('\''),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(String::from("expected '{' in \\u{...} escape"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.pos >= self.bytes.len() {
                            return Err(String::from("unterminated \\u{...} escape"));
                        }
                        let hex = &self.src[hex_start..self.pos];
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid unicode escape \\u{{{hex}}}"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar U+{code:X}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported RON escape '\\{}'", char::from(other)));
                    }
                }
                continue;
            }
            let ch = self.src[self.pos..]
                .chars()
                .next()
                .ok_or_else(|| String::from("invalid UTF-8 char in RON string"))?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected unsigned integer at byte {}", self.pos));
        }
        let raw = &self.src[start..self.pos];
        let cleaned: String = raw.chars().filter(|&c| c != '_').collect();
        cleaned
            .parse::<u64>()
            .map_err(|err| format!("invalid u64 '{raw}': {err}"))
    }

    fn parse_u32(&mut self) -> Result<u32, String> {
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| format!("integer {v} overflows u32"))
    }

    fn parse_bool(&mut self) -> Result<bool, String> {
        match self.parse_ident()? {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(format!("expected bool, found '{other}'")),
        }
    }

    fn parse_option<T, F>(&mut self, inner: F) -> Result<Option<T>, String>
    where
        F: FnOnce(&mut Self) -> Result<T, String>,
    {
        let ident = self.parse_ident()?;
        match ident {
            "None" => Ok(None),
            "Some" => {
                self.expect_byte(b'(')?;
                self.enter_depth()?;
                let val = inner(self)?;
                self.leave_depth();
                self.expect_byte(b')')?;
                Ok(Some(val))
            }
            other => Err(format!("expected None or Some(...), found '{other}'")),
        }
    }

    fn parse_string_set(&mut self) -> Result<BTreeSet<String>, String> {
        self.expect_byte(b'[')?;
        self.enter_depth()?;
        let mut out = BTreeSet::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            let item = self.parse_string()?;
            out.insert(item);
            if !self.consume_optional_comma()? {
                self.expect_byte(b']')?;
                break;
            }
        }
        self.leave_depth();
        Ok(out)
    }

    fn parse_string_map(&mut self) -> Result<BTreeMap<String, String>, String> {
        self.expect_byte(b'{')?;
        self.enter_depth()?;
        let mut out = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_string()?;
            if out.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key '{key}'"));
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b'}')?;
                break;
            }
        }
        self.leave_depth();
        Ok(out)
    }

    fn expect_struct_open(&mut self) -> Result<(), String> {
        self.skip_ws_and_comments()?;
        if let Some(b) = self.peek()
            && (b.is_ascii_alphabetic() || b == b'_')
        {
            let _ = self.parse_ident()?;
        }
        self.expect_byte(b'(')?;
        self.enter_depth()
    }

    fn parse_scalar_delta(&mut self) -> Result<ModProfileScalarDelta, String> {
        self.expect_struct_open()?;
        let mut before = None;
        let mut after = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "before" => set_once(&mut before, self.parse_string()?, "before")?,
                "after" => set_once(&mut after, self.parse_string()?, "after")?,
                other => return Err(format!("unknown field '{other}' in ModProfileScalarDelta")),
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();
        Ok(ModProfileScalarDelta {
            before: req_field(before, "before")?,
            after: req_field(after, "after")?,
        })
    }

    fn parse_mod_entry(&mut self) -> Result<ModProfileDeltaModEntry, String> {
        self.expect_struct_open()?;
        let mut mod_id = None;
        let mut enabled = None;
        let mut pinned = None;
        let mut priority = None;
        let mut declared_version = None;
        let mut tags = None;
        let mut config_overrides = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "mod_id" => set_once(&mut mod_id, self.parse_string()?, "mod_id")?,
                "enabled" => set_once(&mut enabled, self.parse_bool()?, "enabled")?,
                "pinned" => set_once(&mut pinned, self.parse_bool()?, "pinned")?,
                "priority" => set_once(&mut priority, self.parse_u32()?, "priority")?,
                "declared_version" => set_once(
                    &mut declared_version,
                    self.parse_option(Self::parse_string)?,
                    "declared_version",
                )?,
                "tags" => set_once(&mut tags, self.parse_string_set()?, "tags")?,
                "config_overrides" => set_once(
                    &mut config_overrides,
                    self.parse_string_map()?,
                    "config_overrides",
                )?,
                other => {
                    return Err(format!(
                        "unknown field '{other}' in ModProfileDeltaModEntry"
                    ));
                }
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();
        Ok(ModProfileDeltaModEntry {
            mod_id: req_field(mod_id, "mod_id")?,
            enabled: req_field(enabled, "enabled")?,
            pinned: req_field(pinned, "pinned")?,
            priority: req_field(priority, "priority")?,
            declared_version: req_field(declared_version, "declared_version")?,
            tags: req_field(tags, "tags")?,
            config_overrides: req_field(config_overrides, "config_overrides")?,
        })
    }

    fn parse_profile_record(&mut self) -> Result<ModProfileDeltaProfileRecord, String> {
        self.expect_struct_open()?;
        let mut profile_id = None;
        let mut display_name = None;
        let mut description = None;
        let mut protection = None;
        let mut tags = None;
        let mut metadata = None;
        let mut mods = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "profile_id" => set_once(&mut profile_id, self.parse_string()?, "profile_id")?,
                "display_name" => {
                    set_once(&mut display_name, self.parse_string()?, "display_name")?;
                }
                "description" => {
                    set_once(&mut description, self.parse_string()?, "description")?;
                }
                "protection" => {
                    let v = ModProfileDeltaProtectionPolicy::parse(self.parse_ident()?)?;
                    set_once(&mut protection, v, "protection")?;
                }
                "tags" => set_once(&mut tags, self.parse_string_set()?, "tags")?,
                "metadata" => set_once(&mut metadata, self.parse_string_map()?, "metadata")?,
                "mods" => {
                    self.expect_byte(b'{')?;
                    self.enter_depth()?;
                    let mut map = BTreeMap::new();
                    loop {
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b'}') {
                            self.pos += 1;
                            break;
                        }
                        let k = self.parse_string()?;
                        self.expect_byte(b':')?;
                        let v = self.parse_mod_entry()?;
                        if map.insert(k.clone(), v).is_some() {
                            return Err(format!("duplicate mod key '{k}' in profile.mods"));
                        }
                        if !self.consume_optional_comma()? {
                            self.expect_byte(b'}')?;
                            break;
                        }
                    }
                    self.leave_depth();
                    set_once(&mut mods, map, "mods")?;
                }
                other => {
                    return Err(format!(
                        "unknown field '{other}' in ModProfileDeltaProfileRecord"
                    ));
                }
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();
        Ok(ModProfileDeltaProfileRecord {
            profile_id: req_field(profile_id, "profile_id")?,
            display_name: req_field(display_name, "display_name")?,
            description: req_field(description, "description")?,
            protection: req_field(protection, "protection")?,
            tags: req_field(tags, "tags")?,
            metadata: req_field(metadata, "metadata")?,
            mods: req_field(mods, "mods")?,
        })
    }

    fn parse_profile_change(&mut self) -> Result<ModProfileDeltaProfileChange, String> {
        self.expect_struct_open()?;
        let mut profile_id = None;
        let mut kind = None;
        let mut before = None;
        let mut after = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "profile_id" => set_once(&mut profile_id, self.parse_string()?, "profile_id")?,
                "kind" => {
                    let v = ModProfileDeltaOpKind::parse(self.parse_ident()?)?;
                    set_once(&mut kind, v, "kind")?;
                }
                "before" => set_once(
                    &mut before,
                    self.parse_option(Self::parse_profile_record)?,
                    "before",
                )?,
                "after" => set_once(
                    &mut after,
                    self.parse_option(Self::parse_profile_record)?,
                    "after",
                )?,
                other => {
                    return Err(format!(
                        "unknown field '{other}' in ModProfileDeltaProfileChange"
                    ));
                }
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();
        Ok(ModProfileDeltaProfileChange {
            profile_id: req_field(profile_id, "profile_id")?,
            kind: req_field(kind, "kind")?,
            before: req_field(before, "before")?,
            after: req_field(after, "after")?,
        })
    }

    fn parse_core_mod_change(&mut self) -> Result<ModProfileDeltaCoreModChange, String> {
        self.expect_struct_open()?;
        let mut mod_id = None;
        let mut kind = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "mod_id" => set_once(&mut mod_id, self.parse_string()?, "mod_id")?,
                "kind" => {
                    let v = ModProfileCoreModChangeKind::parse(self.parse_ident()?)?;
                    set_once(&mut kind, v, "kind")?;
                }
                other => {
                    return Err(format!(
                        "unknown field '{other}' in ModProfileDeltaCoreModChange"
                    ));
                }
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();
        Ok(ModProfileDeltaCoreModChange {
            mod_id: req_field(mod_id, "mod_id")?,
            kind: req_field(kind, "kind")?,
        })
    }

    fn parse_stats(&mut self) -> Result<ModProfileDeltaPatchStats, String> {
        self.expect_struct_open()?;
        let mut profile_added = None;
        let mut profile_updated = None;
        let mut profile_removed = None;
        let mut core_mod_added = None;
        let mut core_mod_removed = None;
        let mut default_profile_changed = None;
        let mut active_profile_changed = None;
        let mut total_changes = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "profile_added" => {
                    set_once(&mut profile_added, self.parse_u32()?, "profile_added")?;
                }
                "profile_updated" => {
                    set_once(&mut profile_updated, self.parse_u32()?, "profile_updated")?;
                }
                "profile_removed" => {
                    set_once(&mut profile_removed, self.parse_u32()?, "profile_removed")?;
                }
                "core_mod_added" => {
                    set_once(&mut core_mod_added, self.parse_u32()?, "core_mod_added")?;
                }
                "core_mod_removed" => {
                    set_once(&mut core_mod_removed, self.parse_u32()?, "core_mod_removed")?;
                }
                "default_profile_changed" => set_once(
                    &mut default_profile_changed,
                    self.parse_bool()?,
                    "default_profile_changed",
                )?,
                "active_profile_changed" => set_once(
                    &mut active_profile_changed,
                    self.parse_bool()?,
                    "active_profile_changed",
                )?,
                "total_changes" => {
                    set_once(&mut total_changes, self.parse_u32()?, "total_changes")?;
                }
                other => {
                    return Err(format!(
                        "unknown field '{other}' in ModProfileDeltaPatchStats"
                    ));
                }
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();
        Ok(ModProfileDeltaPatchStats {
            profile_added: req_field(profile_added, "profile_added")?,
            profile_updated: req_field(profile_updated, "profile_updated")?,
            profile_removed: req_field(profile_removed, "profile_removed")?,
            core_mod_added: req_field(core_mod_added, "core_mod_added")?,
            core_mod_removed: req_field(core_mod_removed, "core_mod_removed")?,
            default_profile_changed: req_field(default_profile_changed, "default_profile_changed")?,
            active_profile_changed: req_field(active_profile_changed, "active_profile_changed")?,
            total_changes: req_field(total_changes, "total_changes")?,
        })
    }

    fn parse_audit_finding(&mut self) -> Result<ModProfileDeltaAuditFinding, String> {
        self.expect_struct_open()?;
        let mut code = None;
        let mut severity = None;
        let mut target = None;
        let mut message = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "code" => set_once(&mut code, self.parse_string()?, "code")?,
                "severity" => {
                    let v = ModProfileDeltaAuditSeverity::parse(self.parse_ident()?)?;
                    set_once(&mut severity, v, "severity")?;
                }
                "target" => set_once(&mut target, self.parse_string()?, "target")?,
                "message" => set_once(&mut message, self.parse_string()?, "message")?,
                other => {
                    return Err(format!(
                        "unknown field '{other}' in ModProfileDeltaAuditFinding"
                    ));
                }
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();
        Ok(ModProfileDeltaAuditFinding {
            code: req_field(code, "code")?,
            severity: req_field(severity, "severity")?,
            target: req_field(target, "target")?,
            message: req_field(message, "message")?,
        })
    }

    fn parse_preflight_audit(&mut self) -> Result<ModProfileDeltaPreflightAudit, String> {
        self.expect_struct_open()?;
        let mut verdict = None;
        let mut findings = None;
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "verdict" => {
                    let v = ModProfileDeltaPreflightVerdict::parse(self.parse_ident()?)?;
                    set_once(&mut verdict, v, "verdict")?;
                }
                "findings" => {
                    self.expect_byte(b'[')?;
                    self.enter_depth()?;
                    let mut list = Vec::new();
                    loop {
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b']') {
                            self.pos += 1;
                            break;
                        }
                        list.push(self.parse_audit_finding()?);
                        if !self.consume_optional_comma()? {
                            self.expect_byte(b']')?;
                            break;
                        }
                    }
                    self.leave_depth();
                    set_once(&mut findings, list, "findings")?;
                }
                other => {
                    return Err(format!(
                        "unknown field '{other}' in ModProfileDeltaPreflightAudit"
                    ));
                }
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();
        Ok(ModProfileDeltaPreflightAudit {
            verdict: req_field(verdict, "verdict")?,
            findings: req_field(findings, "findings")?,
        })
    }

    fn parse_snapshot(&mut self) -> Result<ModProfileDeltaPatchSnapshot, String> {
        self.expect_struct_open()?;
        let mut schema_version = None;
        let mut patch_id = None;
        let mut sequence = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_snapshot_blake3_hex = None;
        let mut target_snapshot_blake3_hex = None;
        let mut previous_snapshot_blake3_hex = None;
        let mut author = None;
        let mut reason = None;
        let mut default_profile_delta = None;
        let mut active_profile_delta = None;
        let mut profile_deltas = None;
        let mut core_mod_deltas = None;
        let mut approval_notes = None;
        let mut stats = None;
        let mut preflight_audit = None;
        let mut payload_blake3_hex = None;
        let mut content_blake3_hex = None;

        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field {
                "schema_version" => {
                    set_once(&mut schema_version, self.parse_u32()?, "schema_version")?;
                }
                "patch_id" => set_once(&mut patch_id, self.parse_string()?, "patch_id")?,
                "sequence" => set_once(&mut sequence, self.parse_u64()?, "sequence")?,
                "workspace_id" => {
                    set_once(&mut workspace_id, self.parse_string()?, "workspace_id")?;
                }
                "base_revision" => {
                    set_once(&mut base_revision, self.parse_u64()?, "base_revision")?;
                }
                "target_revision" => {
                    set_once(&mut target_revision, self.parse_u64()?, "target_revision")?;
                }
                "base_snapshot_blake3_hex" => set_once(
                    &mut base_snapshot_blake3_hex,
                    self.parse_string()?,
                    "base_snapshot_blake3_hex",
                )?,
                "target_snapshot_blake3_hex" => set_once(
                    &mut target_snapshot_blake3_hex,
                    self.parse_string()?,
                    "target_snapshot_blake3_hex",
                )?,
                "previous_snapshot_blake3_hex" => set_once(
                    &mut previous_snapshot_blake3_hex,
                    self.parse_option(Self::parse_string)?,
                    "previous_snapshot_blake3_hex",
                )?,
                "author" => set_once(&mut author, self.parse_string()?, "author")?,
                "reason" => set_once(&mut reason, self.parse_string()?, "reason")?,
                "default_profile_delta" => set_once(
                    &mut default_profile_delta,
                    self.parse_option(Self::parse_scalar_delta)?,
                    "default_profile_delta",
                )?,
                "active_profile_delta" => set_once(
                    &mut active_profile_delta,
                    self.parse_option(Self::parse_scalar_delta)?,
                    "active_profile_delta",
                )?,
                "profile_deltas" => {
                    self.expect_byte(b'{')?;
                    self.enter_depth()?;
                    let mut map = BTreeMap::new();
                    loop {
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b'}') {
                            self.pos += 1;
                            break;
                        }
                        let k = self.parse_string()?;
                        self.expect_byte(b':')?;
                        let v = self.parse_profile_change()?;
                        if map.insert(k.clone(), v).is_some() {
                            return Err(format!("duplicate profile_deltas key '{k}'"));
                        }
                        if !self.consume_optional_comma()? {
                            self.expect_byte(b'}')?;
                            break;
                        }
                    }
                    self.leave_depth();
                    set_once(&mut profile_deltas, map, "profile_deltas")?;
                }
                "core_mod_deltas" => {
                    self.expect_byte(b'{')?;
                    self.enter_depth()?;
                    let mut map = BTreeMap::new();
                    loop {
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b'}') {
                            self.pos += 1;
                            break;
                        }
                        let k = self.parse_string()?;
                        self.expect_byte(b':')?;
                        let v = self.parse_core_mod_change()?;
                        if map.insert(k.clone(), v).is_some() {
                            return Err(format!("duplicate core_mod_deltas key '{k}'"));
                        }
                        if !self.consume_optional_comma()? {
                            self.expect_byte(b'}')?;
                            break;
                        }
                    }
                    self.leave_depth();
                    set_once(&mut core_mod_deltas, map, "core_mod_deltas")?;
                }
                "approval_notes" => {
                    set_once(
                        &mut approval_notes,
                        self.parse_string_map()?,
                        "approval_notes",
                    )?;
                }
                "stats" => set_once(&mut stats, self.parse_stats()?, "stats")?,
                "preflight_audit" => set_once(
                    &mut preflight_audit,
                    self.parse_preflight_audit()?,
                    "preflight_audit",
                )?,
                "payload_blake3_hex" => set_once(
                    &mut payload_blake3_hex,
                    self.parse_string()?,
                    "payload_blake3_hex",
                )?,
                "content_blake3_hex" => set_once(
                    &mut content_blake3_hex,
                    self.parse_string()?,
                    "content_blake3_hex",
                )?,
                other => {
                    return Err(format!(
                        "unknown field '{other}' in ModProfileDeltaPatchSnapshot"
                    ));
                }
            }
            if !self.consume_optional_comma()? {
                self.expect_byte(b')')?;
                break;
            }
        }
        self.leave_depth();

        Ok(ModProfileDeltaPatchSnapshot {
            schema_version: req_field(schema_version, "schema_version")?,
            patch_id: req_field(patch_id, "patch_id")?,
            sequence: req_field(sequence, "sequence")?,
            workspace_id: req_field(workspace_id, "workspace_id")?,
            base_revision: req_field(base_revision, "base_revision")?,
            target_revision: req_field(target_revision, "target_revision")?,
            base_snapshot_blake3_hex: req_field(
                base_snapshot_blake3_hex,
                "base_snapshot_blake3_hex",
            )?,
            target_snapshot_blake3_hex: req_field(
                target_snapshot_blake3_hex,
                "target_snapshot_blake3_hex",
            )?,
            previous_snapshot_blake3_hex: req_field(
                previous_snapshot_blake3_hex,
                "previous_snapshot_blake3_hex",
            )?,
            author: req_field(author, "author")?,
            reason: req_field(reason, "reason")?,
            default_profile_delta: req_field(default_profile_delta, "default_profile_delta")?,
            active_profile_delta: req_field(active_profile_delta, "active_profile_delta")?,
            profile_deltas: req_field(profile_deltas, "profile_deltas")?,
            core_mod_deltas: req_field(core_mod_deltas, "core_mod_deltas")?,
            approval_notes: req_field(approval_notes, "approval_notes")?,
            stats: req_field(stats, "stats")?,
            preflight_audit: req_field(preflight_audit, "preflight_audit")?,
            payload_blake3_hex: req_field(payload_blake3_hex, "payload_blake3_hex")?,
            content_blake3_hex: req_field(content_blake3_hex, "content_blake3_hex")?,
        })
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T, field: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate field '{field}'"));
    }
    *slot = Some(value);
    Ok(())
}

fn req_field<T>(slot: Option<T>, field: &str) -> Result<T, String> {
    slot.ok_or_else(|| format!("missing required field '{field}'"))
}

// ============================================================================
// 严格离线 JSON 解析器（拒绝未知字段）
// ============================================================================

/// 从 JSON 文本离线解析 `ModProfileDeltaPatchSnapshot`。
pub fn parse_snapshot_from_json(input: &str) -> Result<ModProfileDeltaPatchSnapshot, String> {
    if input.len() > MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "JSON payload length {} exceeds maximum {MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let root = ParsedJson::parse(input).map_err(|err| format!("JSON parse error: {err}"))?;
    let obj = root
        .as_object()
        .map_err(|err| format!("expected JSON object at root: {err}"))?;
    reject_unknown_json_fields(
        obj,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "previous_snapshot_blake3_hex",
            "author",
            "reason",
            "default_profile_delta",
            "active_profile_delta",
            "profile_deltas",
            "core_mod_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "ModProfileDeltaPatchSnapshot",
    )?;

    let mut profile_deltas = BTreeMap::new();
    let pd_obj = json_req_obj(obj, "profile_deltas")?;
    for (k, v) in pd_obj {
        profile_deltas.insert(k.clone(), parse_json_profile_change(v)?);
    }

    let mut core_mod_deltas = BTreeMap::new();
    let cm_obj = json_req_obj(obj, "core_mod_deltas")?;
    for (k, v) in cm_obj {
        core_mod_deltas.insert(k.clone(), parse_json_core_mod_change(v)?);
    }

    Ok(ModProfileDeltaPatchSnapshot {
        schema_version: json_req_u32(obj, "schema_version")?,
        patch_id: json_req_str(obj, "patch_id")?,
        sequence: json_req_u64(obj, "sequence")?,
        workspace_id: json_req_str(obj, "workspace_id")?,
        base_revision: json_req_u64(obj, "base_revision")?,
        target_revision: json_req_u64(obj, "target_revision")?,
        base_snapshot_blake3_hex: json_req_str(obj, "base_snapshot_blake3_hex")?,
        target_snapshot_blake3_hex: json_req_str(obj, "target_snapshot_blake3_hex")?,
        previous_snapshot_blake3_hex: json_opt_str(obj, "previous_snapshot_blake3_hex")?,
        author: json_req_str(obj, "author")?,
        reason: json_req_str(obj, "reason")?,
        default_profile_delta: json_opt_with(
            obj,
            "default_profile_delta",
            parse_json_scalar_delta,
        )?,
        active_profile_delta: json_opt_with(obj, "active_profile_delta", parse_json_scalar_delta)?,
        profile_deltas,
        core_mod_deltas,
        approval_notes: parse_json_str_map(json_req_obj(obj, "approval_notes")?)?,
        stats: parse_json_stats(json_req_val(obj, "stats")?)?,
        preflight_audit: parse_json_preflight_audit(json_req_val(obj, "preflight_audit")?)?,
        payload_blake3_hex: json_req_str(obj, "payload_blake3_hex")?,
        content_blake3_hex: json_req_str(obj, "content_blake3_hex")?,
    })
}

fn reject_unknown_json_fields(
    obj: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown JSON field '{key}' in {ctx}"));
        }
    }
    Ok(())
}

fn json_req_val<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing required JSON field '{key}'"))
}

fn json_req_obj<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<&'a BTreeMap<String, ParsedJson>, String> {
    json_req_val(obj, key)?
        .as_object()
        .map_err(|err| format!("field '{key}' expected JSON object: {err}"))
}

fn json_req_str(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    json_req_val(obj, key)?
        .as_str()
        .map(ToOwned::to_owned)
        .map_err(|err| format!("field '{key}' expected string: {err}"))
}

fn json_opt_str(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<String>, String> {
    let val = json_req_val(obj, key)?;
    if matches!(val, ParsedJson::Null) {
        return Ok(None);
    }
    val.as_str()
        .map(|s| Some(s.to_owned()))
        .map_err(|err| format!("field '{key}' expected string or null: {err}"))
}

fn json_opt_with<T, F>(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
    parser: F,
) -> Result<Option<T>, String>
where
    F: FnOnce(&ParsedJson) -> Result<T, String>,
{
    let val = json_req_val(obj, key)?;
    if matches!(val, ParsedJson::Null) {
        return Ok(None);
    }
    parser(val).map(Some)
}

fn json_req_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    let v = json_req_val(obj, key)?
        .as_i64()
        .map_err(|err| format!("field '{key}' expected integer: {err}"))?;
    u64::try_from(v).map_err(|_| format!("field '{key}' must be non-negative, got {v}"))
}

fn json_req_u32(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u32, String> {
    let v = json_req_u64(obj, key)?;
    u32::try_from(v).map_err(|_| format!("field '{key}' overflows u32: {v}"))
}

fn json_req_bool(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, String> {
    json_req_val(obj, key)?
        .as_bool()
        .map_err(|err| format!("field '{key}' expected bool: {err}"))
}

fn parse_json_str_map(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let s = v
            .as_str()
            .map_err(|err| format!("map value for '{k}' expected string: {err}"))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn parse_json_str_set(val: &ParsedJson, field: &str) -> Result<BTreeSet<String>, String> {
    let arr = val
        .as_array()
        .map_err(|err| format!("field '{field}' expected array: {err}"))?;
    let mut out = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .map_err(|err| format!("field '{field}' item expected string: {err}"))?;
        out.insert(s.to_owned());
    }
    Ok(out)
}

fn parse_json_scalar_delta(val: &ParsedJson) -> Result<ModProfileScalarDelta, String> {
    let obj = val
        .as_object()
        .map_err(|err| format!("ModProfileScalarDelta expected object: {err}"))?;
    reject_unknown_json_fields(obj, &["before", "after"], "ModProfileScalarDelta")?;
    Ok(ModProfileScalarDelta {
        before: json_req_str(obj, "before")?,
        after: json_req_str(obj, "after")?,
    })
}

fn parse_json_mod_entry(val: &ParsedJson) -> Result<ModProfileDeltaModEntry, String> {
    let obj = val
        .as_object()
        .map_err(|err| format!("ModProfileDeltaModEntry expected object: {err}"))?;
    reject_unknown_json_fields(
        obj,
        &[
            "mod_id",
            "enabled",
            "pinned",
            "priority",
            "declared_version",
            "tags",
            "config_overrides",
        ],
        "ModProfileDeltaModEntry",
    )?;
    Ok(ModProfileDeltaModEntry {
        mod_id: json_req_str(obj, "mod_id")?,
        enabled: json_req_bool(obj, "enabled")?,
        pinned: json_req_bool(obj, "pinned")?,
        priority: json_req_u32(obj, "priority")?,
        declared_version: json_opt_str(obj, "declared_version")?,
        tags: parse_json_str_set(json_req_val(obj, "tags")?, "tags")?,
        config_overrides: parse_json_str_map(json_req_obj(obj, "config_overrides")?)?,
    })
}

fn parse_json_profile_record(val: &ParsedJson) -> Result<ModProfileDeltaProfileRecord, String> {
    let obj = val
        .as_object()
        .map_err(|err| format!("ModProfileDeltaProfileRecord expected object: {err}"))?;
    reject_unknown_json_fields(
        obj,
        &[
            "profile_id",
            "display_name",
            "description",
            "protection",
            "tags",
            "metadata",
            "mods",
        ],
        "ModProfileDeltaProfileRecord",
    )?;
    let mut mods = BTreeMap::new();
    for (k, v) in json_req_obj(obj, "mods")? {
        mods.insert(k.clone(), parse_json_mod_entry(v)?);
    }
    Ok(ModProfileDeltaProfileRecord {
        profile_id: json_req_str(obj, "profile_id")?,
        display_name: json_req_str(obj, "display_name")?,
        description: json_req_str(obj, "description")?,
        protection: ModProfileDeltaProtectionPolicy::parse(&json_req_str(obj, "protection")?)?,
        tags: parse_json_str_set(json_req_val(obj, "tags")?, "tags")?,
        metadata: parse_json_str_map(json_req_obj(obj, "metadata")?)?,
        mods,
    })
}

fn parse_json_profile_change(val: &ParsedJson) -> Result<ModProfileDeltaProfileChange, String> {
    let obj = val
        .as_object()
        .map_err(|err| format!("ModProfileDeltaProfileChange expected object: {err}"))?;
    reject_unknown_json_fields(
        obj,
        &["profile_id", "kind", "before", "after"],
        "ModProfileDeltaProfileChange",
    )?;
    Ok(ModProfileDeltaProfileChange {
        profile_id: json_req_str(obj, "profile_id")?,
        kind: ModProfileDeltaOpKind::parse(&json_req_str(obj, "kind")?)?,
        before: json_opt_with(obj, "before", parse_json_profile_record)?,
        after: json_opt_with(obj, "after", parse_json_profile_record)?,
    })
}

fn parse_json_core_mod_change(val: &ParsedJson) -> Result<ModProfileDeltaCoreModChange, String> {
    let obj = val
        .as_object()
        .map_err(|err| format!("ModProfileDeltaCoreModChange expected object: {err}"))?;
    reject_unknown_json_fields(obj, &["mod_id", "kind"], "ModProfileDeltaCoreModChange")?;
    Ok(ModProfileDeltaCoreModChange {
        mod_id: json_req_str(obj, "mod_id")?,
        kind: ModProfileCoreModChangeKind::parse(&json_req_str(obj, "kind")?)?,
    })
}

fn parse_json_stats(val: &ParsedJson) -> Result<ModProfileDeltaPatchStats, String> {
    let obj = val
        .as_object()
        .map_err(|err| format!("ModProfileDeltaPatchStats expected object: {err}"))?;
    reject_unknown_json_fields(
        obj,
        &[
            "profile_added",
            "profile_updated",
            "profile_removed",
            "core_mod_added",
            "core_mod_removed",
            "default_profile_changed",
            "active_profile_changed",
            "total_changes",
        ],
        "ModProfileDeltaPatchStats",
    )?;
    Ok(ModProfileDeltaPatchStats {
        profile_added: json_req_u32(obj, "profile_added")?,
        profile_updated: json_req_u32(obj, "profile_updated")?,
        profile_removed: json_req_u32(obj, "profile_removed")?,
        core_mod_added: json_req_u32(obj, "core_mod_added")?,
        core_mod_removed: json_req_u32(obj, "core_mod_removed")?,
        default_profile_changed: json_req_bool(obj, "default_profile_changed")?,
        active_profile_changed: json_req_bool(obj, "active_profile_changed")?,
        total_changes: json_req_u32(obj, "total_changes")?,
    })
}

fn parse_json_preflight_audit(val: &ParsedJson) -> Result<ModProfileDeltaPreflightAudit, String> {
    let obj = val
        .as_object()
        .map_err(|err| format!("ModProfileDeltaPreflightAudit expected object: {err}"))?;
    reject_unknown_json_fields(
        obj,
        &["verdict", "findings"],
        "ModProfileDeltaPreflightAudit",
    )?;
    let arr = json_req_val(obj, "findings")?
        .as_array()
        .map_err(|err| format!("findings expected array: {err}"))?;
    let mut findings = Vec::with_capacity(arr.len());
    for item in arr {
        let fobj = item
            .as_object()
            .map_err(|err| format!("audit finding expected object: {err}"))?;
        reject_unknown_json_fields(
            fobj,
            &["code", "severity", "target", "message"],
            "ModProfileDeltaAuditFinding",
        )?;
        findings.push(ModProfileDeltaAuditFinding {
            code: json_req_str(fobj, "code")?,
            severity: ModProfileDeltaAuditSeverity::parse(&json_req_str(fobj, "severity")?)?,
            target: json_req_str(fobj, "target")?,
            message: json_req_str(fobj, "message")?,
        });
    }
    Ok(ModProfileDeltaPreflightAudit {
        verdict: ModProfileDeltaPreflightVerdict::parse(&json_req_str(obj, "verdict")?)?,
        findings,
    })
}

// ============================================================================
// 报告渲染（text / json / ron）
// ============================================================================

fn render_inspect_report(
    r: &ModProfileDeltaPatchStoreInspectReport,
    format: ModProfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModProfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "ModProfileDeltaPatchStore Inspect");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  status: {}", r.status.as_str());
            let _ = writeln!(
                out,
                "  active: exists={} ok={}",
                r.active_exists, r.active_ok
            );
            if let Some(s) = &r.active_summary {
                let _ = writeln!(
                    out,
                    "  active_patch: seq={} patch_id={} workspace={} changes={} verdict={} digest={}",
                    s.sequence,
                    s.patch_id,
                    s.workspace_id,
                    s.total_changes,
                    s.preflight_verdict.as_str(),
                    s.content_blake3_hex
                );
            }
            if let Some(err) = &r.active_error {
                let _ = writeln!(out, "  active_error: {err}");
            }
            let _ = writeln!(out, "  history_count: {}", r.history.len());
            for item in &r.history {
                let _ = writeln!(
                    out,
                    "    - {} ok={} size={} err={}",
                    item.file_name,
                    item.ok,
                    item.size_bytes,
                    item.error.as_deref().unwrap_or("none")
                );
            }
            let _ = writeln!(out, "  quarantine_count: {}", r.quarantine_files.len());
            let _ = writeln!(out, "  temp_count: {}", r.temp_files.len());
            let _ = writeln!(out, "  backup_count: {}", r.backup_files.len());
            for w in &r.warnings {
                let _ = writeln!(out, "  warning: {w}");
            }
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{");
            let _ = write!(
                out,
                "\"schema_version\":{MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\"action\":\"inspect\",\"store_dir\":\"{}\",\"status\":\"{}\",\"active_exists\":{},\"active_ok\":{},\"active_summary\":{},\"active_error\":{},\"history\":[",
                escape_json(&r.store_dir),
                r.status.as_str(),
                r.active_exists,
                r.active_ok,
                r.active_summary
                    .as_ref()
                    .map_or_else(|| String::from("null"), render_summary_json),
                json_opt_str_lit(r.active_error.as_deref()),
            );
            for (idx, h) in r.history.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"file_name\":\"{}\",\"file_sequence\":{},\"size_bytes\":{},\"ok\":{},\"summary\":{},\"error\":{}}}",
                    escape_json(&h.file_name),
                    h.file_sequence
                        .map_or_else(|| String::from("null"), |v| v.to_string()),
                    h.size_bytes,
                    h.ok,
                    h.summary
                        .as_ref()
                        .map_or_else(|| String::from("null"), render_summary_json),
                    json_opt_str_lit(h.error.as_deref()),
                );
            }
            let _ = write!(
                out,
                "],\"quarantine_files\":{},\"temp_files\":{},\"backup_files\":{},\"warnings\":{}}}",
                json_str_array(&r.quarantine_files),
                json_str_array(&r.temp_files),
                json_str_array(&r.backup_files),
                json_str_array(&r.warnings),
            );
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"inspect\",");
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "    status: \"{}\",", r.status.as_str());
            let _ = writeln!(out, "    active_exists: {},", r.active_exists);
            let _ = writeln!(out, "    active_ok: {},", r.active_ok);
            write_ron_opt_str_field(&mut out, 1, "active_error", r.active_error.as_deref());
            let _ = writeln!(out, "    history_count: {},", r.history.len());
            let _ = writeln!(out, "    quarantine_count: {},", r.quarantine_files.len());
            let _ = writeln!(out, "    temp_count: {},", r.temp_files.len());
            let _ = writeln!(out, "    backup_count: {},", r.backup_files.len());
            write_ron_str_vec_field(&mut out, 1, "warnings", &r.warnings);
            out.push(')');
            out
        }
    }
}

fn render_verify_report(
    r: &ModProfileDeltaPatchStoreVerifyReport,
    format: ModProfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModProfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "ModProfileDeltaPatchStore Verify");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  ok: {}", r.ok);
            let _ = writeln!(out, "  status: {}", r.status.as_str());
            let _ = writeln!(
                out,
                "  files: checked={} passed={} failed={}",
                r.checked_files, r.passed_files, r.failed_files
            );
            for err in &r.errors {
                let _ = writeln!(out, "  error: {err}");
            }
            for w in &r.warnings {
                let _ = writeln!(out, "  warning: {w}");
            }
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{");
            let _ = write!(
                out,
                "\"schema_version\":{MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\"action\":\"verify\",\"store_dir\":\"{}\",\"ok\":{},\"status\":\"{}\",\"checked_files\":{},\"passed_files\":{},\"failed_files\":{},\"quarantine_count\":{},\"temp_file_count\":{},\"backup_file_count\":{},\"file_checks\":[",
                escape_json(&r.store_dir),
                r.ok,
                r.status.as_str(),
                r.checked_files,
                r.passed_files,
                r.failed_files,
                r.quarantine_count,
                r.temp_file_count,
                r.backup_file_count,
            );
            for (idx, c) in r.file_checks.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"role\":\"{}\",\"file_name\":\"{}\",\"size_bytes\":{},\"ok\":{},\"sequence\":{},\"patch_id\":{},\"content_blake3_hex\":{},\"error\":{}}}",
                    escape_json(&c.role),
                    escape_json(&c.file_name),
                    c.size_bytes,
                    c.ok,
                    c.sequence
                        .map_or_else(|| String::from("null"), |v| v.to_string()),
                    json_opt_str_lit(c.patch_id.as_deref()),
                    json_opt_str_lit(c.content_blake3_hex.as_deref()),
                    json_opt_str_lit(c.error.as_deref()),
                );
            }
            let _ = write!(
                out,
                "],\"errors\":{},\"warnings\":{}}}",
                json_str_array(&r.errors),
                json_str_array(&r.warnings),
            );
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"verify\",");
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "    ok: {},", r.ok);
            let _ = writeln!(out, "    status: \"{}\",", r.status.as_str());
            let _ = writeln!(out, "    checked_files: {},", r.checked_files);
            let _ = writeln!(out, "    passed_files: {},", r.passed_files);
            let _ = writeln!(out, "    failed_files: {},", r.failed_files);
            write_ron_str_vec_field(&mut out, 1, "errors", &r.errors);
            write_ron_str_vec_field(&mut out, 1, "warnings", &r.warnings);
            out.push(')');
            out
        }
    }
}

fn render_diff_report(
    r: &ModProfileDeltaPatchStoreDiffReport,
    format: ModProfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModProfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "ModProfileDeltaPatchStore Diff");
            let _ = writeln!(
                out,
                "  from: seq={} patch_id={} digest={}",
                r.from_sequence, r.from_patch_id, r.from_content_blake3_hex
            );
            let _ = writeln!(
                out,
                "  to: seq={} patch_id={} digest={}",
                r.to_sequence, r.to_patch_id, r.to_content_blake3_hex
            );
            let _ = writeln!(out, "  diff_blake3_hex: {}", r.diff_blake3_hex);
            let _ = writeln!(out, "  entry_count: {}", r.entries.len());
            for e in &r.entries {
                let _ = writeln!(
                    out,
                    "    - [{}] {}: {} -> {}",
                    e.kind.as_str(),
                    e.key,
                    e.before.as_deref().unwrap_or("<none>"),
                    e.after.as_deref().unwrap_or("<none>")
                );
            }
            let _ = writeln!(out, "  policy_ok: {}", r.policy_ok);
            for v in &r.policy_violations {
                let _ = writeln!(out, "  policy_violation: {v}");
            }
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{");
            let _ = write!(
                out,
                "\"schema_version\":{MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\"action\":\"diff\",\"store_dir\":\"{}\",\"from_sequence\":{},\"to_sequence\":{},\"from_patch_id\":\"{}\",\"to_patch_id\":\"{}\",\"from_content_blake3_hex\":\"{}\",\"to_content_blake3_hex\":\"{}\",\"diff_blake3_hex\":\"{}\",\"policy_ok\":{},\"policy_violations\":{},\"entries\":[",
                escape_json(&r.store_dir),
                r.from_sequence,
                r.to_sequence,
                escape_json(&r.from_patch_id),
                escape_json(&r.to_patch_id),
                escape_json(&r.from_content_blake3_hex),
                escape_json(&r.to_content_blake3_hex),
                escape_json(&r.diff_blake3_hex),
                r.policy_ok,
                json_str_array(&r.policy_violations),
            );
            for (idx, e) in r.entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"key\":\"{}\",\"kind\":\"{}\",\"before\":{},\"after\":{}}}",
                    escape_json(&e.key),
                    e.kind.as_str(),
                    json_opt_str_lit(e.before.as_deref()),
                    json_opt_str_lit(e.after.as_deref()),
                );
            }
            out.push_str("]}");
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"diff\",");
            let _ = writeln!(out, "    from_sequence: {},", r.from_sequence);
            let _ = writeln!(out, "    to_sequence: {},", r.to_sequence);
            let _ = writeln!(
                out,
                "    from_patch_id: \"{}\",",
                escape_ron_str(&r.from_patch_id)
            );
            let _ = writeln!(
                out,
                "    to_patch_id: \"{}\",",
                escape_ron_str(&r.to_patch_id)
            );
            let _ = writeln!(
                out,
                "    diff_blake3_hex: \"{}\",",
                escape_ron_str(&r.diff_blake3_hex)
            );
            let _ = writeln!(out, "    entry_count: {},", r.entries.len());
            let _ = writeln!(out, "    policy_ok: {},", r.policy_ok);
            write_ron_str_vec_field(&mut out, 1, "policy_violations", &r.policy_violations);
            out.push(')');
            out
        }
    }
}

fn render_audit_report(
    r: &ModProfileDeltaPatchStoreAuditReport,
    format: ModProfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModProfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "ModProfileDeltaPatchStore Audit");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  ok: {}", r.ok);
            let _ = writeln!(out, "  audited_snapshots: {}", r.audited_snapshots);
            let _ = writeln!(out, "  transitions: {}", r.transitions.len());
            for v in &r.violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            for w in &r.warnings {
                let _ = writeln!(out, "  warning: {w}");
            }
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::from("{");
            let _ = write!(
                out,
                "\"schema_version\":{MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\"action\":\"audit\",\"store_dir\":\"{}\",\"ok\":{},\"audited_snapshots\":{},\"transitions\":[",
                escape_json(&r.store_dir),
                r.ok,
                r.audited_snapshots,
            );
            for (idx, t) in r.transitions.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"from_sequence\":{},\"to_sequence\":{},\"from_patch_id\":\"{}\",\"to_patch_id\":\"{}\",\"chain_linked\":{},\"workspace_consistent\":{},\"diff_entry_count\":{},\"diff_blake3_hex\":\"{}\"}}",
                    t.from_sequence,
                    t.to_sequence,
                    escape_json(&t.from_patch_id),
                    escape_json(&t.to_patch_id),
                    t.chain_linked,
                    t.workspace_consistent,
                    t.diff_entry_count,
                    escape_json(&t.diff_blake3_hex),
                );
            }
            let _ = write!(
                out,
                "],\"violations\":{},\"warnings\":{}}}",
                json_str_array(&r.violations),
                json_str_array(&r.warnings),
            );
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"audit\",");
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "    ok: {},", r.ok);
            let _ = writeln!(out, "    audited_snapshots: {},", r.audited_snapshots);
            let _ = writeln!(out, "    transition_count: {},", r.transitions.len());
            write_ron_str_vec_field(&mut out, 1, "violations", &r.violations);
            write_ron_str_vec_field(&mut out, 1, "warnings", &r.warnings);
            out.push(')');
            out
        }
    }
}

fn render_prune_report(
    r: &ModProfileDeltaPatchStorePruneReport,
    format: ModProfileDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModProfileDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "ModProfileDeltaPatchStore Prune");
            let _ = writeln!(out, "  store_dir: {}", r.store_dir);
            let _ = writeln!(out, "  dry_run: {}", r.dry_run);
            let _ = writeln!(
                out,
                "  history: kept={} pruned={}",
                r.kept_history.len(),
                r.pruned_history.len()
            );
            let _ = writeln!(
                out,
                "  quarantine: kept={} pruned={}",
                r.kept_quarantine.len(),
                r.pruned_quarantine.len()
            );
            let _ = writeln!(out, "  pruned_artifacts: {}", r.pruned_artifacts.len());
            let _ = writeln!(out, "  removed_count: {}", r.removed_count);
            let _ = writeln!(out, "  reclaimed_bytes: {}", r.reclaimed_bytes);
            out
        }
        ModProfileDeltaPatchStoreOutputFormat::Json => format!(
            "{{\"schema_version\":{MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\"action\":\"prune\",\"store_dir\":\"{}\",\"dry_run\":{},\"kept_history\":{},\"pruned_history\":{},\"kept_quarantine\":{},\"pruned_quarantine\":{},\"pruned_artifacts\":{},\"removed_count\":{},\"reclaimed_bytes\":{}}}",
            escape_json(&r.store_dir),
            r.dry_run,
            json_str_array(&r.kept_history),
            json_str_array(&r.pruned_history),
            json_str_array(&r.kept_quarantine),
            json_str_array(&r.pruned_quarantine),
            json_str_array(&r.pruned_artifacts),
            r.removed_count,
            r.reclaimed_bytes,
        ),
        ModProfileDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::from("(\n");
            let _ = writeln!(
                out,
                "    schema_version: {MOD_PROFILE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(out, "    action: \"prune\",");
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "    dry_run: {},", r.dry_run);
            write_ron_str_vec_field(&mut out, 1, "kept_history", &r.kept_history);
            write_ron_str_vec_field(&mut out, 1, "pruned_history", &r.pruned_history);
            write_ron_str_vec_field(&mut out, 1, "kept_quarantine", &r.kept_quarantine);
            write_ron_str_vec_field(&mut out, 1, "pruned_quarantine", &r.pruned_quarantine);
            write_ron_str_vec_field(&mut out, 1, "pruned_artifacts", &r.pruned_artifacts);
            let _ = writeln!(out, "    removed_count: {},", r.removed_count);
            let _ = writeln!(out, "    reclaimed_bytes: {},", r.reclaimed_bytes);
            out.push(')');
            out
        }
    }
}

fn render_summary_json(s: &ModProfileDeltaPatchSummary) -> String {
    format!(
        "{{\"schema_version\":{},\"patch_id\":\"{}\",\"sequence\":{},\"workspace_id\":\"{}\",\"base_revision\":{},\"target_revision\":{},\"base_snapshot_blake3_hex\":\"{}\",\"target_snapshot_blake3_hex\":\"{}\",\"previous_snapshot_blake3_hex\":{},\"author\":\"{}\",\"reason\":\"{}\",\"profile_delta_count\":{},\"core_mod_delta_count\":{},\"default_profile_changed\":{},\"active_profile_changed\":{},\"total_changes\":{},\"approval_note_count\":{},\"preflight_verdict\":\"{}\",\"audit_finding_count\":{},\"protected_profiles_touched\":{},\"payload_blake3_hex\":\"{}\",\"content_blake3_hex\":\"{}\"}}",
        s.schema_version,
        escape_json(&s.patch_id),
        s.sequence,
        escape_json(&s.workspace_id),
        s.base_revision,
        s.target_revision,
        escape_json(&s.base_snapshot_blake3_hex),
        escape_json(&s.target_snapshot_blake3_hex),
        json_opt_str_lit(s.previous_snapshot_blake3_hex.as_deref()),
        escape_json(&s.author),
        escape_json(&s.reason),
        s.profile_delta_count,
        s.core_mod_delta_count,
        s.default_profile_changed,
        s.active_profile_changed,
        s.total_changes,
        s.approval_note_count,
        s.preflight_verdict.as_str(),
        s.audit_finding_count,
        json_str_array(&s.protected_profiles_touched),
        escape_json(&s.payload_blake3_hex),
        escape_json(&s.content_blake3_hex),
    )
}

fn json_opt_str_lit(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("\"{}\"", escape_json(s)),
        None => String::from("null"),
    }
}

fn json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\"", escape_json(item));
    }
    out.push(']');
    out
}

fn write_ron_str_vec_field(out: &mut String, indent: usize, field: &str, items: &[String]) {
    push_indent(out, indent);
    if items.is_empty() {
        let _ = writeln!(out, "{field}: [],");
    } else {
        let _ = writeln!(out, "{field}: [");
        for item in items {
            push_indent(out, indent + 1);
            let _ = writeln!(out, "\"{}\",", escape_ron_str(item));
        }
        push_indent(out, indent);
        out.push_str("],\n");
    }
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_mod(mod_id: &str, priority: u32) -> ModProfileDeltaModEntry {
        let mut tags = BTreeSet::new();
        tags.insert(String::from("gameplay"));
        let mut overrides = BTreeMap::new();
        overrides.insert(String::from("difficulty.scale"), String::from("2"));
        ModProfileDeltaModEntry {
            mod_id: mod_id.to_owned(),
            enabled: true,
            pinned: false,
            priority,
            declared_version: Some(String::from("1.2.3")),
            tags,
            config_overrides: overrides,
        }
    }

    fn sample_profile(
        profile_id: &str,
        protection: ModProfileDeltaProtectionPolicy,
    ) -> ModProfileDeltaProfileRecord {
        let mut mods = BTreeMap::new();
        mods.insert(String::from("core.base"), sample_mod("core.base", 10));
        let mut tags = BTreeSet::new();
        tags.insert(String::from("stable"));
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("owner"), String::from("qa"));
        ModProfileDeltaProfileRecord {
            profile_id: profile_id.to_owned(),
            display_name: format!("Profile {profile_id}"),
            description: String::from("test profile"),
            protection,
            tags,
            metadata,
            mods,
        }
    }

    fn build_sample_snapshot(
        sequence: u64,
        patch_id: &str,
        prev_hex: Option<String>,
        protection: ModProfileDeltaProtectionPolicy,
        verdict: ModProfileDeltaPreflightVerdict,
    ) -> ModProfileDeltaPatchSnapshot {
        let profile_id = format!("profile-{sequence}");
        let mut profile_deltas = BTreeMap::new();
        profile_deltas.insert(
            profile_id.clone(),
            ModProfileDeltaProfileChange {
                profile_id: profile_id.clone(),
                kind: ModProfileDeltaOpKind::Add,
                before: None,
                after: Some(sample_profile(&profile_id, protection)),
            },
        );
        let mut approval_notes = BTreeMap::new();
        approval_notes.insert(String::from("reviewer"), String::from("alice"));
        let Ok(snap) = ModProfileDeltaPatchSnapshot::build(ModProfileDeltaPatchBuildParams {
            patch_id: patch_id.to_owned(),
            sequence,
            workspace_id: String::from("ws-main"),
            base_revision: sequence,
            target_revision: sequence + 1,
            base_snapshot_blake3_hex: hex64('a'),
            target_snapshot_blake3_hex: hex64('b'),
            previous_snapshot_blake3_hex: prev_hex,
            author: String::from("builder"),
            reason: format!("apply profile delta {sequence}"),
            default_profile_delta: None,
            active_profile_delta: None,
            profile_deltas,
            core_mod_deltas: BTreeMap::new(),
            approval_notes,
            preflight_audit: ModProfileDeltaPreflightAudit {
                verdict,
                findings: Vec::new(),
            },
        }) else {
            panic!("failed to build sample snapshot");
        };
        snap
    }

    #[test]
    fn canonical_ron_roundtrip_and_dual_digest_verification() {
        let snap = build_sample_snapshot(
            1,
            "patch-001",
            None,
            ModProfileDeltaProtectionPolicy::Standard,
            ModProfileDeltaPreflightVerdict::Approved,
        );
        let ron = serialize_snapshot_to_canonical_ron(&snap);
        let Ok(parsed) = parse_snapshot_from_ron(&ron) else {
            panic!("parse_snapshot_from_ron failed");
        };
        assert_eq!(parsed, snap);
        assert!(parsed.validate().is_ok());

        let mut tampered = snap.clone();
        tampered.reason = String::from("tampered reason");
        assert!(tampered.validate().is_err());

        let mut bad_schema = snap;
        bad_schema.schema_version = 99;
        assert!(bad_schema.validate().is_err());
    }

    #[test]
    fn ron_parser_rejects_unknown_fields_and_non_finite_floats() {
        let snap = build_sample_snapshot(
            1,
            "patch-001",
            None,
            ModProfileDeltaProtectionPolicy::Standard,
            ModProfileDeltaPreflightVerdict::Approved,
        );
        let ron = serialize_snapshot_to_canonical_ron(&snap);
        let with_unknown = ron.replace("sequence: 1,", "sequence: 1,\n    extra_field: 123,");
        assert!(parse_snapshot_from_ron(&with_unknown).is_err());

        let with_nan = ron.replace("sequence: 1,", "sequence: NaN,");
        assert!(parse_snapshot_from_ron(&with_nan).is_err());
    }

    #[test]
    fn validation_rejects_duplicate_mod_priority_and_invalid_version() {
        let mut prof = sample_profile("dup-prof", ModProfileDeltaProtectionPolicy::Standard);
        prof.mods
            .insert(String::from("mod.second"), sample_mod("mod.second", 10));
        assert!(validate_profile_record(&prof).is_err());

        assert!(validate_mod_version("1.0.0").is_ok());
        assert!(validate_mod_version("1.2.3-rc.1+build.7").is_ok());
        assert!(validate_mod_version("01.2.3").is_err());
        assert!(validate_mod_version("1.2").is_err());
    }

    #[test]
    fn history_filename_formatting_and_parsing_matches_persist() {
        let name = mod_profile_delta_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.ron");
        assert_eq!(
            parse_mod_profile_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_mod_profile_delta_patch_history_sequence("seq_42.ron"),
            None
        );
    }

    #[test]
    fn json_snapshot_roundtrip_and_unknown_field_rejection() {
        let snap = build_sample_snapshot(
            1,
            "patch-json-001",
            None,
            ModProfileDeltaProtectionPolicy::Standard,
            ModProfileDeltaPreflightVerdict::Approved,
        );
        let json = format!(
            concat!(
                "{{",
                "\"schema_version\":1,",
                "\"patch_id\":\"{}\",",
                "\"sequence\":1,",
                "\"workspace_id\":\"ws-main\",",
                "\"base_revision\":1,",
                "\"target_revision\":2,",
                "\"base_snapshot_blake3_hex\":\"{}\",",
                "\"target_snapshot_blake3_hex\":\"{}\",",
                "\"previous_snapshot_blake3_hex\":null,",
                "\"author\":\"builder\",",
                "\"reason\":\"apply profile delta 1\",",
                "\"default_profile_delta\":null,",
                "\"active_profile_delta\":null,",
                "\"profile_deltas\":{{\"profile-1\":{{\"profile_id\":\"profile-1\",\"kind\":\"Add\",\"before\":null,\"after\":{{\"profile_id\":\"profile-1\",\"display_name\":\"Profile profile-1\",\"description\":\"test profile\",\"protection\":\"Standard\",\"tags\":[\"stable\"],\"metadata\":{{\"owner\":\"qa\"}},\"mods\":{{\"core.base\":{{\"mod_id\":\"core.base\",\"enabled\":true,\"pinned\":false,\"priority\":10,\"declared_version\":\"1.2.3\",\"tags\":[\"gameplay\"],\"config_overrides\":{{\"difficulty.scale\":\"2\"}}}}}}}}}}}},",
                "\"core_mod_deltas\":{{}},",
                "\"approval_notes\":{{\"reviewer\":\"alice\"}},",
                "\"stats\":{{\"profile_added\":1,\"profile_updated\":0,\"profile_removed\":0,\"core_mod_added\":0,\"core_mod_removed\":0,\"default_profile_changed\":false,\"active_profile_changed\":false,\"total_changes\":1}},",
                "\"preflight_audit\":{{\"verdict\":\"Approved\",\"findings\":[]}},",
                "\"payload_blake3_hex\":\"{}\",",
                "\"content_blake3_hex\":\"{}\"",
                "}}"
            ),
            snap.patch_id,
            snap.base_snapshot_blake3_hex,
            snap.target_snapshot_blake3_hex,
            snap.payload_blake3_hex,
            snap.content_blake3_hex,
        );
        let Ok(parsed) = parse_snapshot_from_json(&json) else {
            panic!("parse_snapshot_from_json failed");
        };
        assert_eq!(parsed, snap);
        assert!(parsed.validate().is_ok());

        let with_unknown = json.replacen("\"sequence\":1,", "\"sequence\":1,\"rogue\":true,", 1);
        assert!(parse_snapshot_from_json(&with_unknown).is_err());
    }
}
