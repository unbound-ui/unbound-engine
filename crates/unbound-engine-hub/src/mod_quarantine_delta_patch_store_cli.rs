//! Mod 隔离区增量补丁存储（`ModQuarantineDeltaPatchStore`）离线校验、差异比对、合规审计与安全清理 CLI（Spec #293）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与规范序列化；
//! - 与 Persist 层 `mod_quarantine_delta_patch_store.rs`（PR #586）的数据契约、域分离双层 BLAKE3 摘要、
//!   状态机/预检审计不变量、历史文件命名与差异摘要算法逐字节对齐；
//! - 确定性：零浮点运算、零系统时钟/随机数、全量 `BTreeMap`/`BTreeSet` 字典序输出；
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

/// Hub 离线 Mod 隔离区增量补丁存储 CLI JSON 输出协议版本。
pub const MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// Mod 隔离区增量补丁快照 Schema 版本（与 Persist 层对齐）。
pub const MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储目录名。
pub const MOD_QUARANTINE_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_quarantine_delta_patches";

/// 活跃快照文件名。
pub const MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_quarantine_delta_patch.ron";

/// 历史快照子目录名。
pub const MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";

/// 损坏文件隔离区子目录名。
pub const MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";

/// 补丁快照文件扩展名。
pub const MOD_QUARANTINE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";

/// 原子写临时文件后缀。
pub const MOD_QUARANTINE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";

/// 原子替换备份文件后缀。
pub const MOD_QUARANTINE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";

/// 损坏隔离文件后缀。
pub const MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认保留历史快照上限。
pub const MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;

/// 最大允许历史快照保留数。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;

/// 默认保留损坏隔离文件上限。
pub const MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;

/// 最大允许损坏隔离文件保留数。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;

/// 单文件最大允许载荷字节数（4 MiB）。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// 基线隔离区条目数上限。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_ENTRIES: usize = 512;

/// 基线黑名单规则数上限。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_BLOCKLIST_ENTRIES: usize = 1024;

/// 单补丁最大变更条目总数。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_DELTAS: usize = 2048;

/// 单补丁预检审计最大发现条目数。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;

/// 补丁 ID 与 Mod ID 最小长度。
pub const MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN: usize = 3;

/// 标识符最大长度。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN: usize = 64;

/// 工作区 ID 最大长度。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;

/// 原因与消息文本最大长度。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;

/// 操作者与审计代码最大长度。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;

/// 黑名单目标值与审计目标最大长度。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN: usize = 128;

/// 单隔离条目受影响版本号上限。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_AFFECTED_VERSIONS: usize = 64;

/// 基线快照域分离 BLAKE3 前缀。
pub const MOD_QUARANTINE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_quarantine_baseline.v1\0";

/// 增量补丁内层载荷域分离 BLAKE3 前缀。
pub const MOD_QUARANTINE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_quarantine_delta_patch.payload.v1\0";

/// 增量补丁完整快照域分离 BLAKE3 前缀。
pub const MOD_QUARANTINE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_quarantine_delta_patch.snapshot.v1\0";

/// 增量补丁差异摘要域分离 BLAKE3 前缀。
pub const MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_quarantine_delta_patch.diff.v1\0";

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const MAX_RON_NESTING_DEPTH: usize = 64;

static ATOMIC_OUT_SEQ: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// 输出格式与领域数据模型（与 Persist PR #586 逐字段对齐）
// ============================================================================

/// CLI 报告输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModQuarantineDeltaPatchStoreOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl ModQuarantineDeltaPatchStoreOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

/// 隔离区条目状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaStatus {
    Active,
    UnderReview,
    Released,
    EscalatedToBlocklist,
}

impl ModQuarantineDeltaStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::UnderReview => "UnderReview",
            Self::Released => "Released",
            Self::EscalatedToBlocklist => "EscalatedToBlocklist",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Active" => Ok(Self::Active),
            "UnderReview" => Ok(Self::UnderReview),
            "Released" => Ok(Self::Released),
            "EscalatedToBlocklist" => Ok(Self::EscalatedToBlocklist),
            other => Err(format!("unknown ModQuarantineDeltaStatus '{other}'")),
        }
    }
}

/// 隔离区风险严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl ModQuarantineDeltaSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Low" => Ok(Self::Low),
            "Medium" => Ok(Self::Medium),
            "High" => Ok(Self::High),
            "Critical" => Ok(Self::Critical),
            other => Err(format!("unknown ModQuarantineDeltaSeverity '{other}'")),
        }
    }
}

/// 隔离触发原因类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaReasonKind {
    IntegrityMismatch,
    SandboxViolation,
    CapabilityAbuse,
    DependencyConflict,
    CrashLoop,
    ManualHold,
}

impl ModQuarantineDeltaReasonKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntegrityMismatch => "IntegrityMismatch",
            Self::SandboxViolation => "SandboxViolation",
            Self::CapabilityAbuse => "CapabilityAbuse",
            Self::DependencyConflict => "DependencyConflict",
            Self::CrashLoop => "CrashLoop",
            Self::ManualHold => "ManualHold",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "IntegrityMismatch" => Ok(Self::IntegrityMismatch),
            "SandboxViolation" => Ok(Self::SandboxViolation),
            "CapabilityAbuse" => Ok(Self::CapabilityAbuse),
            "DependencyConflict" => Ok(Self::DependencyConflict),
            "CrashLoop" => Ok(Self::CrashLoop),
            "ManualHold" => Ok(Self::ManualHold),
            other => Err(format!("unknown ModQuarantineDeltaReasonKind '{other}'")),
        }
    }
}

/// 黑名单规则作用域。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaBlocklistScope {
    ModId,
    ContentDigest,
    PublisherKey,
}

impl ModQuarantineDeltaBlocklistScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModId => "ModId",
            Self::ContentDigest => "ContentDigest",
            Self::PublisherKey => "PublisherKey",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "ModId" => Ok(Self::ModId),
            "ContentDigest" => Ok(Self::ContentDigest),
            "PublisherKey" => Ok(Self::PublisherKey),
            other => Err(format!(
                "unknown ModQuarantineDeltaBlocklistScope '{other}'"
            )),
        }
    }
}

/// 黑名单执行强度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaBlocklistEnforcement {
    WarnOnly,
    BlockLoad,
    HardRevoke,
}

impl ModQuarantineDeltaBlocklistEnforcement {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarnOnly => "WarnOnly",
            Self::BlockLoad => "BlockLoad",
            Self::HardRevoke => "HardRevoke",
        }
    }

    #[must_use]
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::WarnOnly => 1,
            Self::BlockLoad => 2,
            Self::HardRevoke => 3,
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "WarnOnly" => Ok(Self::WarnOnly),
            "BlockLoad" => Ok(Self::BlockLoad),
            "HardRevoke" => Ok(Self::HardRevoke),
            other => Err(format!(
                "unknown ModQuarantineDeltaBlocklistEnforcement '{other}'"
            )),
        }
    }
}

/// 隔离区 / 黑名单增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl ModQuarantineDeltaOpKind {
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
            other => Err(format!("unknown ModQuarantineDeltaOpKind '{other}'")),
        }
    }
}

/// 受保护黑名单规则集合增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaProtectedRuleOpKind {
    Add,
    Remove,
}

impl ModQuarantineDeltaProtectedRuleOpKind {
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
                "unknown ModQuarantineDeltaProtectedRuleOpKind '{other}'"
            )),
        }
    }
}

/// 预检审计结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaPreflightVerdict {
    Approved,
    Warning,
    Blocked,
}

impl ModQuarantineDeltaPreflightVerdict {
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
                "unknown ModQuarantineDeltaPreflightVerdict '{other}'"
            )),
        }
    }
}

/// 预检审计发现严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaAuditSeverity {
    Info,
    Warning,
    Blocked,
}

impl ModQuarantineDeltaAuditSeverity {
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
            other => Err(format!("unknown ModQuarantineDeltaAuditSeverity '{other}'")),
        }
    }
}

/// 补丁差异变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModQuarantineDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

impl ModQuarantineDeltaPatchDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

/// 隔离区条目记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaEntryRecord {
    pub entry_id: String,
    pub mod_id: String,
    pub affected_versions: BTreeSet<String>,
    pub status: ModQuarantineDeltaStatus,
    pub severity: ModQuarantineDeltaSeverity,
    pub reason_kind: ModQuarantineDeltaReasonKind,
    pub reason_detail: String,
    pub reported_by: String,
    pub locked: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModQuarantineDeltaEntryRecord {
    pub fn validate(&self) -> Result<(), String> {
        validate_entry_or_rule_id("quarantine_entry.entry_id", &self.entry_id)?;
        validate_mod_id(&self.mod_id).map_err(|e| format!("quarantine_entry.mod_id: {e}"))?;
        if self.affected_versions.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_AFFECTED_VERSIONS {
            return Err(format!(
                "quarantine_entry.affected_versions count {} exceeds max {}",
                self.affected_versions.len(),
                MOD_QUARANTINE_DELTA_PATCH_MAX_AFFECTED_VERSIONS
            ));
        }
        for ver in &self.affected_versions {
            validate_mod_version(ver).map_err(|e| {
                format!("quarantine_entry.affected_versions invalid SemVer '{ver}': {e}")
            })?;
        }
        validate_required_text(
            "quarantine_entry.reason_detail",
            &self.reason_detail,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_required_text(
            "quarantine_entry.reported_by",
            &self.reported_by,
            MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_tags("quarantine_entry.tags", &self.tags)?;
        validate_metadata_map("quarantine_entry.metadata", &self.metadata)?;
        Ok(())
    }
}

/// 黑名单规则记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaBlocklistRuleRecord {
    pub rule_id: String,
    pub scope: ModQuarantineDeltaBlocklistScope,
    pub target_value: String,
    pub enforcement: ModQuarantineDeltaBlocklistEnforcement,
    pub reason: String,
    pub issued_by: String,
    pub permanent: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModQuarantineDeltaBlocklistRuleRecord {
    pub fn validate(&self) -> Result<(), String> {
        validate_entry_or_rule_id("blocklist_rule.rule_id", &self.rule_id)?;
        validate_blocklist_target(self.scope, &self.target_value)?;
        validate_required_text(
            "blocklist_rule.reason",
            &self.reason,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_required_text(
            "blocklist_rule.issued_by",
            &self.issued_by,
            MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_tags("blocklist_rule.tags", &self.tags)?;
        validate_metadata_map("blocklist_rule.metadata", &self.metadata)?;
        Ok(())
    }
}

/// 隔离区条目增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaEntryChange {
    pub entry_id: String,
    pub kind: ModQuarantineDeltaOpKind,
    pub before: Option<ModQuarantineDeltaEntryRecord>,
    pub after: Option<ModQuarantineDeltaEntryRecord>,
}

impl ModQuarantineDeltaEntryChange {
    pub fn validate(&self) -> Result<(), String> {
        validate_entry_or_rule_id("quarantine_delta.entry_id", &self.entry_id)?;
        match self.kind {
            ModQuarantineDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(String::from(
                        "quarantine_delta.before: Add quarantine delta must have before = None",
                    ));
                }
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "quarantine_delta.after: Add quarantine delta must have after = Some",
                    ));
                };
                after.validate()?;
                if after.entry_id != self.entry_id {
                    return Err(format!(
                        "quarantine_delta.after.entry_id '{}' does not match '{}'",
                        after.entry_id, self.entry_id
                    ));
                }
            }
            ModQuarantineDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "quarantine_delta.before: Update quarantine delta must have before = Some",
                    ));
                };
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "quarantine_delta.after: Update quarantine delta must have after = Some",
                    ));
                };
                before.validate()?;
                after.validate()?;
                if before.entry_id != self.entry_id || after.entry_id != self.entry_id {
                    return Err(format!(
                        "quarantine_delta before/after entry_id mismatch with '{}'",
                        self.entry_id
                    ));
                }
                if before == after {
                    return Err(format!(
                        "quarantine_delta '{}' Update has identical before and after",
                        self.entry_id
                    ));
                }
            }
            ModQuarantineDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "quarantine_delta.before: Remove quarantine delta must have before = Some",
                    ));
                };
                if self.after.is_some() {
                    return Err(String::from(
                        "quarantine_delta.after: Remove quarantine delta must have after = None",
                    ));
                }
                before.validate()?;
                if before.entry_id != self.entry_id {
                    return Err(format!(
                        "quarantine_delta.before.entry_id '{}' does not match '{}'",
                        before.entry_id, self.entry_id
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 黑名单规则增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaBlocklistChange {
    pub rule_id: String,
    pub kind: ModQuarantineDeltaOpKind,
    pub before: Option<ModQuarantineDeltaBlocklistRuleRecord>,
    pub after: Option<ModQuarantineDeltaBlocklistRuleRecord>,
}

impl ModQuarantineDeltaBlocklistChange {
    pub fn validate(&self) -> Result<(), String> {
        validate_entry_or_rule_id("blocklist_delta.rule_id", &self.rule_id)?;
        match self.kind {
            ModQuarantineDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(String::from(
                        "blocklist_delta.before: Add blocklist delta must have before = None",
                    ));
                }
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "blocklist_delta.after: Add blocklist delta must have after = Some",
                    ));
                };
                after.validate()?;
                if after.rule_id != self.rule_id {
                    return Err(format!(
                        "blocklist_delta.after.rule_id '{}' does not match '{}'",
                        after.rule_id, self.rule_id
                    ));
                }
            }
            ModQuarantineDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "blocklist_delta.before: Update blocklist delta must have before = Some",
                    ));
                };
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "blocklist_delta.after: Update blocklist delta must have after = Some",
                    ));
                };
                before.validate()?;
                after.validate()?;
                if before.rule_id != self.rule_id || after.rule_id != self.rule_id {
                    return Err(format!(
                        "blocklist_delta before/after rule_id mismatch with '{}'",
                        self.rule_id
                    ));
                }
                if before == after {
                    return Err(format!(
                        "blocklist_delta '{}' Update has identical before and after",
                        self.rule_id
                    ));
                }
            }
            ModQuarantineDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "blocklist_delta.before: Remove blocklist delta must have before = Some",
                    ));
                };
                if self.after.is_some() {
                    return Err(String::from(
                        "blocklist_delta.after: Remove blocklist delta must have after = None",
                    ));
                }
                before.validate()?;
                if before.rule_id != self.rule_id {
                    return Err(format!(
                        "blocklist_delta.before.rule_id '{}' does not match '{}'",
                        before.rule_id, self.rule_id
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 受保护黑名单规则集合增量变更。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaProtectedRuleChange {
    pub rule_id: String,
    pub kind: ModQuarantineDeltaProtectedRuleOpKind,
}

impl ModQuarantineDeltaProtectedRuleChange {
    pub fn validate(&self) -> Result<(), String> {
        validate_entry_or_rule_id("protected_rule_delta.rule_id", &self.rule_id)
    }
}

/// 预检审计发现条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModQuarantineDeltaAuditFinding {
    pub code: String,
    pub severity: ModQuarantineDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl ModQuarantineDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), String> {
        validate_required_text(
            "audit_finding.code",
            &self.code,
            MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "audit_finding.target",
            &self.target,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN,
        )?;
        validate_required_text(
            "audit_finding.message",
            &self.message,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

/// 预检审计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPreflightAudit {
    pub verdict: ModQuarantineDeltaPreflightVerdict,
    pub findings: Vec<ModQuarantineDeltaAuditFinding>,
}

impl ModQuarantineDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings count {} exceeds max {}",
                self.findings.len(),
                MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS
            ));
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

/// 补丁统计摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStats {
    pub policy_epoch_changed: bool,
    pub quarantine_added: usize,
    pub quarantine_updated: usize,
    pub quarantine_removed: usize,
    pub blocklist_added: usize,
    pub blocklist_updated: usize,
    pub blocklist_removed: usize,
    pub protected_rules_added: usize,
    pub protected_rules_removed: usize,
    pub total_changes: usize,
}

/// 构建增量补丁快照的参数集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub quarantine_deltas: BTreeMap<String, ModQuarantineDeltaEntryChange>,
    pub blocklist_deltas: BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    pub protected_rule_deltas: BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
    pub approval_notes: BTreeMap<String, String>,
}

/// Mod 隔离区增量补丁完整快照（与 Persist PR #586 逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchSnapshot {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub quarantine_deltas: BTreeMap<String, ModQuarantineDeltaEntryChange>,
    pub blocklist_deltas: BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    pub protected_rule_deltas: BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: ModQuarantineDeltaPatchStats,
    pub preflight_audit: ModQuarantineDeltaPreflightAudit,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModQuarantineDeltaPatchSnapshot {
    /// 从构建参数确定性生成快照并计算双层 BLAKE3 摘要。
    pub fn build(params: ModQuarantineDeltaPatchBuildParams) -> Result<Self, String> {
        let stats = compute_mod_quarantine_patch_stats(
            params.base_policy_epoch,
            params.target_policy_epoch,
            &params.quarantine_deltas,
            &params.blocklist_deltas,
            &params.protected_rule_deltas,
        );
        let preflight_audit = compute_mod_quarantine_preflight_audit(
            params.base_policy_epoch,
            params.target_policy_epoch,
            &params.quarantine_deltas,
            &params.blocklist_deltas,
            &params.protected_rule_deltas,
        );
        let mut snap = Self {
            schema_version: MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_policy_epoch: params.base_policy_epoch,
            target_policy_epoch: params.target_policy_epoch,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: params.previous_snapshot_blake3_hex,
            author: params.author,
            reason: params.reason,
            quarantine_deltas: params.quarantine_deltas,
            blocklist_deltas: params.blocklist_deltas,
            protected_rule_deltas: params.protected_rule_deltas,
            approval_notes: params.approval_notes,
            stats,
            preflight_audit,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snap.validate_fields()?;
        snap.payload_blake3_hex = snap.compute_payload_blake3_hex();
        snap.content_blake3_hex = snap.compute_content_blake3_hex();
        snap.validate()?;
        Ok(snap)
    }

    /// 计算内层增量载荷域分离 BLAKE3 摘要（与 Persist 层 `PayloadDigestView` 逐字节对齐）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let canonical = serialize_payload_digest_view_ron(self);
        compute_domain_digest_hex(
            MOD_QUARANTINE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
            canonical.as_bytes(),
        )
    }

    /// 计算外层完整快照域分离 BLAKE3 摘要（与 Persist 层 `SnapshotDigestView` 逐字节对齐）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let canonical = serialize_snapshot_digest_view_ron(self);
        compute_domain_digest_hex(
            MOD_QUARANTINE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
            canonical.as_bytes(),
        )
    }

    /// 校验快照全部字段、统计一致性与双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_stats = compute_mod_quarantine_patch_stats(
            self.base_policy_epoch,
            self.target_policy_epoch,
            &self.quarantine_deltas,
            &self.blocklist_deltas,
            &self.protected_rule_deltas,
        );
        if self.stats != expected_stats {
            return Err(format!(
                "patch '{}' stats consistency mismatch: expected total_changes={}, actual={}",
                self.patch_id, expected_stats.total_changes, self.stats.total_changes
            ));
        }

        let actual_payload = self.compute_payload_blake3_hex();
        if actual_payload != self.payload_blake3_hex {
            return Err(format!(
                "patch '{}' payload_blake3_hex mismatch: expected {}, actual {}",
                self.patch_id, self.payload_blake3_hex, actual_payload
            ));
        }

        let actual_content = self.compute_content_blake3_hex();
        if actual_content != self.content_blake3_hex {
            return Err(format!(
                "patch '{}' content_blake3_hex mismatch: expected {}, actual {}",
                self.patch_id, self.content_blake3_hex, actual_content
            ));
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, MOD_QUARANTINE_DELTA_PATCH_SCHEMA_VERSION
            ));
        }
        validate_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(String::from("sequence must be >= 1"));
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(String::from("base_revision must be >= 1"));
        }
        if self.target_revision == 0 {
            return Err(String::from("target_revision must be >= 1"));
        }
        if self.base_policy_epoch == 0 {
            return Err(String::from("base_policy_epoch must be >= 1"));
        }
        if self.target_policy_epoch == 0 {
            return Err(String::from("target_policy_epoch must be >= 1"));
        }
        validate_digest_hex("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_digest_hex(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_digest_hex("previous_snapshot_blake3_hex", prev)?;
        }
        validate_required_text(
            "author",
            &self.author,
            MOD_QUARANTINE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            &self.reason,
            MOD_QUARANTINE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        let total_deltas = self.quarantine_deltas.len()
            + self.blocklist_deltas.len()
            + self.protected_rule_deltas.len()
            + usize::from(self.base_policy_epoch != self.target_policy_epoch);
        if total_deltas > MOD_QUARANTINE_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "total_deltas {total_deltas} exceeds max {MOD_QUARANTINE_DELTA_PATCH_MAX_DELTAS}"
            ));
        }
        for (key, change) in &self.quarantine_deltas {
            if key != &change.entry_id {
                return Err(format!(
                    "quarantine_deltas map key '{key}' does not match change.entry_id '{}'",
                    change.entry_id
                ));
            }
            change.validate()?;
        }
        for (key, change) in &self.blocklist_deltas {
            if key != &change.rule_id {
                return Err(format!(
                    "blocklist_deltas map key '{key}' does not match change.rule_id '{}'",
                    change.rule_id
                ));
            }
            change.validate()?;
        }
        for (key, change) in &self.protected_rule_deltas {
            if key != &change.rule_id {
                return Err(format!(
                    "protected_rule_deltas map key '{key}' does not match change.rule_id '{}'",
                    change.rule_id
                ));
            }
            change.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    #[must_use]
    pub fn summary(&self) -> ModQuarantineDeltaPatchSummary {
        ModQuarantineDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_policy_epoch: self.base_policy_epoch,
            target_policy_epoch: self.target_policy_epoch,
            total_changes: self.stats.total_changes,
            verdict: self.preflight_audit.verdict,
            finding_count: self.preflight_audit.findings.len(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            previous_snapshot_blake3_hex: self.previous_snapshot_blake3_hex.clone(),
        }
    }
}

/// 补丁快照轻量摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    pub total_changes: usize,
    pub verdict: ModQuarantineDeltaPreflightVerdict,
    pub finding_count: usize,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
}

/// 补丁差异条目（与 Persist PR #586 逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModQuarantineDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: ModQuarantineDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

/// 两个增量补丁快照之间的结构化差异。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<ModQuarantineDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

// ============================================================================
// CLI 选项与报告结构
// ============================================================================

/// 存储文件完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModQuarantineDeltaPatchStoreIntegrityStatus {
    Valid,
    Invalid,
    Missing,
}

impl ModQuarantineDeltaPatchStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Missing => "missing",
        }
    }
}

/// 历史快照列表条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreHistoryItem {
    pub file_name: String,
    pub sequence: u64,
    pub size_bytes: u64,
    pub status: ModQuarantineDeltaPatchStoreIntegrityStatus,
    pub patch_id: Option<String>,
    pub workspace_id: Option<String>,
    pub verdict: Option<ModQuarantineDeltaPreflightVerdict>,
    pub total_changes: Option<usize>,
    pub content_blake3_hex: Option<String>,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub error: Option<String>,
}

/// 单文件校验结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreFileCheck {
    pub role: String,
    pub path: String,
    pub sequence: Option<u64>,
    pub status: ModQuarantineDeltaPatchStoreIntegrityStatus,
    pub patch_id: Option<String>,
    pub content_blake3_hex: Option<String>,
    pub issues: Vec<String>,
}

/// `inspect` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: ModQuarantineDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `inspect` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreInspectReport {
    pub schema_version: u32,
    pub action: String,
    pub store_dir: String,
    pub active_present: bool,
    pub active_status: ModQuarantineDeltaPatchStoreIntegrityStatus,
    pub active_summary: Option<ModQuarantineDeltaPatchSummary>,
    pub active_error: Option<String>,
    pub history_items: Vec<ModQuarantineDeltaPatchStoreHistoryItem>,
    pub quarantine_files: Vec<String>,
    pub temp_files: Vec<String>,
    pub backup_files: Vec<String>,
    pub unknown_files: Vec<String>,
}

/// `verify` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub require_active: bool,
    pub require_contiguous_sequence: bool,
    pub require_chain: bool,
    pub format: ModQuarantineDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `verify` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreVerifyReport {
    pub schema_version: u32,
    pub action: String,
    pub store_dir: String,
    pub ok: bool,
    pub strict: bool,
    pub require_active: bool,
    pub require_contiguous_sequence: bool,
    pub require_chain: bool,
    pub checked_files: usize,
    pub valid_files: usize,
    pub invalid_files: usize,
    pub file_checks: Vec<ModQuarantineDeltaPatchStoreFileCheck>,
    pub store_issues: Vec<String>,
    pub residual_files: Vec<String>,
}

/// `diff` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_spec: Option<String>,
    pub to_spec: Option<String>,
    pub fail_on_change: bool,
    pub fail_on_policy_epoch_regression: bool,
    pub fail_on_policy_epoch_change: bool,
    pub fail_on_locked_quarantine_change: bool,
    pub fail_on_permanent_blocklist_relaxation: bool,
    pub fail_on_protected_rule_change: bool,
    pub fail_on_blocked: bool,
    pub max_deltas: Option<usize>,
    pub max_findings: Option<usize>,
    pub format: ModQuarantineDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `diff` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreDiffReport {
    pub schema_version: u32,
    pub action: String,
    pub store_dir: String,
    pub from_source: String,
    pub to_source: String,
    pub from_summary: ModQuarantineDeltaPatchSummary,
    pub to_summary: ModQuarantineDeltaPatchSummary,
    pub diff: ModQuarantineDeltaPatchDiff,
    pub changed: bool,
    pub policy_ok: bool,
    pub policy_violations: Vec<String>,
}

/// `audit` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreAuditOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub allow_warning: bool,
    pub allow_blocked: bool,
    pub allow_policy_epoch_regression: bool,
    pub allow_policy_epoch_change: bool,
    pub allow_locked_quarantine_change: bool,
    pub allow_permanent_blocklist_relaxation: bool,
    pub allow_protected_rule_change: bool,
    pub require_approval_notes: bool,
    pub max_deltas: Option<usize>,
    pub max_findings: Option<usize>,
    pub format: ModQuarantineDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `audit` 单快照审计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreAuditItem {
    pub role: String,
    pub path: String,
    pub sequence: u64,
    pub patch_id: String,
    pub workspace_id: String,
    pub verdict: ModQuarantineDeltaPreflightVerdict,
    pub total_changes: usize,
    pub finding_count: usize,
    pub passed: bool,
    pub violations: Vec<String>,
}

/// `audit` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStoreAuditReport {
    pub schema_version: u32,
    pub action: String,
    pub store_dir: String,
    pub ok: bool,
    pub strict: bool,
    pub audited_count: usize,
    pub passed_count: usize,
    pub failed_count: usize,
    pub items: Vec<ModQuarantineDeltaPatchStoreAuditItem>,
    pub store_violations: Vec<String>,
}

/// `prune` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStorePruneOptions {
    pub store_dir: PathBuf,
    pub keep_history: usize,
    pub keep_quarantine: usize,
    pub remove_temp: bool,
    pub remove_backup: bool,
    pub dry_run: bool,
    pub format: ModQuarantineDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `prune` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchStorePruneReport {
    pub schema_version: u32,
    pub action: String,
    pub store_dir: String,
    pub dry_run: bool,
    pub keep_history: usize,
    pub keep_quarantine: usize,
    pub remove_temp: bool,
    pub remove_backup: bool,
    pub active_protected_sequence: Option<u64>,
    pub candidate_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub skipped_files: Vec<String>,
}

// ============================================================================
// 核心纯函数：命名、统计、预检审计、摘要、差异与验证
// ============================================================================

/// 生成与 Persist 层一致的历史快照文件名。
#[must_use]
pub fn mod_quarantine_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}.{MOD_QUARANTINE_DELTA_PATCH_FILE_EXTENSION}")
}

/// 解析历史快照文件名中的序列号。
#[must_use]
pub fn parse_mod_quarantine_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let body = file_name.strip_prefix("seq_")?.strip_suffix(".ron")?;
    if body.len() != 20 || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = body.parse::<u64>().ok()?;
    (seq > 0).then_some(seq)
}

/// 计算域分离 BLAKE3 摘要（`domain || (len as u64).to_le_bytes() || canonical_bytes`）。
#[must_use]
pub fn compute_mod_quarantine_domain_digest_hex(domain: &[u8], canonical_bytes: &[u8]) -> String {
    compute_domain_digest_hex(domain, canonical_bytes)
}

fn compute_domain_digest_hex(domain: &[u8], canonical_bytes: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.write_bytes(&len_u64.to_le_bytes());
    hasher.write_bytes(canonical_bytes);
    hash_to_hex(&hasher.finalize())
}

/// 计算补丁统计摘要（与 Persist 层逐项对齐）。
#[must_use]
pub fn compute_mod_quarantine_patch_stats(
    base_policy_epoch: u64,
    target_policy_epoch: u64,
    quarantine_deltas: &BTreeMap<String, ModQuarantineDeltaEntryChange>,
    blocklist_deltas: &BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    protected_rule_deltas: &BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
) -> ModQuarantineDeltaPatchStats {
    let policy_epoch_changed = base_policy_epoch != target_policy_epoch;
    let mut quarantine_added = 0usize;
    let mut quarantine_updated = 0usize;
    let mut quarantine_removed = 0usize;
    for change in quarantine_deltas.values() {
        match change.kind {
            ModQuarantineDeltaOpKind::Add => quarantine_added += 1,
            ModQuarantineDeltaOpKind::Update => quarantine_updated += 1,
            ModQuarantineDeltaOpKind::Remove => quarantine_removed += 1,
        }
    }
    let mut blocklist_added = 0usize;
    let mut blocklist_updated = 0usize;
    let mut blocklist_removed = 0usize;
    for change in blocklist_deltas.values() {
        match change.kind {
            ModQuarantineDeltaOpKind::Add => blocklist_added += 1,
            ModQuarantineDeltaOpKind::Update => blocklist_updated += 1,
            ModQuarantineDeltaOpKind::Remove => blocklist_removed += 1,
        }
    }
    let mut protected_rules_added = 0usize;
    let mut protected_rules_removed = 0usize;
    for change in protected_rule_deltas.values() {
        match change.kind {
            ModQuarantineDeltaProtectedRuleOpKind::Add => protected_rules_added += 1,
            ModQuarantineDeltaProtectedRuleOpKind::Remove => protected_rules_removed += 1,
        }
    }
    let total_changes = usize::from(policy_epoch_changed)
        + quarantine_added
        + quarantine_updated
        + quarantine_removed
        + blocklist_added
        + blocklist_updated
        + blocklist_removed
        + protected_rules_added
        + protected_rules_removed;
    ModQuarantineDeltaPatchStats {
        policy_epoch_changed,
        quarantine_added,
        quarantine_updated,
        quarantine_removed,
        blocklist_added,
        blocklist_updated,
        blocklist_removed,
        protected_rules_added,
        protected_rules_removed,
        total_changes,
    }
}

/// 确定性计算预检审计结果（与 Persist PR #586 逐条对齐）。
#[must_use]
pub fn compute_mod_quarantine_preflight_audit(
    base_policy_epoch: u64,
    target_policy_epoch: u64,
    quarantine_deltas: &BTreeMap<String, ModQuarantineDeltaEntryChange>,
    blocklist_deltas: &BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
    protected_rule_deltas: &BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
) -> ModQuarantineDeltaPreflightAudit {
    let mut findings = Vec::new();
    let mut has_blocked = false;
    let mut has_warning = false;

    if target_policy_epoch < base_policy_epoch {
        has_blocked = true;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: String::from("POLICY_EPOCH_REGRESSION"),
            severity: ModQuarantineDeltaAuditSeverity::Blocked,
            target: String::from("policy_epoch"),
            message: format!(
                "target_policy_epoch {target_policy_epoch} regresses below base_policy_epoch {base_policy_epoch}"
            ),
        });
    } else if target_policy_epoch > base_policy_epoch {
        has_warning = true;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: String::from("POLICY_EPOCH_ADVANCED"),
            severity: ModQuarantineDeltaAuditSeverity::Warning,
            target: String::from("policy_epoch"),
            message: format!(
                "policy_epoch advanced from {base_policy_epoch} to {target_policy_epoch}"
            ),
        });
    }

    for (entry_id, change) in quarantine_deltas {
        if let Some(before) = &change.before
            && before.locked
        {
            has_blocked = true;
            findings.push(ModQuarantineDeltaAuditFinding {
                code: String::from("LOCKED_QUARANTINE_MUTATION"),
                severity: ModQuarantineDeltaAuditSeverity::Blocked,
                target: entry_id.clone(),
                message: format!(
                    "{} targets locked quarantine entry {entry_id:?}",
                    change.kind.as_str()
                ),
            });
        }
    }

    for (rule_id, change) in blocklist_deltas {
        if let Some(before) = &change.before
            && before.permanent
        {
            let relaxed = match (&change.kind, &change.after) {
                (ModQuarantineDeltaOpKind::Remove, _) => true,
                (ModQuarantineDeltaOpKind::Update, Some(after)) => {
                    after.enforcement.strictness_rank() < before.enforcement.strictness_rank()
                        || !after.permanent
                }
                _ => false,
            };
            if relaxed {
                has_blocked = true;
                findings.push(ModQuarantineDeltaAuditFinding {
                    code: String::from("PERMANENT_BLOCKLIST_RELAXATION"),
                    severity: ModQuarantineDeltaAuditSeverity::Blocked,
                    target: rule_id.clone(),
                    message: format!(
                        "{} relaxes or removes permanent blocklist rule {rule_id:?}",
                        change.kind.as_str()
                    ),
                });
            }
        }
    }

    for (rule_id, change) in protected_rule_deltas {
        has_blocked = true;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: String::from("PROTECTED_RULE_POLICY_CHANGE"),
            severity: ModQuarantineDeltaAuditSeverity::Blocked,
            target: rule_id.clone(),
            message: format!(
                "{} protected_rule_ids entry for {rule_id:?}",
                change.kind.as_str()
            ),
        });
    }

    findings.sort();
    findings.truncate(MOD_QUARANTINE_DELTA_PATCH_MAX_AUDIT_FINDINGS);
    let verdict = if has_blocked {
        ModQuarantineDeltaPreflightVerdict::Blocked
    } else if has_warning {
        ModQuarantineDeltaPreflightVerdict::Warning
    } else {
        ModQuarantineDeltaPreflightVerdict::Approved
    };
    ModQuarantineDeltaPreflightAudit { verdict, findings }
}

/// 计算两个增量补丁快照之间的结构化差异与域分离 BLAKE3 摘要（与 Persist 层逐字节对齐）。
#[must_use]
pub fn compute_mod_quarantine_delta_patch_diff(
    from: &ModQuarantineDeltaPatchSnapshot,
    to: &ModQuarantineDeltaPatchSnapshot,
) -> ModQuarantineDeltaPatchDiff {
    let mut entries = Vec::new();

    if from.base_policy_epoch != to.base_policy_epoch
        || from.target_policy_epoch != to.target_policy_epoch
    {
        entries.push(ModQuarantineDeltaPatchDiffEntry {
            scope: String::from("policy_epoch"),
            key: String::from("transition"),
            kind: ModQuarantineDeltaPatchDiffKind::Modified,
            from_summary: Some(format!(
                "{}->{}",
                from.base_policy_epoch, from.target_policy_epoch
            )),
            to_summary: Some(format!(
                "{}->{}",
                to.base_policy_epoch, to.target_policy_epoch
            )),
        });
    }

    let mut all_quarantine = BTreeSet::new();
    for k in from.quarantine_deltas.keys() {
        all_quarantine.insert(k.clone());
    }
    for k in to.quarantine_deltas.keys() {
        all_quarantine.insert(k.clone());
    }
    for key in all_quarantine {
        match (
            from.quarantine_deltas.get(&key),
            to.quarantine_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("quarantine_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("quarantine_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModQuarantineDeltaPatchDiffEntry {
                    scope: String::from("quarantine_delta"),
                    key,
                    kind: ModQuarantineDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_blocklist = BTreeSet::new();
    for k in from.blocklist_deltas.keys() {
        all_blocklist.insert(k.clone());
    }
    for k in to.blocklist_deltas.keys() {
        all_blocklist.insert(k.clone());
    }
    for key in all_blocklist {
        match (
            from.blocklist_deltas.get(&key),
            to.blocklist_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("blocklist_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("blocklist_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModQuarantineDeltaPatchDiffEntry {
                    scope: String::from("blocklist_delta"),
                    key,
                    kind: ModQuarantineDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_protected = BTreeSet::new();
    for k in from.protected_rule_deltas.keys() {
        all_protected.insert(k.clone());
    }
    for k in to.protected_rule_deltas.keys() {
        all_protected.insert(k.clone());
    }
    for key in all_protected {
        match (
            from.protected_rule_deltas.get(&key),
            to.protected_rule_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("protected_rule_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModQuarantineDeltaPatchDiffEntry {
                scope: String::from("protected_rule_delta"),
                key,
                kind: ModQuarantineDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModQuarantineDeltaPatchDiffEntry {
                    scope: String::from("protected_rule_delta"),
                    key,
                    kind: ModQuarantineDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    entries.sort();
    let canonical = serialize_diff_hash_view_ron(
        from.sequence,
        to.sequence,
        &from.patch_id,
        &to.patch_id,
        &entries,
    );
    let diff_blake3_hex = compute_domain_digest_hex(
        MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        canonical.as_bytes(),
    );

    ModQuarantineDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex,
    }
}

/// 原子写入 Mod 隔离区增量补丁快照到指定存储目录（同步更新 active 与 history）。
pub fn save_mod_quarantine_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &ModQuarantineDeltaPatchSnapshot,
) -> Result<PathBuf, String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|e| {
        format!(
            "failed to create history dir '{}': {e}",
            history_dir.display()
        )
    })?;
    let ron_text = serialize_mod_quarantine_snapshot_to_canonical_ron(snapshot);
    let history_path = history_dir.join(mod_quarantine_delta_patch_history_file_name(
        snapshot.sequence,
    ));
    atomic_write_text(&history_path, &ron_text)?;
    let active_path = store_dir.join(MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME);
    atomic_write_text(&active_path, &ron_text)?;
    Ok(history_path)
}

// ============================================================================
// 校验规则（与 Persist PR #586 逐条对齐）
// ============================================================================

fn validate_patch_id(value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.len() < MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(format!(
            "patch_id '{value}' length must be within {MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN}..={MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN}"
        ));
    }
    if value.contains("..") || value.contains('/') || value.contains('\\') || value.contains('\0') {
        return Err(format!(
            "patch_id '{value}' must not contain path traversal or separator characters"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "patch_id '{value}' must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "patch_id '{value}' contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

fn validate_entry_or_rule_id(field: &str, value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN {
        return Err(format!(
            "{field} '{value}' length must be within 1..={MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN}"
        ));
    }
    if value.contains("..") || value.contains('/') || value.contains('\\') || value.contains('\0') {
        return Err(format!(
            "{field} '{value}' must not contain path traversal or separator characters"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "{field} '{value}' must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
    {
        return Err(format!(
            "{field} '{value}' contains unsupported character (allowed: [a-z0-9_-])"
        ));
    }
    Ok(())
}

fn validate_workspace_id(value: &str) -> Result<(), String> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN {
        return Err(format!(
            "workspace_id '{value}' length must be within 1..={MOD_QUARANTINE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN}"
        ));
    }
    if value.starts_with('.')
        || value.ends_with('.')
        || value.contains("..")
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
    {
        return Err(format!(
            "workspace_id '{value}' contains forbidden path or dot boundary"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(format!(
            "workspace_id '{value}' contains unsupported character (allowed: [A-Za-z0-9._:-])"
        ));
    }
    Ok(())
}

fn validate_mod_id(id: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    if bytes.len() < MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(format!(
            "mod_id '{id}' length must be within {MOD_QUARANTINE_DELTA_PATCH_MIN_ID_LEN}..={MOD_QUARANTINE_DELTA_PATCH_MAX_ID_LEN}"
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
    for segment in [major, minor, patch] {
        if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "mod version '{version}' has non-numeric core segment '{segment}'"
            ));
        }
        if segment.len() > 1 && segment.starts_with('0') {
            return Err(format!(
                "mod version '{version}' has leading zero in core segment '{segment}'"
            ));
        }
        segment.parse::<u64>().map_err(|_| {
            format!("mod version '{version}' core segment '{segment}' overflows u64")
        })?;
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

fn validate_blocklist_target(
    scope: ModQuarantineDeltaBlocklistScope,
    target_value: &str,
) -> Result<(), String> {
    match scope {
        ModQuarantineDeltaBlocklistScope::ModId => validate_mod_id(target_value)
            .map_err(|e| format!("blocklist_rule.target_value invalid ModId: {e}")),
        ModQuarantineDeltaBlocklistScope::ContentDigest => {
            validate_digest_hex("blocklist_rule.target_value", target_value)
        }
        ModQuarantineDeltaBlocklistScope::PublisherKey => {
            if target_value.is_empty()
                || target_value.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN
                || target_value.trim() != target_value
                || !target_value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
            {
                return Err(format!(
                    "blocklist_rule.target_value PublisherKey must be 1..={MOD_QUARANTINE_DELTA_PATCH_MAX_TARGET_VALUE_LEN} ASCII [A-Za-z0-9._:-]"
                ));
            }
            Ok(())
        }
    }
}

fn validate_required_text(field: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if value.len() > max_len {
        return Err(format!(
            "{field} length {} exceeds max {max_len}",
            value.len()
        ));
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(format!(
            "{field} must not have leading/trailing whitespace or control chars"
        ));
    }
    Ok(())
}

fn validate_tags(field: &str, tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "{field} count {} exceeds max {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(format!("{field} contains invalid tag '{tag}'"));
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(format!(
                "{field} tag '{tag}' contains unsupported character"
            ));
        }
    }
    Ok(())
}

fn validate_metadata_map(field: &str, map: &BTreeMap<String, String>) -> Result<(), String> {
    if map.len() > MAX_KV_COUNT {
        return Err(format!(
            "{field} count {} exceeds max {MAX_KV_COUNT}",
            map.len()
        ));
    }
    for (key, value) in map {
        if key.is_empty()
            || key.len() > MAX_KV_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(format!("{field} contains invalid key '{key}'"));
        }
        if value.len() > MAX_KV_VALUE_LEN
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(format!("{field} contains invalid value for key '{key}'"));
        }
    }
    Ok(())
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(format!(
            "{field} '{value}' is not a valid 64-char lowercase hex digest"
        ))
    }
}

// ============================================================================
// 规范 RON 序列化（与 `ron::ser::to_string_pretty` + `canonical_pretty_config()` 逐字节对齐）
// ============================================================================

/// 将 `ModQuarantineDeltaPatchSnapshot` 序列化为规范 RON 文本（含尾随换行，与 Persist 对齐）。
#[must_use]
pub fn serialize_mod_quarantine_snapshot_to_canonical_ron(
    snap: &ModQuarantineDeltaPatchSnapshot,
) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("(\n");
    write_snapshot_digest_view_fields(&mut out, snap);
    let _ = writeln!(
        out,
        "    content_blake3_hex: \"{}\",",
        escape_ron_str(&snap.content_blake3_hex)
    );
    out.push_str(")\n");
    out
}

fn serialize_payload_digest_view_ron(snap: &ModQuarantineDeltaPatchSnapshot) -> String {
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
    let _ = writeln!(out, "    base_policy_epoch: {},", snap.base_policy_epoch);
    let _ = writeln!(
        out,
        "    target_policy_epoch: {},",
        snap.target_policy_epoch
    );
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
    write_ron_quarantine_deltas_field(&mut out, 1, &snap.quarantine_deltas);
    write_ron_blocklist_deltas_field(&mut out, 1, &snap.blocklist_deltas);
    write_ron_protected_rule_deltas_field(&mut out, 1, &snap.protected_rule_deltas);
    out.push(')');
    out
}

fn serialize_snapshot_digest_view_ron(snap: &ModQuarantineDeltaPatchSnapshot) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("(\n");
    write_snapshot_digest_view_fields(&mut out, snap);
    out.push(')');
    out
}

fn write_snapshot_digest_view_fields(out: &mut String, snap: &ModQuarantineDeltaPatchSnapshot) {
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
    let _ = writeln!(out, "    base_policy_epoch: {},", snap.base_policy_epoch);
    let _ = writeln!(
        out,
        "    target_policy_epoch: {},",
        snap.target_policy_epoch
    );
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
        out,
        1,
        "previous_snapshot_blake3_hex",
        snap.previous_snapshot_blake3_hex.as_deref(),
    );
    let _ = writeln!(out, "    author: \"{}\",", escape_ron_str(&snap.author));
    let _ = writeln!(out, "    reason: \"{}\",", escape_ron_str(&snap.reason));
    write_ron_quarantine_deltas_field(out, 1, &snap.quarantine_deltas);
    write_ron_blocklist_deltas_field(out, 1, &snap.blocklist_deltas);
    write_ron_protected_rule_deltas_field(out, 1, &snap.protected_rule_deltas);
    write_ron_string_map_field(out, 1, "approval_notes", &snap.approval_notes);
    write_ron_stats_field(out, 1, &snap.stats);
    write_ron_preflight_audit_field(out, 1, &snap.preflight_audit);
    let _ = writeln!(
        out,
        "    payload_blake3_hex: \"{}\",",
        escape_ron_str(&snap.payload_blake3_hex)
    );
}

fn serialize_diff_hash_view_ron(
    from_sequence: u64,
    to_sequence: u64,
    from_patch_id: &str,
    to_patch_id: &str,
    entries: &[ModQuarantineDeltaPatchDiffEntry],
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
            let _ = writeln!(
                out,
                "            scope: \"{}\",",
                escape_ron_str(&entry.scope)
            );
            let _ = writeln!(out, "            key: \"{}\",", escape_ron_str(&entry.key));
            let _ = writeln!(out, "            kind: {},", entry.kind.as_str());
            write_ron_opt_str_field(&mut out, 3, "from_summary", entry.from_summary.as_deref());
            write_ron_opt_str_field(&mut out, 3, "to_summary", entry.to_summary.as_deref());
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

fn write_ron_entry_record_body(
    out: &mut String,
    indent: usize,
    rec: &ModQuarantineDeltaEntryRecord,
) {
    push_indent(out, indent);
    let _ = writeln!(out, "entry_id: \"{}\",", escape_ron_str(&rec.entry_id));
    push_indent(out, indent);
    let _ = writeln!(out, "mod_id: \"{}\",", escape_ron_str(&rec.mod_id));
    write_ron_string_set_field(out, indent, "affected_versions", &rec.affected_versions);
    push_indent(out, indent);
    let _ = writeln!(out, "status: {},", rec.status.as_str());
    push_indent(out, indent);
    let _ = writeln!(out, "severity: {},", rec.severity.as_str());
    push_indent(out, indent);
    let _ = writeln!(out, "reason_kind: {},", rec.reason_kind.as_str());
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "reason_detail: \"{}\",",
        escape_ron_str(&rec.reason_detail)
    );
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "reported_by: \"{}\",",
        escape_ron_str(&rec.reported_by)
    );
    push_indent(out, indent);
    let _ = writeln!(out, "locked: {},", rec.locked);
    write_ron_string_set_field(out, indent, "tags", &rec.tags);
    write_ron_string_map_field(out, indent, "metadata", &rec.metadata);
}

fn write_ron_opt_entry_record_field(
    out: &mut String,
    indent: usize,
    field: &str,
    rec: Option<&ModQuarantineDeltaEntryRecord>,
) {
    push_indent(out, indent);
    match rec {
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
        Some(r) => {
            let _ = writeln!(out, "{field}: Some((");
            write_ron_entry_record_body(out, indent + 1, r);
            push_indent(out, indent);
            out.push_str(")),\n");
        }
    }
}

fn write_ron_quarantine_deltas_field(
    out: &mut String,
    indent: usize,
    deltas: &BTreeMap<String, ModQuarantineDeltaEntryChange>,
) {
    push_indent(out, indent);
    if deltas.is_empty() {
        out.push_str("quarantine_deltas: {},\n");
        return;
    }
    out.push_str("quarantine_deltas: {\n");
    for (key, change) in deltas {
        push_indent(out, indent + 1);
        let _ = writeln!(out, "\"{}\": (", escape_ron_str(key));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "entry_id: \"{}\",", escape_ron_str(&change.entry_id));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "kind: {},", change.kind.as_str());
        write_ron_opt_entry_record_field(out, indent + 2, "before", change.before.as_ref());
        write_ron_opt_entry_record_field(out, indent + 2, "after", change.after.as_ref());
        push_indent(out, indent + 1);
        out.push_str("),\n");
    }
    push_indent(out, indent);
    out.push_str("},\n");
}

fn write_ron_blocklist_record_body(
    out: &mut String,
    indent: usize,
    rec: &ModQuarantineDeltaBlocklistRuleRecord,
) {
    push_indent(out, indent);
    let _ = writeln!(out, "rule_id: \"{}\",", escape_ron_str(&rec.rule_id));
    push_indent(out, indent);
    let _ = writeln!(out, "scope: {},", rec.scope.as_str());
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "target_value: \"{}\",",
        escape_ron_str(&rec.target_value)
    );
    push_indent(out, indent);
    let _ = writeln!(out, "enforcement: {},", rec.enforcement.as_str());
    push_indent(out, indent);
    let _ = writeln!(out, "reason: \"{}\",", escape_ron_str(&rec.reason));
    push_indent(out, indent);
    let _ = writeln!(out, "issued_by: \"{}\",", escape_ron_str(&rec.issued_by));
    push_indent(out, indent);
    let _ = writeln!(out, "permanent: {},", rec.permanent);
    write_ron_string_set_field(out, indent, "tags", &rec.tags);
    write_ron_string_map_field(out, indent, "metadata", &rec.metadata);
}

fn write_ron_opt_blocklist_record_field(
    out: &mut String,
    indent: usize,
    field: &str,
    rec: Option<&ModQuarantineDeltaBlocklistRuleRecord>,
) {
    push_indent(out, indent);
    match rec {
        None => {
            let _ = writeln!(out, "{field}: None,");
        }
        Some(r) => {
            let _ = writeln!(out, "{field}: Some((");
            write_ron_blocklist_record_body(out, indent + 1, r);
            push_indent(out, indent);
            out.push_str(")),\n");
        }
    }
}

fn write_ron_blocklist_deltas_field(
    out: &mut String,
    indent: usize,
    deltas: &BTreeMap<String, ModQuarantineDeltaBlocklistChange>,
) {
    push_indent(out, indent);
    if deltas.is_empty() {
        out.push_str("blocklist_deltas: {},\n");
        return;
    }
    out.push_str("blocklist_deltas: {\n");
    for (key, change) in deltas {
        push_indent(out, indent + 1);
        let _ = writeln!(out, "\"{}\": (", escape_ron_str(key));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "rule_id: \"{}\",", escape_ron_str(&change.rule_id));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "kind: {},", change.kind.as_str());
        write_ron_opt_blocklist_record_field(out, indent + 2, "before", change.before.as_ref());
        write_ron_opt_blocklist_record_field(out, indent + 2, "after", change.after.as_ref());
        push_indent(out, indent + 1);
        out.push_str("),\n");
    }
    push_indent(out, indent);
    out.push_str("},\n");
}

fn write_ron_protected_rule_deltas_field(
    out: &mut String,
    indent: usize,
    deltas: &BTreeMap<String, ModQuarantineDeltaProtectedRuleChange>,
) {
    push_indent(out, indent);
    if deltas.is_empty() {
        out.push_str("protected_rule_deltas: {},\n");
        return;
    }
    out.push_str("protected_rule_deltas: {\n");
    for (key, change) in deltas {
        push_indent(out, indent + 1);
        let _ = writeln!(out, "\"{}\": (", escape_ron_str(key));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "rule_id: \"{}\",", escape_ron_str(&change.rule_id));
        push_indent(out, indent + 2);
        let _ = writeln!(out, "kind: {},", change.kind.as_str());
        push_indent(out, indent + 1);
        out.push_str("),\n");
    }
    push_indent(out, indent);
    out.push_str("},\n");
}

fn write_ron_stats_field(out: &mut String, indent: usize, stats: &ModQuarantineDeltaPatchStats) {
    push_indent(out, indent);
    out.push_str("stats: (\n");
    push_indent(out, indent + 1);
    let _ = writeln!(out, "policy_epoch_changed: {},", stats.policy_epoch_changed);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "quarantine_added: {},", stats.quarantine_added);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "quarantine_updated: {},", stats.quarantine_updated);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "quarantine_removed: {},", stats.quarantine_removed);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "blocklist_added: {},", stats.blocklist_added);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "blocklist_updated: {},", stats.blocklist_updated);
    push_indent(out, indent + 1);
    let _ = writeln!(out, "blocklist_removed: {},", stats.blocklist_removed);
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "protected_rules_added: {},",
        stats.protected_rules_added
    );
    push_indent(out, indent + 1);
    let _ = writeln!(
        out,
        "protected_rules_removed: {},",
        stats.protected_rules_removed
    );
    push_indent(out, indent + 1);
    let _ = writeln!(out, "total_changes: {},", stats.total_changes);
    push_indent(out, indent);
    out.push_str("),\n");
}

fn write_ron_preflight_audit_field(
    out: &mut String,
    indent: usize,
    audit: &ModQuarantineDeltaPreflightAudit,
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
// 规范 JSON 序列化
// ============================================================================

/// 将 `ModQuarantineDeltaPatchSnapshot` 序列化为确定性规范 JSON 文本。
#[must_use]
pub fn serialize_mod_quarantine_snapshot_to_canonical_json(
    snap: &ModQuarantineDeltaPatchSnapshot,
) -> String {
    let mut out = String::with_capacity(2048);
    out.push('{');
    let _ = write!(out, "\"schema_version\":{},", snap.schema_version);
    let _ = write!(out, "\"patch_id\":\"{}\",", escape_json(&snap.patch_id));
    let _ = write!(out, "\"sequence\":{},", snap.sequence);
    let _ = write!(
        out,
        "\"workspace_id\":\"{}\",",
        escape_json(&snap.workspace_id)
    );
    let _ = write!(out, "\"base_revision\":{},", snap.base_revision);
    let _ = write!(out, "\"target_revision\":{},", snap.target_revision);
    let _ = write!(out, "\"base_policy_epoch\":{},", snap.base_policy_epoch);
    let _ = write!(out, "\"target_policy_epoch\":{},", snap.target_policy_epoch);
    let _ = write!(
        out,
        "\"base_snapshot_blake3_hex\":\"{}\",",
        escape_json(&snap.base_snapshot_blake3_hex)
    );
    let _ = write!(
        out,
        "\"target_snapshot_blake3_hex\":\"{}\",",
        escape_json(&snap.target_snapshot_blake3_hex)
    );
    out.push_str("\"previous_snapshot_blake3_hex\":");
    write_json_opt_str(&mut out, snap.previous_snapshot_blake3_hex.as_deref());
    let _ = write!(out, ",\"author\":\"{}\",", escape_json(&snap.author));
    let _ = write!(out, "\"reason\":\"{}\",", escape_json(&snap.reason));
    out.push_str("\"quarantine_deltas\":{");
    for (idx, (k, v)) in snap.quarantine_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\":", escape_json(k));
        write_json_entry_change(&mut out, v);
    }
    out.push_str("},\"blocklist_deltas\":{");
    for (idx, (k, v)) in snap.blocklist_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\":", escape_json(k));
        write_json_blocklist_change(&mut out, v);
    }
    out.push_str("},\"protected_rule_deltas\":{");
    for (idx, (k, v)) in snap.protected_rule_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "\"{}\":{{\"rule_id\":\"{}\",\"kind\":\"{}\"}}",
            escape_json(k),
            escape_json(&v.rule_id),
            v.kind.as_str()
        );
    }
    out.push_str("},\"approval_notes\":");
    write_json_string_map(&mut out, &snap.approval_notes);
    out.push_str(",\"stats\":");
    write_json_stats(&mut out, &snap.stats);
    out.push_str(",\"preflight_audit\":");
    write_json_preflight_audit(&mut out, &snap.preflight_audit);
    let _ = write!(
        out,
        ",\"payload_blake3_hex\":\"{}\",",
        escape_json(&snap.payload_blake3_hex)
    );
    let _ = write!(
        out,
        "\"content_blake3_hex\":\"{}\"",
        escape_json(&snap.content_blake3_hex)
    );
    out.push('}');
    out
}

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => {
            let _ = write!(out, "\"{}\"", escape_json(v));
        }
        None => out.push_str("null"),
    }
}

fn write_json_string_list<'a, I: IntoIterator<Item = &'a String>>(out: &mut String, items: I) {
    out.push('[');
    for (idx, item) in items.into_iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\"", escape_json(item));
    }
    out.push(']');
}

fn write_json_string_map(out: &mut String, map: &BTreeMap<String, String>) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{}\":\"{}\"", escape_json(k), escape_json(v));
    }
    out.push('}');
}

fn write_json_entry_record(out: &mut String, rec: &ModQuarantineDeltaEntryRecord) {
    out.push('{');
    let _ = write!(out, "\"entry_id\":\"{}\",", escape_json(&rec.entry_id));
    let _ = write!(out, "\"mod_id\":\"{}\",", escape_json(&rec.mod_id));
    out.push_str("\"affected_versions\":");
    write_json_string_list(out, &rec.affected_versions);
    let _ = write!(out, ",\"status\":\"{}\",", rec.status.as_str());
    let _ = write!(out, "\"severity\":\"{}\",", rec.severity.as_str());
    let _ = write!(out, "\"reason_kind\":\"{}\",", rec.reason_kind.as_str());
    let _ = write!(
        out,
        "\"reason_detail\":\"{}\",",
        escape_json(&rec.reason_detail)
    );
    let _ = write!(
        out,
        "\"reported_by\":\"{}\",",
        escape_json(&rec.reported_by)
    );
    let _ = write!(out, "\"locked\":{},", rec.locked);
    out.push_str("\"tags\":");
    write_json_string_list(out, &rec.tags);
    out.push_str(",\"metadata\":");
    write_json_string_map(out, &rec.metadata);
    out.push('}');
}

fn write_json_entry_change(out: &mut String, change: &ModQuarantineDeltaEntryChange) {
    out.push('{');
    let _ = write!(out, "\"entry_id\":\"{}\",", escape_json(&change.entry_id));
    let _ = write!(out, "\"kind\":\"{}\",", change.kind.as_str());
    out.push_str("\"before\":");
    match &change.before {
        Some(r) => write_json_entry_record(out, r),
        None => out.push_str("null"),
    }
    out.push_str(",\"after\":");
    match &change.after {
        Some(r) => write_json_entry_record(out, r),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_json_blocklist_record(out: &mut String, rec: &ModQuarantineDeltaBlocklistRuleRecord) {
    out.push('{');
    let _ = write!(out, "\"rule_id\":\"{}\",", escape_json(&rec.rule_id));
    let _ = write!(out, "\"scope\":\"{}\",", rec.scope.as_str());
    let _ = write!(
        out,
        "\"target_value\":\"{}\",",
        escape_json(&rec.target_value)
    );
    let _ = write!(out, "\"enforcement\":\"{}\",", rec.enforcement.as_str());
    let _ = write!(out, "\"reason\":\"{}\",", escape_json(&rec.reason));
    let _ = write!(out, "\"issued_by\":\"{}\",", escape_json(&rec.issued_by));
    let _ = write!(out, "\"permanent\":{},", rec.permanent);
    out.push_str("\"tags\":");
    write_json_string_list(out, &rec.tags);
    out.push_str(",\"metadata\":");
    write_json_string_map(out, &rec.metadata);
    out.push('}');
}

fn write_json_blocklist_change(out: &mut String, change: &ModQuarantineDeltaBlocklistChange) {
    out.push('{');
    let _ = write!(out, "\"rule_id\":\"{}\",", escape_json(&change.rule_id));
    let _ = write!(out, "\"kind\":\"{}\",", change.kind.as_str());
    out.push_str("\"before\":");
    match &change.before {
        Some(r) => write_json_blocklist_record(out, r),
        None => out.push_str("null"),
    }
    out.push_str(",\"after\":");
    match &change.after {
        Some(r) => write_json_blocklist_record(out, r),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_json_stats(out: &mut String, stats: &ModQuarantineDeltaPatchStats) {
    let _ = write!(
        out,
        "{{\"policy_epoch_changed\":{},\"quarantine_added\":{},\"quarantine_updated\":{},\"quarantine_removed\":{},\"blocklist_added\":{},\"blocklist_updated\":{},\"blocklist_removed\":{},\"protected_rules_added\":{},\"protected_rules_removed\":{},\"total_changes\":{}}}",
        stats.policy_epoch_changed,
        stats.quarantine_added,
        stats.quarantine_updated,
        stats.quarantine_removed,
        stats.blocklist_added,
        stats.blocklist_updated,
        stats.blocklist_removed,
        stats.protected_rules_added,
        stats.protected_rules_removed,
        stats.total_changes
    );
}

fn write_json_preflight_audit(out: &mut String, audit: &ModQuarantineDeltaPreflightAudit) {
    out.push('{');
    let _ = write!(out, "\"verdict\":\"{}\",", audit.verdict.as_str());
    out.push_str("\"findings\":[");
    for (idx, f) in audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"code\":\"{}\",\"severity\":\"{}\",\"target\":\"{}\",\"message\":\"{}\"}}",
            escape_json(&f.code),
            f.severity.as_str(),
            escape_json(&f.target),
            escape_json(&f.message)
        );
    }
    out.push_str("]}");
}

// ============================================================================
// 严格离线 RON 解析器（拒绝未知字段、重复键、超深嵌套、非有限浮点）
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum RonVal {
    Bool(bool),
    Int(u64),
    Str(String),
    Ident(String),
    None,
    Some(Box<Self>),
    Seq(Vec<Self>),
    Map(BTreeMap<String, Self>),
    Struct(BTreeMap<String, Self>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.pos + 1 < self.bytes.len() {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut depth = 1usize;
                    while self.pos < self.bytes.len() && depth > 0 {
                        if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'/'
                            && self.bytes[self.pos + 1] == b'*'
                        {
                            depth += 1;
                            self.pos += 2;
                        } else if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'*'
                            && self.bytes[self.pos + 1] == b'/'
                        {
                            depth -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    if depth != 0 {
                        return Err(String::from("unterminated block comment in RON"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<RonVal, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF in RON"));
        };
        match b {
            b'"' => Ok(RonVal::Str(self.parse_string()?)),
            b'(' => self.parse_struct(),
            b'[' => self.parse_seq(),
            b'{' => self.parse_map(),
            b'0'..=b'9' => self.parse_uint(),
            b'+' | b'-' => Err(format!(
                "unexpected signed/non-finite literal at offset {}",
                self.pos
            )),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_or_option(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth {} exceeds max {MAX_RON_NESTING_DEPTH}",
                self.depth
            ));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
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
                    return Err(String::from("unterminated string escape in RON"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(format!(
                                "expected '{{' in unicode escape at offset {}",
                                self.pos
                            ));
                        }
                        self.pos += 1;
                        let start = self.pos;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated unicode escape in RON"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|_| String::from("invalid UTF-8 in unicode escape"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid unicode hex '{hex}'"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{code:x}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported RON escape '\\{}'", char::from(other)));
                    }
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                let Some(ch) = rest.chars().next() else {
                    break;
                };
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn parse_uint(&mut self) -> Result<RonVal, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            return Err(format!("unexpected float literal at offset {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in integer"))?;
        let cleaned = raw.replace('_', "");
        let num = cleaned
            .parse::<u64>()
            .map_err(|_| format!("invalid u64 literal '{raw}' at offset {start}"))?;
        Ok(RonVal::Int(num))
    }

    fn parse_ident_token(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        let ident = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in identifier"))?;
        if ident.eq_ignore_ascii_case("nan")
            || ident.eq_ignore_ascii_case("inf")
            || ident.eq_ignore_ascii_case("infinity")
        {
            return Err(format!("non-finite float literal '{ident}' is forbidden"));
        }
        Ok(ident.to_owned())
    }

    fn parse_ident_or_option(&mut self) -> Result<RonVal, String> {
        let ident = self.parse_ident_token()?;
        match ident.as_str() {
            "true" => Ok(RonVal::Bool(true)),
            "false" => Ok(RonVal::Bool(false)),
            "None" => Ok(RonVal::None),
            "Some" => {
                self.skip_ws_and_comments()?;
                if self.peek() != Some(b'(') {
                    return Err(format!("expected '(' after Some at offset {}", self.pos));
                }
                self.pos += 1;
                self.enter_depth()?;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() != Some(b')') {
                    return Err(format!(
                        "expected ')' after Some(...) at offset {}",
                        self.pos
                    ));
                }
                self.pos += 1;
                self.leave_depth();
                Ok(RonVal::Some(Box::new(inner)))
            }
            _ => {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'(') {
                    // 支持可选的具名 struct 语法 `StructName(...)`
                    self.parse_struct()
                } else {
                    Ok(RonVal::Ident(ident))
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'(') {
            return Err(format!("expected '(' at offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_depth()?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonVal::Struct(fields));
            }
            let key = self.parse_ident_token()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after field '{key}' at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field '{key}'"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b')') => {}
                _ => {
                    return Err(format!(
                        "expected ',' or ')' in RON struct at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_seq(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'[') {
            return Err(format!("expected '[' at offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_depth()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonVal::Seq(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {}
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in RON sequence at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonVal, String> {
        if self.peek() != Some(b'{') {
            return Err(format!("expected '{{' at offset {}", self.pos));
        }
        self.pos += 1;
        self.enter_depth()?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.leave_depth();
                return Ok(RonVal::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after map key '{key}' at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key '{key}'"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {}
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in RON map at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

/// 从 RON 文本严格离线解析 `ModQuarantineDeltaPatchSnapshot`（不自动运行摘要校验，便于外层区分格式错误与篡改）。
pub fn parse_mod_quarantine_snapshot_from_ron(
    input: &str,
) -> Result<ModQuarantineDeltaPatchSnapshot, String> {
    if input.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload {} bytes exceeds max {MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let mut parser = RonParser::new(input);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing RON bytes at offset {}", parser.pos));
    }
    decode_snapshot_from_ron(&root)
}

fn ron_expect_struct<'a>(
    val: &'a RonVal,
    ctx: &str,
) -> Result<&'a BTreeMap<String, RonVal>, String> {
    match val {
        RonVal::Struct(m) => Ok(m),
        _ => Err(format!("{ctx}: expected RON struct")),
    }
}

fn ron_reject_unknown_fields(
    map: &BTreeMap<String, RonVal>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown field '{key}'"));
        }
    }
    Ok(())
}

fn ron_req<'a>(
    map: &'a BTreeMap<String, RonVal>,
    field: &str,
    ctx: &str,
) -> Result<&'a RonVal, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required field '{field}'"))
}

fn ron_as_str<'a>(val: &'a RonVal, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonVal::Str(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected string")),
    }
}

fn ron_as_ident<'a>(val: &'a RonVal, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonVal::Ident(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected enum identifier")),
    }
}

fn ron_as_u64(val: &RonVal, ctx: &str) -> Result<u64, String> {
    match val {
        RonVal::Int(n) => Ok(*n),
        _ => Err(format!("{ctx}: expected unsigned integer")),
    }
}

fn ron_as_usize(val: &RonVal, ctx: &str) -> Result<usize, String> {
    let n = ron_as_u64(val, ctx)?;
    usize::try_from(n).map_err(|_| format!("{ctx}: integer {n} overflows usize"))
}

fn ron_as_u32(val: &RonVal, ctx: &str) -> Result<u32, String> {
    let n = ron_as_u64(val, ctx)?;
    u32::try_from(n).map_err(|_| format!("{ctx}: integer {n} overflows u32"))
}

fn ron_as_bool(val: &RonVal, ctx: &str) -> Result<bool, String> {
    match val {
        RonVal::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected bool")),
    }
}

fn ron_as_opt_str(val: &RonVal, ctx: &str) -> Result<Option<String>, String> {
    match val {
        RonVal::None => Ok(None),
        RonVal::Some(inner) => Ok(Some(ron_as_str(inner, ctx)?.to_owned())),
        _ => Err(format!("{ctx}: expected Option<String>")),
    }
}

fn ron_as_string_set(val: &RonVal, ctx: &str) -> Result<BTreeSet<String>, String> {
    let RonVal::Seq(items) = val else {
        return Err(format!("{ctx}: expected sequence of strings"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(ron_as_str(item, ctx)?.to_owned());
    }
    Ok(set)
}

fn ron_as_string_map(val: &RonVal, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let RonVal::Map(m) = val else {
        return Err(format!("{ctx}: expected map of strings"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in m {
        out.insert(k.clone(), ron_as_str(v, ctx)?.to_owned());
    }
    Ok(out)
}

fn decode_entry_record_ron(val: &RonVal) -> Result<ModQuarantineDeltaEntryRecord, String> {
    let m = ron_expect_struct(val, "ModQuarantineDeltaEntryRecord")?;
    ron_reject_unknown_fields(
        m,
        &[
            "entry_id",
            "mod_id",
            "affected_versions",
            "status",
            "severity",
            "reason_kind",
            "reason_detail",
            "reported_by",
            "locked",
            "tags",
            "metadata",
        ],
        "ModQuarantineDeltaEntryRecord",
    )?;
    Ok(ModQuarantineDeltaEntryRecord {
        entry_id: ron_as_str(ron_req(m, "entry_id", "entry")?, "entry_id")?.to_owned(),
        mod_id: ron_as_str(ron_req(m, "mod_id", "entry")?, "mod_id")?.to_owned(),
        affected_versions: ron_as_string_set(
            ron_req(m, "affected_versions", "entry")?,
            "affected_versions",
        )?,
        status: ModQuarantineDeltaStatus::parse(ron_as_ident(
            ron_req(m, "status", "entry")?,
            "status",
        )?)?,
        severity: ModQuarantineDeltaSeverity::parse(ron_as_ident(
            ron_req(m, "severity", "entry")?,
            "severity",
        )?)?,
        reason_kind: ModQuarantineDeltaReasonKind::parse(ron_as_ident(
            ron_req(m, "reason_kind", "entry")?,
            "reason_kind",
        )?)?,
        reason_detail: ron_as_str(ron_req(m, "reason_detail", "entry")?, "reason_detail")?
            .to_owned(),
        reported_by: ron_as_str(ron_req(m, "reported_by", "entry")?, "reported_by")?.to_owned(),
        locked: ron_as_bool(ron_req(m, "locked", "entry")?, "locked")?,
        tags: ron_as_string_set(ron_req(m, "tags", "entry")?, "tags")?,
        metadata: ron_as_string_map(ron_req(m, "metadata", "entry")?, "metadata")?,
    })
}

fn decode_blocklist_record_ron(
    val: &RonVal,
) -> Result<ModQuarantineDeltaBlocklistRuleRecord, String> {
    let m = ron_expect_struct(val, "ModQuarantineDeltaBlocklistRuleRecord")?;
    ron_reject_unknown_fields(
        m,
        &[
            "rule_id",
            "scope",
            "target_value",
            "enforcement",
            "reason",
            "issued_by",
            "permanent",
            "tags",
            "metadata",
        ],
        "ModQuarantineDeltaBlocklistRuleRecord",
    )?;
    Ok(ModQuarantineDeltaBlocklistRuleRecord {
        rule_id: ron_as_str(ron_req(m, "rule_id", "rule")?, "rule_id")?.to_owned(),
        scope: ModQuarantineDeltaBlocklistScope::parse(ron_as_ident(
            ron_req(m, "scope", "rule")?,
            "scope",
        )?)?,
        target_value: ron_as_str(ron_req(m, "target_value", "rule")?, "target_value")?.to_owned(),
        enforcement: ModQuarantineDeltaBlocklistEnforcement::parse(ron_as_ident(
            ron_req(m, "enforcement", "rule")?,
            "enforcement",
        )?)?,
        reason: ron_as_str(ron_req(m, "reason", "rule")?, "reason")?.to_owned(),
        issued_by: ron_as_str(ron_req(m, "issued_by", "rule")?, "issued_by")?.to_owned(),
        permanent: ron_as_bool(ron_req(m, "permanent", "rule")?, "permanent")?,
        tags: ron_as_string_set(ron_req(m, "tags", "rule")?, "tags")?,
        metadata: ron_as_string_map(ron_req(m, "metadata", "rule")?, "metadata")?,
    })
}

fn decode_snapshot_from_ron(root: &RonVal) -> Result<ModQuarantineDeltaPatchSnapshot, String> {
    let m = ron_expect_struct(root, "ModQuarantineDeltaPatchSnapshot")?;
    ron_reject_unknown_fields(
        m,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_policy_epoch",
            "target_policy_epoch",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "previous_snapshot_blake3_hex",
            "author",
            "reason",
            "quarantine_deltas",
            "blocklist_deltas",
            "protected_rule_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "ModQuarantineDeltaPatchSnapshot",
    )?;

    let mut quarantine_deltas = BTreeMap::new();
    let RonVal::Map(q_map) = ron_req(m, "quarantine_deltas", "snapshot")? else {
        return Err(String::from("quarantine_deltas: expected map"));
    };
    for (k, v) in q_map {
        let cm = ron_expect_struct(v, "ModQuarantineDeltaEntryChange")?;
        ron_reject_unknown_fields(
            cm,
            &["entry_id", "kind", "before", "after"],
            "ModQuarantineDeltaEntryChange",
        )?;
        let before = match ron_req(cm, "before", "quarantine_delta")? {
            RonVal::None => None,
            RonVal::Some(inner) => Some(decode_entry_record_ron(inner)?),
            _ => return Err(String::from("quarantine_delta.before: expected Option")),
        };
        let after = match ron_req(cm, "after", "quarantine_delta")? {
            RonVal::None => None,
            RonVal::Some(inner) => Some(decode_entry_record_ron(inner)?),
            _ => return Err(String::from("quarantine_delta.after: expected Option")),
        };
        quarantine_deltas.insert(
            k.clone(),
            ModQuarantineDeltaEntryChange {
                entry_id: ron_as_str(ron_req(cm, "entry_id", "quarantine_delta")?, "entry_id")?
                    .to_owned(),
                kind: ModQuarantineDeltaOpKind::parse(ron_as_ident(
                    ron_req(cm, "kind", "quarantine_delta")?,
                    "kind",
                )?)?,
                before,
                after,
            },
        );
    }

    let mut blocklist_deltas = BTreeMap::new();
    let RonVal::Map(b_map) = ron_req(m, "blocklist_deltas", "snapshot")? else {
        return Err(String::from("blocklist_deltas: expected map"));
    };
    for (k, v) in b_map {
        let cm = ron_expect_struct(v, "ModQuarantineDeltaBlocklistChange")?;
        ron_reject_unknown_fields(
            cm,
            &["rule_id", "kind", "before", "after"],
            "ModQuarantineDeltaBlocklistChange",
        )?;
        let before = match ron_req(cm, "before", "blocklist_delta")? {
            RonVal::None => None,
            RonVal::Some(inner) => Some(decode_blocklist_record_ron(inner)?),
            _ => return Err(String::from("blocklist_delta.before: expected Option")),
        };
        let after = match ron_req(cm, "after", "blocklist_delta")? {
            RonVal::None => None,
            RonVal::Some(inner) => Some(decode_blocklist_record_ron(inner)?),
            _ => return Err(String::from("blocklist_delta.after: expected Option")),
        };
        blocklist_deltas.insert(
            k.clone(),
            ModQuarantineDeltaBlocklistChange {
                rule_id: ron_as_str(ron_req(cm, "rule_id", "blocklist_delta")?, "rule_id")?
                    .to_owned(),
                kind: ModQuarantineDeltaOpKind::parse(ron_as_ident(
                    ron_req(cm, "kind", "blocklist_delta")?,
                    "kind",
                )?)?,
                before,
                after,
            },
        );
    }

    let mut protected_rule_deltas = BTreeMap::new();
    let RonVal::Map(p_map) = ron_req(m, "protected_rule_deltas", "snapshot")? else {
        return Err(String::from("protected_rule_deltas: expected map"));
    };
    for (k, v) in p_map {
        let cm = ron_expect_struct(v, "ModQuarantineDeltaProtectedRuleChange")?;
        ron_reject_unknown_fields(
            cm,
            &["rule_id", "kind"],
            "ModQuarantineDeltaProtectedRuleChange",
        )?;
        protected_rule_deltas.insert(
            k.clone(),
            ModQuarantineDeltaProtectedRuleChange {
                rule_id: ron_as_str(ron_req(cm, "rule_id", "protected_rule_delta")?, "rule_id")?
                    .to_owned(),
                kind: ModQuarantineDeltaProtectedRuleOpKind::parse(ron_as_ident(
                    ron_req(cm, "kind", "protected_rule_delta")?,
                    "kind",
                )?)?,
            },
        );
    }

    let sm = ron_expect_struct(ron_req(m, "stats", "snapshot")?, "stats")?;
    ron_reject_unknown_fields(
        sm,
        &[
            "policy_epoch_changed",
            "quarantine_added",
            "quarantine_updated",
            "quarantine_removed",
            "blocklist_added",
            "blocklist_updated",
            "blocklist_removed",
            "protected_rules_added",
            "protected_rules_removed",
            "total_changes",
        ],
        "stats",
    )?;
    let stats = ModQuarantineDeltaPatchStats {
        policy_epoch_changed: ron_as_bool(
            ron_req(sm, "policy_epoch_changed", "stats")?,
            "policy_epoch_changed",
        )?,
        quarantine_added: ron_as_usize(
            ron_req(sm, "quarantine_added", "stats")?,
            "quarantine_added",
        )?,
        quarantine_updated: ron_as_usize(
            ron_req(sm, "quarantine_updated", "stats")?,
            "quarantine_updated",
        )?,
        quarantine_removed: ron_as_usize(
            ron_req(sm, "quarantine_removed", "stats")?,
            "quarantine_removed",
        )?,
        blocklist_added: ron_as_usize(ron_req(sm, "blocklist_added", "stats")?, "blocklist_added")?,
        blocklist_updated: ron_as_usize(
            ron_req(sm, "blocklist_updated", "stats")?,
            "blocklist_updated",
        )?,
        blocklist_removed: ron_as_usize(
            ron_req(sm, "blocklist_removed", "stats")?,
            "blocklist_removed",
        )?,
        protected_rules_added: ron_as_usize(
            ron_req(sm, "protected_rules_added", "stats")?,
            "protected_rules_added",
        )?,
        protected_rules_removed: ron_as_usize(
            ron_req(sm, "protected_rules_removed", "stats")?,
            "protected_rules_removed",
        )?,
        total_changes: ron_as_usize(ron_req(sm, "total_changes", "stats")?, "total_changes")?,
    };

    let am = ron_expect_struct(
        ron_req(m, "preflight_audit", "snapshot")?,
        "preflight_audit",
    )?;
    ron_reject_unknown_fields(am, &["verdict", "findings"], "preflight_audit")?;
    let verdict = ModQuarantineDeltaPreflightVerdict::parse(ron_as_ident(
        ron_req(am, "verdict", "preflight_audit")?,
        "verdict",
    )?)?;
    let RonVal::Seq(raw_findings) = ron_req(am, "findings", "preflight_audit")? else {
        return Err(String::from("preflight_audit.findings: expected sequence"));
    };
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let fm = ron_expect_struct(item, "ModQuarantineDeltaAuditFinding")?;
        ron_reject_unknown_fields(
            fm,
            &["code", "severity", "target", "message"],
            "ModQuarantineDeltaAuditFinding",
        )?;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: ron_as_str(ron_req(fm, "code", "finding")?, "code")?.to_owned(),
            severity: ModQuarantineDeltaAuditSeverity::parse(ron_as_ident(
                ron_req(fm, "severity", "finding")?,
                "severity",
            )?)?,
            target: ron_as_str(ron_req(fm, "target", "finding")?, "target")?.to_owned(),
            message: ron_as_str(ron_req(fm, "message", "finding")?, "message")?.to_owned(),
        });
    }

    Ok(ModQuarantineDeltaPatchSnapshot {
        schema_version: ron_as_u32(ron_req(m, "schema_version", "snapshot")?, "schema_version")?,
        patch_id: ron_as_str(ron_req(m, "patch_id", "snapshot")?, "patch_id")?.to_owned(),
        sequence: ron_as_u64(ron_req(m, "sequence", "snapshot")?, "sequence")?,
        workspace_id: ron_as_str(ron_req(m, "workspace_id", "snapshot")?, "workspace_id")?
            .to_owned(),
        base_revision: ron_as_u64(ron_req(m, "base_revision", "snapshot")?, "base_revision")?,
        target_revision: ron_as_u64(
            ron_req(m, "target_revision", "snapshot")?,
            "target_revision",
        )?,
        base_policy_epoch: ron_as_u64(
            ron_req(m, "base_policy_epoch", "snapshot")?,
            "base_policy_epoch",
        )?,
        target_policy_epoch: ron_as_u64(
            ron_req(m, "target_policy_epoch", "snapshot")?,
            "target_policy_epoch",
        )?,
        base_snapshot_blake3_hex: ron_as_str(
            ron_req(m, "base_snapshot_blake3_hex", "snapshot")?,
            "base_snapshot_blake3_hex",
        )?
        .to_owned(),
        target_snapshot_blake3_hex: ron_as_str(
            ron_req(m, "target_snapshot_blake3_hex", "snapshot")?,
            "target_snapshot_blake3_hex",
        )?
        .to_owned(),
        previous_snapshot_blake3_hex: ron_as_opt_str(
            ron_req(m, "previous_snapshot_blake3_hex", "snapshot")?,
            "previous_snapshot_blake3_hex",
        )?,
        author: ron_as_str(ron_req(m, "author", "snapshot")?, "author")?.to_owned(),
        reason: ron_as_str(ron_req(m, "reason", "snapshot")?, "reason")?.to_owned(),
        quarantine_deltas,
        blocklist_deltas,
        protected_rule_deltas,
        approval_notes: ron_as_string_map(
            ron_req(m, "approval_notes", "snapshot")?,
            "approval_notes",
        )?,
        stats,
        preflight_audit: ModQuarantineDeltaPreflightAudit { verdict, findings },
        payload_blake3_hex: ron_as_str(
            ron_req(m, "payload_blake3_hex", "snapshot")?,
            "payload_blake3_hex",
        )?
        .to_owned(),
        content_blake3_hex: ron_as_str(
            ron_req(m, "content_blake3_hex", "snapshot")?,
            "content_blake3_hex",
        )?
        .to_owned(),
    })
}

// ============================================================================
// 严格离线 JSON 解析器
// ============================================================================

/// 从 JSON 文本严格离线解析 `ModQuarantineDeltaPatchSnapshot`。
pub fn parse_mod_quarantine_snapshot_from_json(
    input: &str,
) -> Result<ModQuarantineDeltaPatchSnapshot, String> {
    if input.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "JSON payload {} bytes exceeds max {MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let root = ParsedJson::parse(input)?;
    let m = root.as_object()?;
    json_reject_unknown_fields(
        m,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_policy_epoch",
            "target_policy_epoch",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "previous_snapshot_blake3_hex",
            "author",
            "reason",
            "quarantine_deltas",
            "blocklist_deltas",
            "protected_rule_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "ModQuarantineDeltaPatchSnapshot",
    )?;

    let mut quarantine_deltas = BTreeMap::new();
    for (k, v) in json_req(m, "quarantine_deltas", "snapshot")?.as_object()? {
        let cm = v.as_object()?;
        json_reject_unknown_fields(
            cm,
            &["entry_id", "kind", "before", "after"],
            "ModQuarantineDeltaEntryChange",
        )?;
        let before = match json_req(cm, "before", "quarantine_delta")? {
            ParsedJson::Null => None,
            other => Some(decode_entry_record_json(other)?),
        };
        let after = match json_req(cm, "after", "quarantine_delta")? {
            ParsedJson::Null => None,
            other => Some(decode_entry_record_json(other)?),
        };
        quarantine_deltas.insert(
            k.clone(),
            ModQuarantineDeltaEntryChange {
                entry_id: json_req(cm, "entry_id", "quarantine_delta")?
                    .as_str()?
                    .to_owned(),
                kind: ModQuarantineDeltaOpKind::parse(
                    json_req(cm, "kind", "quarantine_delta")?.as_str()?,
                )?,
                before,
                after,
            },
        );
    }

    let mut blocklist_deltas = BTreeMap::new();
    for (k, v) in json_req(m, "blocklist_deltas", "snapshot")?.as_object()? {
        let cm = v.as_object()?;
        json_reject_unknown_fields(
            cm,
            &["rule_id", "kind", "before", "after"],
            "ModQuarantineDeltaBlocklistChange",
        )?;
        let before = match json_req(cm, "before", "blocklist_delta")? {
            ParsedJson::Null => None,
            other => Some(decode_blocklist_record_json(other)?),
        };
        let after = match json_req(cm, "after", "blocklist_delta")? {
            ParsedJson::Null => None,
            other => Some(decode_blocklist_record_json(other)?),
        };
        blocklist_deltas.insert(
            k.clone(),
            ModQuarantineDeltaBlocklistChange {
                rule_id: json_req(cm, "rule_id", "blocklist_delta")?
                    .as_str()?
                    .to_owned(),
                kind: ModQuarantineDeltaOpKind::parse(
                    json_req(cm, "kind", "blocklist_delta")?.as_str()?,
                )?,
                before,
                after,
            },
        );
    }

    let mut protected_rule_deltas = BTreeMap::new();
    for (k, v) in json_req(m, "protected_rule_deltas", "snapshot")?.as_object()? {
        let cm = v.as_object()?;
        json_reject_unknown_fields(
            cm,
            &["rule_id", "kind"],
            "ModQuarantineDeltaProtectedRuleChange",
        )?;
        protected_rule_deltas.insert(
            k.clone(),
            ModQuarantineDeltaProtectedRuleChange {
                rule_id: json_req(cm, "rule_id", "protected_rule_delta")?
                    .as_str()?
                    .to_owned(),
                kind: ModQuarantineDeltaProtectedRuleOpKind::parse(
                    json_req(cm, "kind", "protected_rule_delta")?.as_str()?,
                )?,
            },
        );
    }

    let sm = json_req(m, "stats", "snapshot")?.as_object()?;
    json_reject_unknown_fields(
        sm,
        &[
            "policy_epoch_changed",
            "quarantine_added",
            "quarantine_updated",
            "quarantine_removed",
            "blocklist_added",
            "blocklist_updated",
            "blocklist_removed",
            "protected_rules_added",
            "protected_rules_removed",
            "total_changes",
        ],
        "stats",
    )?;
    let stats = ModQuarantineDeltaPatchStats {
        policy_epoch_changed: json_req(sm, "policy_epoch_changed", "stats")?.as_bool()?,
        quarantine_added: json_as_usize(json_req(sm, "quarantine_added", "stats")?)?,
        quarantine_updated: json_as_usize(json_req(sm, "quarantine_updated", "stats")?)?,
        quarantine_removed: json_as_usize(json_req(sm, "quarantine_removed", "stats")?)?,
        blocklist_added: json_as_usize(json_req(sm, "blocklist_added", "stats")?)?,
        blocklist_updated: json_as_usize(json_req(sm, "blocklist_updated", "stats")?)?,
        blocklist_removed: json_as_usize(json_req(sm, "blocklist_removed", "stats")?)?,
        protected_rules_added: json_as_usize(json_req(sm, "protected_rules_added", "stats")?)?,
        protected_rules_removed: json_as_usize(json_req(sm, "protected_rules_removed", "stats")?)?,
        total_changes: json_as_usize(json_req(sm, "total_changes", "stats")?)?,
    };

    let am = json_req(m, "preflight_audit", "snapshot")?.as_object()?;
    json_reject_unknown_fields(am, &["verdict", "findings"], "preflight_audit")?;
    let verdict = ModQuarantineDeltaPreflightVerdict::parse(
        json_req(am, "verdict", "preflight_audit")?.as_str()?,
    )?;
    let mut findings = Vec::new();
    for item in json_req(am, "findings", "preflight_audit")?.as_array()? {
        let fm = item.as_object()?;
        json_reject_unknown_fields(
            fm,
            &["code", "severity", "target", "message"],
            "ModQuarantineDeltaAuditFinding",
        )?;
        findings.push(ModQuarantineDeltaAuditFinding {
            code: json_req(fm, "code", "finding")?.as_str()?.to_owned(),
            severity: ModQuarantineDeltaAuditSeverity::parse(
                json_req(fm, "severity", "finding")?.as_str()?,
            )?,
            target: json_req(fm, "target", "finding")?.as_str()?.to_owned(),
            message: json_req(fm, "message", "finding")?.as_str()?.to_owned(),
        });
    }

    let previous_snapshot_blake3_hex =
        match json_req(m, "previous_snapshot_blake3_hex", "snapshot")? {
            ParsedJson::Null => None,
            other => Some(other.as_str()?.to_owned()),
        };

    let schema_version = u32::try_from(json_req(m, "schema_version", "snapshot")?.as_u64()?)
        .map_err(|_| String::from("schema_version overflows u32"))?;

    Ok(ModQuarantineDeltaPatchSnapshot {
        schema_version,
        patch_id: json_req(m, "patch_id", "snapshot")?.as_str()?.to_owned(),
        sequence: json_req(m, "sequence", "snapshot")?.as_u64()?,
        workspace_id: json_req(m, "workspace_id", "snapshot")?
            .as_str()?
            .to_owned(),
        base_revision: json_req(m, "base_revision", "snapshot")?.as_u64()?,
        target_revision: json_req(m, "target_revision", "snapshot")?.as_u64()?,
        base_policy_epoch: json_req(m, "base_policy_epoch", "snapshot")?.as_u64()?,
        target_policy_epoch: json_req(m, "target_policy_epoch", "snapshot")?.as_u64()?,
        base_snapshot_blake3_hex: json_req(m, "base_snapshot_blake3_hex", "snapshot")?
            .as_str()?
            .to_owned(),
        target_snapshot_blake3_hex: json_req(m, "target_snapshot_blake3_hex", "snapshot")?
            .as_str()?
            .to_owned(),
        previous_snapshot_blake3_hex,
        author: json_req(m, "author", "snapshot")?.as_str()?.to_owned(),
        reason: json_req(m, "reason", "snapshot")?.as_str()?.to_owned(),
        quarantine_deltas,
        blocklist_deltas,
        protected_rule_deltas,
        approval_notes: json_as_string_map(json_req(m, "approval_notes", "snapshot")?)?,
        stats,
        preflight_audit: ModQuarantineDeltaPreflightAudit { verdict, findings },
        payload_blake3_hex: json_req(m, "payload_blake3_hex", "snapshot")?
            .as_str()?
            .to_owned(),
        content_blake3_hex: json_req(m, "content_blake3_hex", "snapshot")?
            .as_str()?
            .to_owned(),
    })
}

fn json_reject_unknown_fields(
    map: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown JSON field '{key}'"));
        }
    }
    Ok(())
}

fn json_req<'a>(
    map: &'a BTreeMap<String, ParsedJson>,
    field: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required JSON field '{field}'"))
}

fn json_as_usize(val: &ParsedJson) -> Result<usize, String> {
    let n = val.as_u64()?;
    usize::try_from(n).map_err(|_| format!("integer {n} overflows usize"))
}

fn json_as_string_set(val: &ParsedJson) -> Result<BTreeSet<String>, String> {
    let mut set = BTreeSet::new();
    for item in val.as_array()? {
        set.insert(item.as_str()?.to_owned());
    }
    Ok(set)
}

fn json_as_string_map(val: &ParsedJson) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in val.as_object()? {
        out.insert(k.clone(), v.as_str()?.to_owned());
    }
    Ok(out)
}

fn decode_entry_record_json(val: &ParsedJson) -> Result<ModQuarantineDeltaEntryRecord, String> {
    let m = val.as_object()?;
    json_reject_unknown_fields(
        m,
        &[
            "entry_id",
            "mod_id",
            "affected_versions",
            "status",
            "severity",
            "reason_kind",
            "reason_detail",
            "reported_by",
            "locked",
            "tags",
            "metadata",
        ],
        "ModQuarantineDeltaEntryRecord",
    )?;
    Ok(ModQuarantineDeltaEntryRecord {
        entry_id: json_req(m, "entry_id", "entry")?.as_str()?.to_owned(),
        mod_id: json_req(m, "mod_id", "entry")?.as_str()?.to_owned(),
        affected_versions: json_as_string_set(json_req(m, "affected_versions", "entry")?)?,
        status: ModQuarantineDeltaStatus::parse(json_req(m, "status", "entry")?.as_str()?)?,
        severity: ModQuarantineDeltaSeverity::parse(json_req(m, "severity", "entry")?.as_str()?)?,
        reason_kind: ModQuarantineDeltaReasonKind::parse(
            json_req(m, "reason_kind", "entry")?.as_str()?,
        )?,
        reason_detail: json_req(m, "reason_detail", "entry")?.as_str()?.to_owned(),
        reported_by: json_req(m, "reported_by", "entry")?.as_str()?.to_owned(),
        locked: json_req(m, "locked", "entry")?.as_bool()?,
        tags: json_as_string_set(json_req(m, "tags", "entry")?)?,
        metadata: json_as_string_map(json_req(m, "metadata", "entry")?)?,
    })
}

fn decode_blocklist_record_json(
    val: &ParsedJson,
) -> Result<ModQuarantineDeltaBlocklistRuleRecord, String> {
    let m = val.as_object()?;
    json_reject_unknown_fields(
        m,
        &[
            "rule_id",
            "scope",
            "target_value",
            "enforcement",
            "reason",
            "issued_by",
            "permanent",
            "tags",
            "metadata",
        ],
        "ModQuarantineDeltaBlocklistRuleRecord",
    )?;
    Ok(ModQuarantineDeltaBlocklistRuleRecord {
        rule_id: json_req(m, "rule_id", "rule")?.as_str()?.to_owned(),
        scope: ModQuarantineDeltaBlocklistScope::parse(json_req(m, "scope", "rule")?.as_str()?)?,
        target_value: json_req(m, "target_value", "rule")?.as_str()?.to_owned(),
        enforcement: ModQuarantineDeltaBlocklistEnforcement::parse(
            json_req(m, "enforcement", "rule")?.as_str()?,
        )?,
        reason: json_req(m, "reason", "rule")?.as_str()?.to_owned(),
        issued_by: json_req(m, "issued_by", "rule")?.as_str()?.to_owned(),
        permanent: json_req(m, "permanent", "rule")?.as_bool()?,
        tags: json_as_string_set(json_req(m, "tags", "rule")?)?,
        metadata: json_as_string_map(json_req(m, "metadata", "rule")?)?,
    })
}

// ============================================================================
// 存储目录扫描与快照加载
// ============================================================================

struct ScannedStore {
    active_path: PathBuf,
    active_exists: bool,
    history_files: Vec<(u64, String, PathBuf, u64)>,
    quarantine_files: Vec<String>,
    temp_files: Vec<String>,
    backup_files: Vec<String>,
    unknown_files: Vec<String>,
}

fn scan_store_dir(
    store_dir: &Path,
    action: &str,
    format: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<ScannedStore, HubError> {
    if !store_dir.exists() {
        return Err(io_format_error(
            "STORE_DIR_NOT_FOUND",
            action,
            &format!("store directory '{}' does not exist", store_dir.display()),
            format,
        ));
    }
    if !store_dir.is_dir() {
        return Err(io_format_error(
            "STORE_PATH_NOT_DIR",
            action,
            &format!("store path '{}' is not a directory", store_dir.display()),
            format,
        ));
    }

    let active_path = store_dir.join(MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let active_exists = active_path.is_file();

    let mut history_files = Vec::new();
    let mut quarantine_files = Vec::new();
    let mut temp_files = Vec::new();
    let mut backup_files = Vec::new();
    let mut unknown_files = Vec::new();

    // 扫描根目录
    let root_entries = fs::read_dir(store_dir).map_err(|e| {
        io_format_error(
            "STORE_READ_ERROR",
            action,
            &format!("failed to read store dir '{}': {e}", store_dir.display()),
            format,
        )
    })?;
    for entry_res in root_entries {
        let entry = entry_res.map_err(|e| {
            io_format_error(
                "STORE_READ_ERROR",
                action,
                &format!("failed to iterate store dir '{}': {e}", store_dir.display()),
                format,
            )
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if path.is_dir() {
            if name != MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME
                && name != MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME
            {
                unknown_files.push(format!("{name}/"));
            }
            continue;
        }
        if name == MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME {
            continue;
        }
        if name.ends_with(MOD_QUARANTINE_DELTA_PATCH_TEMP_SUFFIX) {
            temp_files.push(name);
        } else if name.ends_with(MOD_QUARANTINE_DELTA_PATCH_BACKUP_SUFFIX) {
            backup_files.push(name);
        } else {
            unknown_files.push(name);
        }
    }

    // 扫描 history/
    let history_dir = store_dir.join(MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME);
    if history_dir.is_dir() {
        let entries = fs::read_dir(&history_dir).map_err(|e| {
            io_format_error(
                "HISTORY_READ_ERROR",
                action,
                &format!(
                    "failed to read history dir '{}': {e}",
                    history_dir.display()
                ),
                format,
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                io_format_error(
                    "HISTORY_READ_ERROR",
                    action,
                    &format!("failed to iterate history dir: {e}"),
                    format,
                )
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let rel = format!("{MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME}/{name}");
            if path.is_dir() {
                unknown_files.push(format!("{rel}/"));
                continue;
            }
            if name.ends_with(MOD_QUARANTINE_DELTA_PATCH_TEMP_SUFFIX) {
                temp_files.push(rel);
            } else if name.ends_with(MOD_QUARANTINE_DELTA_PATCH_BACKUP_SUFFIX) {
                backup_files.push(rel);
            } else if let Some(seq) = parse_mod_quarantine_delta_patch_history_sequence(&name) {
                let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
                history_files.push((seq, name, path, size_bytes));
            } else {
                unknown_files.push(rel);
            }
        }
    }

    // 扫描 quarantine/
    let quarantine_dir = store_dir.join(MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    if quarantine_dir.is_dir() {
        let entries = fs::read_dir(&quarantine_dir).map_err(|e| {
            io_format_error(
                "QUARANTINE_READ_ERROR",
                action,
                &format!(
                    "failed to read quarantine dir '{}': {e}",
                    quarantine_dir.display()
                ),
                format,
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                io_format_error(
                    "QUARANTINE_READ_ERROR",
                    action,
                    &format!("failed to iterate quarantine dir: {e}"),
                    format,
                )
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let rel = format!("{MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}");
            if path.is_dir() {
                unknown_files.push(format!("{rel}/"));
            } else if name.ends_with(MOD_QUARANTINE_DELTA_PATCH_TEMP_SUFFIX) {
                temp_files.push(rel);
            } else if name.ends_with(MOD_QUARANTINE_DELTA_PATCH_BACKUP_SUFFIX) {
                backup_files.push(rel);
            } else if name.ends_with(MOD_QUARANTINE_DELTA_PATCH_QUARANTINE_SUFFIX) {
                quarantine_files.push(rel);
            } else {
                unknown_files.push(rel);
            }
        }
    }

    history_files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    quarantine_files.sort();
    temp_files.sort();
    backup_files.sort();
    unknown_files.sort();

    Ok(ScannedStore {
        active_path,
        active_exists,
        history_files,
        quarantine_files,
        temp_files,
        backup_files,
        unknown_files,
    })
}

fn read_and_validate_snapshot_file(path: &Path) -> Result<ModQuarantineDeltaPatchSnapshot, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if raw.len() > MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file '{}' size {} exceeds max {MOD_QUARANTINE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            path.display(),
            raw.len()
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|e| format!("file '{}' is not valid UTF-8: {e}", path.display()))?;
    let trimmed = text.trim_start();
    let snap = if trimmed.starts_with('{') {
        parse_mod_quarantine_snapshot_from_json(text)?
    } else {
        parse_mod_quarantine_snapshot_from_ron(text)?
    };
    snap.validate()?;
    let expected_audit = compute_mod_quarantine_preflight_audit(
        snap.base_policy_epoch,
        snap.target_policy_epoch,
        &snap.quarantine_deltas,
        &snap.blocklist_deltas,
        &snap.protected_rule_deltas,
    );
    if snap.preflight_audit != expected_audit {
        return Err(format!(
            "patch '{}' preflight_audit does not match deterministic policy evaluation (expected verdict={}, findings={})",
            snap.patch_id,
            expected_audit.verdict.as_str(),
            expected_audit.findings.len()
        ));
    }
    Ok(snap)
}

// ============================================================================
// 五大核心子命令实现：inspect / verify / diff / audit / prune
// ============================================================================

/// 执行 `inspect` 子命令。
pub fn inspect_mod_quarantine_delta_patch_store_cli(
    opts: &ModQuarantineDeltaPatchStoreInspectOptions,
) -> Result<ModQuarantineDeltaPatchStoreInspectReport, HubError> {
    let scanned = scan_store_dir(&opts.store_dir, "inspect", opts.format)?;

    let (active_status, active_summary, active_error) = if scanned.active_exists {
        match read_and_validate_snapshot_file(&scanned.active_path) {
            Ok(snap) => (
                ModQuarantineDeltaPatchStoreIntegrityStatus::Valid,
                Some(snap.summary()),
                None,
            ),
            Err(err) => (
                ModQuarantineDeltaPatchStoreIntegrityStatus::Invalid,
                None,
                Some(err),
            ),
        }
    } else {
        (
            ModQuarantineDeltaPatchStoreIntegrityStatus::Missing,
            None,
            None,
        )
    };

    let mut history_items = Vec::with_capacity(scanned.history_files.len());
    for (seq, file_name, path, size_bytes) in &scanned.history_files {
        match read_and_validate_snapshot_file(path) {
            Ok(snap) if snap.sequence == *seq => {
                history_items.push(ModQuarantineDeltaPatchStoreHistoryItem {
                    file_name: file_name.clone(),
                    sequence: *seq,
                    size_bytes: *size_bytes,
                    status: ModQuarantineDeltaPatchStoreIntegrityStatus::Valid,
                    patch_id: Some(snap.patch_id),
                    workspace_id: Some(snap.workspace_id),
                    verdict: Some(snap.preflight_audit.verdict),
                    total_changes: Some(snap.stats.total_changes),
                    content_blake3_hex: Some(snap.content_blake3_hex),
                    previous_snapshot_blake3_hex: snap.previous_snapshot_blake3_hex,
                    error: None,
                });
            }
            Ok(snap) => {
                history_items.push(ModQuarantineDeltaPatchStoreHistoryItem {
                    file_name: file_name.clone(),
                    sequence: *seq,
                    size_bytes: *size_bytes,
                    status: ModQuarantineDeltaPatchStoreIntegrityStatus::Invalid,
                    patch_id: Some(snap.patch_id),
                    workspace_id: Some(snap.workspace_id),
                    verdict: Some(snap.preflight_audit.verdict),
                    total_changes: Some(snap.stats.total_changes),
                    content_blake3_hex: Some(snap.content_blake3_hex),
                    previous_snapshot_blake3_hex: snap.previous_snapshot_blake3_hex,
                    error: Some(format!(
                        "filename sequence {seq} does not match snapshot sequence {}",
                        snap.sequence
                    )),
                });
            }
            Err(err) => {
                history_items.push(ModQuarantineDeltaPatchStoreHistoryItem {
                    file_name: file_name.clone(),
                    sequence: *seq,
                    size_bytes: *size_bytes,
                    status: ModQuarantineDeltaPatchStoreIntegrityStatus::Invalid,
                    patch_id: None,
                    workspace_id: None,
                    verdict: None,
                    total_changes: None,
                    content_blake3_hex: None,
                    previous_snapshot_blake3_hex: None,
                    error: Some(err),
                });
            }
        }
    }

    Ok(ModQuarantineDeltaPatchStoreInspectReport {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        action: String::from("inspect"),
        store_dir: opts.store_dir.display().to_string(),
        active_present: scanned.active_exists,
        active_status,
        active_summary,
        active_error,
        history_items,
        quarantine_files: scanned.quarantine_files,
        temp_files: scanned.temp_files,
        backup_files: scanned.backup_files,
        unknown_files: scanned.unknown_files,
    })
}

/// 执行 `verify` 子命令。
pub fn verify_mod_quarantine_delta_patch_store_cli(
    opts: &ModQuarantineDeltaPatchStoreVerifyOptions,
) -> Result<ModQuarantineDeltaPatchStoreVerifyReport, HubError> {
    let scanned = scan_store_dir(&opts.store_dir, "verify", opts.format)?;
    let require_chain = opts.require_chain || opts.strict;
    let require_active = opts.require_active || opts.strict;

    let mut file_checks = Vec::new();
    let mut store_issues = Vec::new();
    let mut residual_files = Vec::new();

    for f in &scanned.temp_files {
        residual_files.push(f.clone());
    }
    for f in &scanned.backup_files {
        residual_files.push(f.clone());
    }
    for f in &scanned.quarantine_files {
        residual_files.push(f.clone());
    }
    for f in &scanned.unknown_files {
        residual_files.push(f.clone());
    }
    residual_files.sort();

    if opts.strict && !residual_files.is_empty() {
        store_issues.push(format!(
            "strict mode rejects {} residual/quarantine/unknown file(s): {}",
            residual_files.len(),
            residual_files.join(", ")
        ));
    }

    // 校验 active 快照
    let mut active_snap: Option<ModQuarantineDeltaPatchSnapshot> = None;
    if scanned.active_exists {
        match read_and_validate_snapshot_file(&scanned.active_path) {
            Ok(snap) => {
                file_checks.push(ModQuarantineDeltaPatchStoreFileCheck {
                    role: String::from("active"),
                    path: MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME.to_owned(),
                    sequence: Some(snap.sequence),
                    status: ModQuarantineDeltaPatchStoreIntegrityStatus::Valid,
                    patch_id: Some(snap.patch_id.clone()),
                    content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                    issues: Vec::new(),
                });
                active_snap = Some(snap);
            }
            Err(err) => {
                file_checks.push(ModQuarantineDeltaPatchStoreFileCheck {
                    role: String::from("active"),
                    path: MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME.to_owned(),
                    sequence: None,
                    status: ModQuarantineDeltaPatchStoreIntegrityStatus::Invalid,
                    patch_id: None,
                    content_blake3_hex: None,
                    issues: vec![err],
                });
            }
        }
    } else if require_active {
        store_issues.push(String::from(
            "active snapshot file is missing (required by --require-active / --strict)",
        ));
    }

    // 校验所有 history 快照
    let mut valid_history: Vec<ModQuarantineDeltaPatchSnapshot> = Vec::new();
    let mut workspace_ids: BTreeSet<String> = BTreeSet::new();
    if let Some(a) = &active_snap {
        workspace_ids.insert(a.workspace_id.clone());
    }

    for (seq, file_name, path, _) in &scanned.history_files {
        let rel = format!("{MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME}/{file_name}");
        match read_and_validate_snapshot_file(path) {
            Ok(snap) => {
                let mut issues = Vec::new();
                if snap.sequence != *seq {
                    issues.push(format!(
                        "filename sequence {seq} does not match snapshot sequence {}",
                        snap.sequence
                    ));
                }
                let status = if issues.is_empty() {
                    workspace_ids.insert(snap.workspace_id.clone());
                    valid_history.push(snap.clone());
                    ModQuarantineDeltaPatchStoreIntegrityStatus::Valid
                } else {
                    ModQuarantineDeltaPatchStoreIntegrityStatus::Invalid
                };
                file_checks.push(ModQuarantineDeltaPatchStoreFileCheck {
                    role: String::from("history"),
                    path: rel,
                    sequence: Some(*seq),
                    status,
                    patch_id: Some(snap.patch_id),
                    content_blake3_hex: Some(snap.content_blake3_hex),
                    issues,
                });
            }
            Err(err) => {
                file_checks.push(ModQuarantineDeltaPatchStoreFileCheck {
                    role: String::from("history"),
                    path: rel,
                    sequence: Some(*seq),
                    status: ModQuarantineDeltaPatchStoreIntegrityStatus::Invalid,
                    patch_id: None,
                    content_blake3_hex: None,
                    issues: vec![err],
                });
            }
        }
    }

    if workspace_ids.len() > 1 {
        let ids: Vec<&str> = workspace_ids.iter().map(String::as_str).collect();
        store_issues.push(format!(
            "inconsistent workspace_id across store snapshots: {}",
            ids.join(", ")
        ));
    }

    // 校验历史序号连续性与哈希链
    for pair in valid_history.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        if opts.require_contiguous_sequence && curr.sequence != prev.sequence.saturating_add(1) {
            store_issues.push(format!(
                "non-contiguous history sequence: seq {} followed by seq {}",
                prev.sequence, curr.sequence
            ));
        }
        if require_chain {
            match curr.previous_snapshot_blake3_hex.as_deref() {
                Some(link) if link == prev.content_blake3_hex => {}
                Some(link) => {
                    store_issues.push(format!(
                        "hash chain broken at seq {}: previous_snapshot_blake3_hex '{}' != seq {} content_blake3_hex '{}'",
                        curr.sequence, link, prev.sequence, prev.content_blake3_hex
                    ));
                }
                None => {
                    store_issues.push(format!(
                        "hash chain missing at seq {}: previous_snapshot_blake3_hex is None (expected seq {} content_blake3_hex '{}')",
                        curr.sequence, prev.sequence, prev.content_blake3_hex
                    ));
                }
            }
        }
    }

    // 若同时存在 active 与 history，校验 active 与最新 history 一致
    if let (Some(active), Some(latest)) = (&active_snap, valid_history.last())
        && active.content_blake3_hex != latest.content_blake3_hex
    {
        store_issues.push(format!(
            "active snapshot (seq {}, digest {}) does not match latest history snapshot (seq {}, digest {})",
            active.sequence, active.content_blake3_hex, latest.sequence, latest.content_blake3_hex
        ));
    }

    let checked_files = file_checks.len();
    let valid_files = file_checks
        .iter()
        .filter(|c| c.status == ModQuarantineDeltaPatchStoreIntegrityStatus::Valid)
        .count();
    let invalid_files = checked_files.saturating_sub(valid_files);
    let ok = invalid_files == 0 && store_issues.is_empty();

    Ok(ModQuarantineDeltaPatchStoreVerifyReport {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        action: String::from("verify"),
        store_dir: opts.store_dir.display().to_string(),
        ok,
        strict: opts.strict,
        require_active,
        require_contiguous_sequence: opts.require_contiguous_sequence,
        require_chain,
        checked_files,
        valid_files,
        invalid_files,
        file_checks,
        store_issues,
        residual_files,
    })
}

fn resolve_diff_endpoint(
    store_dir: &Path,
    scanned: &ScannedStore,
    spec: &str,
    format: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<(String, ModQuarantineDeltaPatchSnapshot), HubError> {
    if spec == "active" {
        if !scanned.active_exists {
            return Err(io_format_error(
                "ACTIVE_NOT_FOUND",
                "diff",
                "active snapshot does not exist in store",
                format,
            ));
        }
        let snap = read_and_validate_snapshot_file(&scanned.active_path).map_err(|e| {
            verify_failed_error(
                "SNAPSHOT_INTEGRITY_ERROR",
                "diff",
                &format!("active snapshot failed verification: {e}"),
                format,
            )
        })?;
        return Ok((String::from("active"), snap));
    }

    if let Ok(seq) = spec.parse::<u64>() {
        if seq == 0 {
            return Err(io_format_error(
                "INVALID_SEQUENCE",
                "diff",
                "sequence number must be >= 1",
                format,
            ));
        }
        let Some((_, file_name, path, _)) =
            scanned.history_files.iter().find(|(s, _, _, _)| *s == seq)
        else {
            return Err(io_format_error(
                "SEQUENCE_NOT_FOUND",
                "diff",
                &format!("history sequence {seq} not found in store"),
                format,
            ));
        };
        let snap = read_and_validate_snapshot_file(path).map_err(|e| {
            verify_failed_error(
                "SNAPSHOT_INTEGRITY_ERROR",
                "diff",
                &format!("history sequence {seq} failed verification: {e}"),
                format,
            )
        })?;
        return Ok((
            format!("{MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME}/{file_name}"),
            snap,
        ));
    }

    let path = {
        let candidate = PathBuf::from(spec);
        if candidate.exists() {
            candidate
        } else {
            store_dir.join(spec)
        }
    };
    if !path.is_file() {
        return Err(io_format_error(
            "ENDPOINT_NOT_FOUND",
            "diff",
            &format!("diff endpoint '{spec}' not found as sequence, 'active', or file path"),
            format,
        ));
    }
    let snap = read_and_validate_snapshot_file(&path).map_err(|e| {
        verify_failed_error(
            "SNAPSHOT_INTEGRITY_ERROR",
            "diff",
            &format!("snapshot '{}' failed verification: {e}", path.display()),
            format,
        )
    })?;
    Ok((path.display().to_string(), snap))
}

/// 执行 `diff` 子命令。
pub fn diff_mod_quarantine_delta_patch_store_cli(
    opts: &ModQuarantineDeltaPatchStoreDiffOptions,
) -> Result<ModQuarantineDeltaPatchStoreDiffReport, HubError> {
    let scanned = scan_store_dir(&opts.store_dir, "diff", opts.format)?;

    let (from_spec, to_spec) = match (&opts.from_spec, &opts.to_spec) {
        (Some(f), Some(t)) => (f.clone(), t.clone()),
        (Some(f), None) => (f.clone(), String::from("active")),
        (None, Some(t)) => {
            let Some((first_seq, _, _, _)) = scanned.history_files.first() else {
                return Err(io_format_error(
                    "INSUFFICIENT_HISTORY",
                    "diff",
                    "cannot infer --from because history is empty",
                    opts.format,
                ));
            };
            (first_seq.to_string(), t.clone())
        }
        (None, None) => {
            if scanned.history_files.len() < 2 {
                return Err(io_format_error(
                    "INSUFFICIENT_HISTORY",
                    "diff",
                    "default diff requires at least 2 history snapshots (or pass --from and --to)",
                    opts.format,
                ));
            }
            let len = scanned.history_files.len();
            (
                scanned.history_files[len - 2].0.to_string(),
                scanned.history_files[len - 1].0.to_string(),
            )
        }
    };

    let (from_source, from_snap) =
        resolve_diff_endpoint(&opts.store_dir, &scanned, &from_spec, opts.format)?;
    let (to_source, to_snap) =
        resolve_diff_endpoint(&opts.store_dir, &scanned, &to_spec, opts.format)?;

    let diff = compute_mod_quarantine_delta_patch_diff(&from_snap, &to_snap);
    let changed = !diff.entries.is_empty();
    let mut policy_violations = Vec::new();

    if opts.fail_on_change && changed {
        policy_violations.push(format!(
            "diff detected {} change(s) while --fail-on-change is enabled",
            diff.entries.len()
        ));
    }
    if opts.fail_on_policy_epoch_regression
        && to_snap.target_policy_epoch < to_snap.base_policy_epoch
    {
        policy_violations.push(format!(
            "target snapshot '{}' regresses policy_epoch {} -> {}",
            to_snap.patch_id, to_snap.base_policy_epoch, to_snap.target_policy_epoch
        ));
    }
    if opts.fail_on_policy_epoch_change && diff.entries.iter().any(|e| e.scope == "policy_epoch") {
        policy_violations.push(String::from(
            "policy_epoch transition changed while --fail-on-policy-epoch-change is enabled",
        ));
    }
    if opts.fail_on_locked_quarantine_change
        && to_snap
            .preflight_audit
            .findings
            .iter()
            .any(|f| f.code == "LOCKED_QUARANTINE_MUTATION")
    {
        policy_violations.push(format!(
            "target snapshot '{}' mutates locked quarantine entry",
            to_snap.patch_id
        ));
    }
    if opts.fail_on_permanent_blocklist_relaxation
        && to_snap
            .preflight_audit
            .findings
            .iter()
            .any(|f| f.code == "PERMANENT_BLOCKLIST_RELAXATION")
    {
        policy_violations.push(format!(
            "target snapshot '{}' relaxes or removes permanent blocklist rule",
            to_snap.patch_id
        ));
    }
    if opts.fail_on_protected_rule_change
        && (diff
            .entries
            .iter()
            .any(|e| e.scope == "protected_rule_delta")
            || !to_snap.protected_rule_deltas.is_empty())
    {
        policy_violations.push(String::from(
            "protected_rule_deltas modified while --fail-on-protected-rule-change is enabled",
        ));
    }
    if opts.fail_on_blocked
        && to_snap.preflight_audit.verdict == ModQuarantineDeltaPreflightVerdict::Blocked
    {
        policy_violations.push(format!(
            "target snapshot '{}' has Blocked preflight verdict",
            to_snap.patch_id
        ));
    }
    if let Some(max_deltas) = opts.max_deltas
        && to_snap.stats.total_changes > max_deltas
    {
        policy_violations.push(format!(
            "target snapshot '{}' total_changes {} exceeds --max-deltas {max_deltas}",
            to_snap.patch_id, to_snap.stats.total_changes
        ));
    }
    if let Some(max_findings) = opts.max_findings
        && to_snap.preflight_audit.findings.len() > max_findings
    {
        policy_violations.push(format!(
            "target snapshot '{}' findings {} exceeds --max-findings {max_findings}",
            to_snap.patch_id,
            to_snap.preflight_audit.findings.len()
        ));
    }

    Ok(ModQuarantineDeltaPatchStoreDiffReport {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        action: String::from("diff"),
        store_dir: opts.store_dir.display().to_string(),
        from_source,
        to_source,
        from_summary: from_snap.summary(),
        to_summary: to_snap.summary(),
        diff,
        changed,
        policy_ok: policy_violations.is_empty(),
        policy_violations,
    })
}

fn evaluate_audit_item(
    role: &str,
    path: String,
    snap: &ModQuarantineDeltaPatchSnapshot,
    opts: &ModQuarantineDeltaPatchStoreAuditOptions,
) -> ModQuarantineDeltaPatchStoreAuditItem {
    let mut violations = Vec::new();

    match snap.preflight_audit.verdict {
        ModQuarantineDeltaPreflightVerdict::Approved => {}
        ModQuarantineDeltaPreflightVerdict::Warning => {
            if !opts.allow_warning {
                violations.push(String::from(
                    "preflight verdict is Warning (pass --allow-warning to permit)",
                ));
            }
        }
        ModQuarantineDeltaPreflightVerdict::Blocked => {
            if !opts.allow_blocked {
                violations.push(String::from(
                    "preflight verdict is Blocked (pass --allow-blocked to permit)",
                ));
            }
        }
    }

    if snap.target_policy_epoch < snap.base_policy_epoch && !opts.allow_policy_epoch_regression {
        violations.push(format!(
            "policy_epoch regression {} -> {} is forbidden",
            snap.base_policy_epoch, snap.target_policy_epoch
        ));
    }
    if snap.stats.policy_epoch_changed && !opts.allow_policy_epoch_change {
        violations.push(format!(
            "policy_epoch change {} -> {} is forbidden (pass --allow-policy-epoch-change)",
            snap.base_policy_epoch, snap.target_policy_epoch
        ));
    }
    if snap
        .preflight_audit
        .findings
        .iter()
        .any(|f| f.code == "LOCKED_QUARANTINE_MUTATION")
        && !opts.allow_locked_quarantine_change
    {
        violations.push(String::from(
            "locked quarantine entry mutation is forbidden (pass --allow-locked-quarantine-change)",
        ));
    }
    if snap
        .preflight_audit
        .findings
        .iter()
        .any(|f| f.code == "PERMANENT_BLOCKLIST_RELAXATION")
        && !opts.allow_permanent_blocklist_relaxation
    {
        violations.push(String::from(
            "permanent blocklist rule relaxation is forbidden (pass --allow-permanent-blocklist-relaxation)",
        ));
    }
    if !snap.protected_rule_deltas.is_empty() && !opts.allow_protected_rule_change {
        violations.push(format!(
            "protected_rule_deltas ({} change(s)) is forbidden (pass --allow-protected-rule-change)",
            snap.protected_rule_deltas.len()
        ));
    }
    if opts.require_approval_notes && snap.approval_notes.is_empty() {
        violations.push(String::from(
            "approval_notes is empty while --require-approval-notes is enabled",
        ));
    }
    if let Some(max_deltas) = opts.max_deltas
        && snap.stats.total_changes > max_deltas
    {
        violations.push(format!(
            "total_changes {} exceeds --max-deltas {max_deltas}",
            snap.stats.total_changes
        ));
    }
    if let Some(max_findings) = opts.max_findings
        && snap.preflight_audit.findings.len() > max_findings
    {
        violations.push(format!(
            "finding_count {} exceeds --max-findings {max_findings}",
            snap.preflight_audit.findings.len()
        ));
    }

    let passed = violations.is_empty();
    ModQuarantineDeltaPatchStoreAuditItem {
        role: role.to_owned(),
        path,
        sequence: snap.sequence,
        patch_id: snap.patch_id.clone(),
        workspace_id: snap.workspace_id.clone(),
        verdict: snap.preflight_audit.verdict,
        total_changes: snap.stats.total_changes,
        finding_count: snap.preflight_audit.findings.len(),
        passed,
        violations,
    }
}

/// 执行 `audit` 子命令。
pub fn audit_mod_quarantine_delta_patch_store_cli(
    opts: &ModQuarantineDeltaPatchStoreAuditOptions,
) -> Result<ModQuarantineDeltaPatchStoreAuditReport, HubError> {
    let scanned = scan_store_dir(&opts.store_dir, "audit", opts.format)?;
    let mut items = Vec::new();
    let mut store_violations = Vec::new();

    if opts.strict {
        if !scanned.active_exists {
            store_violations.push(String::from("strict audit requires active snapshot"));
        }
        if !scanned.quarantine_files.is_empty() {
            store_violations.push(format!(
                "strict audit rejects {} quarantine file(s)",
                scanned.quarantine_files.len()
            ));
        }
        if !scanned.temp_files.is_empty() || !scanned.backup_files.is_empty() {
            store_violations.push(format!(
                "strict audit rejects residual temp/backup files ({} temp, {} backup)",
                scanned.temp_files.len(),
                scanned.backup_files.len()
            ));
        }
    }

    if scanned.active_exists {
        let snap = read_and_validate_snapshot_file(&scanned.active_path).map_err(|e| {
            verify_failed_error(
                "ACTIVE_INTEGRITY_ERROR",
                "audit",
                &format!("active snapshot failed verification before audit: {e}"),
                opts.format,
            )
        })?;
        items.push(evaluate_audit_item(
            "active",
            MOD_QUARANTINE_DELTA_PATCH_ACTIVE_FILE_NAME.to_owned(),
            &snap,
            opts,
        ));
    }

    for (seq, file_name, path, _) in &scanned.history_files {
        let rel = format!("{MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME}/{file_name}");
        let snap = read_and_validate_snapshot_file(path).map_err(|e| {
            verify_failed_error(
                "HISTORY_INTEGRITY_ERROR",
                "audit",
                &format!("history snapshot '{rel}' failed verification before audit: {e}"),
                opts.format,
            )
        })?;
        if snap.sequence != *seq {
            return Err(verify_failed_error(
                "HISTORY_SEQUENCE_MISMATCH",
                "audit",
                &format!(
                    "history file '{rel}' sequence {seq} != snapshot sequence {}",
                    snap.sequence
                ),
                opts.format,
            ));
        }
        items.push(evaluate_audit_item("history", rel, &snap, opts));
    }

    if items.is_empty() {
        store_violations.push(String::from(
            "no active or history snapshots found to audit",
        ));
    }

    let audited_count = items.len();
    let passed_count = items.iter().filter(|i| i.passed).count();
    let failed_count = audited_count.saturating_sub(passed_count);
    let ok = failed_count == 0 && store_violations.is_empty();

    Ok(ModQuarantineDeltaPatchStoreAuditReport {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        action: String::from("audit"),
        store_dir: opts.store_dir.display().to_string(),
        ok,
        strict: opts.strict,
        audited_count,
        passed_count,
        failed_count,
        items,
        store_violations,
    })
}

/// 执行 `prune` 子命令。
pub fn prune_mod_quarantine_delta_patch_store_cli(
    opts: &ModQuarantineDeltaPatchStorePruneOptions,
) -> Result<ModQuarantineDeltaPatchStorePruneReport, HubError> {
    if opts.keep_history > MOD_QUARANTINE_DELTA_PATCH_MAX_HISTORY_LIMIT {
        return Err(io_format_error(
            "INVALID_KEEP_HISTORY",
            "prune",
            &format!(
                "--keep-history {} exceeds max {MOD_QUARANTINE_DELTA_PATCH_MAX_HISTORY_LIMIT}",
                opts.keep_history
            ),
            opts.format,
        ));
    }
    if opts.keep_quarantine > MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(io_format_error(
            "INVALID_KEEP_QUARANTINE",
            "prune",
            &format!(
                "--keep-quarantine {} exceeds max {MOD_QUARANTINE_DELTA_PATCH_MAX_QUARANTINE_LIMIT}",
                opts.keep_quarantine
            ),
            opts.format,
        ));
    }

    let scanned = scan_store_dir(&opts.store_dir, "prune", opts.format)?;
    let active_protected_sequence = if scanned.active_exists {
        read_and_validate_snapshot_file(&scanned.active_path)
            .ok()
            .map(|s| s.sequence)
    } else {
        None
    };

    let mut candidate_files: Vec<String> = Vec::new();
    let mut skipped_files: Vec<String> = Vec::new();
    let mut to_delete: Vec<(String, PathBuf)> = Vec::new();

    // 历史快照裁剪（保留最新 keep_history 份，并保护 active 对应的 seq）
    if scanned.history_files.len() > opts.keep_history {
        let excess = scanned.history_files.len() - opts.keep_history;
        for (seq, file_name, path, _) in scanned.history_files.iter().take(excess) {
            let rel = format!("{MOD_QUARANTINE_DELTA_PATCH_HISTORY_DIR_NAME}/{file_name}");
            if active_protected_sequence == Some(*seq) {
                skipped_files.push(format!("{rel} (protected by active snapshot)"));
            } else {
                candidate_files.push(rel.clone());
                to_delete.push((rel, path.clone()));
            }
        }
    }

    // 隔离区文件裁剪（保留字典序最新 keep_quarantine 份）
    if scanned.quarantine_files.len() > opts.keep_quarantine {
        let excess = scanned.quarantine_files.len() - opts.keep_quarantine;
        for rel in scanned.quarantine_files.iter().take(excess) {
            candidate_files.push(rel.clone());
            to_delete.push((rel.clone(), opts.store_dir.join(rel)));
        }
    }

    if opts.remove_temp {
        for rel in &scanned.temp_files {
            candidate_files.push(rel.clone());
            to_delete.push((rel.clone(), opts.store_dir.join(rel)));
        }
    }
    if opts.remove_backup {
        for rel in &scanned.backup_files {
            candidate_files.push(rel.clone());
            to_delete.push((rel.clone(), opts.store_dir.join(rel)));
        }
    }

    candidate_files.sort();
    skipped_files.sort();

    let mut deleted_files = Vec::new();
    if !opts.dry_run {
        for (rel, full_path) in to_delete {
            fs::remove_file(&full_path).map_err(|e| {
                io_format_error(
                    "PRUNE_DELETE_ERROR",
                    "prune",
                    &format!("failed to remove '{}': {e}", full_path.display()),
                    opts.format,
                )
            })?;
            deleted_files.push(rel);
        }
        deleted_files.sort();
    }

    Ok(ModQuarantineDeltaPatchStorePruneReport {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
        action: String::from("prune"),
        store_dir: opts.store_dir.display().to_string(),
        dry_run: opts.dry_run,
        keep_history: opts.keep_history,
        keep_quarantine: opts.keep_quarantine,
        remove_temp: opts.remove_temp,
        remove_backup: opts.remove_backup,
        active_protected_sequence,
        candidate_files,
        deleted_files,
        skipped_files,
    })
}

// ============================================================================
// CLI 入口与参数解析
// ============================================================================

/// 返回 `mod-quarantine-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn mod_quarantine_delta_patch_store_usage_text() -> &'static str {
    concat!(
        "Usage:\n",
        "  unbound-engine-hub mod-quarantine-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub mod-quarantine-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub mod-quarantine-delta-patch-store diff (<store_dir> | --store <store_dir>) [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-change] [--fail-on-policy-epoch-regression] [--fail-on-policy-epoch-change] [--fail-on-locked-quarantine-change] [--fail-on-permanent-blocklist-relaxation] [--fail-on-protected-rule-change] [--fail-on-blocked] [--max-deltas <n>] [--max-findings <n>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub mod-quarantine-delta-patch-store audit (<store_dir> | --store <store_dir>) [--strict] [--allow-warning] [--allow-blocked] [--allow-policy-epoch-regression] [--allow-policy-epoch-change] [--allow-locked-quarantine-change] [--allow-permanent-blocklist-relaxation] [--allow-protected-rule-change] [--require-approval-notes] [--max-deltas <n>] [--max-findings <n>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub mod-quarantine-delta-patch-store prune (<store_dir> | --store <store_dir>) [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]"
    )
}

/// 运行 `mod-quarantine-delta-patch-store` CLI 子命令。
pub fn run_mod_quarantine_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let default_fmt = detect_requested_format(args);
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h" | "help") {
        return Ok(mod_quarantine_delta_patch_store_usage_text().to_owned());
    }

    let action = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(mod_quarantine_delta_patch_store_usage_text().to_owned());
    }

    match action {
        "inspect" => {
            let opts = parse_inspect_args(rest, default_fmt)?;
            let report = inspect_mod_quarantine_delta_patch_store_cli(&opts)?;
            let rendered = render_inspect_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "inspect", opts.format)?;
            Ok(rendered)
        }
        "verify" => {
            let opts = parse_verify_args(rest, default_fmt)?;
            let report = verify_mod_quarantine_delta_patch_store_cli(&opts)?;
            let rendered = render_verify_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "verify", opts.format)?;
            if !report.ok {
                return Err(HubError::ModQuarantineDeltaPatchStoreVerifyFailed {
                    code: "MOD_QUARANTINE_DELTA_PATCH_STORE_VERIFY_FAILED",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "diff" => {
            let opts = parse_diff_args(rest, default_fmt)?;
            let report = diff_mod_quarantine_delta_patch_store_cli(&opts)?;
            let rendered = render_diff_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "diff", opts.format)?;
            if !report.policy_ok {
                return Err(HubError::ModQuarantineDeltaPatchStoreAuditViolation {
                    code: "MOD_QUARANTINE_DELTA_PATCH_STORE_DIFF_POLICY_VIOLATION",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "audit" => {
            let opts = parse_audit_args(rest, default_fmt)?;
            let report = audit_mod_quarantine_delta_patch_store_cli(&opts)?;
            let rendered = render_audit_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "audit", opts.format)?;
            if !report.ok {
                return Err(HubError::ModQuarantineDeltaPatchStoreAuditViolation {
                    code: "MOD_QUARANTINE_DELTA_PATCH_STORE_AUDIT_VIOLATION",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "prune" => {
            let opts = parse_prune_args(rest, default_fmt)?;
            let report = prune_mod_quarantine_delta_patch_store_cli(&opts)?;
            let rendered = render_prune_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "prune", opts.format)?;
            Ok(rendered)
        }
        other => Err(io_format_error(
            "UNKNOWN_ACTION",
            other,
            &format!(
                "unknown subcommand action '{other}' (expected inspect|verify|diff|audit|prune)"
            ),
            default_fmt,
        )),
    }
}

fn detect_requested_format(args: &[String]) -> ModQuarantineDeltaPatchStoreOutputFormat {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => return ModQuarantineDeltaPatchStoreOutputFormat::Json,
            "--ron" => return ModQuarantineDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(next) = args.get(i + 1) {
                    if next == "json" {
                        return ModQuarantineDeltaPatchStoreOutputFormat::Json;
                    }
                    if next == "ron" {
                        return ModQuarantineDeltaPatchStoreOutputFormat::Ron;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    ModQuarantineDeltaPatchStoreOutputFormat::Text
}

fn parse_format_value(
    raw: &str,
    action: &str,
    fallback: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<ModQuarantineDeltaPatchStoreOutputFormat, HubError> {
    match raw {
        "text" => Ok(ModQuarantineDeltaPatchStoreOutputFormat::Text),
        "json" => Ok(ModQuarantineDeltaPatchStoreOutputFormat::Json),
        "ron" => Ok(ModQuarantineDeltaPatchStoreOutputFormat::Ron),
        other => Err(io_format_error(
            "INVALID_FORMAT",
            action,
            &format!("unsupported --format '{other}' (expected text|json|ron)"),
            fallback,
        )),
    }
}

fn parse_usize_arg(
    raw: &str,
    flag: &str,
    action: &str,
    fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        io_format_error(
            "INVALID_NUMBER",
            action,
            &format!("invalid integer '{raw}' for {flag}"),
            fmt,
        )
    })
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    action: &str,
    fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| {
        io_format_error(
            "MISSING_ARG_VALUE",
            action,
            &format!("missing value for {flag}"),
            fmt,
        )
    })
}

fn require_store_dir(
    store_dir: Option<PathBuf>,
    action: &str,
    fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<PathBuf, HubError> {
    store_dir.ok_or_else(|| {
        io_format_error(
            "MISSING_STORE_DIR",
            action,
            "missing required <store_dir> (or --store <store_dir>)",
            fmt,
        )
    })
}

fn parse_inspect_args(
    args: &[String],
    default_fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<ModQuarantineDeltaPatchStoreInspectOptions, HubError> {
    let mut store_dir = None;
    let mut format = ModQuarantineDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    "inspect",
                    default_fmt,
                )?));
            }
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", "inspect", default_fmt)?;
                format = parse_format_value(v, "inspect", default_fmt)?;
            }
            "--json" => format = ModQuarantineDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModQuarantineDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    "inspect",
                    default_fmt,
                )?));
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARG",
                    "inspect",
                    &format!("unexpected argument '{other}'"),
                    default_fmt,
                ));
            }
        }
        i += 1;
    }
    Ok(ModQuarantineDeltaPatchStoreInspectOptions {
        store_dir: require_store_dir(store_dir, "inspect", default_fmt)?,
        format,
        out_path,
    })
}

fn parse_verify_args(
    args: &[String],
    default_fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<ModQuarantineDeltaPatchStoreVerifyOptions, HubError> {
    let mut store_dir = None;
    let mut strict = false;
    let mut require_active = false;
    let mut require_contiguous_sequence = false;
    let mut require_chain = false;
    let mut format = ModQuarantineDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    "verify",
                    default_fmt,
                )?));
            }
            "--strict" => strict = true,
            "--require-active" => require_active = true,
            "--require-contiguous-sequence" => require_contiguous_sequence = true,
            "--require-chain" => require_chain = true,
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", "verify", default_fmt)?;
                format = parse_format_value(v, "verify", default_fmt)?;
            }
            "--json" => format = ModQuarantineDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModQuarantineDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    "verify",
                    default_fmt,
                )?));
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARG",
                    "verify",
                    &format!("unexpected argument '{other}'"),
                    default_fmt,
                ));
            }
        }
        i += 1;
    }
    Ok(ModQuarantineDeltaPatchStoreVerifyOptions {
        store_dir: require_store_dir(store_dir, "verify", default_fmt)?,
        strict,
        require_active,
        require_contiguous_sequence,
        require_chain,
        format,
        out_path,
    })
}

fn parse_diff_args(
    args: &[String],
    default_fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<ModQuarantineDeltaPatchStoreDiffOptions, HubError> {
    let mut store_dir = None;
    let mut from_spec = None;
    let mut to_spec = None;
    let mut fail_on_change = false;
    let mut fail_on_policy_epoch_regression = false;
    let mut fail_on_policy_epoch_change = false;
    let mut fail_on_locked_quarantine_change = false;
    let mut fail_on_permanent_blocklist_relaxation = false;
    let mut fail_on_protected_rule_change = false;
    let mut fail_on_blocked = false;
    let mut max_deltas = None;
    let mut max_findings = None;
    let mut format = ModQuarantineDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    "diff",
                    default_fmt,
                )?));
            }
            "--from" => {
                from_spec =
                    Some(next_arg_value(args, &mut i, "--from", "diff", default_fmt)?.to_owned());
            }
            "--to" => {
                to_spec =
                    Some(next_arg_value(args, &mut i, "--to", "diff", default_fmt)?.to_owned());
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-policy-epoch-regression" => fail_on_policy_epoch_regression = true,
            "--fail-on-policy-epoch-change" => fail_on_policy_epoch_change = true,
            "--fail-on-locked-quarantine-change" => fail_on_locked_quarantine_change = true,
            "--fail-on-permanent-blocklist-relaxation" => {
                fail_on_permanent_blocklist_relaxation = true;
            }
            "--fail-on-protected-rule-change" => fail_on_protected_rule_change = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--max-deltas" => {
                let v = next_arg_value(args, &mut i, "--max-deltas", "diff", default_fmt)?;
                max_deltas = Some(parse_usize_arg(v, "--max-deltas", "diff", default_fmt)?);
            }
            "--max-findings" => {
                let v = next_arg_value(args, &mut i, "--max-findings", "diff", default_fmt)?;
                max_findings = Some(parse_usize_arg(v, "--max-findings", "diff", default_fmt)?);
            }
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", "diff", default_fmt)?;
                format = parse_format_value(v, "diff", default_fmt)?;
            }
            "--json" => format = ModQuarantineDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModQuarantineDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    "diff",
                    default_fmt,
                )?));
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARG",
                    "diff",
                    &format!("unexpected argument '{other}'"),
                    default_fmt,
                ));
            }
        }
        i += 1;
    }
    Ok(ModQuarantineDeltaPatchStoreDiffOptions {
        store_dir: require_store_dir(store_dir, "diff", default_fmt)?,
        from_spec,
        to_spec,
        fail_on_change,
        fail_on_policy_epoch_regression,
        fail_on_policy_epoch_change,
        fail_on_locked_quarantine_change,
        fail_on_permanent_blocklist_relaxation,
        fail_on_protected_rule_change,
        fail_on_blocked,
        max_deltas,
        max_findings,
        format,
        out_path,
    })
}

fn parse_audit_args(
    args: &[String],
    default_fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<ModQuarantineDeltaPatchStoreAuditOptions, HubError> {
    let mut store_dir = None;
    let mut strict = false;
    let mut allow_warning = false;
    let mut allow_blocked = false;
    let mut allow_policy_epoch_regression = false;
    let mut allow_policy_epoch_change = false;
    let mut allow_locked_quarantine_change = false;
    let mut allow_permanent_blocklist_relaxation = false;
    let mut allow_protected_rule_change = false;
    let mut require_approval_notes = false;
    let mut max_deltas = None;
    let mut max_findings = None;
    let mut format = ModQuarantineDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    "audit",
                    default_fmt,
                )?));
            }
            "--strict" => strict = true,
            "--allow-warning" => allow_warning = true,
            "--allow-blocked" => allow_blocked = true,
            "--allow-policy-epoch-regression" => allow_policy_epoch_regression = true,
            "--allow-policy-epoch-change" => allow_policy_epoch_change = true,
            "--allow-locked-quarantine-change" => allow_locked_quarantine_change = true,
            "--allow-permanent-blocklist-relaxation" => {
                allow_permanent_blocklist_relaxation = true;
            }
            "--allow-protected-rule-change" => allow_protected_rule_change = true,
            "--require-approval-notes" => require_approval_notes = true,
            "--max-deltas" => {
                let v = next_arg_value(args, &mut i, "--max-deltas", "audit", default_fmt)?;
                max_deltas = Some(parse_usize_arg(v, "--max-deltas", "audit", default_fmt)?);
            }
            "--max-findings" => {
                let v = next_arg_value(args, &mut i, "--max-findings", "audit", default_fmt)?;
                max_findings = Some(parse_usize_arg(v, "--max-findings", "audit", default_fmt)?);
            }
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", "audit", default_fmt)?;
                format = parse_format_value(v, "audit", default_fmt)?;
            }
            "--json" => format = ModQuarantineDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModQuarantineDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    "audit",
                    default_fmt,
                )?));
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARG",
                    "audit",
                    &format!("unexpected argument '{other}'"),
                    default_fmt,
                ));
            }
        }
        i += 1;
    }
    Ok(ModQuarantineDeltaPatchStoreAuditOptions {
        store_dir: require_store_dir(store_dir, "audit", default_fmt)?,
        strict,
        allow_warning,
        allow_blocked,
        allow_policy_epoch_regression,
        allow_policy_epoch_change,
        allow_locked_quarantine_change,
        allow_permanent_blocklist_relaxation,
        allow_protected_rule_change,
        require_approval_notes,
        max_deltas,
        max_findings,
        format,
        out_path,
    })
}

fn parse_prune_args(
    args: &[String],
    default_fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<ModQuarantineDeltaPatchStorePruneOptions, HubError> {
    let mut store_dir = None;
    let mut keep_history = MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut keep_quarantine = MOD_QUARANTINE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut remove_temp = false;
    let mut remove_backup = false;
    let mut dry_run = true;
    let mut format = ModQuarantineDeltaPatchStoreOutputFormat::Text;
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--store",
                    "prune",
                    default_fmt,
                )?));
            }
            "--keep-history" | "--max-history" => {
                let flag = args[i].clone();
                let v = next_arg_value(args, &mut i, &flag, "prune", default_fmt)?;
                keep_history = parse_usize_arg(v, &flag, "prune", default_fmt)?;
            }
            "--keep-quarantine" | "--max-quarantine" => {
                let flag = args[i].clone();
                let v = next_arg_value(args, &mut i, &flag, "prune", default_fmt)?;
                keep_quarantine = parse_usize_arg(v, &flag, "prune", default_fmt)?;
            }
            "--remove-temp" | "--clean-tmp" => remove_temp = true,
            "--remove-backup" => remove_backup = true,
            "--apply" => dry_run = false,
            "--dry-run" => dry_run = true,
            "--format" => {
                let v = next_arg_value(args, &mut i, "--format", "prune", default_fmt)?;
                format = parse_format_value(v, "prune", default_fmt)?;
            }
            "--json" => format = ModQuarantineDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModQuarantineDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    args,
                    &mut i,
                    "--out",
                    "prune",
                    default_fmt,
                )?));
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARG",
                    "prune",
                    &format!("unexpected argument '{other}'"),
                    default_fmt,
                ));
            }
        }
        i += 1;
    }
    Ok(ModQuarantineDeltaPatchStorePruneOptions {
        store_dir: require_store_dir(store_dir, "prune", default_fmt)?,
        keep_history,
        keep_quarantine,
        remove_temp,
        remove_backup,
        dry_run,
        format,
        out_path,
    })
}

// ============================================================================
// 原子落盘与结构化错误构建
// ============================================================================

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create parent dir '{}': {e}", parent.display()))?;
    }
    let seq = ATOMIC_OUT_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("report"));
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));
    let mut file = fs::File::create(&tmp_path)
        .map_err(|e| format!("failed to create temp file '{}': {e}", tmp_path.display()))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("failed to write temp file '{}': {e}", tmp_path.display())
        })?;
    drop(file);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to rename '{}' -> '{}': {e}",
            tmp_path.display(),
            path.display()
        )
    })
}

fn write_optional_out(
    out_path: Option<&Path>,
    rendered: &str,
    action: &str,
    format: ModQuarantineDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if let Some(path) = out_path {
        atomic_write_text(path, rendered)
            .map_err(|e| io_format_error("OUT_WRITE_ERROR", action, &e, format))?;
    }
    Ok(())
}

fn format_error_payload(
    code: &str,
    action: &str,
    message: &str,
    format: ModQuarantineDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        ModQuarantineDeltaPatchStoreOutputFormat::Text => {
            format!("[{code}] mod-quarantine-delta-patch-store {action}: {message}")
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Json => format!(
            "{{\"schema_version\":{MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\"ok\":false,\"action\":\"{}\",\"code\":\"{}\",\"error\":\"{}\"}}",
            escape_json(action),
            escape_json(code),
            escape_json(message)
        ),
        ModQuarantineDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    schema_version: {MOD_QUARANTINE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    ok: false,\n    action: \"{}\",\n    code: \"{}\",\n    error: \"{}\",\n)\n",
            escape_ron_str(action),
            escape_ron_str(code),
            escape_ron_str(message)
        ),
    }
}

fn io_format_error(
    code: &'static str,
    action: &str,
    message: &str,
    format: ModQuarantineDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModQuarantineDeltaPatchStoreIoOrFormatError {
        code,
        report: format_error_payload(code, action, message, format),
    }
}

fn verify_failed_error(
    code: &'static str,
    action: &str,
    message: &str,
    format: ModQuarantineDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::ModQuarantineDeltaPatchStoreVerifyFailed {
        code,
        report: format_error_payload(code, action, message, format),
    }
}

// ============================================================================
// 报告渲染（text / json / ron）
// ============================================================================

fn render_summary_json(out: &mut String, s: &ModQuarantineDeltaPatchSummary) {
    out.push('{');
    let _ = write!(out, "\"patch_id\":\"{}\",", escape_json(&s.patch_id));
    let _ = write!(out, "\"sequence\":{},", s.sequence);
    let _ = write!(
        out,
        "\"workspace_id\":\"{}\",",
        escape_json(&s.workspace_id)
    );
    let _ = write!(out, "\"base_revision\":{},", s.base_revision);
    let _ = write!(out, "\"target_revision\":{},", s.target_revision);
    let _ = write!(out, "\"base_policy_epoch\":{},", s.base_policy_epoch);
    let _ = write!(out, "\"target_policy_epoch\":{},", s.target_policy_epoch);
    let _ = write!(out, "\"total_changes\":{},", s.total_changes);
    let _ = write!(out, "\"verdict\":\"{}\",", s.verdict.as_str());
    let _ = write!(out, "\"finding_count\":{},", s.finding_count);
    let _ = write!(
        out,
        "\"payload_blake3_hex\":\"{}\",",
        escape_json(&s.payload_blake3_hex)
    );
    let _ = write!(
        out,
        "\"content_blake3_hex\":\"{}\",",
        escape_json(&s.content_blake3_hex)
    );
    out.push_str("\"previous_snapshot_blake3_hex\":");
    write_json_opt_str(out, s.previous_snapshot_blake3_hex.as_deref());
    out.push('}');
}

fn render_summary_ron(out: &mut String, indent: usize, s: &ModQuarantineDeltaPatchSummary) {
    push_indent(out, indent);
    let _ = writeln!(out, "patch_id: \"{}\",", escape_ron_str(&s.patch_id));
    push_indent(out, indent);
    let _ = writeln!(out, "sequence: {},", s.sequence);
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "workspace_id: \"{}\",",
        escape_ron_str(&s.workspace_id)
    );
    push_indent(out, indent);
    let _ = writeln!(out, "base_revision: {},", s.base_revision);
    push_indent(out, indent);
    let _ = writeln!(out, "target_revision: {},", s.target_revision);
    push_indent(out, indent);
    let _ = writeln!(out, "base_policy_epoch: {},", s.base_policy_epoch);
    push_indent(out, indent);
    let _ = writeln!(out, "target_policy_epoch: {},", s.target_policy_epoch);
    push_indent(out, indent);
    let _ = writeln!(out, "total_changes: {},", s.total_changes);
    push_indent(out, indent);
    let _ = writeln!(out, "verdict: {},", s.verdict.as_str());
    push_indent(out, indent);
    let _ = writeln!(out, "finding_count: {},", s.finding_count);
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "payload_blake3_hex: \"{}\",",
        escape_ron_str(&s.payload_blake3_hex)
    );
    push_indent(out, indent);
    let _ = writeln!(
        out,
        "content_blake3_hex: \"{}\",",
        escape_ron_str(&s.content_blake3_hex)
    );
    write_ron_opt_str_field(
        out,
        indent,
        "previous_snapshot_blake3_hex",
        s.previous_snapshot_blake3_hex.as_deref(),
    );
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

fn render_inspect_report(
    r: &ModQuarantineDeltaPatchStoreInspectReport,
    fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        ModQuarantineDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-quarantine-delta-patch-store inspect: {}",
                r.store_dir
            );
            let _ = writeln!(
                out,
                "  active: present={} status={}",
                r.active_present,
                r.active_status.as_str()
            );
            if let Some(s) = &r.active_summary {
                let _ = writeln!(
                    out,
                    "    patch_id={} seq={} workspace={} rev={}->{} epoch={}->{} changes={} verdict={} digest={}",
                    s.patch_id,
                    s.sequence,
                    s.workspace_id,
                    s.base_revision,
                    s.target_revision,
                    s.base_policy_epoch,
                    s.target_policy_epoch,
                    s.total_changes,
                    s.verdict.as_str(),
                    s.content_blake3_hex
                );
            }
            if let Some(err) = &r.active_error {
                let _ = writeln!(out, "    error: {err}");
            }
            let _ = writeln!(out, "  history_count: {}", r.history_items.len());
            for item in &r.history_items {
                let _ = writeln!(
                    out,
                    "    - {} seq={} status={} patch_id={} verdict={}",
                    item.file_name,
                    item.sequence,
                    item.status.as_str(),
                    item.patch_id.as_deref().unwrap_or("-"),
                    item.verdict
                        .map_or("-", ModQuarantineDeltaPreflightVerdict::as_str)
                );
            }
            let _ = writeln!(
                out,
                "  quarantine={} temp={} backup={} unknown={}",
                r.quarantine_files.len(),
                r.temp_files.len(),
                r.backup_files.len(),
                r.unknown_files.len()
            );
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"{}\",\"store_dir\":\"{}\",\"active_present\":{},\"active_status\":\"{}\",\"active_summary\":",
                r.schema_version,
                escape_json(&r.action),
                escape_json(&r.store_dir),
                r.active_present,
                r.active_status.as_str()
            );
            match &r.active_summary {
                Some(s) => render_summary_json(&mut out, s),
                None => out.push_str("null"),
            }
            out.push_str(",\"active_error\":");
            write_json_opt_str(&mut out, r.active_error.as_deref());
            out.push_str(",\"history_items\":[");
            for (idx, item) in r.history_items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"file_name\":\"{}\",\"sequence\":{},\"size_bytes\":{},\"status\":\"{}\",\"patch_id\":",
                    escape_json(&item.file_name),
                    item.sequence,
                    item.size_bytes,
                    item.status.as_str()
                );
                write_json_opt_str(&mut out, item.patch_id.as_deref());
                out.push_str(",\"workspace_id\":");
                write_json_opt_str(&mut out, item.workspace_id.as_deref());
                out.push_str(",\"verdict\":");
                write_json_opt_str(
                    &mut out,
                    item.verdict.map(ModQuarantineDeltaPreflightVerdict::as_str),
                );
                out.push_str(",\"total_changes\":");
                match item.total_changes {
                    Some(c) => {
                        let _ = write!(out, "{c}");
                    }
                    None => out.push_str("null"),
                }
                out.push_str(",\"content_blake3_hex\":");
                write_json_opt_str(&mut out, item.content_blake3_hex.as_deref());
                out.push_str(",\"previous_snapshot_blake3_hex\":");
                write_json_opt_str(&mut out, item.previous_snapshot_blake3_hex.as_deref());
                out.push_str(",\"error\":");
                write_json_opt_str(&mut out, item.error.as_deref());
                out.push('}');
            }
            out.push_str("],\"quarantine_files\":");
            write_json_string_list(&mut out, &r.quarantine_files);
            out.push_str(",\"temp_files\":");
            write_json_string_list(&mut out, &r.temp_files);
            out.push_str(",\"backup_files\":");
            write_json_string_list(&mut out, &r.backup_files);
            out.push_str(",\"unknown_files\":");
            write_json_string_list(&mut out, &r.unknown_files);
            out.push('}');
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", r.schema_version);
            let _ = writeln!(out, "    action: \"{}\",", escape_ron_str(&r.action));
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "    active_present: {},", r.active_present);
            let _ = writeln!(out, "    active_status: \"{}\",", r.active_status.as_str());
            match &r.active_summary {
                Some(s) => {
                    out.push_str("    active_summary: Some((\n");
                    render_summary_ron(&mut out, 2, s);
                    out.push_str("    )),\n");
                }
                None => out.push_str("    active_summary: None,\n"),
            }
            write_ron_opt_str_field(&mut out, 1, "active_error", r.active_error.as_deref());
            if r.history_items.is_empty() {
                out.push_str("    history_items: [],\n");
            } else {
                out.push_str("    history_items: [\n");
                for item in &r.history_items {
                    out.push_str("        (\n");
                    let _ = writeln!(
                        out,
                        "            file_name: \"{}\",",
                        escape_ron_str(&item.file_name)
                    );
                    let _ = writeln!(out, "            sequence: {},", item.sequence);
                    let _ = writeln!(out, "            size_bytes: {},", item.size_bytes);
                    let _ = writeln!(out, "            status: \"{}\",", item.status.as_str());
                    write_ron_opt_str_field(&mut out, 3, "patch_id", item.patch_id.as_deref());
                    write_ron_opt_str_field(
                        &mut out,
                        3,
                        "content_blake3_hex",
                        item.content_blake3_hex.as_deref(),
                    );
                    write_ron_opt_str_field(&mut out, 3, "error", item.error.as_deref());
                    out.push_str("        ),\n");
                }
                out.push_str("    ],\n");
            }
            write_ron_str_vec_field(&mut out, 1, "quarantine_files", &r.quarantine_files);
            write_ron_str_vec_field(&mut out, 1, "temp_files", &r.temp_files);
            write_ron_str_vec_field(&mut out, 1, "backup_files", &r.backup_files);
            write_ron_str_vec_field(&mut out, 1, "unknown_files", &r.unknown_files);
            out.push_str(")\n");
            out
        }
    }
}

fn render_verify_report(
    r: &ModQuarantineDeltaPatchStoreVerifyReport,
    fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        ModQuarantineDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-quarantine-delta-patch-store verify: {} ok={} checked={} valid={} invalid={}",
                r.store_dir, r.ok, r.checked_files, r.valid_files, r.invalid_files
            );
            for chk in &r.file_checks {
                let _ = writeln!(
                    out,
                    "  [{}] {} ({}) patch_id={}",
                    chk.status.as_str(),
                    chk.path,
                    chk.role,
                    chk.patch_id.as_deref().unwrap_or("-")
                );
                for issue in &chk.issues {
                    let _ = writeln!(out, "    - {issue}");
                }
            }
            for issue in &r.store_issues {
                let _ = writeln!(out, "  store_issue: {issue}");
            }
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"{}\",\"store_dir\":\"{}\",\"ok\":{},\"strict\":{},\"require_active\":{},\"require_contiguous_sequence\":{},\"require_chain\":{},\"checked_files\":{},\"valid_files\":{},\"invalid_files\":{},\"file_checks\":[",
                r.schema_version,
                escape_json(&r.action),
                escape_json(&r.store_dir),
                r.ok,
                r.strict,
                r.require_active,
                r.require_contiguous_sequence,
                r.require_chain,
                r.checked_files,
                r.valid_files,
                r.invalid_files
            );
            for (idx, chk) in r.file_checks.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"role\":\"{}\",\"path\":\"{}\",\"sequence\":",
                    escape_json(&chk.role),
                    escape_json(&chk.path)
                );
                match chk.sequence {
                    Some(s) => {
                        let _ = write!(out, "{s}");
                    }
                    None => out.push_str("null"),
                }
                let _ = write!(out, ",\"status\":\"{}\",\"patch_id\":", chk.status.as_str());
                write_json_opt_str(&mut out, chk.patch_id.as_deref());
                out.push_str(",\"content_blake3_hex\":");
                write_json_opt_str(&mut out, chk.content_blake3_hex.as_deref());
                out.push_str(",\"issues\":");
                write_json_string_list(&mut out, &chk.issues);
                out.push('}');
            }
            out.push_str("],\"store_issues\":");
            write_json_string_list(&mut out, &r.store_issues);
            out.push_str(",\"residual_files\":");
            write_json_string_list(&mut out, &r.residual_files);
            out.push('}');
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", r.schema_version);
            let _ = writeln!(out, "    action: \"{}\",", escape_ron_str(&r.action));
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "    ok: {},", r.ok);
            let _ = writeln!(out, "    strict: {},", r.strict);
            let _ = writeln!(out, "    require_active: {},", r.require_active);
            let _ = writeln!(
                out,
                "    require_contiguous_sequence: {},",
                r.require_contiguous_sequence
            );
            let _ = writeln!(out, "    require_chain: {},", r.require_chain);
            let _ = writeln!(out, "    checked_files: {},", r.checked_files);
            let _ = writeln!(out, "    valid_files: {},", r.valid_files);
            let _ = writeln!(out, "    invalid_files: {},", r.invalid_files);
            write_ron_str_vec_field(&mut out, 1, "store_issues", &r.store_issues);
            write_ron_str_vec_field(&mut out, 1, "residual_files", &r.residual_files);
            out.push_str(")\n");
            out
        }
    }
}

fn render_diff_report(
    r: &ModQuarantineDeltaPatchStoreDiffReport,
    fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        ModQuarantineDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-quarantine-delta-patch-store diff: {} -> {} changed={} policy_ok={} diff_blake3={}",
                r.from_source, r.to_source, r.changed, r.policy_ok, r.diff.diff_blake3_hex
            );
            for e in &r.diff.entries {
                let _ = writeln!(
                    out,
                    "  [{}] {}:{} ({} -> {})",
                    e.kind.as_str(),
                    e.scope,
                    e.key,
                    e.from_summary.as_deref().unwrap_or("-"),
                    e.to_summary.as_deref().unwrap_or("-")
                );
            }
            for v in &r.policy_violations {
                let _ = writeln!(out, "  violation: {v}");
            }
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"{}\",\"store_dir\":\"{}\",\"from_source\":\"{}\",\"to_source\":\"{}\",\"changed\":{},\"policy_ok\":{},\"from_summary\":",
                r.schema_version,
                escape_json(&r.action),
                escape_json(&r.store_dir),
                escape_json(&r.from_source),
                escape_json(&r.to_source),
                r.changed,
                r.policy_ok
            );
            render_summary_json(&mut out, &r.from_summary);
            out.push_str(",\"to_summary\":");
            render_summary_json(&mut out, &r.to_summary);
            let _ = write!(
                out,
                ",\"diff\":{{\"from_sequence\":{},\"to_sequence\":{},\"from_patch_id\":\"{}\",\"to_patch_id\":\"{}\",\"diff_blake3_hex\":\"{}\",\"entries\":[",
                r.diff.from_sequence,
                r.diff.to_sequence,
                escape_json(&r.diff.from_patch_id),
                escape_json(&r.diff.to_patch_id),
                escape_json(&r.diff.diff_blake3_hex)
            );
            for (idx, e) in r.diff.entries.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"scope\":\"{}\",\"key\":\"{}\",\"kind\":\"{}\",\"from_summary\":",
                    escape_json(&e.scope),
                    escape_json(&e.key),
                    e.kind.as_str()
                );
                write_json_opt_str(&mut out, e.from_summary.as_deref());
                out.push_str(",\"to_summary\":");
                write_json_opt_str(&mut out, e.to_summary.as_deref());
                out.push('}');
            }
            out.push_str("]},\"policy_violations\":");
            write_json_string_list(&mut out, &r.policy_violations);
            out.push('}');
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", r.schema_version);
            let _ = writeln!(out, "    action: \"{}\",", escape_ron_str(&r.action));
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(
                out,
                "    from_source: \"{}\",",
                escape_ron_str(&r.from_source)
            );
            let _ = writeln!(out, "    to_source: \"{}\",", escape_ron_str(&r.to_source));
            let _ = writeln!(out, "    changed: {},", r.changed);
            let _ = writeln!(out, "    policy_ok: {},", r.policy_ok);
            let _ = writeln!(
                out,
                "    diff_blake3_hex: \"{}\",",
                escape_ron_str(&r.diff.diff_blake3_hex)
            );
            let _ = writeln!(out, "    entry_count: {},", r.diff.entries.len());
            write_ron_str_vec_field(&mut out, 1, "policy_violations", &r.policy_violations);
            out.push_str(")\n");
            out
        }
    }
}

fn render_audit_report(
    r: &ModQuarantineDeltaPatchStoreAuditReport,
    fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        ModQuarantineDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-quarantine-delta-patch-store audit: {} ok={} audited={} passed={} failed={}",
                r.store_dir, r.ok, r.audited_count, r.passed_count, r.failed_count
            );
            for item in &r.items {
                let _ = writeln!(
                    out,
                    "  [{}] {} ({}) seq={} patch_id={} verdict={} changes={} findings={}",
                    if item.passed { "pass" } else { "fail" },
                    item.path,
                    item.role,
                    item.sequence,
                    item.patch_id,
                    item.verdict.as_str(),
                    item.total_changes,
                    item.finding_count
                );
                for v in &item.violations {
                    let _ = writeln!(out, "    - {v}");
                }
            }
            for v in &r.store_violations {
                let _ = writeln!(out, "  store_violation: {v}");
            }
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"{}\",\"store_dir\":\"{}\",\"ok\":{},\"strict\":{},\"audited_count\":{},\"passed_count\":{},\"failed_count\":{},\"items\":[",
                r.schema_version,
                escape_json(&r.action),
                escape_json(&r.store_dir),
                r.ok,
                r.strict,
                r.audited_count,
                r.passed_count,
                r.failed_count
            );
            for (idx, item) in r.items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"role\":\"{}\",\"path\":\"{}\",\"sequence\":{},\"patch_id\":\"{}\",\"workspace_id\":\"{}\",\"verdict\":\"{}\",\"total_changes\":{},\"finding_count\":{},\"passed\":{},\"violations\":",
                    escape_json(&item.role),
                    escape_json(&item.path),
                    item.sequence,
                    escape_json(&item.patch_id),
                    escape_json(&item.workspace_id),
                    item.verdict.as_str(),
                    item.total_changes,
                    item.finding_count,
                    item.passed
                );
                write_json_string_list(&mut out, &item.violations);
                out.push('}');
            }
            out.push_str("],\"store_violations\":");
            write_json_string_list(&mut out, &r.store_violations);
            out.push('}');
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", r.schema_version);
            let _ = writeln!(out, "    action: \"{}\",", escape_ron_str(&r.action));
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "    ok: {},", r.ok);
            let _ = writeln!(out, "    strict: {},", r.strict);
            let _ = writeln!(out, "    audited_count: {},", r.audited_count);
            let _ = writeln!(out, "    passed_count: {},", r.passed_count);
            let _ = writeln!(out, "    failed_count: {},", r.failed_count);
            write_ron_str_vec_field(&mut out, 1, "store_violations", &r.store_violations);
            out.push_str(")\n");
            out
        }
    }
}

fn render_prune_report(
    r: &ModQuarantineDeltaPatchStorePruneReport,
    fmt: ModQuarantineDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        ModQuarantineDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-quarantine-delta-patch-store prune: {} dry_run={} candidates={} deleted={} skipped={}",
                r.store_dir,
                r.dry_run,
                r.candidate_files.len(),
                r.deleted_files.len(),
                r.skipped_files.len()
            );
            for f in &r.candidate_files {
                let _ = writeln!(out, "  candidate: {f}");
            }
            for f in &r.deleted_files {
                let _ = writeln!(out, "  deleted: {f}");
            }
            for f in &r.skipped_files {
                let _ = writeln!(out, "  skipped: {f}");
            }
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::with_capacity(1024);
            let _ = write!(
                out,
                "{{\"schema_version\":{},\"action\":\"{}\",\"store_dir\":\"{}\",\"dry_run\":{},\"keep_history\":{},\"keep_quarantine\":{},\"remove_temp\":{},\"remove_backup\":{},\"active_protected_sequence\":",
                r.schema_version,
                escape_json(&r.action),
                escape_json(&r.store_dir),
                r.dry_run,
                r.keep_history,
                r.keep_quarantine,
                r.remove_temp,
                r.remove_backup
            );
            match r.active_protected_sequence {
                Some(seq) => {
                    let _ = write!(out, "{seq}");
                }
                None => out.push_str("null"),
            }
            out.push_str(",\"candidate_files\":");
            write_json_string_list(&mut out, &r.candidate_files);
            out.push_str(",\"deleted_files\":");
            write_json_string_list(&mut out, &r.deleted_files);
            out.push_str(",\"skipped_files\":");
            write_json_string_list(&mut out, &r.skipped_files);
            out.push('}');
            out
        }
        ModQuarantineDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::with_capacity(1024);
            out.push_str("(\n");
            let _ = writeln!(out, "    schema_version: {},", r.schema_version);
            let _ = writeln!(out, "    action: \"{}\",", escape_ron_str(&r.action));
            let _ = writeln!(out, "    store_dir: \"{}\",", escape_ron_str(&r.store_dir));
            let _ = writeln!(out, "    dry_run: {},", r.dry_run);
            let _ = writeln!(out, "    keep_history: {},", r.keep_history);
            let _ = writeln!(out, "    keep_quarantine: {},", r.keep_quarantine);
            let _ = writeln!(out, "    remove_temp: {},", r.remove_temp);
            let _ = writeln!(out, "    remove_backup: {},", r.remove_backup);
            match r.active_protected_sequence {
                Some(seq) => {
                    let _ = writeln!(out, "    active_protected_sequence: Some({seq}),");
                }
                None => out.push_str("    active_protected_sequence: None,\n"),
            }
            write_ron_str_vec_field(&mut out, 1, "candidate_files", &r.candidate_files);
            write_ron_str_vec_field(&mut out, 1, "deleted_files", &r.deleted_files);
            write_ron_str_vec_field(&mut out, 1, "skipped_files", &r.skipped_files);
            out.push_str(")\n");
            out
        }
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

    fn sample_entry(entry_id: &str, mod_id: &str, locked: bool) -> ModQuarantineDeltaEntryRecord {
        let mut versions = BTreeSet::new();
        versions.insert(String::from("1.0.0"));
        versions.insert(String::from("1.2.3-beta.1"));
        let mut tags = BTreeSet::new();
        tags.insert(String::from("security/review"));
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("ticket"), String::from("SEC-101"));
        ModQuarantineDeltaEntryRecord {
            entry_id: entry_id.to_owned(),
            mod_id: mod_id.to_owned(),
            affected_versions: versions,
            status: ModQuarantineDeltaStatus::Active,
            severity: ModQuarantineDeltaSeverity::High,
            reason_kind: ModQuarantineDeltaReasonKind::SandboxViolation,
            reason_detail: String::from("attempted forbidden filesystem probe"),
            reported_by: String::from("sec-bot"),
            locked,
            tags,
            metadata,
        }
    }

    fn sample_rule(
        rule_id: &str,
        enforcement: ModQuarantineDeltaBlocklistEnforcement,
        permanent: bool,
    ) -> ModQuarantineDeltaBlocklistRuleRecord {
        let mut tags = BTreeSet::new();
        tags.insert(String::from("blocklist"));
        let mut metadata = BTreeMap::new();
        metadata.insert(String::from("source"), String::from("incident-42"));
        ModQuarantineDeltaBlocklistRuleRecord {
            rule_id: rule_id.to_owned(),
            scope: ModQuarantineDeltaBlocklistScope::ModId,
            target_value: String::from("rogue.mod"),
            enforcement,
            reason: String::from("confirmed sandbox escape"),
            issued_by: String::from("sec-lead"),
            permanent,
            tags,
            metadata,
        }
    }

    fn build_clean_patch(
        patch_id: &str,
        seq: u64,
        prev_hash: Option<String>,
    ) -> ModQuarantineDeltaPatchSnapshot {
        let mut q = BTreeMap::new();
        q.insert(
            String::from("q-001"),
            ModQuarantineDeltaEntryChange {
                entry_id: String::from("q-001"),
                kind: ModQuarantineDeltaOpKind::Add,
                before: None,
                after: Some(sample_entry("q-001", "sample.mod", false)),
            },
        );
        let mut b = BTreeMap::new();
        b.insert(
            String::from("rule-001"),
            ModQuarantineDeltaBlocklistChange {
                rule_id: String::from("rule-001"),
                kind: ModQuarantineDeltaOpKind::Add,
                before: None,
                after: Some(sample_rule(
                    "rule-001",
                    ModQuarantineDeltaBlocklistEnforcement::BlockLoad,
                    false,
                )),
            },
        );
        let mut notes = BTreeMap::new();
        notes.insert(String::from("reviewer"), String::from("alice"));
        let Ok(snap) = ModQuarantineDeltaPatchSnapshot::build(ModQuarantineDeltaPatchBuildParams {
            patch_id: patch_id.to_owned(),
            sequence: seq,
            workspace_id: String::from("ws.main"),
            base_revision: seq,
            target_revision: seq + 1,
            base_policy_epoch: 1,
            target_policy_epoch: 1,
            base_snapshot_blake3_hex: hex64('a'),
            target_snapshot_blake3_hex: hex64('b'),
            previous_snapshot_blake3_hex: prev_hash,
            author: String::from("sec-ops"),
            reason: String::from("routine quarantine sync"),
            quarantine_deltas: q,
            blocklist_deltas: b,
            protected_rule_deltas: BTreeMap::new(),
            approval_notes: notes,
        }) else {
            panic!("clean patch build should succeed");
        };
        snap
    }

    #[test]
    fn ron_and_json_roundtrip_preserve_double_blake3_digests() {
        let snap = build_clean_patch("patch-001", 1, None);
        assert_eq!(
            snap.preflight_audit.verdict,
            ModQuarantineDeltaPreflightVerdict::Approved
        );
        assert_eq!(snap.stats.total_changes, 2);

        let ron_text = serialize_mod_quarantine_snapshot_to_canonical_ron(&snap);
        let Ok(parsed_ron) = parse_mod_quarantine_snapshot_from_ron(&ron_text) else {
            panic!("RON parse should succeed");
        };
        assert_eq!(parsed_ron, snap);
        assert!(parsed_ron.validate().is_ok());

        let json_text = serialize_mod_quarantine_snapshot_to_canonical_json(&snap);
        let Ok(parsed_json) = parse_mod_quarantine_snapshot_from_json(&json_text) else {
            panic!("JSON parse should succeed");
        };
        assert_eq!(parsed_json, snap);
        assert!(parsed_json.validate().is_ok());
    }

    #[test]
    fn strict_ron_parser_rejects_unknown_field_duplicate_key_and_non_finite() {
        let snap = build_clean_patch("patch-002", 1, None);
        let ron_text = serialize_mod_quarantine_snapshot_to_canonical_ron(&snap);

        let with_unknown = ron_text.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    extra_field: 1,",
            1,
        );
        assert!(parse_mod_quarantine_snapshot_from_ron(&with_unknown).is_err());

        let with_dup = ron_text.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    schema_version: 1,",
            1,
        );
        assert!(parse_mod_quarantine_snapshot_from_ron(&with_dup).is_err());

        let with_nan = ron_text.replacen("schema_version: 1,", "schema_version: NaN,", 1);
        assert!(parse_mod_quarantine_snapshot_from_ron(&with_nan).is_err());
    }

    #[test]
    fn tamper_detection_catches_payload_and_content_digest_mismatch() {
        let mut snap = build_clean_patch("patch-003", 1, None);
        snap.reason = String::from("tampered reason");
        assert!(snap.validate().is_err());

        let mut snap2 = build_clean_patch("patch-004", 1, None);
        snap2.base_revision = 99;
        assert!(snap2.validate().is_err());
    }

    #[test]
    fn preflight_audit_flags_epoch_regression_locked_permanent_and_protected() {
        let mut q = BTreeMap::new();
        let locked_before = sample_entry("q-lock", "locked.mod", true);
        let mut locked_after = locked_before.clone();
        locked_after.status = ModQuarantineDeltaStatus::Released;
        q.insert(
            String::from("q-lock"),
            ModQuarantineDeltaEntryChange {
                entry_id: String::from("q-lock"),
                kind: ModQuarantineDeltaOpKind::Update,
                before: Some(locked_before),
                after: Some(locked_after),
            },
        );

        let mut b = BTreeMap::new();
        let perm_before = sample_rule(
            "rule-perm",
            ModQuarantineDeltaBlocklistEnforcement::HardRevoke,
            true,
        );
        let perm_after = sample_rule(
            "rule-perm",
            ModQuarantineDeltaBlocklistEnforcement::WarnOnly,
            true,
        );
        b.insert(
            String::from("rule-perm"),
            ModQuarantineDeltaBlocklistChange {
                rule_id: String::from("rule-perm"),
                kind: ModQuarantineDeltaOpKind::Update,
                before: Some(perm_before),
                after: Some(perm_after),
            },
        );

        let mut p = BTreeMap::new();
        p.insert(
            String::from("rule-perm"),
            ModQuarantineDeltaProtectedRuleChange {
                rule_id: String::from("rule-perm"),
                kind: ModQuarantineDeltaProtectedRuleOpKind::Remove,
            },
        );

        let audit = compute_mod_quarantine_preflight_audit(3, 2, &q, &b, &p);
        assert_eq!(audit.verdict, ModQuarantineDeltaPreflightVerdict::Blocked);
        let codes: BTreeSet<&str> = audit.findings.iter().map(|f| f.code.as_str()).collect();
        assert!(codes.contains("POLICY_EPOCH_REGRESSION"));
        assert!(codes.contains("LOCKED_QUARANTINE_MUTATION"));
        assert!(codes.contains("PERMANENT_BLOCKLIST_RELAXATION"));
        assert!(codes.contains("PROTECTED_RULE_POLICY_CHANGE"));
    }

    #[test]
    fn history_file_name_roundtrip_and_diff_determinism() {
        let fname = mod_quarantine_delta_patch_history_file_name(42);
        assert_eq!(fname, "seq_00000000000000000042.ron");
        assert_eq!(
            parse_mod_quarantine_delta_patch_history_sequence(&fname),
            Some(42)
        );
        assert_eq!(
            parse_mod_quarantine_delta_patch_history_sequence("seq_00000000000000000000.ron"),
            None
        );

        let s1 = build_clean_patch("patch-001", 1, None);
        let mut s2 = build_clean_patch("patch-002", 2, Some(s1.content_blake3_hex.clone()));
        s2.target_policy_epoch = 2;
        s2.stats = compute_mod_quarantine_patch_stats(
            s2.base_policy_epoch,
            s2.target_policy_epoch,
            &s2.quarantine_deltas,
            &s2.blocklist_deltas,
            &s2.protected_rule_deltas,
        );
        s2.preflight_audit = compute_mod_quarantine_preflight_audit(
            s2.base_policy_epoch,
            s2.target_policy_epoch,
            &s2.quarantine_deltas,
            &s2.blocklist_deltas,
            &s2.protected_rule_deltas,
        );
        s2.payload_blake3_hex = s2.compute_payload_blake3_hex();
        s2.content_blake3_hex = s2.compute_content_blake3_hex();

        let d1 = compute_mod_quarantine_delta_patch_diff(&s1, &s2);
        let d2 = compute_mod_quarantine_delta_patch_diff(&s1, &s2);
        assert_eq!(d1, d2);
        assert_eq!(d1.entries.len(), 1);
        assert_eq!(d1.entries[0].scope, "policy_epoch");
        assert_eq!(d1.diff_blake3_hex.len(), 64);
    }
}
