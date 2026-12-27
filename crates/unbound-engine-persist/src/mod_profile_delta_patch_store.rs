//! Mod 配置方案增量补丁原子存储引擎（Spec #293 Persist 轨道）。
//!
//! 本模块提供面向 Mod 配置方案集合（Profile Set）的确定性增量补丁原子持久化、版本回放与安全合并引擎：
//! - 强类型确定性模型：覆盖配置方案保护策略（[`ModProfileDeltaProtectionPolicy`]）、
//!   Mod 条目与唯一优先级约束（[`ModProfileDeltaModEntry`]）、配置方案记录（[`ModProfileDeltaProfileRecord`]）、
//!   基线快照（[`ModProfileSetBaselineSnapshot`]）、配置方案/核心 Mod/默认与活跃指针增量、
//!   预检审计（[`ModProfileDeltaPreflightAudit`]）与有界历史环；
//!   全量使用 `BTreeMap` / `BTreeSet`、零浮点、零墙钟、`#[serde(deny_unknown_fields)]`。
//! - 双层域隔离 BLAKE3 校验：`payload_blake3_hex`（业务增量载荷）与 `content_blake3_hex`（完整快照封装），
//!   并强绑定 `base_snapshot_blake3_hex` 与 `target_snapshot_blake3_hex`。
//! - 历史修订回放与安全合并落地：支持对 `Locked`/`SystemDefault` 受保护方案与 `core_mod_ids` 核心 Mod 的
//!   显式审批门禁（[`ModProfileDeltaApprovalOptions`]），非法输入零副作用拒绝；
//!   支持按序回放历史补丁链（[`ModProfileDeltaPatchStore::replay_history_onto_baseline`]）。
//! - 原子落盘与故障注入回滚：`.tmp` + `sync_all` + `.bak` + 原子替换 + 回读校验，
//!   支持 [`ModProfileDeltaPatchFaultInjection`] 确定性故障注入、损坏文件隔离与多级自愈恢复
//!   （`recover` / `load_active_safe` / `recover_from_backup_strict`）。
//! - 规范 LF RON 与手写确定性 JSON 往返（零 `serde_json` 新增依赖）、`*_into(&mut String)` 缓冲复用、
//!   CRLF 容错读取，严格拒绝未知字段、JSON 浮点数与重复键。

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
use crate::mod_profile_store::validate_profile_id;

/// Mod 配置方案增量补丁快照 Schema 版本号。
pub const MOD_PROFILE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
/// 默认存储子目录名。
pub const MOD_PROFILE_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_profile_delta_patches";
/// 当前活跃补丁快照文件名。
pub const MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME: &str = "active_mod_profile_delta_patch.ron";
/// 有界历史环子目录名。
pub const MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 损坏文件隔离区子目录名。
pub const MOD_PROFILE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 快照文件扩展名。
pub const MOD_PROFILE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 原子写入临时文件后缀。
pub const MOD_PROFILE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 活跃快照备份文件后缀。
pub const MOD_PROFILE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离区损坏文件后缀。
pub const MOD_PROFILE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
/// 默认历史环最大保留条数。
pub const MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史环最大允许保留条数硬上限。
pub const MOD_PROFILE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离区最大保留条数。
pub const MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离区最大允许保留条数硬上限。
pub const MOD_PROFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单文件最大允许字节数（4 MiB）。
pub const MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单个配置方案集合允许的最大配置方案数。
pub const MOD_PROFILE_DELTA_PATCH_MAX_PROFILES: usize = 128;
/// 单个配置方案允许的最大 Mod 条目数。
pub const MOD_PROFILE_DELTA_PATCH_MAX_MODS_PER_PROFILE: usize = 256;
/// 单补丁最大变更条目总数。
pub const MOD_PROFILE_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单补丁预检审计最大发现条数。
pub const MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 补丁/工作区标识最小长度。
pub const MOD_PROFILE_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 补丁/工作区标识最大长度。
pub const MOD_PROFILE_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 备注/名称/原因文本最大字节长度。
pub const MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN: usize = 256;
/// 配置方案集合基线快照 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_profile_set_baseline.v1\0";
/// 增量补丁业务载荷 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_profile_delta_patch.payload.v1\0";
/// 增量补丁封装快照 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_profile_delta_patch.snapshot.v1\0";
/// 双快照结构化差异 BLAKE3 域隔离前缀。
pub const MOD_PROFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_profile_delta_patch.diff.v1\0";

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 配置方案保护级别策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModProfileDeltaProtectionPolicy {
    /// 普通可变方案。
    Standard,
    /// 锁定方案（修改或删除需显式审批）。
    Locked,
    /// 系统内置默认方案（修改或删除需显式审批）。
    SystemDefault,
}

impl ModProfileDeltaProtectionPolicy {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::SystemDefault => "SystemDefault",
        }
    }

    /// 判断该方案是否受锁定保护。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::SystemDefault)
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Standard" => Some(Self::Standard),
            "Locked" => Some(Self::Locked),
            "SystemDefault" => Some(Self::SystemDefault),
            _ => None,
        }
    }
}

/// 配置方案内单个 Mod 条目的确定性记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaModEntry {
    /// 唯一 Mod 标识符。
    pub mod_id: String,
    /// 是否启用该 Mod。
    pub enabled: bool,
    /// 是否锁定版本。
    pub pinned: bool,
    /// 加载优先级（同一配置方案内必须唯一）。
    pub priority: u32,
    /// 声明的 SemVer 版本号。
    pub declared_version: String,
    /// 规范有序标签集合。
    pub tags: BTreeSet<String>,
    /// 规范有序配置项覆写表。
    pub config_overrides: BTreeMap<String, String>,
}

impl ModProfileDeltaModEntry {
    /// 构造并校验单个 Mod 配置条目。
    ///
    /// # Errors
    ///
    /// 当 `mod_id`、`declared_version`、`tags` 或 `config_overrides` 非法时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn new(
        mod_id: impl Into<String>,
        enabled: bool,
        pinned: bool,
        priority: u32,
        declared_version: impl Into<String>,
    ) -> Result<Self, ModProfileDeltaPatchStoreError> {
        let entry = Self {
            mod_id: mod_id.into(),
            enabled,
            pinned,
            priority,
            declared_version: declared_version.into(),
            tags: BTreeSet::new(),
            config_overrides: BTreeMap::new(),
        };
        entry.validate()?;
        Ok(entry)
    }

    /// 校验条目所有语义约束。
    ///
    /// # Errors
    ///
    /// 当任意字段违反规范时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModProfileDeltaPatchStoreError::InvalidField {
                field: "mod_id",
                reason: err.to_string(),
            }
        })?;
        validate_mod_version(&self.declared_version).map_err(|err| {
            ModProfileDeltaPatchStoreError::InvalidField {
                field: "declared_version",
                reason: err.to_string(),
            }
        })?;
        validate_tags("mod_entry.tags", &self.tags)?;
        validate_config_overrides(&self.config_overrides)?;
        Ok(())
    }
}

/// 单个 Mod 配置方案的完整确定性记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaProfileRecord {
    /// 配置方案唯一标识符。
    pub profile_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 描述文本（允许为空）。
    pub description: String,
    /// 保护级别策略。
    pub protection: ModProfileDeltaProtectionPolicy,
    /// 规范有序标签集合。
    pub tags: BTreeSet<String>,
    /// 规范有序扩展元数据。
    pub metadata: BTreeMap<String, String>,
    /// 规范有序 Mod 映射表（键必须等于 `entry.mod_id`，且所有条目的 `priority` 互不重复）。
    pub mods: BTreeMap<String, ModProfileDeltaModEntry>,
}

impl ModProfileDeltaProfileRecord {
    /// 校验配置方案记录的所有结构与唯一性约束。
    ///
    /// # Errors
    ///
    /// 当标识、文本、标签、元数据非法或存在重复优先级时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        validate_profile_id(&self.profile_id).map_err(|err| {
            ModProfileDeltaPatchStoreError::InvalidField {
                field: "profile_id",
                reason: err.to_string(),
            }
        })?;
        validate_required_text("display_name", &self.display_name)?;
        validate_optional_text("description", &self.description)?;
        validate_tags("profile.tags", &self.tags)?;
        validate_metadata_map("profile.metadata", &self.metadata)?;
        if self.mods.len() > MOD_PROFILE_DELTA_PATCH_MAX_MODS_PER_PROFILE {
            return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
                field: "profile.mods",
                actual: self.mods.len(),
                max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_MODS_PER_PROFILE,
            });
        }
        let mut seen_priorities = BTreeSet::new();
        for (key, entry) in &self.mods {
            if key != &entry.mod_id {
                return Err(ModProfileDeltaPatchStoreError::InvalidField {
                    field: "profile.mods",
                    reason: format!(
                        "map key {key:?} does not match entry.mod_id {:?}",
                        entry.mod_id
                    ),
                });
            }
            entry.validate()?;
            if !seen_priorities.insert(entry.priority) {
                return Err(ModProfileDeltaPatchStoreError::DuplicateModPriority {
                    profile_id: self.profile_id.clone(),
                    mod_id: entry.mod_id.clone(),
                    priority: entry.priority,
                });
            }
        }
        Ok(())
    }
}

/// 配置方案集合基线快照（供增量补丁生成、应用与历史回放使用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileSetBaselineSnapshot {
    /// 所属工作区标识符。
    pub workspace_id: String,
    /// 基线逻辑修订号（必须 `>= 1`）。
    pub revision: u64,
    /// 默认配置方案标识（必须存在于 `profiles`）。
    pub default_profile_id: String,
    /// 当前活跃配置方案标识（必须存在于 `profiles`）。
    pub active_profile_id: String,
    /// 规范有序的配置方案集合（至少包含 1 个配置方案）。
    pub profiles: BTreeMap<String, ModProfileDeltaProfileRecord>,
    /// 受保护的核心 Mod 标识符集合。
    pub core_mod_ids: BTreeSet<String>,
}

impl ModProfileSetBaselineSnapshot {
    /// 校验基线快照的所有语义约束。
    ///
    /// # Errors
    ///
    /// 当工作区标识、修订号、指针引用、配置方案集合或核心 Mod 列表非法时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        validate_identifier("workspace_id", &self.workspace_id)?;
        if self.revision == 0 {
            return Err(ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "revision",
                value: self.revision,
            });
        }
        if self.profiles.is_empty() {
            return Err(ModProfileDeltaPatchStoreError::InvalidField {
                field: "profiles",
                reason: String::from("profile set must contain at least one profile"),
            });
        }
        if self.profiles.len() > MOD_PROFILE_DELTA_PATCH_MAX_PROFILES {
            return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
                field: "profiles",
                actual: self.profiles.len(),
                max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_PROFILES,
            });
        }
        for (key, record) in &self.profiles {
            if key != &record.profile_id {
                return Err(ModProfileDeltaPatchStoreError::InvalidField {
                    field: "profiles",
                    reason: format!(
                        "map key {key:?} does not match record.profile_id {:?}",
                        record.profile_id
                    ),
                });
            }
            record.validate()?;
        }
        validate_profile_id(&self.default_profile_id).map_err(|err| {
            ModProfileDeltaPatchStoreError::InvalidField {
                field: "default_profile_id",
                reason: err.to_string(),
            }
        })?;
        validate_profile_id(&self.active_profile_id).map_err(|err| {
            ModProfileDeltaPatchStoreError::InvalidField {
                field: "active_profile_id",
                reason: err.to_string(),
            }
        })?;
        if !self.profiles.contains_key(&self.default_profile_id) {
            return Err(ModProfileDeltaPatchStoreError::MissingProfileReference {
                field: "default_profile_id",
                profile_id: self.default_profile_id.clone(),
            });
        }
        if !self.profiles.contains_key(&self.active_profile_id) {
            return Err(ModProfileDeltaPatchStoreError::MissingProfileReference {
                field: "active_profile_id",
                profile_id: self.active_profile_id.clone(),
            });
        }
        for mod_id in &self.core_mod_ids {
            validate_mod_id(mod_id).map_err(|err| {
                ModProfileDeltaPatchStoreError::InvalidField {
                    field: "core_mod_ids",
                    reason: err.to_string(),
                }
            })?;
        }
        Ok(())
    }

    /// 计算域隔离的基线快照 64 字符小写十六进制 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当基线快照校验失败或规范编码失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn compute_digest_hex(&self) -> Result<String, ModProfileDeltaPatchStoreError> {
        self.validate()?;
        let encoded =
            ron::ser::to_string_pretty(self, canonical_pretty_config()).map_err(|err| {
                ModProfileDeltaPatchStoreError::RonCodec {
                    context: String::from("ModProfileSetBaselineSnapshot::compute_digest_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_PROFILE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }
}

/// 标量配置方案指针变更（用于 `default_profile_id` 与 `active_profile_id`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileScalarDelta {
    /// 变更前的配置方案标识。
    pub before: String,
    /// 变更后的配置方案标识。
    pub after: String,
}

impl ModProfileScalarDelta {
    /// 校验标量指针变更（必须均为合法 `profile_id` 且前后不同）。
    ///
    /// # Errors
    ///
    /// 当标识非法或 `before == after` 时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self, field: &'static str) -> Result<(), ModProfileDeltaPatchStoreError> {
        validate_profile_id(&self.before).map_err(|err| {
            ModProfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid before profile_id: {err}"),
            }
        })?;
        validate_profile_id(&self.after).map_err(|err| {
            ModProfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid after profile_id: {err}"),
            }
        })?;
        if self.before == self.after {
            return Err(ModProfileDeltaPatchStoreError::InvalidField {
                field,
                reason: String::from("scalar delta before and after must differ"),
            });
        }
        Ok(())
    }
}

/// 配置方案增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModProfileDeltaOpKind {
    /// 新增配置方案。
    Add,
    /// 更新已有配置方案。
    Update,
    /// 删除已有配置方案。
    Remove,
}

impl ModProfileDeltaOpKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 单个配置方案的增量变更条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaProfileChange {
    /// 目标配置方案标识。
    pub profile_id: String,
    /// 变更类型。
    pub kind: ModProfileDeltaOpKind,
    /// 变更前配置方案完整快照（`Add` 为 `None`，`Update`/`Remove` 为 `Some`）。
    pub before: Option<ModProfileDeltaProfileRecord>,
    /// 变更后配置方案完整快照（`Remove` 为 `None`，`Add`/`Update` 为 `Some`）。
    pub after: Option<ModProfileDeltaProfileRecord>,
}

impl ModProfileDeltaProfileChange {
    /// 校验配置方案变更条目的结构与一致性。
    ///
    /// # Errors
    ///
    /// 当 `kind` 与 `before`/`after` 不匹配或记录非法时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        validate_profile_id(&self.profile_id).map_err(|err| {
            ModProfileDeltaPatchStoreError::InvalidField {
                field: "profile_delta.profile_id",
                reason: err.to_string(),
            }
        })?;
        match self.kind {
            ModProfileDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta.before",
                        reason: String::from("Add profile delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta.after",
                        reason: String::from("Add profile delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.profile_id != self.profile_id {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta.after",
                        reason: format!(
                            "after.profile_id {:?} does not match {:?}",
                            after.profile_id, self.profile_id
                        ),
                    });
                }
            }
            ModProfileDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta.before",
                        reason: String::from("Update profile delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta.after",
                        reason: String::from("Update profile delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.profile_id != self.profile_id || after.profile_id != self.profile_id {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta",
                        reason: format!(
                            "before/after profile_id must match delta key {:?}",
                            self.profile_id
                        ),
                    });
                }
                if before == after {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta",
                        reason: format!(
                            "Update profile delta for {:?} has identical before and after",
                            self.profile_id
                        ),
                    });
                }
            }
            ModProfileDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta.before",
                        reason: String::from("Remove profile delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta.after",
                        reason: String::from("Remove profile delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.profile_id != self.profile_id {
                    return Err(ModProfileDeltaPatchStoreError::InvalidField {
                        field: "profile_delta.before",
                        reason: format!(
                            "before.profile_id {:?} does not match {:?}",
                            before.profile_id, self.profile_id
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

/// 核心 Mod 集合变更操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModProfileCoreModChangeKind {
    /// 将 Mod 加入核心保护集合。
    Add,
    /// 将 Mod 移出核心保护集合。
    Remove,
}

impl ModProfileCoreModChangeKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 单个核心 Mod 策略集合变更条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaCoreModChange {
    /// 目标 Mod 标识符。
    pub mod_id: String,
    /// 变更类型。
    pub kind: ModProfileCoreModChangeKind,
}

impl ModProfileDeltaCoreModChange {
    /// 校验核心 Mod 变更条目。
    ///
    /// # Errors
    ///
    /// 当 `mod_id` 非法时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| ModProfileDeltaPatchStoreError::InvalidField {
            field: "core_mod_delta.mod_id",
            reason: err.to_string(),
        })
    }
}

/// 预检审计结论级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModProfileDeltaPreflightVerdict {
    /// 无高危变更，可直接通过。
    Approved,
    /// 包含需关注变更（如默认/活跃配置方案切换），允许在审阅后应用。
    Warning,
    /// 包含受保护方案或核心 Mod 变更，应用时需显式审批选项放行。
    Blocked,
}

impl ModProfileDeltaPreflightVerdict {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Approved" => Some(Self::Approved),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 预检审计发现严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModProfileDeltaAuditSeverity {
    /// 信息提示。
    Info,
    /// 警告提示。
    Warning,
    /// 阻断级风险（需显式审批）。
    Blocked,
}

impl ModProfileDeltaAuditSeverity {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 单条预检审计发现记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaAuditFinding {
    /// 稳定机读审计码。
    pub code: String,
    /// 严重级别。
    pub severity: ModProfileDeltaAuditSeverity,
    /// 涉及目标标识（如 `profile_id` 或 `mod_id`）。
    pub target: String,
    /// 可读说明文本。
    pub message: String,
}

impl ModProfileDeltaAuditFinding {
    /// 校验单条审计发现字段合法性。
    ///
    /// # Errors
    ///
    /// 当编码、目标或消息文本非法时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        validate_required_text("audit_finding.code", &self.code)?;
        validate_required_text("audit_finding.target", &self.target)?;
        validate_required_text("audit_finding.message", &self.message)?;
        Ok(())
    }
}

/// 增量补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaPreflightAudit {
    /// 综合审计结论。
    pub verdict: ModProfileDeltaPreflightVerdict,
    /// 规范有序的审计发现列表。
    pub findings: Vec<ModProfileDeltaAuditFinding>,
}

impl ModProfileDeltaPreflightAudit {
    /// 校验预检审计报告结构与结论一致性。
    ///
    /// # Errors
    ///
    /// 当发现数量超限或字段非法时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        if self.findings.len() > MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

/// 增量补丁应用与历史回放时的安全审批门禁选项。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModProfileDeltaApprovalOptions {
    /// 允许修改或删除所有 `Locked`/`SystemDefault` 受保护配置方案。
    pub allow_locked_profile_mutation: bool,
    /// 允许修改或删除的受保护配置方案白名单。
    pub approved_locked_profile_ids: BTreeSet<String>,
    /// 允许在任意配置方案中禁用或移除所有核心 Mod。
    pub allow_core_mod_disable_or_remove: bool,
    /// 允许禁用或移除的核心 Mod 白名单。
    pub approved_core_mod_ids: BTreeSet<String>,
    /// 允许修改 `core_mod_ids` 核心 Mod 策略集合。
    pub allow_core_mod_policy_change: bool,
    /// 允许目标修订号不严格大于基线修订号（用于回滚/回放重演）。
    pub allow_sequence_regression: bool,
    /// 允许应用零变更空补丁。
    pub allow_noop_patch: bool,
}

impl ModProfileDeltaApprovalOptions {
    /// 构造完全放行审批的选项（仅适用于已人工确认的管理员批量回放场景）。
    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_locked_profile_mutation: true,
            approved_locked_profile_ids: BTreeSet::new(),
            allow_core_mod_disable_or_remove: true,
            approved_core_mod_ids: BTreeSet::new(),
            allow_core_mod_policy_change: true,
            allow_sequence_regression: true,
            allow_noop_patch: true,
        }
    }

    fn is_locked_profile_approved(&self, profile_id: &str) -> bool {
        self.allow_locked_profile_mutation || self.approved_locked_profile_ids.contains(profile_id)
    }

    fn is_core_mod_approved(&self, mod_id: &str) -> bool {
        self.allow_core_mod_disable_or_remove || self.approved_core_mod_ids.contains(mod_id)
    }
}

/// 增量补丁变更统计摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaPatchStats {
    /// 新增配置方案数。
    pub profile_added: usize,
    /// 更新配置方案数。
    pub profile_updated: usize,
    /// 删除配置方案数。
    pub profile_removed: usize,
    /// 新增核心 Mod 策略数。
    pub core_mod_added: usize,
    /// 移除核心 Mod 策略数。
    pub core_mod_removed: usize,
    /// 默认配置方案指针是否变化。
    pub default_profile_changed: bool,
    /// 活跃配置方案指针是否变化。
    pub active_profile_changed: bool,
    /// 变更条目总数。
    pub total_changes: usize,
}

/// 构造 [`ModProfileDeltaPatchSnapshot`] 的输入参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchBuildParams {
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 存储层严格单调递增序号（`>= 1`）。
    pub sequence: u64,
    /// 所属工作区标识符。
    pub workspace_id: String,
    /// 基线快照逻辑修订号。
    pub base_revision: u64,
    /// 目标快照逻辑修订号。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 摘要（64 字符小写十六进制）。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 摘要（64 字符小写十六进制）。
    pub target_snapshot_blake3_hex: String,
    /// 可选上一条已持久化补丁快照的 `content_blake3_hex`（用于审计链串联）。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 补丁作者标识。
    pub author: String,
    /// 补丁变更原因说明。
    pub reason: String,
    /// 可选默认配置方案指针变更。
    pub default_profile_delta: Option<ModProfileScalarDelta>,
    /// 可选活跃配置方案指针变更。
    pub active_profile_delta: Option<ModProfileScalarDelta>,
    /// 按 `profile_id` 排序的配置方案增量集合。
    pub profile_deltas: BTreeMap<String, ModProfileDeltaProfileChange>,
    /// 按 `mod_id` 排序的核心 Mod 策略增量集合。
    pub core_mod_deltas: BTreeMap<String, ModProfileDeltaCoreModChange>,
    /// 规范有序审批/审计备注。
    pub approval_notes: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct PayloadDigestView<'a> {
    schema_version: u32,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    default_profile_delta: &'a Option<ModProfileScalarDelta>,
    active_profile_delta: &'a Option<ModProfileScalarDelta>,
    profile_deltas: &'a BTreeMap<String, ModProfileDeltaProfileChange>,
    core_mod_deltas: &'a BTreeMap<String, ModProfileDeltaCoreModChange>,
}

#[derive(Serialize)]
struct SnapshotDigestView<'a> {
    schema_version: u32,
    patch_id: &'a str,
    sequence: u64,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    previous_snapshot_blake3_hex: &'a Option<String>,
    author: &'a str,
    reason: &'a str,
    default_profile_delta: &'a Option<ModProfileScalarDelta>,
    active_profile_delta: &'a Option<ModProfileScalarDelta>,
    profile_deltas: &'a BTreeMap<String, ModProfileDeltaProfileChange>,
    core_mod_deltas: &'a BTreeMap<String, ModProfileDeltaCoreModChange>,
    approval_notes: &'a BTreeMap<String, String>,
    stats: &'a ModProfileDeltaPatchStats,
    preflight_audit: &'a ModProfileDeltaPreflightAudit,
    payload_blake3_hex: &'a str,
}

/// 严格版本的 Mod 配置方案增量补丁持久化快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaPatchSnapshot {
    /// 快照 Schema 版本号。
    pub schema_version: u32,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 严格单调递增的存储序号（从 1 开始）。
    pub sequence: u64,
    /// 所属工作区标识符。
    pub workspace_id: String,
    /// 基线逻辑修订号。
    pub base_revision: u64,
    /// 目标逻辑修订号。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 摘要。
    pub target_snapshot_blake3_hex: String,
    /// 上一持久化快照的 `content_blake3_hex`（首条记录为 `None`）。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 补丁作者。
    pub author: String,
    /// 变更说明。
    pub reason: String,
    /// 默认配置方案指针变更。
    pub default_profile_delta: Option<ModProfileScalarDelta>,
    /// 活跃配置方案指针变更。
    pub active_profile_delta: Option<ModProfileScalarDelta>,
    /// 配置方案增量映射。
    pub profile_deltas: BTreeMap<String, ModProfileDeltaProfileChange>,
    /// 核心 Mod 策略增量映射。
    pub core_mod_deltas: BTreeMap<String, ModProfileDeltaCoreModChange>,
    /// 审批备注元数据。
    pub approval_notes: BTreeMap<String, String>,
    /// 自动计算的变更统计。
    pub stats: ModProfileDeltaPatchStats,
    /// 自动计算的预检审计报告。
    pub preflight_audit: ModProfileDeltaPreflightAudit,
    /// 业务增量载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 完整封装快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl ModProfileDeltaPatchSnapshot {
    /// 由显式构建参数创建快照，自动计算统计、预检审计与双层域隔离 BLAKE3 摘要。
    ///
    /// # Errors
    ///
    /// 当任意字段非法或超过边界上限时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn build(
        params: ModProfileDeltaPatchBuildParams,
    ) -> Result<Self, ModProfileDeltaPatchStoreError> {
        let stats = compute_stats(
            &params.default_profile_delta,
            &params.active_profile_delta,
            &params.profile_deltas,
            &params.core_mod_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            &params.default_profile_delta,
            &params.active_profile_delta,
            &params.profile_deltas,
            &params.core_mod_deltas,
        );
        let mut snapshot = Self {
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
            preflight_audit,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex()?;
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex()?;
        Ok(snapshot)
    }

    /// 根据基线快照与目标快照自动计算确定性差异并构造持久化补丁快照。
    ///
    /// # Errors
    ///
    /// 当基线/目标快照非法、工作区不一致或构建参数不合规时返回 [`ModProfileDeltaPatchStoreError`]。
    #[allow(clippy::too_many_arguments)]
    pub fn from_baselines(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        previous_snapshot_blake3_hex: Option<String>,
        base: &ModProfileSetBaselineSnapshot,
        target: &ModProfileSetBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, ModProfileDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(ModProfileDeltaPatchStoreError::WorkspaceMismatch {
                expected: base.workspace_id.clone(),
                actual: target.workspace_id.clone(),
            });
        }
        let base_digest = base.compute_digest_hex()?;
        let target_digest = target.compute_digest_hex()?;

        let default_profile_delta = if base.default_profile_id != target.default_profile_id {
            Some(ModProfileScalarDelta {
                before: base.default_profile_id.clone(),
                after: target.default_profile_id.clone(),
            })
        } else {
            None
        };
        let active_profile_delta = if base.active_profile_id != target.active_profile_id {
            Some(ModProfileScalarDelta {
                before: base.active_profile_id.clone(),
                after: target.active_profile_id.clone(),
            })
        } else {
            None
        };

        let mut profile_deltas = BTreeMap::new();
        let mut all_profile_ids = BTreeSet::new();
        for id in base.profiles.keys() {
            all_profile_ids.insert(id.clone());
        }
        for id in target.profiles.keys() {
            all_profile_ids.insert(id.clone());
        }
        for profile_id in all_profile_ids {
            match (
                base.profiles.get(&profile_id),
                target.profiles.get(&profile_id),
            ) {
                (None, Some(after)) => {
                    profile_deltas.insert(
                        profile_id.clone(),
                        ModProfileDeltaProfileChange {
                            profile_id,
                            kind: ModProfileDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    profile_deltas.insert(
                        profile_id.clone(),
                        ModProfileDeltaProfileChange {
                            profile_id,
                            kind: ModProfileDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    profile_deltas.insert(
                        profile_id.clone(),
                        ModProfileDeltaProfileChange {
                            profile_id,
                            kind: ModProfileDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut core_mod_deltas = BTreeMap::new();
        for mod_id in target.core_mod_ids.difference(&base.core_mod_ids) {
            core_mod_deltas.insert(
                mod_id.clone(),
                ModProfileDeltaCoreModChange {
                    mod_id: mod_id.clone(),
                    kind: ModProfileCoreModChangeKind::Add,
                },
            );
        }
        for mod_id in base.core_mod_ids.difference(&target.core_mod_ids) {
            core_mod_deltas.insert(
                mod_id.clone(),
                ModProfileDeltaCoreModChange {
                    mod_id: mod_id.clone(),
                    kind: ModProfileCoreModChangeKind::Remove,
                },
            );
        }

        Self::build(ModProfileDeltaPatchBuildParams {
            patch_id: patch_id.into(),
            sequence,
            workspace_id: base.workspace_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex: base_digest,
            target_snapshot_blake3_hex: target_digest,
            previous_snapshot_blake3_hex,
            author: author.into(),
            reason: reason.into(),
            default_profile_delta,
            active_profile_delta,
            profile_deltas,
            core_mod_deltas,
            approval_notes,
        })
    }

    /// 计算业务增量载荷域隔离 BLAKE3 摘要（64 字符小写十六进制）。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或规范编码失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn compute_payload_blake3_hex(&self) -> Result<String, ModProfileDeltaPatchStoreError> {
        self.validate_fields()?;
        let view = PayloadDigestView {
            schema_version: self.schema_version,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            default_profile_delta: &self.default_profile_delta,
            active_profile_delta: &self.active_profile_delta,
            profile_deltas: &self.profile_deltas,
            core_mod_deltas: &self.core_mod_deltas,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModProfileDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModProfileDeltaPatchSnapshot::compute_payload_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_PROFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    /// 计算完整封装快照域隔离 BLAKE3 摘要（64 字符小写十六进制）。
    ///
    /// # Errors
    ///
    /// 当字段校验失败或规范编码失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn compute_content_blake3_hex(&self) -> Result<String, ModProfileDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        let view = SnapshotDigestView {
            schema_version: self.schema_version,
            patch_id: &self.patch_id,
            sequence: self.sequence,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: &self.previous_snapshot_blake3_hex,
            author: &self.author,
            reason: &self.reason,
            default_profile_delta: &self.default_profile_delta,
            active_profile_delta: &self.active_profile_delta,
            profile_deltas: &self.profile_deltas,
            core_mod_deltas: &self.core_mod_deltas,
            approval_notes: &self.approval_notes,
            stats: &self.stats,
            preflight_audit: &self.preflight_audit,
            payload_blake3_hex: &self.payload_blake3_hex,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModProfileDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModProfileDeltaPatchSnapshot::compute_content_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_PROFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    /// 完整校验快照版本、语义约束、统计一致性与双层 BLAKE3 完整性。
    ///
    /// # Errors
    ///
    /// 当任意语义约束或双层摘要校验失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_stats = compute_stats(
            &self.default_profile_delta,
            &self.active_profile_delta,
            &self.profile_deltas,
            &self.core_mod_deltas,
        );
        if self.stats != expected_stats {
            return Err(ModProfileDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} stats consistency", self.patch_id),
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }

        let actual_payload = self.compute_payload_blake3_hex()?;
        if actual_payload != self.payload_blake3_hex {
            return Err(ModProfileDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} payload_blake3_hex", self.patch_id),
                expected: self.payload_blake3_hex.clone(),
                actual: actual_payload,
            });
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(ModProfileDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} content_blake3_hex", self.patch_id),
                expected: self.content_blake3_hex.clone(),
                actual: actual_content,
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        if self.schema_version != MOD_PROFILE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(ModProfileDeltaPatchStoreError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: MOD_PROFILE_DELTA_PATCH_SCHEMA_VERSION,
            });
        }
        validate_identifier("patch_id", &self.patch_id)?;
        if self.sequence == 0 {
            return Err(ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: self.sequence,
            });
        }
        validate_identifier("workspace_id", &self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "base_revision",
                value: self.base_revision,
            });
        }
        if self.target_revision == 0 {
            return Err(ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "target_revision",
                value: self.target_revision,
            });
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
            delta.validate("default_profile_delta")?;
        }
        if let Some(delta) = &self.active_profile_delta {
            delta.validate("active_profile_delta")?;
        }
        let total_deltas = self.profile_deltas.len()
            + self.core_mod_deltas.len()
            + usize::from(self.default_profile_delta.is_some())
            + usize::from(self.active_profile_delta.is_some());
        if total_deltas > MOD_PROFILE_DELTA_PATCH_MAX_DELTAS {
            return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_DELTAS,
            });
        }
        for (key, change) in &self.profile_deltas {
            if key != &change.profile_id {
                return Err(ModProfileDeltaPatchStoreError::InvalidField {
                    field: "profile_deltas",
                    reason: format!(
                        "map key {key:?} does not match change.profile_id {:?}",
                        change.profile_id
                    ),
                });
            }
            change.validate()?;
        }
        for (key, change) in &self.core_mod_deltas {
            if key != &change.mod_id {
                return Err(ModProfileDeltaPatchStoreError::InvalidField {
                    field: "core_mod_deltas",
                    reason: format!(
                        "map key {key:?} does not match change.mod_id {:?}",
                        change.mod_id
                    ),
                });
            }
            change.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    /// 纯函数安全合并：将当前补丁应用到给定基线快照，返回校验通过的目标快照（失败零副作用）。
    ///
    /// # Errors
    ///
    /// 当基线校验失败、工作区/修订号/摘要不匹配、受保护方案或核心 Mod 审批未通过、
    /// 前置状态冲突或目标摘要校验不一致时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn apply_to_baseline(
        &self,
        base: &ModProfileSetBaselineSnapshot,
        options: &ModProfileDeltaApprovalOptions,
    ) -> Result<ModProfileSetBaselineSnapshot, ModProfileDeltaPatchStoreError> {
        self.validate()?;
        base.validate()?;

        if self.workspace_id != base.workspace_id {
            return Err(ModProfileDeltaPatchStoreError::WorkspaceMismatch {
                expected: self.workspace_id.clone(),
                actual: base.workspace_id.clone(),
            });
        }
        if self.base_revision != base.revision {
            return Err(ModProfileDeltaPatchStoreError::BaselineRevisionMismatch {
                expected: self.base_revision,
                actual: base.revision,
            });
        }
        if self.target_revision <= self.base_revision && !options.allow_sequence_regression {
            return Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                code: "SEQUENCE_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} is not greater than base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch contains zero delta operations"),
            });
        }
        let actual_base_digest = base.compute_digest_hex()?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(ModProfileDeltaPatchStoreError::BaselineDigestMismatch {
                expected: self.base_snapshot_blake3_hex.clone(),
                actual: actual_base_digest,
            });
        }

        // 先完整审计核心 Mod 策略变更审批门禁
        if !self.core_mod_deltas.is_empty() && !options.allow_core_mod_policy_change {
            let target = self
                .core_mod_deltas
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| self.patch_id.clone());
            return Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                code: "CORE_MOD_POLICY_CHANGE_BLOCKED",
                target,
                reason: String::from(
                    "modifying core_mod_ids requires allow_core_mod_policy_change",
                ),
            });
        }

        let mut next = base.clone();
        next.revision = self.target_revision;

        // 1. 应用配置方案增量（强制校验前置快照一致性与锁定/核心 Mod 审批）
        for (profile_id, change) in &self.profile_deltas {
            match change.kind {
                ModProfileDeltaOpKind::Add => {
                    if next.profiles.contains_key(profile_id) {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from("cannot Add profile that already exists"),
                        });
                    }
                    let Some(after) = &change.after else {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from("missing after record in Add delta"),
                        });
                    };
                    next.profiles.insert(profile_id.clone(), after.clone());
                }
                ModProfileDeltaOpKind::Update => {
                    let Some(existing) = next.profiles.get(profile_id) else {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from("cannot Update non-existent profile"),
                        });
                    };
                    let Some(expected_before) = &change.before else {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from("missing before record in Update delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from(
                                "existing profile does not match delta before snapshot",
                            ),
                        });
                    }
                    let Some(after) = &change.after else {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from("missing after record in Update delta"),
                        });
                    };
                    if existing.protection.is_protected()
                        && !options.is_locked_profile_approved(profile_id)
                    {
                        return Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                            code: "LOCKED_PROFILE_MUTATION_BLOCKED",
                            target: profile_id.clone(),
                            reason: format!(
                                "profile {profile_id:?} has protection {:?} and lacks approval",
                                existing.protection
                            ),
                        });
                    }
                    check_core_mod_update_guard(base, existing, after, options)?;
                    next.profiles.insert(profile_id.clone(), after.clone());
                }
                ModProfileDeltaOpKind::Remove => {
                    let Some(existing) = next.profiles.get(profile_id) else {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from("cannot Remove non-existent profile"),
                        });
                    };
                    let Some(expected_before) = &change.before else {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from("missing before record in Remove delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: profile_id.clone(),
                            reason: String::from(
                                "existing profile does not match delta before snapshot",
                            ),
                        });
                    }
                    if existing.protection.is_protected()
                        && !options.is_locked_profile_approved(profile_id)
                    {
                        return Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                            code: "LOCKED_PROFILE_REMOVAL_BLOCKED",
                            target: profile_id.clone(),
                            reason: format!(
                                "profile {profile_id:?} has protection {:?} and cannot be removed without approval",
                                existing.protection
                            ),
                        });
                    }
                    for core_mod_id in &base.core_mod_ids {
                        if existing
                            .mods
                            .get(core_mod_id)
                            .is_some_and(|entry| entry.enabled)
                            && !options.is_core_mod_approved(core_mod_id)
                        {
                            return Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                                code: "CORE_MOD_REMOVED_WITH_PROFILE_BLOCKED",
                                target: core_mod_id.clone(),
                                reason: format!(
                                    "removing profile {profile_id:?} drops enabled core mod {core_mod_id:?}"
                                ),
                            });
                        }
                    }
                    next.profiles.remove(profile_id);
                }
            }
        }

        // 2. 应用核心 Mod 集合增量
        for (mod_id, change) in &self.core_mod_deltas {
            match change.kind {
                ModProfileCoreModChangeKind::Add => {
                    if !next.core_mod_ids.insert(mod_id.clone()) {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("core mod already exists in core_mod_ids"),
                        });
                    }
                }
                ModProfileCoreModChangeKind::Remove => {
                    if !next.core_mod_ids.remove(mod_id) {
                        return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("core mod not found in core_mod_ids"),
                        });
                    }
                }
            }
        }

        // 3. 应用默认/活跃指针增量
        if let Some(delta) = &self.default_profile_delta {
            if next.default_profile_id != delta.before {
                return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                    target: String::from("default_profile_id"),
                    reason: format!(
                        "expected before={:?}, got {:?}",
                        delta.before, next.default_profile_id
                    ),
                });
            }
            next.default_profile_id = delta.after.clone();
        }
        if let Some(delta) = &self.active_profile_delta {
            if next.active_profile_id != delta.before {
                return Err(ModProfileDeltaPatchStoreError::ApplyConflict {
                    target: String::from("active_profile_id"),
                    reason: format!(
                        "expected before={:?}, got {:?}",
                        delta.before, next.active_profile_id
                    ),
                });
            }
            next.active_profile_id = delta.after.clone();
        }

        // 4. 校验合并后的目标快照并核对目标 BLAKE3 摘要
        next.validate()?;
        let actual_target_digest = next.compute_digest_hex()?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(ModProfileDeltaPatchStoreError::IntegrityMismatch {
                context: format!("apply patch {:?} target_snapshot_blake3_hex", self.patch_id),
                expected: self.target_snapshot_blake3_hex.clone(),
                actual: actual_target_digest,
            });
        }
        Ok(next)
    }

    /// 导出规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当快照校验失败或编码失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn to_canonical_ron(&self) -> Result<String, ModProfileDeltaPatchStoreError> {
        to_canonical_mod_profile_delta_patch_ron(self)
    }

    /// 复用目标缓冲区导出规范化 LF RON 文本。
    ///
    /// # Errors
    ///
    /// 当快照校验失败或编码失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModProfileDeltaPatchStoreError> {
        to_canonical_mod_profile_delta_patch_ron_into(self, out)
    }

    /// 导出规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当快照校验失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn to_canonical_json(&self) -> Result<String, ModProfileDeltaPatchStoreError> {
        to_canonical_mod_profile_delta_patch_json(self)
    }

    /// 复用目标缓冲区导出规范化 LF JSON 文本。
    ///
    /// # Errors
    ///
    /// 当快照校验失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModProfileDeltaPatchStoreError> {
        to_canonical_mod_profile_delta_patch_json_into(self, out)
    }
}

fn check_core_mod_update_guard(
    base: &ModProfileSetBaselineSnapshot,
    before: &ModProfileDeltaProfileRecord,
    after: &ModProfileDeltaProfileRecord,
    options: &ModProfileDeltaApprovalOptions,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    for core_mod_id in &base.core_mod_ids {
        let was_enabled = before
            .mods
            .get(core_mod_id)
            .is_some_and(|entry| entry.enabled);
        let now_enabled = after
            .mods
            .get(core_mod_id)
            .is_some_and(|entry| entry.enabled);
        if was_enabled && !now_enabled && !options.is_core_mod_approved(core_mod_id) {
            return Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                code: "CORE_MOD_DISABLE_OR_REMOVE_BLOCKED",
                target: core_mod_id.clone(),
                reason: format!(
                    "disabling or removing core mod {core_mod_id:?} in profile {:?} requires approval",
                    before.profile_id
                ),
            });
        }
    }
    Ok(())
}

/// 增量补丁存储引擎配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStoreConfig {
    /// 历史环保留最大快照数（`0..=MOD_PROFILE_DELTA_PATCH_MAX_HISTORY_LIMIT`）。
    pub max_history: usize,
    /// 损坏文件隔离区保留最大文件数（`0..=MOD_PROFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT`）。
    pub max_quarantine: usize,
    /// 单文件最大允许字节数（`1..=MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES`）。
    pub max_payload_bytes: usize,
}

impl Default for ModProfileDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: MOD_PROFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl ModProfileDeltaPatchStoreConfig {
    /// 校验存储引擎配置合法性。
    ///
    /// # Errors
    ///
    /// 当任意上限超出硬边界或 `max_payload_bytes == 0` 时返回 [`ModProfileDeltaPatchStoreError`]。
    pub const fn validate(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        if self.max_history > MOD_PROFILE_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(ModProfileDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine > MOD_PROFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
            return Err(ModProfileDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                value: self.max_quarantine,
                max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(ModProfileDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                value: self.max_payload_bytes,
                max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

/// 原子持久化确定性故障注入点。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModProfileDeltaPatchFaultInjection {
    /// 不注入任何故障。
    #[default]
    None,
    /// 临时文件落盘后、原子替换活跃文件前失败（清理临时文件，原文件无损）。
    FailBeforeReplace,
    /// 写入 `.bak` 后替换期间失败（自动回滚并清理临时与备份文件）。
    FailDuringReplaceRollback,
    /// 模拟进程半写崩溃：保留 `.bak` 与残留 `.tmp`，截断损坏主文件等待 `recover()`/`load_active_safe()` 自愈。
    SimulateHalfWriteCrash,
}

/// 快照恢复来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModProfileDeltaPatchRecoverySource {
    /// 直接来自健康的活跃文件。
    Active,
    /// 从 `.bak` 备份文件恢复。
    Backup,
    /// 从历史环最新健康快照恢复。
    History,
}

/// 隔离损坏文件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchQuarantineRecord {
    /// 原始损坏文件路径。
    pub original_path: String,
    /// 隔离后的归档文件路径。
    pub quarantined_path: String,
    /// 触发隔离的错误原因。
    pub reason: String,
}

/// 历史快照摘要条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchSummary {
    /// 补丁标识符。
    pub patch_id: String,
    /// 存储序号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 变更总数。
    pub total_changes: usize,
    /// 预检结论。
    pub verdict: ModProfileDeltaPreflightVerdict,
    /// 完整封装快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 双补丁快照结构化差异变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModProfileDeltaPatchDiffKind {
    /// 目标快照新增的条目。
    Added,
    /// 目标快照移除的条目。
    Removed,
    /// 双侧均存在但内容不同的条目。
    Modified,
}

/// 双补丁快照结构化差异单条记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaPatchDiffEntry {
    /// 差异作用域（如 `profile_delta`、`core_mod_delta`、`pointer`、`metadata`）。
    pub scope: String,
    /// 差异键。
    pub key: String,
    /// 变更类型。
    pub kind: ModProfileDeltaPatchDiffKind,
    /// 起始摘要描述。
    pub from_summary: Option<String>,
    /// 目标摘要描述。
    pub to_summary: Option<String>,
}

/// 两个历史/活跃补丁快照之间的确定性结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModProfileDeltaPatchDiff {
    /// 起始序号。
    pub from_sequence: u64,
    /// 目标序号。
    pub to_sequence: u64,
    /// 起始补丁标识。
    pub from_patch_id: String,
    /// 目标补丁标识。
    pub to_patch_id: String,
    /// 按 `(scope, key)` 规范排序的差异条目列表。
    pub entries: Vec<ModProfileDeltaPatchDiffEntry>,
    /// 差异报告自身的域隔离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

/// 原子保存操作报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchSaveReport {
    /// 保存的补丁标识。
    pub patch_id: String,
    /// 之前的活跃序号（首次写入为 `None`）。
    pub previous_sequence: Option<u64>,
    /// 本次写入的新序号。
    pub saved_sequence: u64,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 封装快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 是否归档了上一活跃快照至历史环。
    pub archived_previous: bool,
    /// 因超出 `max_history` 被裁剪的旧序号列表（升序）。
    pub pruned_sequences: Vec<u64>,
}

/// 启动恢复报告。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModProfileDeltaPatchRecoveryReport {
    /// 清理的残留 `.tmp` 文件路径列表（升序）。
    pub removed_temp_files: Vec<String>,
    /// 清理的多余 `.bak` 文件路径列表（升序）。
    pub cleaned_backups: Vec<String>,
    /// 本次被移入隔离区的损坏文件记录。
    pub quarantined_files: Vec<ModProfileDeltaPatchQuarantineRecord>,
    /// 因超出 `max_quarantine` 被裁剪的旧隔离文件路径列表（升序）。
    pub pruned_quarantine_files: Vec<String>,
    /// 最终活跃快照恢复来源（若无任何可恢复快照则为 `None`）。
    pub restored_from: Option<ModProfileDeltaPatchRecoverySource>,
    /// 恢复后的活跃序号。
    pub active_sequence: Option<u64>,
}

impl ModProfileDeltaPatchRecoveryReport {
    /// 若本次恢复执行了任何清理、隔离或回滚动作则返回 `true`。
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.restored_from,
                Some(
                    ModProfileDeltaPatchRecoverySource::Backup
                        | ModProfileDeltaPatchRecoverySource::History
                )
            )
    }
}

/// 安全加载（自愈）结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchSafeLoadOutcome {
    /// 加载或恢复得到的活跃快照（若存储为空或全部不可用则为 `None`）。
    pub snapshot: Option<ModProfileDeltaPatchSnapshot>,
    /// 本次加载来源。
    pub source: Option<ModProfileDeltaPatchRecoverySource>,
    /// 伴随执行的恢复报告。
    pub recovery: ModProfileDeltaPatchRecoveryReport,
}

/// 历史回滚操作报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchRollbackReport {
    /// 回滚前的活跃序号。
    pub previous_sequence: u64,
    /// 回滚源历史序号。
    pub restored_from_sequence: u64,
    /// 回滚源补丁标识。
    pub restored_from_patch_id: String,
    /// 回滚生成的新单调递增序号（`previous_sequence + 1`）。
    pub new_sequence: u64,
    /// 回滚后的完整新快照。
    pub snapshot: ModProfileDeltaPatchSnapshot,
}

/// 历史修订回放报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchReplayReport {
    /// 起始基线修订号。
    pub initial_revision: u64,
    /// 回放结束后的最终修订号。
    pub final_revision: u64,
    /// 按应用顺序排列的存储序号列表。
    pub applied_sequences: Vec<u64>,
    /// 按应用顺序排列的补丁标识列表。
    pub applied_patch_ids: Vec<String>,
    /// 回放完成后的完整配置方案集合快照。
    pub resulting_snapshot: ModProfileSetBaselineSnapshot,
    /// 最终快照的 BLAKE3 摘要。
    pub resulting_digest_hex: String,
}

/// Mod 配置方案增量补丁存储引擎分层错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModProfileDeltaPatchStoreError {
    /// Schema 版本不受支持。
    UnsupportedSchemaVersion {
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 序号或修订号非法（必须 `>= 1`）。
    InvalidSequence {
        /// 字段名称。
        field: &'static str,
        /// 非法值。
        value: u64,
    },
    /// 写入序号未严格单调递增。
    NonMonotonicSequence {
        /// 当前磁盘活跃序号。
        current: u64,
        /// 提议写入的新序号。
        proposed: u64,
    },
    /// 补丁标识与既有活跃或历史记录重复。
    DuplicatePatchId {
        /// 重复的补丁标识。
        patch_id: String,
    },
    /// 字段格式或语义非法。
    InvalidField {
        /// 字段名称。
        field: &'static str,
        /// 失败原因。
        reason: String,
    },
    /// 配置方案内出现重复的 Mod 加载优先级。
    DuplicateModPriority {
        /// 配置方案标识。
        profile_id: String,
        /// 冲突 Mod 标识。
        mod_id: String,
        /// 冲突优先级值。
        priority: u32,
    },
    /// 默认或活跃配置方案指针引用不存在的方案。
    MissingProfileReference {
        /// 字段名称。
        field: &'static str,
        /// 缺失的方案标识。
        profile_id: String,
    },
    /// 集合或字节长度超过安全上限。
    LimitExceeded {
        /// 字段名称。
        field: &'static str,
        /// 实际值。
        actual: usize,
        /// 允许最大值。
        max_allowed: usize,
    },
    /// 十六进制 BLAKE3 摘要格式非法。
    InvalidDigestHex {
        /// 字段名称。
        field: &'static str,
        /// 非法值。
        value: String,
    },
    /// 完整性或防篡改摘要校验不匹配。
    IntegrityMismatch {
        /// 校验上下文。
        context: String,
        /// 期望值。
        expected: String,
        /// 实际值。
        actual: String,
    },
    /// 工作区标识不匹配。
    WorkspaceMismatch {
        /// 期望工作区。
        expected: String,
        /// 实际工作区。
        actual: String,
    },
    /// 基线快照修订号不匹配。
    BaselineRevisionMismatch {
        /// 补丁期望的基线修订号。
        expected: u64,
        /// 实际基线修订号。
        actual: u64,
    },
    /// 基线快照 BLAKE3 摘要不匹配。
    BaselineDigestMismatch {
        /// 补丁绑定的基线摘要。
        expected: String,
        /// 实际基线摘要。
        actual: String,
    },
    /// 安全审批门禁拒绝本次合并或回放。
    ApprovalRejected {
        /// 稳定拒绝码。
        code: &'static str,
        /// 涉及目标。
        target: String,
        /// 拒绝原因。
        reason: String,
    },
    /// 补丁前置状态与当前基线冲突。
    ApplyConflict {
        /// 冲突目标。
        target: String,
        /// 冲突原因。
        reason: String,
    },
    /// 存储配置参数非法。
    InvalidConfig {
        /// 字段名称。
        field: &'static str,
        /// 请求值。
        value: usize,
        /// 允许最大值。
        max_allowed: usize,
    },
    /// 未找到目标活跃或历史补丁快照。
    NotFound {
        /// 查询目标描述。
        target: String,
    },
    /// 输入字节流不是合法 UTF-8。
    InvalidUtf8 {
        /// 上下文路径。
        context: String,
        /// 合法前缀字节数。
        valid_up_to: usize,
        /// 详细原因。
        message: String,
    },
    /// 文档嵌套深度超过安全上限。
    NestingDepthExceeded {
        /// 实际深度。
        depth: usize,
        /// 允许最大深度。
        max_depth: usize,
    },
    /// RON 编解码失败。
    RonCodec {
        /// 上下文。
        context: String,
        /// 错误详情。
        message: String,
    },
    /// JSON 编解码失败。
    JsonCodec {
        /// 上下文。
        context: String,
        /// 错误详情。
        message: String,
    },
    /// 故障注入或写入失败触发原子回滚，原文件保持无损。
    RolledBack {
        /// 操作名称。
        operation: &'static str,
        /// 目标路径。
        path: String,
        /// 回滚原因。
        reason: String,
    },
    /// 故障注入模拟了进程半写崩溃，等待 `recover()` / `load_active_safe()` 恢复。
    CrashSimulated {
        /// 操作名称。
        operation: &'static str,
        /// 目标路径。
        path: String,
        /// 模拟说明。
        reason: String,
    },
    /// 严格崩溃恢复失败（主文件与备份均不可用）。
    RecoveryFailed {
        /// 涉及路径。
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

impl ModProfileDeltaPatchStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => "MOD_PROFILE_DELTA_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "MOD_PROFILE_DELTA_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "MOD_PROFILE_DELTA_NON_MONOTONIC_SEQUENCE",
            Self::DuplicatePatchId { .. } => "MOD_PROFILE_DELTA_DUPLICATE_PATCH_ID",
            Self::InvalidField { .. } => "MOD_PROFILE_DELTA_INVALID_FIELD",
            Self::DuplicateModPriority { .. } => "MOD_PROFILE_DELTA_DUPLICATE_MOD_PRIORITY",
            Self::MissingProfileReference { .. } => "MOD_PROFILE_DELTA_MISSING_PROFILE_REF",
            Self::LimitExceeded { .. } => "MOD_PROFILE_DELTA_LIMIT_EXCEEDED",
            Self::InvalidDigestHex { .. } => "MOD_PROFILE_DELTA_INVALID_DIGEST_HEX",
            Self::IntegrityMismatch { .. } => "MOD_PROFILE_DELTA_INTEGRITY_MISMATCH",
            Self::WorkspaceMismatch { .. } => "MOD_PROFILE_DELTA_WORKSPACE_MISMATCH",
            Self::BaselineRevisionMismatch { .. } => "MOD_PROFILE_DELTA_BASELINE_REVISION_MISMATCH",
            Self::BaselineDigestMismatch { .. } => "MOD_PROFILE_DELTA_BASELINE_DIGEST_MISMATCH",
            Self::ApprovalRejected { .. } => "MOD_PROFILE_DELTA_APPROVAL_REJECTED",
            Self::ApplyConflict { .. } => "MOD_PROFILE_DELTA_APPLY_CONFLICT",
            Self::InvalidConfig { .. } => "MOD_PROFILE_DELTA_INVALID_CONFIG",
            Self::NotFound { .. } => "MOD_PROFILE_DELTA_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "MOD_PROFILE_DELTA_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_PROFILE_DELTA_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_PROFILE_DELTA_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "MOD_PROFILE_DELTA_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "MOD_PROFILE_DELTA_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_PROFILE_DELTA_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "MOD_PROFILE_DELTA_RECOVERY_FAILED",
            Self::Io { .. } => "MOD_PROFILE_DELTA_IO_ERROR",
        }
    }
}

impl fmt::Display for ModProfileDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema_version {found} (expected {expected})"
                )
            }
            Self::InvalidSequence { field, value } => {
                write!(f, "invalid {field} {value} (must be >= 1)")
            }
            Self::NonMonotonicSequence { current, proposed } => {
                write!(
                    f,
                    "non-monotonic sequence: current={current}, proposed={proposed}"
                )
            }
            Self::DuplicatePatchId { patch_id } => {
                write!(f, "duplicate patch_id {patch_id:?}")
            }
            Self::InvalidField { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::DuplicateModPriority {
                profile_id,
                mod_id,
                priority,
            } => write!(
                f,
                "duplicate mod priority {priority} for mod {mod_id:?} in profile {profile_id:?}"
            ),
            Self::MissingProfileReference { field, profile_id } => {
                write!(f, "{field} references missing profile {profile_id:?}")
            }
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(f, "{field} count/size {actual} exceeds limit {max_allowed}"),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid 64-char lowercase BLAKE3 hex in {field}: {value:?}"
            ),
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected {expected}, got {actual}"
            ),
            Self::WorkspaceMismatch { expected, actual } => {
                write!(
                    f,
                    "workspace_id mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::BaselineRevisionMismatch { expected, actual } => write!(
                f,
                "baseline revision mismatch: expected {expected}, got {actual}"
            ),
            Self::BaselineDigestMismatch { expected, actual } => write!(
                f,
                "baseline digest mismatch: expected {expected}, got {actual}"
            ),
            Self::ApprovalRejected {
                code,
                target,
                reason,
            } => write!(f, "approval rejected [{code}] on {target:?}: {reason}"),
            Self::ApplyConflict { target, reason } => {
                write!(f, "delta apply conflict on {target:?}: {reason}")
            }
            Self::InvalidConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config {field}={value} (allowed 0..={max_allowed} / 1..={max_allowed})"
            ),
            Self::NotFound { target } => write!(f, "delta patch snapshot not found: {target}"),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
            ),
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(f, "nesting depth {depth} exceeds limit {max_depth}")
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
            } => write!(f, "{operation} rolled back on {path}: {reason}"),
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => write!(f, "simulated crash during {operation} on {path}: {reason}"),
            Self::RecoveryFailed { path, reason } => {
                write!(f, "recovery failed on {path}: {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on {path}: {message}"),
        }
    }
}

impl std::error::Error for ModProfileDeltaPatchStoreError {}

/// Mod 配置方案增量补丁原子存储引擎。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModProfileDeltaPatchStore {
    root_dir: PathBuf,
    config: ModProfileDeltaPatchStoreConfig,
}

impl ModProfileDeltaPatchStore {
    /// 使用默认配置打开或初始化存储引擎。
    ///
    /// # Errors
    ///
    /// 当创建目录失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self, ModProfileDeltaPatchStoreError> {
        Self::open_with_config(root_dir, ModProfileDeltaPatchStoreConfig::default())
    }

    /// 使用自定义配置打开或初始化存储引擎。
    ///
    /// # Errors
    ///
    /// 当配置非法或目录初始化失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn open_with_config(
        root_dir: impl Into<PathBuf>,
        config: ModProfileDeltaPatchStoreConfig,
    ) -> Result<Self, ModProfileDeltaPatchStoreError> {
        config.validate()?;
        let store = Self {
            root_dir: root_dir.into(),
            config,
        };
        store.ensure_layout()?;
        Ok(store)
    }

    /// 返回存储根目录路径。
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// 返回当前活跃补丁快照文件路径。
    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.root_dir.join(MOD_PROFILE_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回活跃补丁快照 `.bak` 备份文件路径。
    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    /// 返回历史环目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir.join(MOD_PROFILE_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏文件隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_PROFILE_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前存储配置。
    #[must_use]
    pub const fn config(&self) -> ModProfileDeltaPatchStoreConfig {
        self.config
    }

    /// 返回指定序号历史快照的文件路径。
    ///
    /// # Errors
    ///
    /// 当 `sequence == 0` 时返回 [`ModProfileDeltaPatchStoreError::InvalidSequence`]。
    pub fn history_path(&self, sequence: u64) -> Result<PathBuf, ModProfileDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        Ok(self.history_dir().join(format!(
            "seq_{sequence:020}.{MOD_PROFILE_DELTA_PATCH_FILE_EXTENSION}"
        )))
    }

    /// 原子保存新的补丁快照（无故障注入）。
    ///
    /// # Errors
    ///
    /// 当快照校验失败、序号非单调递增、补丁标识重复或落盘失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn save_snapshot(
        &self,
        snapshot: &ModProfileDeltaPatchSnapshot,
    ) -> Result<ModProfileDeltaPatchSaveReport, ModProfileDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, ModProfileDeltaPatchFaultInjection::None)
    }

    /// 带故障注入点地原子保存新的补丁快照。
    ///
    /// # Errors
    ///
    /// 当快照校验失败、序号非严格单调递增、补丁标识重复、触发回滚、模拟崩溃或 I/O 失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModProfileDeltaPatchSnapshot,
        fault: ModProfileDeltaPatchFaultInjection,
    ) -> Result<ModProfileDeltaPatchSaveReport, ModProfileDeltaPatchStoreError> {
        snapshot.validate()?;
        self.ensure_layout()?;

        let active_path = self.active_path();
        let existing = match fs::read(&active_path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = active_path.display().to_string();
                let doc = parse_mod_profile_delta_patch_ron_bytes(&bytes, &ctx)?;
                if snapshot.sequence <= doc.sequence {
                    return Err(ModProfileDeltaPatchStoreError::NonMonotonicSequence {
                        current: doc.sequence,
                        proposed: snapshot.sequence,
                    });
                }
                if doc.patch_id == snapshot.patch_id {
                    return Err(ModProfileDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                Some((doc, bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(ModProfileDeltaPatchStoreError::io(
                    "read_existing_active",
                    &active_path,
                    &err,
                ));
            }
        };

        // 检查历史环中是否已存在同名 patch_id
        for hist_seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist_doc) = self.load_history_sequence(hist_seq)?
                && hist_doc.patch_id == snapshot.patch_id
            {
                return Err(ModProfileDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let encoded = to_canonical_mod_profile_delta_patch_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();
        self.check_payload_size("encoded_snapshot", encoded_bytes.len())?;

        atomic_replace_with_backup(
            &active_path,
            encoded_bytes,
            "save_snapshot",
            fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_mod_profile_delta_patch_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.sequence != snapshot.sequence
                {
                    return Err(ModProfileDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: snapshot.content_blake3_hex.clone(),
                        actual: parsed.content_blake3_hex,
                    });
                }
                Ok(())
            },
        )?;

        let mut archived_previous = false;
        let mut pruned_sequences = Vec::new();
        let previous_sequence = existing.as_ref().map(|(doc, _)| doc.sequence);

        if let Some((prev_doc, prev_bytes)) = &existing
            && self.config.max_history > 0
        {
            let hist_path = self.history_path(prev_doc.sequence)?;
            atomic_write_new_file(&hist_path, prev_bytes)?;
            archived_previous = true;
            pruned_sequences = self.prune_history()?;
        }

        Ok(ModProfileDeltaPatchSaveReport {
            patch_id: snapshot.patch_id.clone(),
            previous_sequence,
            saved_sequence: snapshot.sequence,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            archived_previous,
            pruned_sequences,
        })
    }

    /// 严格只读加载当前活跃快照；若不存在则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当文件超长、损坏、存在未知字段或双层摘要校验失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn load_active(
        &self,
    ) -> Result<Option<ModProfileDeltaPatchSnapshot>, ModProfileDeltaPatchStoreError> {
        let path = self.active_path();
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_profile_delta_patch_ron_bytes(&bytes, &ctx)?;
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModProfileDeltaPatchStoreError::io(
                "read_active_snapshot",
                &path,
                &err,
            )),
        }
    }

    /// 安全自愈加载：自动清理残留 `.tmp`，主文件损坏时隔离至 `quarantine/` 并按 `.bak` -> 最新历史环降级恢复。
    ///
    /// # Errors
    ///
    /// 当文件系统 I/O 失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn load_active_safe(
        &self,
    ) -> Result<ModProfileDeltaPatchSafeLoadOutcome, ModProfileDeltaPatchStoreError> {
        let recovery = self.recover()?;
        let snapshot = self.load_active()?;
        let source = if snapshot.is_some() {
            recovery
                .restored_from
                .or(Some(ModProfileDeltaPatchRecoverySource::Active))
        } else {
            None
        };
        Ok(ModProfileDeltaPatchSafeLoadOutcome {
            snapshot,
            source,
            recovery,
        })
    }

    /// 严格从 `.bak` 备份恢复活跃快照（要求 `.bak` 存在且校验健康）。
    ///
    /// # Errors
    ///
    /// 当 `.bak` 不存在、损坏或校验失败时返回 [`ModProfileDeltaPatchStoreError::RecoveryFailed`]。
    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStoreError> {
        let active_path = self.active_path();
        let bak_path = self.active_backup_path();
        if !bak_path.exists() {
            return Err(ModProfileDeltaPatchStoreError::RecoveryFailed {
                path: bak_path.display().to_string(),
                reason: String::from("backup file does not exist"),
            });
        }
        let bak_bytes = fs::read(&bak_path).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("read_backup_strict", &bak_path, &err)
        })?;
        self.check_payload_size("backup_snapshot", bak_bytes.len())?;
        let bak_ctx = bak_path.display().to_string();
        let doc = parse_mod_profile_delta_patch_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
            ModProfileDeltaPatchStoreError::RecoveryFailed {
                path: bak_ctx,
                reason: format!("backup file is corrupted: {err}"),
            }
        })?;
        atomic_write_new_file(&active_path, &bak_bytes)?;
        fs::remove_file(&bak_path).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("remove_restored_backup", &bak_path, &err)
        })?;
        Ok(doc)
    }

    /// 幂等启动崩溃恢复：清理 `.tmp`、校验主文件、损坏时隔离并依次尝试 `.bak` 与历史环最新健康快照恢复。
    ///
    /// # Errors
    ///
    /// 当目录操作或文件 I/O 失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn recover(
        &self,
    ) -> Result<ModProfileDeltaPatchRecoveryReport, ModProfileDeltaPatchStoreError> {
        let mut report = ModProfileDeltaPatchRecoveryReport::default();
        if !self.root_dir.exists() {
            return Ok(report);
        }
        self.ensure_layout()?;

        // 1. 清理根目录与历史目录下的残留 .tmp 文件
        cleanup_temp_files_in_dir(&self.root_dir, &mut report.removed_temp_files)?;
        cleanup_temp_files_in_dir(&self.history_dir(), &mut report.removed_temp_files)?;
        report.removed_temp_files.sort();

        let active_path = self.active_path();
        let bak_path = self.active_backup_path();

        // 2. 校验当前活跃文件
        if active_path.exists() {
            match self.load_active() {
                Ok(Some(doc)) => {
                    if bak_path.exists() {
                        fs::remove_file(&bak_path).map_err(|err| {
                            ModProfileDeltaPatchStoreError::io(
                                "remove_stale_backup",
                                &bak_path,
                                &err,
                            )
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                    report.restored_from = Some(ModProfileDeltaPatchRecoverySource::Active);
                    report.active_sequence = Some(doc.sequence);
                    return Ok(report);
                }
                Ok(None) => {}
                Err(err) => {
                    let record = self.quarantine_corrupt_file(&active_path, &err.to_string())?;
                    report.quarantined_files.push(record);
                }
            }
        }

        // 3. 尝试从 .bak 恢复
        if bak_path.exists() {
            match fs::read(&bak_path) {
                Ok(bak_bytes) => {
                    let bak_ctx = bak_path.display().to_string();
                    match self
                        .check_payload_size("backup_snapshot", bak_bytes.len())
                        .and_then(|()| {
                            parse_mod_profile_delta_patch_ron_bytes(&bak_bytes, &bak_ctx)
                        }) {
                        Ok(doc) => {
                            atomic_write_new_file(&active_path, &bak_bytes)?;
                            fs::remove_file(&bak_path).map_err(|err| {
                                ModProfileDeltaPatchStoreError::io(
                                    "remove_restored_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.restored_from = Some(ModProfileDeltaPatchRecoverySource::Backup);
                            report.active_sequence = Some(doc.sequence);
                            report.pruned_quarantine_files = self.prune_quarantine()?;
                            return Ok(report);
                        }
                        Err(err) => {
                            let record =
                                self.quarantine_corrupt_file(&bak_path, &err.to_string())?;
                            report.quarantined_files.push(record);
                        }
                    }
                }
                Err(err) => {
                    return Err(ModProfileDeltaPatchStoreError::io(
                        "read_backup_during_recover",
                        &bak_path,
                        &err,
                    ));
                }
            }
        }

        // 4. 尝试从历史环最新健康快照恢复
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        for &seq in sequences.iter().rev() {
            let hist_path = self.history_path(seq)?;
            let Ok(bytes) = fs::read(&hist_path) else {
                continue;
            };
            let ctx = hist_path.display().to_string();
            if self
                .check_payload_size("history_snapshot", bytes.len())
                .and_then(|()| parse_mod_profile_delta_patch_ron_bytes(&bytes, &ctx))
                .is_ok_and(|doc| doc.sequence == seq)
            {
                atomic_write_new_file(&active_path, &bytes)?;
                report.restored_from = Some(ModProfileDeltaPatchRecoverySource::History);
                report.active_sequence = Some(seq);
                break;
            }
        }

        report.pruned_quarantine_files = self.prune_quarantine()?;
        report.cleaned_backups.sort();
        Ok(report)
    }

    /// 按序号升序枚举历史环中的所有补丁摘要。
    ///
    /// # Errors
    ///
    /// 当历史目录读取失败或任意历史快照损坏时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn list_history(
        &self,
    ) -> Result<Vec<ModProfileDeltaPatchSummary>, ModProfileDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        let mut summaries = Vec::with_capacity(sequences.len());
        for seq in sequences {
            if let Some(doc) = self.load_history_sequence(seq)? {
                summaries.push(summary_from_snapshot(&doc));
            }
        }
        Ok(summaries)
    }

    /// 只读加载指定序号的历史补丁快照；若不存在则返回 `Ok(None)`。
    ///
    /// # Errors
    ///
    /// 当序号非法、文件损坏或序号绑定不匹配时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<Option<ModProfileDeltaPatchSnapshot>, ModProfileDeltaPatchStoreError> {
        let path = self.history_path(sequence)?;
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("history_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_profile_delta_patch_ron_bytes(&bytes, &ctx)?;
                if doc.sequence != sequence {
                    return Err(ModProfileDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("history sequence binding {}", path.display()),
                        expected: sequence.to_string(),
                        actual: doc.sequence.to_string(),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModProfileDeltaPatchStoreError::io(
                "read_history_sequence",
                &path,
                &err,
            )),
        }
    }

    /// 按 `patch_id` 只读查询快照（优先匹配活跃快照，再扫描历史环）。
    ///
    /// # Errors
    ///
    /// 当 `patch_id` 非法或扫描中遇到损坏文件时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<Option<ModProfileDeltaPatchSnapshot>, ModProfileDeltaPatchStoreError> {
        validate_identifier("patch_id", patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(Some(active));
        }
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == patch_id
            {
                return Ok(Some(hist));
            }
        }
        Ok(None)
    }

    /// 枚举当前隔离区中的文件名列表（字典序）。
    ///
    /// # Errors
    ///
    /// 当目录读取失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn list_quarantine(&self) -> Result<Vec<String>, ModProfileDeltaPatchStoreError> {
        let dir = self.quarantine_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&dir)
            .map_err(|err| ModProfileDeltaPatchStoreError::io("read_quarantine_dir", &dir, &err))?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModProfileDeltaPatchStoreError::io("read_quarantine_entry", &dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(MOD_PROFILE_DELTA_PATCH_QUARANTINE_SUFFIX)
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    /// 按历史序号回滚活跃快照（生成新的单调递增序号以保留完整审计链）。
    ///
    /// # Errors
    ///
    /// 当活跃快照或目标历史序号不存在、序号溢出或落盘失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn rollback_to_sequence(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<ModProfileDeltaPatchRollbackReport, ModProfileDeltaPatchStoreError> {
        if target_sequence == 0 {
            return Err(ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "target_sequence",
                value: target_sequence,
            });
        }
        let Some(current) = self.load_active()? else {
            return Err(ModProfileDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        let Some(historical) = self.load_history_sequence(target_sequence)? else {
            return Err(ModProfileDeltaPatchStoreError::NotFound {
                target: format!("history sequence {target_sequence}"),
            });
        };
        let next_sequence = current.sequence.checked_add(1).ok_or(
            ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: current.sequence,
            },
        )?;
        let mut notes = historical.approval_notes.clone();
        notes.insert(
            String::from("rollback_from_sequence"),
            target_sequence.to_string(),
        );
        notes.insert(
            String::from("rollback_from_patch_id"),
            historical.patch_id.clone(),
        );

        let restored = ModProfileDeltaPatchSnapshot::build(ModProfileDeltaPatchBuildParams {
            patch_id: rollback_patch_id.into(),
            sequence: next_sequence,
            workspace_id: historical.workspace_id,
            base_revision: historical.base_revision,
            target_revision: historical.target_revision,
            base_snapshot_blake3_hex: historical.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: historical.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: Some(current.content_blake3_hex.clone()),
            author: author.into(),
            reason: reason.into(),
            default_profile_delta: historical.default_profile_delta,
            active_profile_delta: historical.active_profile_delta,
            profile_deltas: historical.profile_deltas,
            core_mod_deltas: historical.core_mod_deltas,
            approval_notes: notes,
        })?;

        self.save_snapshot(&restored)?;
        Ok(ModProfileDeltaPatchRollbackReport {
            previous_sequence: current.sequence,
            restored_from_sequence: target_sequence,
            restored_from_patch_id: historical.patch_id,
            new_sequence: next_sequence,
            snapshot: restored,
        })
    }

    /// 按历史 `patch_id` 回滚活跃快照。
    ///
    /// # Errors
    ///
    /// 当未找到对应历史补丁或回滚保存失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<ModProfileDeltaPatchRollbackReport, ModProfileDeltaPatchStoreError> {
        validate_identifier("target_patch_id", target_patch_id)?;
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == target_patch_id
            {
                return self.rollback_to_sequence(seq, rollback_patch_id, author, reason);
            }
        }
        Err(ModProfileDeltaPatchStoreError::NotFound {
            target: format!("history patch_id {target_patch_id:?}"),
        })
    }

    /// 计算两个序号对应补丁快照（支持历史与当前活跃快照）之间的确定性结构化差异。
    ///
    /// # Errors
    ///
    /// 当任意序号不存在或编码失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<ModProfileDeltaPatchDiff, ModProfileDeltaPatchStoreError> {
        let from_doc = self.load_sequence_any(from_sequence)?.ok_or_else(|| {
            ModProfileDeltaPatchStoreError::NotFound {
                target: format!("sequence {from_sequence}"),
            }
        })?;
        let to_doc = self.load_sequence_any(to_sequence)?.ok_or_else(|| {
            ModProfileDeltaPatchStoreError::NotFound {
                target: format!("sequence {to_sequence}"),
            }
        })?;
        compute_patch_diff(&from_doc, &to_doc)
    }

    /// 使用默认安全审批策略将当前活跃补丁应用到给定基线快照。
    ///
    /// # Errors
    ///
    /// 当无活跃快照或应用校验/审批门禁失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn apply_active_to_baseline(
        &self,
        base: &ModProfileSetBaselineSnapshot,
    ) -> Result<ModProfileSetBaselineSnapshot, ModProfileDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(base, &ModProfileDeltaApprovalOptions::default())
    }

    /// 使用自定义审批策略将当前活跃补丁应用到给定基线快照。
    ///
    /// # Errors
    ///
    /// 当无活跃快照或应用校验/审批门禁失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn apply_active_to_baseline_with_options(
        &self,
        base: &ModProfileSetBaselineSnapshot,
        options: &ModProfileDeltaApprovalOptions,
    ) -> Result<ModProfileSetBaselineSnapshot, ModProfileDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(ModProfileDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        active.apply_to_baseline(base, options)
    }

    /// 按存储序号升序回放历史与活跃补丁链到给定初始基线快照（可选截断至 `up_to_sequence`）。
    ///
    /// 整个回放过程在内存中纯函数执行，若任意一环校验或审批失败，直接返回错误且不污染输入基线。
    ///
    /// # Errors
    ///
    /// 当存储中无符合范围的补丁、任意补丁损坏或任意一环合并校验/审批失败时返回 [`ModProfileDeltaPatchStoreError`]。
    pub fn replay_history_onto_baseline(
        &self,
        initial_base: &ModProfileSetBaselineSnapshot,
        up_to_sequence: Option<u64>,
        options: &ModProfileDeltaApprovalOptions,
    ) -> Result<ModProfileDeltaPatchReplayReport, ModProfileDeltaPatchStoreError> {
        initial_base.validate()?;
        if let Some(limit) = up_to_sequence
            && limit == 0
        {
            return Err(ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "up_to_sequence",
                value: limit,
            });
        }

        let mut ordered = BTreeMap::new();
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if up_to_sequence.is_some_and(|limit| seq > limit) {
                continue;
            }
            if let Some(doc) = self.load_history_sequence(seq)? {
                ordered.insert(doc.sequence, doc);
            }
        }
        if let Some(active) = self.load_active()?
            && up_to_sequence.is_none_or(|limit| active.sequence <= limit)
        {
            ordered.insert(active.sequence, active);
        }

        if ordered.is_empty() {
            return Err(ModProfileDeltaPatchStoreError::NotFound {
                target: String::from("replay patch chain"),
            });
        }

        let mut current = initial_base.clone();
        let mut applied_sequences = Vec::with_capacity(ordered.len());
        let mut applied_patch_ids = Vec::with_capacity(ordered.len());
        for (seq, patch) in ordered {
            current = patch.apply_to_baseline(&current, options)?;
            applied_sequences.push(seq);
            applied_patch_ids.push(patch.patch_id);
        }
        let resulting_digest_hex = current.compute_digest_hex()?;
        Ok(ModProfileDeltaPatchReplayReport {
            initial_revision: initial_base.revision,
            final_revision: current.revision,
            applied_sequences,
            applied_patch_ids,
            resulting_snapshot: current,
            resulting_digest_hex,
        })
    }

    fn load_sequence_any(
        &self,
        sequence: u64,
    ) -> Result<Option<ModProfileDeltaPatchSnapshot>, ModProfileDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModProfileDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        if let Some(active) = self.load_active()?
            && active.sequence == sequence
        {
            return Ok(Some(active));
        }
        self.load_history_sequence(sequence)
    }

    fn ensure_layout(&self) -> Result<(), ModProfileDeltaPatchStoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("create_root_dir", &self.root_dir, &err)
        })?;
        fs::create_dir_all(self.history_dir()).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("create_history_dir", &self.history_dir(), &err)
        })?;
        fs::create_dir_all(self.quarantine_dir()).map_err(|err| {
            ModProfileDeltaPatchStoreError::io(
                "create_quarantine_dir",
                &self.quarantine_dir(),
                &err,
            )
        })?;
        Ok(())
    }

    fn check_payload_size(
        &self,
        field: &'static str,
        size: usize,
    ) -> Result<(), ModProfileDeltaPatchStoreError> {
        if size > self.config.max_payload_bytes {
            return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
                field,
                actual: size,
                max_allowed: self.config.max_payload_bytes,
            });
        }
        Ok(())
    }

    fn prune_history(&self) -> Result<Vec<u64>, ModProfileDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        if sequences.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let remove_count = sequences.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(remove_count);
        for &seq in sequences.iter().take(remove_count) {
            let path = self.history_path(seq)?;
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModProfileDeltaPatchStoreError::io("prune_history_file", &path, &err)
                })?;
                pruned.push(seq);
            }
        }
        Ok(pruned)
    }

    fn quarantine_corrupt_file(
        &self,
        path: &Path,
        reason: &str,
    ) -> Result<ModProfileDeltaPatchQuarantineRecord, ModProfileDeltaPatchStoreError> {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("create_quarantine_dir", &q_dir, &err)
        })?;

        let existing = self.list_quarantine()?;
        let next_idx = existing.len() + 1;
        let raw_bytes = fs::read(path).unwrap_or_default();
        let digest = blake3::hash(&raw_bytes);
        let short_hex = &encode_hex(digest.as_bytes())[..12];
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name = format!(
            "q_{next_idx:06}_{base_name}_{short_hex}{MOD_PROFILE_DELTA_PATCH_QUARANTINE_SUFFIX}"
        );
        let target_path = q_dir.join(target_name);
        if self.config.max_quarantine > 0 {
            fs::rename(path, &target_path).or_else(|_| {
                atomic_write_new_file(&target_path, &raw_bytes)?;
                fs::remove_file(path).map_err(|err| {
                    ModProfileDeltaPatchStoreError::io("remove_quarantined_source", path, &err)
                })
            })?;
        } else {
            fs::remove_file(path).map_err(|err| {
                ModProfileDeltaPatchStoreError::io("remove_corrupt_no_quarantine", path, &err)
            })?;
        }
        Ok(ModProfileDeltaPatchQuarantineRecord {
            original_path: path.display().to_string(),
            quarantined_path: target_path.display().to_string(),
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, ModProfileDeltaPatchStoreError> {
        let names = self.list_quarantine()?;
        if names.len() <= self.config.max_quarantine {
            return Ok(Vec::new());
        }
        let remove_count = names.len() - self.config.max_quarantine;
        let mut pruned = Vec::with_capacity(remove_count);
        for name in names.iter().take(remove_count) {
            let path = self.quarantine_dir().join(name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModProfileDeltaPatchStoreError::io("prune_quarantine_file", &path, &err)
                })?;
                pruned.push(path.display().to_string());
            }
        }
        pruned.sort();
        Ok(pruned)
    }
}

/// 将 [`ModProfileDeltaPatchSnapshot`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当快照校验或 RON 编码失败时返回 [`ModProfileDeltaPatchStoreError`]。
pub fn to_canonical_mod_profile_delta_patch_ron(
    snapshot: &ModProfileDeltaPatchSnapshot,
) -> Result<String, ModProfileDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_profile_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`ModProfileDeltaPatchSnapshot`] 序列化为规范化 LF RON 文本。
///
/// # Errors
///
/// 当快照校验或 RON 编码失败时返回 [`ModProfileDeltaPatchStoreError`]。
pub fn to_canonical_mod_profile_delta_patch_ron_into(
    snapshot: &ModProfileDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    snapshot.validate()?;
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            ModProfileDeltaPatchStoreError::RonCodec {
                context: String::from("ModProfileDeltaPatchSnapshot::to_canonical_ron"),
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

/// 严格解析 RON 文本格式的 [`ModProfileDeltaPatchSnapshot`]（容错 CRLF，拒绝未知字段与篡改）。
///
/// # Errors
///
/// 当嵌套超深、语法非法、存在未知字段或双层摘要校验失败时返回 [`ModProfileDeltaPatchStoreError`]。
pub fn parse_mod_profile_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStoreError> {
    validate_ron_safety(input, context)?;
    let normalized = if input.contains("\r\n") {
        std::borrow::Cow::Owned(input.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    let doc: ModProfileDeltaPatchSnapshot =
        ron::Options::default()
            .from_str(&normalized)
            .map_err(|err| ModProfileDeltaPatchStoreError::RonCodec {
                context: context.to_owned(),
                message: err.to_string(),
            })?;
    doc.validate()?;
    Ok(doc)
}

/// 严格解析 UTF-8 RON 字节流格式的 [`ModProfileDeltaPatchSnapshot`]。
///
/// # Errors
///
/// 当 UTF-8 非法、RON 解析失败或完整性校验不通过时返回 [`ModProfileDeltaPatchStoreError`]。
pub fn parse_mod_profile_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStoreError> {
    let text =
        std::str::from_utf8(bytes).map_err(|err| ModProfileDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_mod_profile_delta_patch_ron_str(text, context)
}

/// 将 [`ModProfileDeltaPatchSnapshot`] 序列化为规范化 LF JSON 文本（零 `serde_json` 依赖）。
///
/// # Errors
///
/// 当快照校验失败时返回 [`ModProfileDeltaPatchStoreError`]。
pub fn to_canonical_mod_profile_delta_patch_json(
    snapshot: &ModProfileDeltaPatchSnapshot,
) -> Result<String, ModProfileDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_profile_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 复用目标缓冲区将 [`ModProfileDeltaPatchSnapshot`] 序列化为规范化 LF JSON 文本。
///
/// # Errors
///
/// 当快照校验失败时返回 [`ModProfileDeltaPatchStoreError`]。
pub fn to_canonical_mod_profile_delta_patch_json_into(
    snapshot: &ModProfileDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", snapshot.schema_version);
    out.push_str("  \"patch_id\": ");
    write_json_string(out, &snapshot.patch_id);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"sequence\": {},", snapshot.sequence);
    out.push_str("  \"workspace_id\": ");
    write_json_string(out, &snapshot.workspace_id);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"base_revision\": {},", snapshot.base_revision);
    let _ = writeln!(out, "  \"target_revision\": {},", snapshot.target_revision);
    out.push_str("  \"base_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.base_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"target_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.target_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"previous_snapshot_blake3_hex\": ");
    match &snapshot.previous_snapshot_blake3_hex {
        Some(hex) => write_json_string(out, hex),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"author\": ");
    write_json_string(out, &snapshot.author);
    out.push_str(",\n");
    out.push_str("  \"reason\": ");
    write_json_string(out, &snapshot.reason);
    out.push_str(",\n");
    out.push_str("  \"default_profile_delta\": ");
    write_opt_scalar_delta_json(out, &snapshot.default_profile_delta, 2);
    out.push_str(",\n");
    out.push_str("  \"active_profile_delta\": ");
    write_opt_scalar_delta_json(out, &snapshot.active_profile_delta, 2);
    out.push_str(",\n");
    out.push_str("  \"profile_deltas\": ");
    write_profile_deltas_json(out, &snapshot.profile_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"core_mod_deltas\": ");
    write_core_mod_deltas_json(out, &snapshot.core_mod_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"approval_notes\": ");
    write_string_map_json(out, &snapshot.approval_notes, 2);
    out.push_str(",\n");
    out.push_str("  \"stats\": ");
    write_stats_json(out, &snapshot.stats, 2);
    out.push_str(",\n");
    out.push_str("  \"preflight_audit\": ");
    write_preflight_audit_json(out, &snapshot.preflight_audit, 2);
    out.push_str(",\n");
    out.push_str("  \"payload_blake3_hex\": ");
    write_json_string(out, &snapshot.payload_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push_str("\n}\n");
    Ok(())
}

/// 严格解析 JSON 文本格式的 [`ModProfileDeltaPatchSnapshot`]（拒绝浮点数、重复键与未知字段）。
///
/// # Errors
///
/// 当 JSON 语法非法、嵌套超深、包含浮点数/未知字段或完整性校验不通过时返回 [`ModProfileDeltaPatchStoreError`]。
pub fn parse_mod_profile_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStoreError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let doc = decode_snapshot_from_json(&value, context)?;
    doc.validate()?;
    Ok(doc)
}

/// 严格解析 UTF-8 JSON 字节流格式的 [`ModProfileDeltaPatchSnapshot`]。
///
/// # Errors
///
/// 当 UTF-8 非法、JSON 解析失败或完整性校验不通过时返回 [`ModProfileDeltaPatchStoreError`]。
pub fn parse_mod_profile_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStoreError> {
    let text =
        std::str::from_utf8(bytes).map_err(|err| ModProfileDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        })?;
    parse_mod_profile_delta_patch_json_str(text, context)
}

fn summary_from_snapshot(doc: &ModProfileDeltaPatchSnapshot) -> ModProfileDeltaPatchSummary {
    ModProfileDeltaPatchSummary {
        patch_id: doc.patch_id.clone(),
        sequence: doc.sequence,
        workspace_id: doc.workspace_id.clone(),
        base_revision: doc.base_revision,
        target_revision: doc.target_revision,
        total_changes: doc.stats.total_changes,
        verdict: doc.preflight_audit.verdict,
        content_blake3_hex: doc.content_blake3_hex.clone(),
    }
}

fn compute_stats(
    default_profile_delta: &Option<ModProfileScalarDelta>,
    active_profile_delta: &Option<ModProfileScalarDelta>,
    profile_deltas: &BTreeMap<String, ModProfileDeltaProfileChange>,
    core_mod_deltas: &BTreeMap<String, ModProfileDeltaCoreModChange>,
) -> ModProfileDeltaPatchStats {
    let mut profile_added = 0usize;
    let mut profile_updated = 0usize;
    let mut profile_removed = 0usize;
    for change in profile_deltas.values() {
        match change.kind {
            ModProfileDeltaOpKind::Add => profile_added += 1,
            ModProfileDeltaOpKind::Update => profile_updated += 1,
            ModProfileDeltaOpKind::Remove => profile_removed += 1,
        }
    }
    let mut core_mod_added = 0usize;
    let mut core_mod_removed = 0usize;
    for change in core_mod_deltas.values() {
        match change.kind {
            ModProfileCoreModChangeKind::Add => core_mod_added += 1,
            ModProfileCoreModChangeKind::Remove => core_mod_removed += 1,
        }
    }
    let default_profile_changed = default_profile_delta.is_some();
    let active_profile_changed = active_profile_delta.is_some();
    let total_changes = profile_added
        + profile_updated
        + profile_removed
        + core_mod_added
        + core_mod_removed
        + usize::from(default_profile_changed)
        + usize::from(active_profile_changed);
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

fn compute_preflight_audit(
    default_profile_delta: &Option<ModProfileScalarDelta>,
    active_profile_delta: &Option<ModProfileScalarDelta>,
    profile_deltas: &BTreeMap<String, ModProfileDeltaProfileChange>,
    core_mod_deltas: &BTreeMap<String, ModProfileDeltaCoreModChange>,
) -> ModProfileDeltaPreflightAudit {
    let mut findings = Vec::new();
    let mut has_blocked = false;
    let mut has_warning = false;

    for (profile_id, change) in profile_deltas {
        if let Some(before) = &change.before
            && before.protection.is_protected()
        {
            has_blocked = true;
            findings.push(ModProfileDeltaAuditFinding {
                code: String::from("PROTECTED_PROFILE_MUTATION"),
                severity: ModProfileDeltaAuditSeverity::Blocked,
                target: profile_id.clone(),
                message: format!(
                    "{} targets protected ({}) profile {profile_id:?}",
                    change.kind.as_str(),
                    before.protection.as_str()
                ),
            });
        }
    }
    for (mod_id, change) in core_mod_deltas {
        has_blocked = true;
        findings.push(ModProfileDeltaAuditFinding {
            code: String::from("CORE_MOD_POLICY_CHANGE"),
            severity: ModProfileDeltaAuditSeverity::Blocked,
            target: mod_id.clone(),
            message: format!(
                "{} core mod policy entry for {mod_id:?}",
                change.kind.as_str()
            ),
        });
    }
    if let Some(delta) = default_profile_delta {
        has_warning = true;
        findings.push(ModProfileDeltaAuditFinding {
            code: String::from("DEFAULT_PROFILE_SWITCHED"),
            severity: ModProfileDeltaAuditSeverity::Warning,
            target: delta.after.clone(),
            message: format!(
                "default_profile_id switched from {:?} to {:?}",
                delta.before, delta.after
            ),
        });
    }
    if let Some(delta) = active_profile_delta {
        has_warning = true;
        findings.push(ModProfileDeltaAuditFinding {
            code: String::from("ACTIVE_PROFILE_SWITCHED"),
            severity: ModProfileDeltaAuditSeverity::Warning,
            target: delta.after.clone(),
            message: format!(
                "active_profile_id switched from {:?} to {:?}",
                delta.before, delta.after
            ),
        });
    }

    findings.sort();
    findings.truncate(MOD_PROFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS);
    let verdict = if has_blocked {
        ModProfileDeltaPreflightVerdict::Blocked
    } else if has_warning {
        ModProfileDeltaPreflightVerdict::Warning
    } else {
        ModProfileDeltaPreflightVerdict::Approved
    };
    ModProfileDeltaPreflightAudit { verdict, findings }
}

fn compute_patch_diff(
    from: &ModProfileDeltaPatchSnapshot,
    to: &ModProfileDeltaPatchSnapshot,
) -> Result<ModProfileDeltaPatchDiff, ModProfileDeltaPatchStoreError> {
    let mut entries = Vec::new();

    if from.default_profile_delta != to.default_profile_delta {
        entries.push(ModProfileDeltaPatchDiffEntry {
            scope: String::from("pointer"),
            key: String::from("default_profile_delta"),
            kind: ModProfileDeltaPatchDiffKind::Modified,
            from_summary: from
                .default_profile_delta
                .as_ref()
                .map(|d| format!("{}->{}", d.before, d.after)),
            to_summary: to
                .default_profile_delta
                .as_ref()
                .map(|d| format!("{}->{}", d.before, d.after)),
        });
    }
    if from.active_profile_delta != to.active_profile_delta {
        entries.push(ModProfileDeltaPatchDiffEntry {
            scope: String::from("pointer"),
            key: String::from("active_profile_delta"),
            kind: ModProfileDeltaPatchDiffKind::Modified,
            from_summary: from
                .active_profile_delta
                .as_ref()
                .map(|d| format!("{}->{}", d.before, d.after)),
            to_summary: to
                .active_profile_delta
                .as_ref()
                .map(|d| format!("{}->{}", d.before, d.after)),
        });
    }

    let mut all_profiles = BTreeSet::new();
    for k in from.profile_deltas.keys() {
        all_profiles.insert(k.clone());
    }
    for k in to.profile_deltas.keys() {
        all_profiles.insert(k.clone());
    }
    for key in all_profiles {
        match (from.profile_deltas.get(&key), to.profile_deltas.get(&key)) {
            (None, Some(after)) => entries.push(ModProfileDeltaPatchDiffEntry {
                scope: String::from("profile_delta"),
                key,
                kind: ModProfileDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModProfileDeltaPatchDiffEntry {
                scope: String::from("profile_delta"),
                key,
                kind: ModProfileDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModProfileDeltaPatchDiffEntry {
                    scope: String::from("profile_delta"),
                    key,
                    kind: ModProfileDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_core_mods = BTreeSet::new();
    for k in from.core_mod_deltas.keys() {
        all_core_mods.insert(k.clone());
    }
    for k in to.core_mod_deltas.keys() {
        all_core_mods.insert(k.clone());
    }
    for key in all_core_mods {
        match (from.core_mod_deltas.get(&key), to.core_mod_deltas.get(&key)) {
            (None, Some(after)) => entries.push(ModProfileDeltaPatchDiffEntry {
                scope: String::from("core_mod_delta"),
                key,
                kind: ModProfileDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModProfileDeltaPatchDiffEntry {
                scope: String::from("core_mod_delta"),
                key,
                kind: ModProfileDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModProfileDeltaPatchDiffEntry {
                    scope: String::from("core_mod_delta"),
                    key,
                    kind: ModProfileDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    entries.sort();

    #[derive(Serialize)]
    struct DiffHashView<'a> {
        from_sequence: u64,
        to_sequence: u64,
        from_patch_id: &'a str,
        to_patch_id: &'a str,
        entries: &'a [ModProfileDeltaPatchDiffEntry],
    }
    let view = DiffHashView {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: &from.patch_id,
        to_patch_id: &to.patch_id,
        entries: &entries,
    };
    let encoded = ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
        ModProfileDeltaPatchStoreError::RonCodec {
            context: String::from("compute_patch_diff"),
            message: err.to_string(),
        }
    })?;
    let digest = compute_domain_digest(
        MOD_PROFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        encoded.as_bytes(),
    );

    Ok(ModProfileDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex: encode_hex(&digest),
    })
}

fn validate_identifier(
    field: &'static str,
    value: &str,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    let bytes = value.as_bytes();
    if bytes.len() < MOD_PROFILE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > MOD_PROFILE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(ModProfileDeltaPatchStoreError::InvalidField {
            field,
            reason: format!(
                "length {} must be within {MOD_PROFILE_DELTA_PATCH_MIN_ID_LEN}..={MOD_PROFILE_DELTA_PATCH_MAX_ID_LEN}",
                bytes.len()
            ),
        });
    }
    if value.contains("..") || value.contains('/') || value.contains('\\') || value.contains('\0') {
        return Err(ModProfileDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not contain path separators or '..'"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModProfileDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must start with lowercase ASCII alphanumeric"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModProfileDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("allowed characters are [a-z0-9._-]"),
        });
    }
    Ok(())
}

fn validate_required_text(
    field: &'static str,
    value: &str,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    if value.is_empty() {
        return Err(ModProfileDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not be empty"),
        });
    }
    if value.len() > MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
            field,
            actual: value.len(),
            max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN,
        });
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(ModProfileDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not have leading/trailing whitespace or control chars"),
        });
    }
    Ok(())
}

fn validate_optional_text(
    field: &'static str,
    value: &str,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    if value.len() > MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN {
        return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
            field,
            actual: value.len(),
            max_allowed: MOD_PROFILE_DELTA_PATCH_MAX_TEXT_LEN,
        });
    }
    if value.chars().any(char::is_control) {
        return Err(ModProfileDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not contain control characters"),
        });
    }
    Ok(())
}

fn validate_tags(
    field: &'static str,
    tags: &BTreeSet<String>,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(ModProfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid tag {tag:?}"),
            });
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(ModProfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("tag {tag:?} contains unsupported character"),
            });
        }
    }
    Ok(())
}

fn validate_config_overrides(
    overrides: &BTreeMap<String, String>,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    if overrides.len() > MAX_KV_COUNT {
        return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
            field: "config_overrides",
            actual: overrides.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (key, value) in overrides {
        if key.is_empty()
            || key.len() > MAX_KV_KEY_LEN
            || key.starts_with('.')
            || key.ends_with('.')
            || key.contains("..")
            || !key
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        {
            return Err(ModProfileDeltaPatchStoreError::InvalidField {
                field: "config_overrides.key",
                reason: format!("invalid config override key {key:?}"),
            });
        }
        if value.len() > MAX_KV_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(ModProfileDeltaPatchStoreError::InvalidField {
                field: "config_overrides.value",
                reason: format!("invalid config override value for key {key:?}"),
            });
        }
    }
    Ok(())
}

fn validate_metadata_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    if map.len() > MAX_KV_COUNT {
        return Err(ModProfileDeltaPatchStoreError::LimitExceeded {
            field,
            actual: map.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (key, value) in map {
        if key.is_empty()
            || key.len() > MAX_KV_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(ModProfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid map key {key:?}"),
            });
        }
        if value.len() > MAX_KV_VALUE_LEN || value.chars().any(char::is_control) {
            return Err(ModProfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid map value for key {key:?}"),
            });
        }
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(ModProfileDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        })
    }
}

fn compute_domain_digest(domain: &[u8], canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_ron_safety(input: &str, context: &str) -> Result<(), ModProfileDeltaPatchStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModProfileDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        PersistError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        } => ModProfileDeltaPatchStoreError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        },
        other => ModProfileDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_PROFILE_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut tmp_paths = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModProfileDeltaPatchStoreError::io("read_dir_for_tmp", dir, &err))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| ModProfileDeltaPatchStoreError::io("read_dir_entry", dir, &err))?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(MOD_PROFILE_DELTA_PATCH_TEMP_SUFFIX))
        {
            tmp_paths.push(path);
        }
    }
    tmp_paths.sort();
    for path in tmp_paths {
        fs::remove_file(&path)
            .map_err(|err| ModProfileDeltaPatchStoreError::io("remove_stale_tmp", &path, &err))?;
        removed.push(path.display().to_string());
    }
    Ok(())
}

fn list_history_sequences_in_dir(dir: &Path) -> Result<Vec<u64>, ModProfileDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let suffix = format!(".{MOD_PROFILE_DELTA_PATCH_FILE_EXTENSION}");
    let mut sequences = BTreeSet::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModProfileDeltaPatchStoreError::io("read_history_dir", dir, &err))?;
    for entry in entries {
        let entry = entry
            .map_err(|err| ModProfileDeltaPatchStoreError::io("read_history_entry", dir, &err))?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&suffix))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            sequences.insert(seq);
        }
    }
    Ok(sequences.into_iter().collect())
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, ModProfileDeltaPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-profile-delta-")
        .suffix(MOD_PROFILE_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModProfileDeltaPatchStoreError::io("create_temp_file", parent, &err))?;
    temp.write_all(bytes)
        .map_err(|err| ModProfileDeltaPatchStoreError::io("write_temp_file", temp.path(), &err))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| ModProfileDeltaPatchStoreError::io("sync_temp_file", temp.path(), &err))?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    ModProfileDeltaPatchStoreError::io("sync_target_file", target, &err)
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
                return Err(ModProfileDeltaPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModProfileDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModProfileDeltaPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModProfileDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModProfileDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModProfileDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), ModProfileDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModProfileDeltaPatchStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| ModProfileDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModProfileDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModProfileDeltaPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModProfileDeltaPatchStoreError::RolledBack {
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
            return Err(ModProfileDeltaPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModProfileDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp) = temp.keep().map_err(|err| {
            ModProfileDeltaPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModProfileDeltaPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModProfileDeltaPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModProfileDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModProfileDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback = fs::read(target)
        .map_err(|err| ModProfileDeltaPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModProfileDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModProfileDeltaPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModProfileDeltaPatchStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

// ============================================================================
// 手写确定性 JSON 编码器与严格解析器（零 serde_json 外部依赖）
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

fn write_opt_scalar_delta_json(
    out: &mut String,
    delta: &Option<ModProfileScalarDelta>,
    indent: usize,
) {
    let Some(d) = delta else {
        out.push_str("null");
        return;
    };
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"before\": ");
    write_json_string(out, &d.before);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"after\": ");
    write_json_string(out, &d.after);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_mod_entry_json(out: &mut String, entry: &ModProfileDeltaModEntry, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"mod_id\": ");
    write_json_string(out, &entry.mod_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"enabled\": {},", entry.enabled);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"pinned\": {},", entry.pinned);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"priority\": {},", entry.priority);
    write_indent(out, indent + 2);
    out.push_str("\"declared_version\": ");
    write_json_string(out, &entry.declared_version);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &entry.tags, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"config_overrides\": ");
    write_string_map_json(out, &entry.config_overrides, indent + 2);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_profile_record_json(
    out: &mut String,
    record: &ModProfileDeltaProfileRecord,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"profile_id\": ");
    write_json_string(out, &record.profile_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"display_name\": ");
    write_json_string(out, &record.display_name);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"description\": ");
    write_json_string(out, &record.description);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"protection\": ");
    write_json_string(out, record.protection.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &record.tags, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &record.metadata, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"mods\": ");
    if record.mods.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        let total = record.mods.len();
        for (idx, (k, entry)) in record.mods.iter().enumerate() {
            write_indent(out, indent + 4);
            write_json_string(out, k);
            out.push_str(": ");
            write_mod_entry_json(out, entry, indent + 4);
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push('}');
    }
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_profile_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModProfileDeltaProfileChange>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, change)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"profile_id\": ");
        write_json_string(out, &change.profile_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, change.kind.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"before\": ");
        match &change.before {
            Some(rec) => write_profile_record_json(out, rec, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"after\": ");
        match &change.after {
            Some(rec) => write_profile_record_json(out, rec, indent + 4),
            None => out.push_str("null"),
        }
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_core_mod_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModProfileDeltaCoreModChange>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, change)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &change.mod_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, change.kind.as_str());
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_stats_json(out: &mut String, stats: &ModProfileDeltaPatchStats, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"profile_added\": {},", stats.profile_added);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"profile_updated\": {},", stats.profile_updated);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"profile_removed\": {},", stats.profile_removed);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"core_mod_added\": {},", stats.core_mod_added);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"core_mod_removed\": {},", stats.core_mod_removed);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"default_profile_changed\": {},",
        stats.default_profile_changed
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"active_profile_changed\": {},",
        stats.active_profile_changed
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"total_changes\": {}", stats.total_changes);
    write_indent(out, indent);
    out.push('}');
}

fn write_preflight_audit_json(
    out: &mut String,
    audit: &ModProfileDeltaPreflightAudit,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"verdict\": ");
    write_json_string(out, audit.verdict.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    if audit.findings.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        let total = audit.findings.len();
        for (idx, item) in audit.findings.iter().enumerate() {
            write_indent(out, indent + 4);
            out.push_str("{\n");
            write_indent(out, indent + 6);
            out.push_str("\"code\": ");
            write_json_string(out, &item.code);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"severity\": ");
            write_json_string(out, item.severity.as_str());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"target\": ");
            write_json_string(out, &item.target);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"message\": ");
            write_json_string(out, &item.message);
            out.push('\n');
            write_indent(out, indent + 4);
            out.push('}');
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push('\n');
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

    fn err(&self, message: impl Into<String>) -> ModProfileDeltaPatchStoreError {
        ModProfileDeltaPatchStoreError::JsonCodec {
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

    fn parse_root(&mut self) -> Result<JsonValue, ModProfileDeltaPatchStoreError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, ModProfileDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModProfileDeltaPatchStoreError::NestingDepthExceeded {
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
    ) -> Result<JsonValue, ModProfileDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_unsigned_integer(&mut self) -> Result<JsonValue, ModProfileDeltaPatchStoreError> {
        let start = self.pos;
        let Some(&first) = self.bytes.get(self.pos) else {
            return Err(self.err("expected digit in JSON integer"));
        };
        if first == b'0' {
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(self.err("leading zeros are not allowed in JSON numbers"));
            }
        } else {
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are not allowed in deterministic JSON"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in JSON integer"))?;
        slice
            .parse::<u64>()
            .map(JsonValue::U64)
            .map_err(|err| self.err(format!("invalid u64 JSON number: {err}")))
    }

    fn parse_string(&mut self) -> Result<String, ModProfileDeltaPatchStoreError> {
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

    fn parse_hex4(&mut self) -> Result<u16, ModProfileDeltaPatchStoreError> {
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

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, ModProfileDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModProfileDeltaPatchStoreError::NestingDepthExceeded {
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

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, ModProfileDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModProfileDeltaPatchStoreError::NestingDepthExceeded {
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

fn json_err(context: &str, message: impl Into<String>) -> ModProfileDeltaPatchStoreError {
    ModProfileDeltaPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModProfileDeltaPatchStoreError> {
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
) -> Result<(), ModProfileDeltaPatchStoreError> {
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
) -> Result<u64, ModProfileDeltaPatchStoreError> {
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
) -> Result<u32, ModProfileDeltaPatchStoreError> {
    let raw = expect_u64(map, key, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows u32")))
}

fn expect_usize(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<usize, ModProfileDeltaPatchStoreError> {
    let raw = expect_u64(map, key, context)?;
    usize::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows usize")))
}

fn expect_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<bool, ModProfileDeltaPatchStoreError> {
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
) -> Result<String, ModProfileDeltaPatchStoreError> {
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
) -> Result<Option<String>, ModProfileDeltaPatchStoreError> {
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

fn decode_string_set(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeSet<String>, ModProfileDeltaPatchStoreError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(context, format!("expected array for {field}")));
    };
    let mut out = BTreeSet::new();
    for item in items {
        let JsonValue::String(s) = item else {
            return Err(json_err(
                context,
                format!("expected string element in {field}"),
            ));
        };
        out.insert(s.clone());
    }
    Ok(out)
}

fn decode_string_map(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeMap<String, String>, ModProfileDeltaPatchStoreError> {
    let obj = expect_object(value, context, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let JsonValue::String(s) = v else {
            return Err(json_err(
                context,
                format!("expected string value for {field}.{k}"),
            ));
        };
        out.insert(k.clone(), s.clone());
    }
    Ok(out)
}

fn decode_opt_scalar_delta(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<ModProfileScalarDelta>, ModProfileDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(val) => {
            let obj = expect_object(val, context, key)?;
            reject_unknown_keys(obj, &["before", "after"], context, key)?;
            Ok(Some(ModProfileScalarDelta {
                before: expect_string(obj, "before", context)?,
                after: expect_string(obj, "after", context)?,
            }))
        }
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn decode_mod_entry(
    value: &JsonValue,
    context: &str,
) -> Result<ModProfileDeltaModEntry, ModProfileDeltaPatchStoreError> {
    let obj = expect_object(value, context, "ModProfileDeltaModEntry")?;
    reject_unknown_keys(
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
        context,
        "ModProfileDeltaModEntry",
    )?;
    let tags_val = obj
        .get("tags")
        .ok_or_else(|| json_err(context, "missing required field tags"))?;
    let overrides_val = obj
        .get("config_overrides")
        .ok_or_else(|| json_err(context, "missing required field config_overrides"))?;
    Ok(ModProfileDeltaModEntry {
        mod_id: expect_string(obj, "mod_id", context)?,
        enabled: expect_bool(obj, "enabled", context)?,
        pinned: expect_bool(obj, "pinned", context)?,
        priority: expect_u32(obj, "priority", context)?,
        declared_version: expect_string(obj, "declared_version", context)?,
        tags: decode_string_set(tags_val, context, "tags")?,
        config_overrides: decode_string_map(overrides_val, context, "config_overrides")?,
    })
}

fn decode_profile_record(
    value: &JsonValue,
    context: &str,
) -> Result<ModProfileDeltaProfileRecord, ModProfileDeltaPatchStoreError> {
    let obj = expect_object(value, context, "ModProfileDeltaProfileRecord")?;
    reject_unknown_keys(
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
        context,
        "ModProfileDeltaProfileRecord",
    )?;
    let protection_str = expect_string(obj, "protection", context)?;
    let protection = ModProfileDeltaProtectionPolicy::from_exact_str(&protection_str)
        .ok_or_else(|| json_err(context, format!("invalid protection {protection_str:?}")))?;
    let tags_val = obj
        .get("tags")
        .ok_or_else(|| json_err(context, "missing required field tags"))?;
    let meta_val = obj
        .get("metadata")
        .ok_or_else(|| json_err(context, "missing required field metadata"))?;
    let mods_val = obj
        .get("mods")
        .ok_or_else(|| json_err(context, "missing required field mods"))?;
    let mods_obj = expect_object(mods_val, context, "mods")?;
    let mut mods = BTreeMap::new();
    for (k, v) in mods_obj {
        mods.insert(k.clone(), decode_mod_entry(v, context)?);
    }
    Ok(ModProfileDeltaProfileRecord {
        profile_id: expect_string(obj, "profile_id", context)?,
        display_name: expect_string(obj, "display_name", context)?,
        description: expect_string(obj, "description", context)?,
        protection,
        tags: decode_string_set(tags_val, context, "tags")?,
        metadata: decode_string_map(meta_val, context, "metadata")?,
        mods,
    })
}

fn decode_snapshot_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModProfileDeltaPatchSnapshot, ModProfileDeltaPatchStoreError> {
    let map = expect_object(value, context, "ModProfileDeltaPatchSnapshot")?;
    reject_unknown_keys(
        map,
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
        context,
        "ModProfileDeltaPatchSnapshot",
    )?;

    let pd_val = map
        .get("profile_deltas")
        .ok_or_else(|| json_err(context, "missing required field profile_deltas"))?;
    let pd_obj = expect_object(pd_val, context, "profile_deltas")?;
    let mut profile_deltas = BTreeMap::new();
    for (k, v) in pd_obj {
        let obj = expect_object(v, context, "ModProfileDeltaProfileChange")?;
        reject_unknown_keys(
            obj,
            &["profile_id", "kind", "before", "after"],
            context,
            "ModProfileDeltaProfileChange",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = ModProfileDeltaOpKind::from_exact_str(&kind_str)
            .ok_or_else(|| json_err(context, format!("invalid profile delta kind {kind_str:?}")))?;
        let before = match obj.get("before") {
            Some(JsonValue::Null) => None,
            Some(b) => Some(decode_profile_record(b, context)?),
            None => return Err(json_err(context, "missing required field before")),
        };
        let after = match obj.get("after") {
            Some(JsonValue::Null) => None,
            Some(a) => Some(decode_profile_record(a, context)?),
            None => return Err(json_err(context, "missing required field after")),
        };
        profile_deltas.insert(
            k.clone(),
            ModProfileDeltaProfileChange {
                profile_id: expect_string(obj, "profile_id", context)?,
                kind,
                before,
                after,
            },
        );
    }

    let cmd_val = map
        .get("core_mod_deltas")
        .ok_or_else(|| json_err(context, "missing required field core_mod_deltas"))?;
    let cmd_obj = expect_object(cmd_val, context, "core_mod_deltas")?;
    let mut core_mod_deltas = BTreeMap::new();
    for (k, v) in cmd_obj {
        let obj = expect_object(v, context, "ModProfileDeltaCoreModChange")?;
        reject_unknown_keys(
            obj,
            &["mod_id", "kind"],
            context,
            "ModProfileDeltaCoreModChange",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = ModProfileCoreModChangeKind::from_exact_str(&kind_str).ok_or_else(|| {
            json_err(context, format!("invalid core mod delta kind {kind_str:?}"))
        })?;
        core_mod_deltas.insert(
            k.clone(),
            ModProfileDeltaCoreModChange {
                mod_id: expect_string(obj, "mod_id", context)?,
                kind,
            },
        );
    }

    let notes_val = map
        .get("approval_notes")
        .ok_or_else(|| json_err(context, "missing required field approval_notes"))?;
    let approval_notes = decode_string_map(notes_val, context, "approval_notes")?;

    let stats_val = map
        .get("stats")
        .ok_or_else(|| json_err(context, "missing required field stats"))?;
    let stats_obj = expect_object(stats_val, context, "stats")?;
    reject_unknown_keys(
        stats_obj,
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
        context,
        "ModProfileDeltaPatchStats",
    )?;
    let stats = ModProfileDeltaPatchStats {
        profile_added: expect_usize(stats_obj, "profile_added", context)?,
        profile_updated: expect_usize(stats_obj, "profile_updated", context)?,
        profile_removed: expect_usize(stats_obj, "profile_removed", context)?,
        core_mod_added: expect_usize(stats_obj, "core_mod_added", context)?,
        core_mod_removed: expect_usize(stats_obj, "core_mod_removed", context)?,
        default_profile_changed: expect_bool(stats_obj, "default_profile_changed", context)?,
        active_profile_changed: expect_bool(stats_obj, "active_profile_changed", context)?,
        total_changes: expect_usize(stats_obj, "total_changes", context)?,
    };

    let audit_val = map
        .get("preflight_audit")
        .ok_or_else(|| json_err(context, "missing required field preflight_audit"))?;
    let audit_obj = expect_object(audit_val, context, "preflight_audit")?;
    reject_unknown_keys(
        audit_obj,
        &["verdict", "findings"],
        context,
        "ModProfileDeltaPreflightAudit",
    )?;
    let verdict_str = expect_string(audit_obj, "verdict", context)?;
    let verdict = ModProfileDeltaPreflightVerdict::from_exact_str(&verdict_str)
        .ok_or_else(|| json_err(context, format!("invalid verdict {verdict_str:?}")))?;
    let findings_val = audit_obj
        .get("findings")
        .ok_or_else(|| json_err(context, "missing required field findings"))?;
    let JsonValue::Array(raw_findings) = findings_val else {
        return Err(json_err(context, "expected array for findings"));
    };
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let f_obj = expect_object(item, context, "ModProfileDeltaAuditFinding")?;
        reject_unknown_keys(
            f_obj,
            &["code", "severity", "target", "message"],
            context,
            "ModProfileDeltaAuditFinding",
        )?;
        let sev_str = expect_string(f_obj, "severity", context)?;
        let severity = ModProfileDeltaAuditSeverity::from_exact_str(&sev_str)
            .ok_or_else(|| json_err(context, format!("invalid severity {sev_str:?}")))?;
        findings.push(ModProfileDeltaAuditFinding {
            code: expect_string(f_obj, "code", context)?,
            severity,
            target: expect_string(f_obj, "target", context)?,
            message: expect_string(f_obj, "message", context)?,
        });
    }

    Ok(ModProfileDeltaPatchSnapshot {
        schema_version: expect_u32(map, "schema_version", context)?,
        patch_id: expect_string(map, "patch_id", context)?,
        sequence: expect_u64(map, "sequence", context)?,
        workspace_id: expect_string(map, "workspace_id", context)?,
        base_revision: expect_u64(map, "base_revision", context)?,
        target_revision: expect_u64(map, "target_revision", context)?,
        base_snapshot_blake3_hex: expect_string(map, "base_snapshot_blake3_hex", context)?,
        target_snapshot_blake3_hex: expect_string(map, "target_snapshot_blake3_hex", context)?,
        previous_snapshot_blake3_hex: expect_optional_string(
            map,
            "previous_snapshot_blake3_hex",
            context,
        )?,
        author: expect_string(map, "author", context)?,
        reason: expect_string(map, "reason", context)?,
        default_profile_delta: decode_opt_scalar_delta(map, "default_profile_delta", context)?,
        active_profile_delta: decode_opt_scalar_delta(map, "active_profile_delta", context)?,
        profile_deltas,
        core_mod_deltas,
        approval_notes,
        stats,
        preflight_audit: ModProfileDeltaPreflightAudit { verdict, findings },
        payload_blake3_hex: expect_string(map, "payload_blake3_hex", context)?,
        content_blake3_hex: expect_string(map, "content_blake3_hex", context)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_mod(mod_id: &str, enabled: bool, priority: u32) -> ModProfileDeltaModEntry {
        let mut entry = ModProfileDeltaModEntry::new(mod_id, enabled, false, priority, "1.0.0")
            .expect("valid mod entry");
        entry.tags.insert(String::from("stable"));
        entry
            .config_overrides
            .insert(String::from("difficulty.scale"), String::from("normal"));
        entry
    }

    fn sample_profile(
        profile_id: &str,
        display_name: &str,
        protection: ModProfileDeltaProtectionPolicy,
        mods: Vec<ModProfileDeltaModEntry>,
    ) -> ModProfileDeltaProfileRecord {
        let mut mod_map = BTreeMap::new();
        for m in mods {
            mod_map.insert(m.mod_id.clone(), m);
        }
        ModProfileDeltaProfileRecord {
            profile_id: profile_id.to_owned(),
            display_name: display_name.to_owned(),
            description: String::from("deterministic test profile"),
            protection,
            tags: BTreeSet::from([String::from("test")]),
            metadata: BTreeMap::from([(String::from("tier"), String::from("alpha"))]),
            mods: mod_map,
        }
    }

    fn sample_baseline(revision: u64) -> ModProfileSetBaselineSnapshot {
        let default_profile = sample_profile(
            "default",
            "System Default",
            ModProfileDeltaProtectionPolicy::SystemDefault,
            vec![
                sample_mod("core.base", true, 10),
                sample_mod("ui.hud", true, 20),
            ],
        );
        let sandbox_profile = sample_profile(
            "sandbox",
            "Sandbox",
            ModProfileDeltaProtectionPolicy::Standard,
            vec![
                sample_mod("core.base", true, 10),
                sample_mod("combat.rebalance", true, 30),
            ],
        );
        ModProfileSetBaselineSnapshot {
            workspace_id: String::from("ws.main"),
            revision,
            default_profile_id: String::from("default"),
            active_profile_id: String::from("sandbox"),
            profiles: BTreeMap::from([
                (String::from("default"), default_profile),
                (String::from("sandbox"), sandbox_profile),
            ]),
            core_mod_ids: BTreeSet::from([String::from("core.base")]),
        }
    }

    #[test]
    fn canonical_ron_json_roundtrip_and_buffer_reuse() {
        let base = sample_baseline(1);
        let mut target = base.clone();
        target.revision = 2;
        if let Some(sandbox) = target.profiles.get_mut("sandbox") {
            sandbox
                .mods
                .insert(String::from("audio.hd"), sample_mod("audio.hd", true, 40));
        }

        let snap = ModProfileDeltaPatchSnapshot::from_baselines(
            "patch-001",
            1,
            "persist-bot",
            "add audio.hd to sandbox",
            None,
            &base,
            &target,
            BTreeMap::from([(String::from("ticket"), String::from("spec-293"))]),
        )
        .expect("build patch");
        assert_eq!(snap.stats.profile_updated, 1);
        assert_eq!(snap.stats.total_changes, 1);
        assert_eq!(
            snap.preflight_audit.verdict,
            ModProfileDeltaPreflightVerdict::Approved
        );

        let ron_a = snap.to_canonical_ron().expect("ron");
        let mut ron_buf = String::from("dirty-prefix");
        snap.to_canonical_ron_into(&mut ron_buf).expect("ron into");
        assert_eq!(ron_a, ron_buf);
        let crlf_ron = ron_a.replace('\n', "\r\n");
        let parsed_ron =
            parse_mod_profile_delta_patch_ron_str(&crlf_ron, "crlf_ron").expect("parse ron");
        assert_eq!(parsed_ron, snap);

        let json_a = snap.to_canonical_json().expect("json");
        let mut json_buf = String::from("dirty-json");
        snap.to_canonical_json_into(&mut json_buf)
            .expect("json into");
        assert_eq!(json_a, json_buf);
        let parsed_json =
            parse_mod_profile_delta_patch_json_str(&json_a, "json_rt").expect("parse json");
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn rejects_tampering_unknown_fields_and_json_floats() {
        let base = sample_baseline(1);
        let mut target = base.clone();
        target.revision = 2;
        target.active_profile_id = String::from("default");
        let snap = ModProfileDeltaPatchSnapshot::from_baselines(
            "patch-tamper",
            1,
            "tester",
            "switch active",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build");

        let mut tampered = snap.clone();
        tampered.reason = String::from("mutated reason");
        assert!(matches!(
            tampered.validate(),
            Err(ModProfileDeltaPatchStoreError::IntegrityMismatch { .. })
        ));

        let ron_text = snap.to_canonical_ron().expect("ron");
        let unknown_ron = ron_text.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    extra_field: true,",
            1,
        );
        assert!(matches!(
            parse_mod_profile_delta_patch_ron_str(&unknown_ron, "unknown_ron"),
            Err(ModProfileDeltaPatchStoreError::RonCodec { .. })
        ));

        let json_text = snap.to_canonical_json().expect("json");
        let float_json = json_text.replacen("\"sequence\": 1,", "\"sequence\": 1.5,", 1);
        assert!(matches!(
            parse_mod_profile_delta_patch_json_str(&float_json, "float_json"),
            Err(ModProfileDeltaPatchStoreError::JsonCodec { .. })
        ));
    }

    #[test]
    fn enforces_locked_profile_and_core_mod_approval_guards() {
        let base = sample_baseline(1);
        let mut target = base.clone();
        target.revision = 2;
        if let Some(default_p) = target.profiles.get_mut("default") {
            default_p.display_name = String::from("Modified Default");
            if let Some(core) = default_p.mods.get_mut("core.base") {
                core.enabled = false;
            }
        }
        let snap = ModProfileDeltaPatchSnapshot::from_baselines(
            "patch-protected",
            1,
            "tester",
            "mutate default & disable core",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build");
        assert_eq!(
            snap.preflight_audit.verdict,
            ModProfileDeltaPreflightVerdict::Blocked
        );

        // 默认选项必须拦截受保护方案修改
        let err1 = snap.apply_to_baseline(&base, &ModProfileDeltaApprovalOptions::default());
        assert!(matches!(
            err1,
            Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                code: "LOCKED_PROFILE_MUTATION_BLOCKED",
                ..
            })
        ));

        // 仅放行锁定方案仍须拦截核心 Mod 禁用
        let mut partial_opts = ModProfileDeltaApprovalOptions::default();
        partial_opts
            .approved_locked_profile_ids
            .insert(String::from("default"));
        let err2 = snap.apply_to_baseline(&base, &partial_opts);
        assert!(matches!(
            err2,
            Err(ModProfileDeltaPatchStoreError::ApprovalRejected {
                code: "CORE_MOD_DISABLE_OR_REMOVE_BLOCKED",
                ..
            })
        ));

        // 双项均放行后精准得到目标快照
        partial_opts
            .approved_core_mod_ids
            .insert(String::from("core.base"));
        let applied = snap
            .apply_to_baseline(&base, &partial_opts)
            .expect("approved apply");
        assert_eq!(applied, target);
    }

    #[test]
    fn fault_injection_quarantine_recovery_and_replay() {
        let dir = TempDir::new().expect("tempdir");
        let store = ModProfileDeltaPatchStore::open_with_config(
            dir.path(),
            ModProfileDeltaPatchStoreConfig {
                max_history: 4,
                max_quarantine: 2,
                max_payload_bytes: MOD_PROFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            },
        )
        .expect("open");

        let b1 = sample_baseline(1);
        let mut b2 = b1.clone();
        b2.revision = 2;
        if let Some(sb) = b2.profiles.get_mut("sandbox") {
            sb.mods
                .insert(String::from("audio.hd"), sample_mod("audio.hd", true, 40));
        }
        let mut b3 = b2.clone();
        b3.revision = 3;
        b3.active_profile_id = String::from("default");

        let p1 = ModProfileDeltaPatchSnapshot::from_baselines(
            "patch-seq-1",
            1,
            "tester",
            "add audio",
            None,
            &b1,
            &b2,
            BTreeMap::new(),
        )
        .expect("p1");
        let r1 = store.save_snapshot(&p1).expect("save p1");
        assert_eq!(r1.saved_sequence, 1);

        let p2 = ModProfileDeltaPatchSnapshot::from_baselines(
            "patch-seq-2",
            2,
            "tester",
            "switch active",
            Some(p1.content_blake3_hex.clone()),
            &b2,
            &b3,
            BTreeMap::new(),
        )
        .expect("p2");

        // 故障注入：替换前失败与替换中回滚
        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModProfileDeltaPatchFaultInjection::FailBeforeReplace
            ),
            Err(ModProfileDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("load").as_ref(), Some(&p1));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModProfileDeltaPatchFaultInjection::FailDuringReplaceRollback
            ),
            Err(ModProfileDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("load").as_ref(), Some(&p1));

        // 模拟半写崩溃后自愈恢复至 p1
        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModProfileDeltaPatchFaultInjection::SimulateHalfWriteCrash
            ),
            Err(ModProfileDeltaPatchStoreError::CrashSimulated { .. })
        ));
        assert!(store.load_active().is_err());

        let safe = store.load_active_safe().expect("safe load");
        assert_eq!(safe.snapshot.as_ref(), Some(&p1));
        assert_eq!(
            safe.source,
            Some(ModProfileDeltaPatchRecoverySource::Backup)
        );
        assert_eq!(safe.recovery.quarantined_files.len(), 1);
        assert!(!safe.recovery.removed_temp_files.is_empty());

        // 幂等二次恢复无动作
        let rec2 = store.recover().expect("recover 2");
        assert!(!rec2.had_recovery_actions());

        // 正常保存 p2 并验证完整链条回放
        store.save_snapshot(&p2).expect("save p2");
        let replay = store
            .replay_history_onto_baseline(&b1, None, &ModProfileDeltaApprovalOptions::default())
            .expect("replay");
        assert_eq!(replay.applied_sequences, vec![1, 2]);
        assert_eq!(replay.resulting_snapshot, b3);
    }
}
