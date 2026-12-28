//! 叙事任务图增量补丁原子存储引擎（Spec #297 Persist 轨道）。
//!
//! 本模块提供面向叙事任务图集合（Narrative Quest Set）的确定性增量补丁原子持久化、
//! 历史回放与受保护主线门禁合并引擎：
//! - **强类型确定性模型**：对齐上游 `narrative_quest_delta_patch`（PR #581）数据契约，覆盖任务保护级别
//!   （[`NarrativeQuestDeltaProtectionPolicy`]）、阶段类型（[`NarrativeQuestDeltaStageKind`]）、
//!   目标与转移（[`NarrativeQuestDeltaObjective`] / [`NarrativeQuestDeltaTransition`]）、
//!   阶段（[`NarrativeQuestDeltaStage`]）、任务图记录（[`NarrativeQuestDeltaGraphRecord`]）、
//!   基线快照（[`NarrativeQuestSetBaselineSnapshot`]）、预检审计（[`NarrativeQuestDeltaPreflightAudit`]）
//!   与有界历史环；全量使用 `BTreeMap` / `BTreeSet`、零浮点、零墙钟、`#[serde(deny_unknown_fields)]`。
//! - **图拓扑不变量校验**：严格校验标识符规范、互斥标记集（`required_flags` 与 `forbidden_flags`、
//!   `set_flags` 与 `clear_flags`）、无自环、无悬空引用、无不可达孤儿阶段、非终态无死胡同、
//!   所有可达阶段均可达终态阶段（无不可退出强连通环），以及前置任务与受保护集合引用完整性。
//! - **双层域隔离 BLAKE3 摘要与审计链**：`payload_blake3_hex`（业务增量载荷）与
//!   `content_blake3_hex`（完整快照封装），强绑定 `base_snapshot_blake3_hex`、
//!   `target_snapshot_blake3_hex` 与 `previous_snapshot_blake3_hex`。
//! - **受保护主线审批门禁与历史回放**：对 `Locked` / `MainlineCore` 受保护任务、受保护阶段与
//!   `protected_mainline_quest_ids` 策略变更执行显式审批门禁（[`NarrativeQuestDeltaApprovalOptions`]），
//!   非法输入零副作用拒绝；支持按序安全回放历史补丁链（[`NarrativeQuestDeltaPatchStore::replay_history_onto_baseline`]）。
//! - **原子落盘、故障注入与多级自愈**：`.tmp` 写入 + `sync_all` + `.bak` 备份 + 原子替换 + 回读校验，
//!   支持 [`NarrativeQuestDeltaPatchFaultInjection`] 确定性故障注入、损坏文件有界隔离（`quarantine/`）
//!   及多级幂等自愈恢复（`recover` / `load_active_safe` / `recover_from_backup_strict`）。
//! - **规范序列化往返**：规范 LF RON 与手写确定性 JSON 导出/导入（零 `serde_json` 依赖）、
//!   `*_into(&mut String)` 缓冲复用、CRLF 容错读取，严格拒绝未知字段、JSON 浮点数与重复键。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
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
use crate::mod_fingerprint::DIGEST_HEX_LEN;

/// 叙事任务图增量补丁快照 Schema 版本号。
pub const NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
/// 默认存储子目录名。
pub const NARRATIVE_QUEST_DELTA_PATCH_STORE_DIR_NAME: &str = "narrative_quest_delta_patches";
/// 当前活跃增量补丁快照文件名。
pub const NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_narrative_quest_delta_patch.ron";
/// 有界历史环子目录名。
pub const NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 损坏文件隔离区子目录名。
pub const NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 快照文件扩展名。
pub const NARRATIVE_QUEST_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 原子写入临时文件后缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 活跃快照轮转备份后缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离区损坏文件后缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
/// 默认历史环最大保留条数。
pub const NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史环硬上限。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离区最大保留条数。
pub const NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离区硬上限。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单文件最大允许字节数（4 MiB）。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单个任务图集合允许的最大任务数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_QUESTS: usize = 128;
/// 单个任务图允许的最大阶段数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_STAGES_PER_QUEST: usize = 256;
/// 单个阶段允许的最大目标数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_OBJECTIVES_PER_STAGE: usize = 32;
/// 单个阶段允许的最大转移数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_TRANSITIONS_PER_STAGE: usize = 32;
/// 单个元素允许的最大标记数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT: usize = 32;
/// 单个任务允许的最大前置任务数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_PREREQUISITES: usize = 32;
/// 单补丁最大变更条目总数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单补丁预检审计最大发现条数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 补丁标识最小长度。
pub const NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 实体标识最大长度。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 工作区标识最大长度。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
/// 名称/描述/原因文本最大字节长度。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
/// 任务图集合基线快照 BLAKE3 域隔离前缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_quest_set_baseline.v1\0";
/// 增量补丁业务载荷 BLAKE3 域隔离前缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_quest_delta_patch.payload.v1\0";
/// 增量补丁封装快照 BLAKE3 域隔离前缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_quest_delta_patch.snapshot.v1\0";
/// 双快照结构化差异 BLAKE3 域隔离前缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_quest_delta_patch.diff.v1\0";

const MAX_NAME_LEN: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

/// 任务图保护级别策略（与上游 `QuestProtectionPolicy` 严格对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaProtectionPolicy {
    /// 普通可变任务。
    Standard,
    /// 锁定任务（修改、降级或删除需显式审批）。
    Locked,
    /// 主线核心任务（修改、降级或删除需显式审批）。
    MainlineCore,
}

impl NarrativeQuestDeltaProtectionPolicy {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::MainlineCore => "MainlineCore",
        }
    }

    /// 判断是否属于受保护策略（`Locked` 或 `MainlineCore`）。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::MainlineCore)
    }

    /// 返回保护严格度等级（用于检测策略降级）。
    #[must_use]
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::Locked => 2,
            Self::MainlineCore => 3,
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "Locked" => Ok(Self::Locked),
            "MainlineCore" => Ok(Self::MainlineCore),
            other => Err(NarrativeQuestDeltaPatchStoreError::Serialization {
                format: "JSON",
                detail: format!("未知保护级别 `{other}`"),
            }),
        }
    }
}

/// 任务阶段类型（与上游 `QuestStageKind` 严格对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaStageKind {
    /// 起始阶段。
    Start,
    /// 进行中阶段。
    Active,
    /// 检查点阶段。
    Checkpoint,
    /// 分支阶段。
    Branch,
    /// 完成终态。
    Completed,
    /// 失败终态。
    Failed,
    /// 放弃终态。
    Abandoned,
}

impl NarrativeQuestDeltaStageKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::Active => "Active",
            Self::Checkpoint => "Checkpoint",
            Self::Branch => "Branch",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Abandoned => "Abandoned",
        }
    }

    /// 判断是否为终态阶段。
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Abandoned)
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        match raw {
            "Start" => Ok(Self::Start),
            "Active" => Ok(Self::Active),
            "Checkpoint" => Ok(Self::Checkpoint),
            "Branch" => Ok(Self::Branch),
            "Completed" => Ok(Self::Completed),
            "Failed" => Ok(Self::Failed),
            "Abandoned" => Ok(Self::Abandoned),
            other => Err(NarrativeQuestDeltaPatchStoreError::Serialization {
                format: "JSON",
                detail: format!("未知阶段类型 `{other}`"),
            }),
        }
    }
}

/// 任务增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaOpKind {
    /// 新增任务。
    Add,
    /// 更新既有任务。
    Update,
    /// 移除既有任务。
    Remove,
}

impl NarrativeQuestDeltaOpKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            other => Err(NarrativeQuestDeltaPatchStoreError::Serialization {
                format: "JSON",
                detail: format!("未知增量操作类型 `{other}`"),
            }),
        }
    }
}

/// 受保护主线任务集合的增删操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestProtectedDeltaOp {
    /// 加入受保护主线任务集合。
    Add,
    /// 移出受保护主线任务集合。
    Remove,
}

impl NarrativeQuestProtectedDeltaOp {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        match raw {
            "Add" => Ok(Self::Add),
            "Remove" => Ok(Self::Remove),
            other => Err(NarrativeQuestDeltaPatchStoreError::Serialization {
                format: "JSON",
                detail: format!("未知受保护主线任务操作 `{other}`"),
            }),
        }
    }
}

/// 增量补丁预检审计结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaPreflightVerdict {
    /// 无风险项，可直接应用。
    Clean,
    /// 触及受保护主线任务/阶段/策略，需显式审批。
    RequiresApproval,
    /// 存在阻断性问题，禁止应用。
    Blocked,
}

impl NarrativeQuestDeltaPreflightVerdict {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::RequiresApproval => "RequiresApproval",
            Self::Blocked => "Blocked",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "RequiresApproval" => Ok(Self::RequiresApproval),
            "Blocked" => Ok(Self::Blocked),
            other => Err(NarrativeQuestDeltaPatchStoreError::Serialization {
                format: "JSON",
                detail: format!("未知预检结论 `{other}`"),
            }),
        }
    }
}

/// 预检审计发现严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaAuditSeverity {
    /// 提示信息。
    Info,
    /// 需关注/审批告警。
    Warning,
    /// 阻断性错误。
    Blocking,
}

impl NarrativeQuestDeltaAuditSeverity {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Blocking" => Ok(Self::Blocking),
            other => Err(NarrativeQuestDeltaPatchStoreError::Serialization {
                format: "JSON",
                detail: format!("未知审计严重级别 `{other}`"),
            }),
        }
    }
}

/// 双补丁快照结构化差异变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaPatchDiffChangeKind {
    /// 新增。
    Added,
    /// 移除。
    Removed,
    /// 修改。
    Modified,
}

impl NarrativeQuestDeltaPatchDiffChangeKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

/// 任务阶段内的单个目标条目（对齐 `QuestObjective`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaObjective {
    /// 目标唯一标识（同阶段内唯一）。
    pub objective_id: String,
    /// 目标文案本地化键。
    pub label_loc_key: String,
    /// 完成所需计数（必须 `>= 1`）。
    pub required_count: u32,
    /// 是否为可选目标。
    pub optional: bool,
    /// 激活所需的前置标记集合。
    pub required_flags: BTreeSet<String>,
    /// 禁止出现的互斥标记集合。
    pub forbidden_flags: BTreeSet<String>,
}

impl NarrativeQuestDeltaObjective {
    /// 构造任务目标并执行合法性校验。
    pub fn new(
        objective_id: impl Into<String>,
        label_loc_key: impl Into<String>,
        required_count: u32,
    ) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        let obj = Self {
            objective_id: objective_id.into(),
            label_loc_key: label_loc_key.into(),
            required_count,
            optional: false,
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
        };
        obj.validate()?;
        Ok(obj)
    }

    /// 校验目标字段与标记互斥性。
    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        validate_narrative_quest_id(&self.objective_id)?;
        validate_loc_key("objective.label_loc_key", &self.label_loc_key)?;
        if self.required_count == 0 {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "objective.required_count",
                detail: format!("目标 `{}` 的 required_count 必须 >= 1", self.objective_id),
            });
        }
        validate_flag_pair(
            &self.objective_id,
            &self.required_flags,
            &self.forbidden_flags,
        )?;
        Ok(())
    }
}

/// 任务阶段的有向转移边（对齐 `QuestTransition`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaTransition {
    /// 转移唯一标识（同阶段内唯一）。
    pub transition_id: String,
    /// 目标阶段标识。
    pub target_stage_id: String,
    /// 评估优先级。
    pub priority: u32,
    /// 触发所需标记集合。
    pub required_flags: BTreeSet<String>,
    /// 触发禁止标记集合。
    pub forbidden_flags: BTreeSet<String>,
    /// 触发后置位标记集合。
    pub set_flags: BTreeSet<String>,
    /// 触发后清除标记集合。
    pub clear_flags: BTreeSet<String>,
    /// 触发奖励标签集合。
    pub reward_tags: BTreeSet<String>,
}

impl NarrativeQuestDeltaTransition {
    /// 构造任务阶段转移并执行合法性校验。
    pub fn new(
        transition_id: impl Into<String>,
        target_stage_id: impl Into<String>,
        priority: u32,
    ) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        let trans = Self {
            transition_id: transition_id.into(),
            target_stage_id: target_stage_id.into(),
            priority,
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
        };
        trans.validate()?;
        Ok(trans)
    }

    /// 校验转移字段、标记互斥性与奖励标签。
    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        validate_narrative_quest_id(&self.transition_id)?;
        validate_narrative_quest_id(&self.target_stage_id)?;
        validate_flag_sets(
            &self.transition_id,
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        validate_tags("transition.reward_tags", &self.reward_tags)?;
        Ok(())
    }
}

/// 任务图中的单个阶段节点（对齐 `QuestStage`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaStage {
    /// 阶段唯一标识。
    pub stage_id: String,
    /// 阶段类型。
    pub kind: NarrativeQuestDeltaStageKind,
    /// 阶段标题本地化键。
    pub title_loc_key: String,
    /// 阶段日志正文本地化键。
    pub journal_loc_key: String,
    /// 阶段目标列表。
    pub objectives: Vec<NarrativeQuestDeltaObjective>,
    /// 阶段出边转移列表。
    pub transitions: Vec<NarrativeQuestDeltaTransition>,
    /// 进入阶段所需标记集合。
    pub required_flags: BTreeSet<String>,
    /// 进入阶段禁止标记集合。
    pub forbidden_flags: BTreeSet<String>,
    /// 进入阶段后置位标记集合。
    pub set_flags: BTreeSet<String>,
    /// 进入阶段后清除标记集合。
    pub clear_flags: BTreeSet<String>,
    /// 阶段奖励标签集合。
    pub reward_tags: BTreeSet<String>,
    /// 是否为主线受保护里程碑阶段。
    pub protected_milestone: bool,
    /// 阶段标签集合。
    pub tags: BTreeSet<String>,
    /// 确定性元数据键值对。
    pub metadata: BTreeMap<String, String>,
}

impl NarrativeQuestDeltaStage {
    /// 校验阶段本身不变量（不含跨阶段图引用）。
    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        validate_narrative_quest_id(&self.stage_id)?;
        validate_loc_key("stage.title_loc_key", &self.title_loc_key)?;
        validate_loc_key("stage.journal_loc_key", &self.journal_loc_key)?;
        if self.objectives.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_OBJECTIVES_PER_STAGE {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field: "stage.objectives",
                actual: self.objectives.len(),
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_OBJECTIVES_PER_STAGE,
            });
        }
        let mut seen_obj = BTreeSet::new();
        for obj in &self.objectives {
            obj.validate()?;
            if !seen_obj.insert(obj.objective_id.as_str()) {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: String::new(),
                    detail: format!(
                        "阶段 `{}` 内存在重复目标标识 `{}`",
                        self.stage_id, obj.objective_id
                    ),
                });
            }
        }
        if self.transitions.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_TRANSITIONS_PER_STAGE {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field: "stage.transitions",
                actual: self.transitions.len(),
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_TRANSITIONS_PER_STAGE,
            });
        }
        let mut seen_trans = BTreeSet::new();
        for trans in &self.transitions {
            trans.validate()?;
            if !seen_trans.insert(trans.transition_id.as_str()) {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: String::new(),
                    detail: format!(
                        "阶段 `{}` 内存在重复转移标识 `{}`",
                        self.stage_id, trans.transition_id
                    ),
                });
            }
            if trans.target_stage_id == self.stage_id {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: String::new(),
                    detail: format!(
                        "阶段 `{}` 的转移 `{}` 禁止直接自环",
                        self.stage_id, trans.transition_id
                    ),
                });
            }
        }
        if self.kind.is_terminal() {
            if !self.transitions.is_empty() {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: String::new(),
                    detail: format!(
                        "终态阶段 `{}`（{}）不得声明出边转移",
                        self.stage_id,
                        self.kind.as_str()
                    ),
                });
            }
        } else if self.transitions.is_empty() {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                quest_id: String::new(),
                detail: format!(
                    "非终态阶段 `{}`（{}）必须至少包含一条出边转移（禁止死胡同）",
                    self.stage_id,
                    self.kind.as_str()
                ),
            });
        }
        validate_flag_sets(
            &self.stage_id,
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        validate_tags("stage.reward_tags", &self.reward_tags)?;
        validate_tags("stage.tags", &self.tags)?;
        validate_metadata(&self.metadata)?;
        Ok(())
    }
}

/// 单条叙事任务图记录（对齐 `QuestGraphRecord`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaGraphRecord {
    /// 任务唯一标识。
    pub quest_id: String,
    /// 任务标题本地化键。
    pub title_loc_key: String,
    /// 任务摘要本地化键。
    pub summary_loc_key: String,
    /// 任务保护级别。
    pub protection: NarrativeQuestDeltaProtectionPolicy,
    /// 入口阶段标识。
    pub entry_stage_id: String,
    /// 显式受保护阶段标识集合。
    pub protected_stage_ids: BTreeSet<String>,
    /// 前置依赖任务标识集合。
    pub prerequisite_quest_ids: BTreeSet<String>,
    /// 任务奖励标签集合。
    pub reward_tags: BTreeSet<String>,
    /// 任务标签集合。
    pub tags: BTreeSet<String>,
    /// 确定性元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 任务阶段集合（按 `stage_id` 确定性排序）。
    pub stages: BTreeMap<String, NarrativeQuestDeltaStage>,
}

impl NarrativeQuestDeltaGraphRecord {
    /// 返回当前任务中所有生效受保护阶段集合（含显式保护、受保护任务的入口阶段与 `protected_milestone` 阶段）。
    #[must_use]
    pub fn effective_protected_stages(&self) -> BTreeSet<String> {
        let mut set = self.protected_stage_ids.clone();
        if self.protection.is_protected() {
            set.insert(self.entry_stage_id.clone());
        }
        for (stage_id, stage) in &self.stages {
            if stage.protected_milestone {
                set.insert(stage_id.clone());
            }
        }
        set
    }

    /// 返回从入口阶段可达的所有阶段集合。
    #[must_use]
    pub fn reachable_stage_ids(&self) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        if !self.stages.contains_key(&self.entry_stage_id) {
            return visited;
        }
        let mut queue = VecDeque::new();
        visited.insert(self.entry_stage_id.clone());
        queue.push_back(self.entry_stage_id.as_str());
        while let Some(curr) = queue.pop_front() {
            if let Some(stage) = self.stages.get(curr) {
                for trans in &stage.transitions {
                    if self.stages.contains_key(&trans.target_stage_id)
                        && visited.insert(trans.target_stage_id.clone())
                    {
                        queue.push_back(trans.target_stage_id.as_str());
                    }
                }
            }
        }
        visited
    }

    /// 校验任务图拓扑不变量与字段完整性。
    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        validate_narrative_quest_id(&self.quest_id)?;
        validate_loc_key("quest.title_loc_key", &self.title_loc_key)?;
        validate_loc_key("quest.summary_loc_key", &self.summary_loc_key)?;
        validate_narrative_quest_id(&self.entry_stage_id)?;
        if self.prerequisite_quest_ids.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PREREQUISITES {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field: "quest.prerequisite_quest_ids",
                actual: self.prerequisite_quest_ids.len(),
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_PREREQUISITES,
            });
        }
        for prereq in &self.prerequisite_quest_ids {
            validate_narrative_quest_id(prereq)?;
            if prereq == &self.quest_id {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: self.quest_id.clone(),
                    detail: format!("任务 `{}` 不得将自身列为前置任务", self.quest_id),
                });
            }
        }
        validate_tags("quest.reward_tags", &self.reward_tags)?;
        validate_tags("quest.tags", &self.tags)?;
        validate_metadata(&self.metadata)?;

        if self.stages.is_empty() {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                quest_id: self.quest_id.clone(),
                detail: String::from("任务阶段集合不能为空"),
            });
        }
        if self.stages.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_STAGES_PER_QUEST {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field: "quest.stages",
                actual: self.stages.len(),
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_STAGES_PER_QUEST,
            });
        }
        if !self.stages.contains_key(&self.entry_stage_id) {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                quest_id: self.quest_id.clone(),
                detail: format!("入口阶段 `{}` 不存在于阶段集合中", self.entry_stage_id),
            });
        }
        for protected_id in &self.protected_stage_ids {
            validate_narrative_quest_id(protected_id)?;
            if !self.stages.contains_key(protected_id) {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: self.quest_id.clone(),
                    detail: format!("受保护阶段 `{protected_id}` 不存在于阶段集合中"),
                });
            }
        }

        for (key, stage) in &self.stages {
            validate_narrative_quest_id(key)?;
            if key != &stage.stage_id {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: self.quest_id.clone(),
                    detail: format!(
                        "阶段映射键 `{key}` 与 stage.stage_id `{}` 不一致",
                        stage.stage_id
                    ),
                });
            }
            stage.validate().map_err(|err| match err {
                NarrativeQuestDeltaPatchStoreError::InvalidGraph { detail, .. } => {
                    NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                        quest_id: self.quest_id.clone(),
                        detail,
                    }
                }
                other => other,
            })?;
            for trans in &stage.transitions {
                if !self.stages.contains_key(&trans.target_stage_id) {
                    return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                        quest_id: self.quest_id.clone(),
                        detail: format!(
                            "阶段 `{}` 的转移 `{}` 引用了不存在的目标阶段 `{}`",
                            stage.stage_id, trans.transition_id, trans.target_stage_id
                        ),
                    });
                }
            }
        }

        let reachable = self.reachable_stage_ids();
        for stage_id in self.stages.keys() {
            if !reachable.contains(stage_id) {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: self.quest_id.clone(),
                    detail: format!("存在从入口不可达的孤儿阶段 `{stage_id}`"),
                });
            }
        }

        let can_reach_terminal = compute_stages_reaching_terminal(self);
        for stage_id in &reachable {
            if !can_reach_terminal.contains(stage_id.as_str()) {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                    quest_id: self.quest_id.clone(),
                    detail: format!("阶段 `{stage_id}` 无法到达任何终态阶段（无出口强连通环）"),
                });
            }
        }
        Ok(())
    }
}

fn compute_stages_reaching_terminal(quest: &NarrativeQuestDeltaGraphRecord) -> BTreeSet<&str> {
    let mut rev_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut queue = VecDeque::new();
    let mut can_reach = BTreeSet::new();

    for (id, stage) in &quest.stages {
        if stage.kind.is_terminal() {
            can_reach.insert(id.as_str());
            queue.push_back(id.as_str());
        }
        for trans in &stage.transitions {
            if quest.stages.contains_key(&trans.target_stage_id) {
                rev_adj
                    .entry(trans.target_stage_id.as_str())
                    .or_default()
                    .push(id.as_str());
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        if let Some(preds) = rev_adj.get(curr) {
            for &pred in preds {
                if can_reach.insert(pred) {
                    queue.push_back(pred);
                }
            }
        }
    }
    can_reach
}

/// 叙事任务图集合基线快照（对齐 `NarrativeQuestSetSnapshot`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestSetBaselineSnapshot {
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号（必须 `>= 1`）。
    pub revision: u64,
    /// 默认语言区域（规范 BCP-47 标签）。
    pub default_locale: String,
    /// 任务图集合（按 `quest_id` 确定性排序）。
    pub quests: BTreeMap<String, NarrativeQuestDeltaGraphRecord>,
    /// 受保护主线任务标识集合。
    pub protected_mainline_quest_ids: BTreeSet<String>,
}

impl NarrativeQuestSetBaselineSnapshot {
    /// 校验任务图集合基线快照完整性。
    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        validate_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "revision",
                detail: String::from("基线修订号必须 >= 1"),
            });
        }
        validate_locale("default_locale", &self.default_locale)?;
        if self.quests.is_empty() {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "quests",
                detail: String::from("任务图集合至少需要包含 1 条任务"),
            });
        }
        if self.quests.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_QUESTS {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field: "quests",
                actual: self.quests.len(),
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_QUESTS,
            });
        }
        for (key, quest) in &self.quests {
            validate_narrative_quest_id(key)?;
            if key != &quest.quest_id {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                    field: "quests",
                    detail: format!(
                        "任务映射键 `{key}` 与 quest.quest_id `{}` 不一致",
                        quest.quest_id
                    ),
                });
            }
            quest.validate()?;
            for prereq in &quest.prerequisite_quest_ids {
                if !self.quests.contains_key(prereq) {
                    return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                        quest_id: quest.quest_id.clone(),
                        detail: format!("前置任务 `{prereq}` 不存在于任务图集合中"),
                    });
                }
            }
        }
        for protected_id in &self.protected_mainline_quest_ids {
            validate_narrative_quest_id(protected_id)?;
            if !self.quests.contains_key(protected_id) {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                    field: "protected_mainline_quest_ids",
                    detail: format!("受保护主线任务 `{protected_id}` 不存在于任务图集合中"),
                });
            }
        }
        Ok(())
    }

    /// 计算域隔离 BLAKE3 十六进制基线摘要。
    #[must_use]
    pub fn compute_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_QUEST_DELTA_PATCH_BASELINE_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.workspace_id);
        hasher.update(&self.revision.to_le_bytes());
        hash_str(&mut hasher, &self.default_locale);
        hash_u64(&mut hasher, self.quests.len() as u64);
        for (key, quest) in &self.quests {
            hash_str(&mut hasher, key);
            hash_quest_record(&mut hasher, quest);
        }
        hash_str_set(&mut hasher, &self.protected_mainline_quest_ids);
        encode_hex(hasher.finalize().as_bytes())
    }
}

/// 标量字符串字段增量（例如 `default_locale`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaStringChange {
    /// 变更前值。
    pub before: String,
    /// 变更后值。
    pub after: String,
}

/// 单条任务图的增量变更记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaQuestChange {
    /// 任务唯一标识。
    pub quest_id: String,
    /// 操作类型（Add / Update / Remove）。
    pub op: NarrativeQuestDeltaOpKind,
    /// 变更前任务保护级别（`Add` 时为 `None`）。
    pub before_protection: Option<NarrativeQuestDeltaProtectionPolicy>,
    /// 变更后完整任务图记录（`Remove` 时为 `None`）。
    pub after: Option<NarrativeQuestDeltaGraphRecord>,
    /// 本次变更中移除或丧失保护的受保护阶段集合。
    pub removed_protected_stage_ids: BTreeSet<String>,
}

/// 预检审计单条发现记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaAuditFinding {
    /// 规范发现码。
    pub code: String,
    /// 严重级别。
    pub severity: NarrativeQuestDeltaAuditSeverity,
    /// 关联目标键（可选）。
    pub target_key: Option<String>,
    /// 人类可读说明。
    pub message: String,
}

/// 增量补丁预检审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPreflightAudit {
    /// 预检综合结论。
    pub verdict: NarrativeQuestDeltaPreflightVerdict,
    /// 是否需要显式审批。
    pub requires_approval: bool,
    /// 涉及受保护任务修改/降级/删除的次数。
    pub locked_quest_mutations: u32,
    /// 涉及受保护阶段移除/降级的次数。
    pub protected_stage_mutations: u32,
    /// 涉及 `protected_mainline_quest_ids` 策略变更的次数。
    pub protected_mainline_policy_changes: u32,
    /// 确定性审计发现列表。
    pub findings: Vec<NarrativeQuestDeltaAuditFinding>,
}

/// 增量补丁操作统计汇总。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchStats {
    /// 默认语言区域是否变更。
    pub default_locale_changed: bool,
    /// 新增任务数。
    pub added_quests: u32,
    /// 更新任务数。
    pub updated_quests: u32,
    /// 移除任务数。
    pub removed_quests: u32,
    /// 新增受保护主线任务标记数。
    pub protected_quests_added: u32,
    /// 移除受保护主线任务标记数。
    pub protected_quests_removed: u32,
    /// 变更操作总数。
    pub total_operations: u32,
}

/// 受保护主线任务与受保护阶段防降级/防删除显式审批门禁选项。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaApprovalOptions {
    /// 是否全局允许修改、降级或删除受保护任务（`Locked` / `MainlineCore` 或在主线保护集合内）。
    pub allow_locked_quest_mutation: bool,
    /// 按任务标识逐项放行的受保护任务集合。
    pub approved_locked_quest_ids: BTreeSet<String>,
    /// 是否全局允许移除或降级受保护阶段。
    pub allow_protected_stage_mutation: bool,
    /// 按阶段标识（`stage_id` 或 `"{quest_id}::{stage_id}"`）逐项放行的受保护阶段集合。
    pub approved_protected_stage_ids: BTreeSet<String>,
    /// 是否允许变更 `protected_mainline_quest_ids` 保护集合。
    pub allow_protected_mainline_policy_change: bool,
}

impl NarrativeQuestDeltaApprovalOptions {
    /// 构造全部放行的审批选项（适用于已审批高权限迁移或受控回放）。
    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_locked_quest_mutation: true,
            approved_locked_quest_ids: BTreeSet::new(),
            allow_protected_stage_mutation: true,
            approved_protected_stage_ids: BTreeSet::new(),
            allow_protected_mainline_policy_change: true,
        }
    }

    fn is_locked_quest_approved(&self, quest_id: &str) -> bool {
        self.allow_locked_quest_mutation || self.approved_locked_quest_ids.contains(quest_id)
    }

    fn is_protected_stage_approved(&self, quest_id: &str, stage_id: &str) -> bool {
        self.allow_protected_stage_mutation
            || self.approved_protected_stage_ids.contains(stage_id)
            || self
                .approved_protected_stage_ids
                .contains(&format!("{quest_id}::{stage_id}"))
    }
}

/// 构造叙事任务图增量补丁快照的参数封装。
#[derive(Debug, Clone)]
pub struct NarrativeQuestDeltaPatchBuildParams<'a> {
    /// 补丁唯一标识。
    pub patch_id: &'a str,
    /// 单调递增逻辑序号（必须 `>= 1`）。
    pub sequence: u64,
    /// 提交作者标识。
    pub author: &'a str,
    /// 变更说明原因。
    pub reason: &'a str,
    /// 可选前驱持久化快照的 `content_blake3_hex`。
    pub previous_snapshot_blake3_hex: Option<&'a str>,
    /// 确定性审批备注键值对。
    pub approval_notes: BTreeMap<String, String>,
}

/// 叙事任务图增量补丁持久化快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchSnapshot {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 单调逻辑序号（`>= 1`）。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号（必须 `> base_revision`）。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 摘要。
    pub target_snapshot_blake3_hex: String,
    /// 可选前驱持久化快照 `content_blake3_hex`。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 提交作者。
    pub author: String,
    /// 提交原因。
    pub reason: String,
    /// 默认语言区域变更。
    pub default_locale_delta: Option<NarrativeQuestDeltaStringChange>,
    /// 任务图增量集合（按 `quest_id` 确定性排序）。
    pub quest_deltas: BTreeMap<String, NarrativeQuestDeltaQuestChange>,
    /// 受保护主线任务集合增量（按 `quest_id` 确定性排序）。
    pub protected_mainline_quest_deltas: BTreeMap<String, NarrativeQuestProtectedDeltaOp>,
    /// 审批备注键值对。
    pub approval_notes: BTreeMap<String, String>,
    /// 统计信息。
    pub stats: NarrativeQuestDeltaPatchStats,
    /// 预检审计结果。
    pub preflight_audit: NarrativeQuestDeltaPreflightAudit,
    /// 内层业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 外层快照封装 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

impl NarrativeQuestDeltaPatchSnapshot {
    /// 由两份已校验的基线快照自动推导、审计并封装双层摘要增量补丁快照。
    pub fn from_baselines(
        params: &NarrativeQuestDeltaPatchBuildParams<'_>,
        base: &NarrativeQuestSetBaselineSnapshot,
        target: &NarrativeQuestSetBaselineSnapshot,
    ) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        validate_narrative_quest_patch_id(params.patch_id)?;
        if params.sequence == 0 {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "sequence",
                detail: String::from("补丁序号必须 >= 1"),
            });
        }
        validate_text_field("author", params.author, 1, MAX_NAME_LEN)?;
        validate_text_field(
            "reason",
            params.reason,
            1,
            NARRATIVE_QUEST_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_metadata(&params.approval_notes)?;
        if let Some(prev) = params.previous_snapshot_blake3_hex {
            validate_hex_digest("previous_snapshot_blake3_hex", prev)?;
        }

        base.validate()?;
        target.validate()?;

        if base.workspace_id != target.workspace_id {
            return Err(NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
                detail: format!(
                    "工作区标识不一致：base=`{}` vs target=`{}`",
                    base.workspace_id, target.workspace_id
                ),
            });
        }
        if target.revision <= base.revision {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "target_revision",
                detail: format!(
                    "目标修订号 {} 必须严格大于基线修订号 {}",
                    target.revision, base.revision
                ),
            });
        }

        let default_locale_delta = (base.default_locale != target.default_locale).then(|| {
            NarrativeQuestDeltaStringChange {
                before: base.default_locale.clone(),
                after: target.default_locale.clone(),
            }
        });

        let mut quest_deltas = BTreeMap::new();
        for (quest_id, target_quest) in &target.quests {
            match base.quests.get(quest_id) {
                None => {
                    quest_deltas.insert(
                        quest_id.clone(),
                        NarrativeQuestDeltaQuestChange {
                            quest_id: quest_id.clone(),
                            op: NarrativeQuestDeltaOpKind::Add,
                            before_protection: None,
                            after: Some(target_quest.clone()),
                            removed_protected_stage_ids: BTreeSet::new(),
                        },
                    );
                }
                Some(base_quest) if base_quest != target_quest => {
                    let removed_protected_stage_ids =
                        compute_removed_or_downgraded_protected_stages(base_quest, target_quest);
                    quest_deltas.insert(
                        quest_id.clone(),
                        NarrativeQuestDeltaQuestChange {
                            quest_id: quest_id.clone(),
                            op: NarrativeQuestDeltaOpKind::Update,
                            before_protection: Some(base_quest.protection),
                            after: Some(target_quest.clone()),
                            removed_protected_stage_ids,
                        },
                    );
                }
                Some(_) => {}
            }
        }
        for (quest_id, base_quest) in &base.quests {
            if !target.quests.contains_key(quest_id) {
                quest_deltas.insert(
                    quest_id.clone(),
                    NarrativeQuestDeltaQuestChange {
                        quest_id: quest_id.clone(),
                        op: NarrativeQuestDeltaOpKind::Remove,
                        before_protection: Some(base_quest.protection),
                        after: None,
                        removed_protected_stage_ids: base_quest.effective_protected_stages(),
                    },
                );
            }
        }

        let mut protected_mainline_quest_deltas = BTreeMap::new();
        for quest_id in &target.protected_mainline_quest_ids {
            if !base.protected_mainline_quest_ids.contains(quest_id) {
                protected_mainline_quest_deltas
                    .insert(quest_id.clone(), NarrativeQuestProtectedDeltaOp::Add);
            }
        }
        for quest_id in &base.protected_mainline_quest_ids {
            if !target.protected_mainline_quest_ids.contains(quest_id) {
                protected_mainline_quest_deltas
                    .insert(quest_id.clone(), NarrativeQuestProtectedDeltaOp::Remove);
            }
        }

        let total_deltas = quest_deltas.len()
            + protected_mainline_quest_deltas.len()
            + usize::from(default_locale_delta.is_some());
        if total_deltas == 0 {
            return Err(NarrativeQuestDeltaPatchStoreError::EmptyDeltaPatch);
        }
        if total_deltas > NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field: "deltas",
                actual: total_deltas,
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS,
            });
        }

        let stats = compute_stats(
            default_locale_delta.is_some(),
            &quest_deltas,
            &protected_mainline_quest_deltas,
        );
        let preflight_audit =
            compute_preflight_audit(base, &quest_deltas, &protected_mainline_quest_deltas);

        let mut snapshot = Self {
            schema_version: NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id.to_owned(),
            sequence: params.sequence,
            workspace_id: base.workspace_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex: base.compute_blake3_hex(),
            target_snapshot_blake3_hex: target.compute_blake3_hex(),
            previous_snapshot_blake3_hex: params.previous_snapshot_blake3_hex.map(str::to_owned),
            author: params.author.to_owned(),
            reason: params.reason.to_owned(),
            default_locale_delta,
            quest_deltas,
            protected_mainline_quest_deltas,
            approval_notes: params.approval_notes.clone(),
            stats,
            preflight_audit,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex();
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex();
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// 计算业务载荷域分离 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_QUEST_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.workspace_id);
        hasher.update(&self.base_revision.to_le_bytes());
        hasher.update(&self.target_revision.to_le_bytes());
        hash_str(&mut hasher, &self.base_snapshot_blake3_hex);
        hash_str(&mut hasher, &self.target_snapshot_blake3_hex);
        hash_opt_string_change(&mut hasher, self.default_locale_delta.as_ref());
        hash_u64(&mut hasher, self.quest_deltas.len() as u64);
        for (quest_id, change) in &self.quest_deltas {
            hash_str(&mut hasher, quest_id);
            hash_quest_change(&mut hasher, change);
        }
        hash_u64(
            &mut hasher,
            self.protected_mainline_quest_deltas.len() as u64,
        );
        for (quest_id, op) in &self.protected_mainline_quest_deltas {
            hash_str(&mut hasher, quest_id);
            hash_str(&mut hasher, op.as_str());
        }
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 计算完整封装快照域分离 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_QUEST_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.update(&self.sequence.to_le_bytes());
        hash_str(&mut hasher, &self.workspace_id);
        hasher.update(&self.base_revision.to_le_bytes());
        hasher.update(&self.target_revision.to_le_bytes());
        hash_str(&mut hasher, &self.base_snapshot_blake3_hex);
        hash_str(&mut hasher, &self.target_snapshot_blake3_hex);
        hash_opt_str(&mut hasher, self.previous_snapshot_blake3_hex.as_deref());
        hash_str(&mut hasher, &self.author);
        hash_str(&mut hasher, &self.reason);
        hash_str_map(&mut hasher, &self.approval_notes);
        hash_stats(&mut hasher, &self.stats);
        hash_preflight_audit(&mut hasher, &self.preflight_audit);
        hash_str(&mut hasher, &self.payload_blake3_hex);
        encode_hex(hasher.finalize().as_bytes())
    }

    /// 全面校验快照元数据、业务载荷、统计一致性及双层 BLAKE3 摘要完整性。
    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                NarrativeQuestDeltaPatchStoreError::UnsupportedSchemaVersion {
                    expected: NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION,
                    found: self.schema_version,
                },
            );
        }
        validate_narrative_quest_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "sequence",
                detail: String::from("补丁序号必须 >= 1"),
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "base_revision",
                detail: String::from("基线修订号必须 >= 1"),
            });
        }
        if self.target_revision <= self.base_revision {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "target_revision",
                detail: format!(
                    "目标修订号 {} 必须严格大于基线修订号 {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        validate_hex_digest("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_hex_digest(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_hex_digest("previous_snapshot_blake3_hex", prev)?;
        }
        validate_text_field("author", &self.author, 1, MAX_NAME_LEN)?;
        validate_text_field(
            "reason",
            &self.reason,
            1,
            NARRATIVE_QUEST_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_metadata(&self.approval_notes)?;

        if let Some(loc_delta) = &self.default_locale_delta {
            validate_locale("default_locale_delta.before", &loc_delta.before)?;
            validate_locale("default_locale_delta.after", &loc_delta.after)?;
            if loc_delta.before == loc_delta.after {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                    field: "default_locale_delta",
                    detail: String::from("default_locale_delta 的 before 与 after 不能相同"),
                });
            }
        }

        let total_deltas = self.quest_deltas.len()
            + self.protected_mainline_quest_deltas.len()
            + usize::from(self.default_locale_delta.is_some());
        if total_deltas == 0 {
            return Err(NarrativeQuestDeltaPatchStoreError::EmptyDeltaPatch);
        }
        if total_deltas > NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field: "deltas",
                actual: total_deltas,
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for (key, change) in &self.quest_deltas {
            validate_narrative_quest_id(key)?;
            if key != &change.quest_id {
                return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                    field: "quest_deltas",
                    detail: format!(
                        "增量映射键 `{key}` 与 change.quest_id `{}` 不一致",
                        change.quest_id
                    ),
                });
            }
            for stage_id in &change.removed_protected_stage_ids {
                validate_narrative_quest_id(stage_id)?;
            }
            match change.op {
                NarrativeQuestDeltaOpKind::Add => {
                    if change.before_protection.is_some() {
                        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                            field: "quest_deltas",
                            detail: format!("Add 任务 `{key}` 不得携带 before_protection"),
                        });
                    }
                    let after = change.after.as_ref().ok_or_else(|| {
                        NarrativeQuestDeltaPatchStoreError::InvalidField {
                            field: "quest_deltas",
                            detail: format!("Add 任务 `{key}` 必须提供 after 记录"),
                        }
                    })?;
                    if &after.quest_id != key {
                        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                            field: "quest_deltas",
                            detail: format!("Add 任务 `{key}` 的 after.quest_id 不一致"),
                        });
                    }
                    after.validate()?;
                }
                NarrativeQuestDeltaOpKind::Update => {
                    if change.before_protection.is_none() {
                        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                            field: "quest_deltas",
                            detail: format!("Update 任务 `{key}` 必须携带 before_protection"),
                        });
                    }
                    let after = change.after.as_ref().ok_or_else(|| {
                        NarrativeQuestDeltaPatchStoreError::InvalidField {
                            field: "quest_deltas",
                            detail: format!("Update 任务 `{key}` 必须提供 after 记录"),
                        }
                    })?;
                    if &after.quest_id != key {
                        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                            field: "quest_deltas",
                            detail: format!("Update 任务 `{key}` 的 after.quest_id 不一致"),
                        });
                    }
                    after.validate()?;
                }
                NarrativeQuestDeltaOpKind::Remove => {
                    if change.before_protection.is_none() {
                        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                            field: "quest_deltas",
                            detail: format!("Remove 任务 `{key}` 必须携带 before_protection"),
                        });
                    }
                    if change.after.is_some() {
                        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                            field: "quest_deltas",
                            detail: format!("Remove 任务 `{key}` 不得携带 after 记录"),
                        });
                    }
                }
            }
        }

        for quest_id in self.protected_mainline_quest_deltas.keys() {
            validate_narrative_quest_id(quest_id)?;
        }

        let expected_stats = compute_stats(
            self.default_locale_delta.is_some(),
            &self.quest_deltas,
            &self.protected_mainline_quest_deltas,
        );
        if self.stats != expected_stats {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "stats",
                detail: String::from("补丁统计字段与实际增量集合不一致"),
            });
        }

        if self.preflight_audit.findings.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.preflight_audit.findings.len(),
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.preflight_audit.findings {
            validate_text_field("finding.code", &finding.code, 1, MAX_NAME_LEN)?;
            validate_text_field(
                "finding.message",
                &finding.message,
                1,
                NARRATIVE_QUEST_DELTA_PATCH_MAX_TEXT_LEN,
            )?;
        }

        validate_hex_digest("payload_blake3_hex", &self.payload_blake3_hex)?;
        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(NarrativeQuestDeltaPatchStoreError::DigestMismatch {
                kind: "payload_blake3_hex",
                expected: expected_payload,
                actual: self.payload_blake3_hex.clone(),
            });
        }

        validate_hex_digest("content_blake3_hex", &self.content_blake3_hex)?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(NarrativeQuestDeltaPatchStoreError::DigestMismatch {
                kind: "content_blake3_hex",
                expected: expected_content,
                actual: self.content_blake3_hex.clone(),
            });
        }

        Ok(())
    }

    /// 生成轻量级历史列表摘要条目。
    #[must_use]
    pub fn summary(&self) -> NarrativeQuestDeltaPatchSummary {
        NarrativeQuestDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            author: self.author.clone(),
            verdict: self.preflight_audit.verdict,
            requires_approval: self.preflight_audit.requires_approval,
            total_operations: self.stats.total_operations,
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
        }
    }
}

/// 历史环快照轻量摘要条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchSummary {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 单调逻辑序号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 提交作者。
    pub author: String,
    /// 预检结论。
    pub verdict: NarrativeQuestDeltaPreflightVerdict,
    /// 是否需要审批。
    pub requires_approval: bool,
    /// 变更操作总数。
    pub total_operations: u32,
    /// 内层业务载荷摘要。
    pub payload_blake3_hex: String,
    /// 外层封装快照摘要。
    pub content_blake3_hex: String,
}

/// 双补丁快照结构化差异单条记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchDiffEntry {
    /// 差异目标键（如 `quest:quest.main_01` / `protected:quest.main_01` / `meta:default_locale`）。
    pub target_key: String,
    /// 差异变更类型。
    pub change_kind: NarrativeQuestDeltaPatchDiffChangeKind,
    /// 变更前简要描述。
    pub before: Option<String>,
    /// 变更后简要描述。
    pub after: Option<String>,
}

/// 两份任务图增量补丁快照之间的结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchDiff {
    /// 起始补丁序号。
    pub from_sequence: u64,
    /// 目标补丁序号。
    pub to_sequence: u64,
    /// 起始补丁标识。
    pub from_patch_id: String,
    /// 目标补丁标识。
    pub to_patch_id: String,
    /// 确定性有序差异条目列表。
    pub entries: Vec<NarrativeQuestDeltaPatchDiffEntry>,
    /// 差异报告域隔离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

/// 叙事任务图增量补丁存储引擎配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreConfig {
    /// 历史环最大保留条数。
    pub max_history: usize,
    /// 损坏隔离区最大保留条数。
    pub max_quarantine: usize,
    /// 单文件最大允许字节数。
    pub max_payload_bytes: usize,
}

impl Default for NarrativeQuestDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl NarrativeQuestDeltaPatchStoreConfig {
    /// 校验配置边界是否合法。
    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        if self.max_history == 0 || self.max_history > NARRATIVE_QUEST_DELTA_PATCH_MAX_HISTORY_LIMIT
        {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidConfig {
                detail: format!(
                    "max_history={} 必须在 1..={NARRATIVE_QUEST_DELTA_PATCH_MAX_HISTORY_LIMIT} 之间",
                    self.max_history
                ),
            });
        }
        if self.max_quarantine == 0
            || self.max_quarantine > NARRATIVE_QUEST_DELTA_PATCH_MAX_QUARANTINE_LIMIT
        {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidConfig {
                detail: format!(
                    "max_quarantine={} 必须在 1..={NARRATIVE_QUEST_DELTA_PATCH_MAX_QUARANTINE_LIMIT} 之间",
                    self.max_quarantine
                ),
            });
        }
        if self.max_payload_bytes < 1024
            || self.max_payload_bytes > NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidConfig {
                detail: format!(
                    "max_payload_bytes={} 必须在 1024..={NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES} 之间",
                    self.max_payload_bytes
                ),
            });
        }
        Ok(())
    }
}

/// 原子写盘确定性故障注入点。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchFaultInjection {
    /// 不注入故障。
    None,
    /// 在写入并 `sync_all` 临时文件后、替换活跃文件前失败（活跃文件完好）。
    FailBeforeReplace,
    /// 在创建 `.bak` 后、替换活跃文件阶段失败并自动回滚活跃文件。
    FailDuringReplaceRollback,
    /// 模拟写入活跃文件半截崩溃（留下截断坏文件与完整 `.bak`，供 `recover` 自愈）。
    SimulateHalfWriteCrash,
}

/// 自愈恢复或安全读取的数据来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchRecoverySource {
    /// 当前活跃文件完好。
    Active,
    /// 从 `.bak` 轮转备份恢复。
    Backup,
    /// 从历史环最新有效快照恢复。
    History,
    /// 存储为空（无可用活跃/备份/历史快照）。
    Empty,
}

/// 损坏隔离区文件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchQuarantineRecord {
    /// 隔离文件名。
    pub file_name: String,
    /// 完整路径。
    pub path: PathBuf,
    /// 文件字节大小。
    pub byte_len: u64,
}

/// 崩溃自愈恢复报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchRecoveryReport {
    /// 恢复来源。
    pub source: NarrativeQuestDeltaPatchRecoverySource,
    /// 恢复后的当前活跃快照（空仓时为 `None`）。
    pub active_snapshot: Option<NarrativeQuestDeltaPatchSnapshot>,
    /// 本次清理的残留 `.tmp` 文件数量。
    pub cleaned_temp_files: usize,
    /// 本次移入 `quarantine/` 的损坏文件路径列表。
    pub quarantined_files: Vec<PathBuf>,
    /// 因超过隔离区容量上限而裁剪的旧文件数量。
    pub pruned_quarantine_files: usize,
}

/// 自愈模式读取活跃快照结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchSafeLoadOutcome {
    /// 读取或恢复得到的快照。
    pub snapshot: Option<NarrativeQuestDeltaPatchSnapshot>,
    /// 本次读取是否触发了自愈恢复。
    pub recovered: bool,
    /// 最终数据来源。
    pub source: NarrativeQuestDeltaPatchRecoverySource,
    /// 若触发隔离，记录被隔离的文件路径。
    pub quarantined_files: Vec<PathBuf>,
}

/// 原子保存报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchSaveReport {
    /// 已保存补丁标识。
    pub patch_id: String,
    /// 已保存补丁序号。
    pub sequence: u64,
    /// 写入规范 RON 字节数。
    pub bytes_written: usize,
    /// 被归档至历史环的前驱活跃序号。
    pub archived_previous_sequence: Option<u64>,
    /// 历史环裁剪移除的过期条目数。
    pub pruned_history_entries: usize,
    /// 封装快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 原子回滚报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchRollbackReport {
    /// 回滚恢复后的补丁标识。
    pub restored_patch_id: String,
    /// 回滚恢复后的补丁序号。
    pub restored_sequence: u64,
    /// 回滚前的活跃补丁序号。
    pub previous_active_sequence: Option<u64>,
    /// 回滚恢复后快照 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 叙事任务图增量补丁存储引擎错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchStoreError {
    /// 存储配置非法。
    InvalidConfig { detail: String },
    /// Schema 版本不受支持。
    UnsupportedSchemaVersion { expected: u32, found: u32 },
    /// 标量或结构字段非法。
    InvalidField { field: &'static str, detail: String },
    /// 任务图拓扑不变量违规。
    InvalidGraph { quest_id: String, detail: String },
    /// 数量或长度超出硬上限。
    LimitExceeded {
        field: &'static str,
        actual: usize,
        limit: usize,
    },
    /// 增量补丁为空（零变更）。
    EmptyDeltaPatch,
    /// BLAKE3 摘要校验失败。
    DigestMismatch {
        kind: &'static str,
        expected: String,
        actual: String,
    },
    /// 序号单调性或审计链前驱摘要冲突。
    SequenceConflict { detail: String },
    /// 基线工作区/修订号/摘要不匹配。
    BaselineMismatch { detail: String },
    /// 触及受保护主线任务、受保护阶段或保护策略，未获显式审批（零副作用拒绝）。
    ApprovalRequired { target: String, detail: String },
    /// 序列化或反序列化失败。
    Serialization {
        format: &'static str,
        detail: String,
    },
    /// 载荷字节数超限。
    PayloadTooLarge { actual: usize, limit: usize },
    /// 目标快照或备份不存在。
    NotFound { target: String },
    /// 确定性故障注入触发。
    InjectedFault { stage: &'static str },
    /// 文件系统 I/O 错误。
    Io {
        action: &'static str,
        detail: String,
    },
}

impl fmt::Display for NarrativeQuestDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { detail } => write!(f, "存储配置非法：{detail}"),
            Self::UnsupportedSchemaVersion { expected, found } => {
                write!(f, "不支持的 Schema 版本：期望 {expected}，实际 {found}")
            }
            Self::InvalidField { field, detail } => write!(f, "字段 `{field}` 非法：{detail}"),
            Self::InvalidGraph { quest_id, detail } => {
                write!(f, "任务图 `{quest_id}` 拓扑校验失败：{detail}")
            }
            Self::LimitExceeded {
                field,
                actual,
                limit,
            } => write!(
                f,
                "字段 `{field}` 超出上限：实际 {actual}，最大允许 {limit}"
            ),
            Self::EmptyDeltaPatch => write!(f, "叙事任务图增量补丁不能为空"),
            Self::DigestMismatch {
                kind,
                expected,
                actual,
            } => write!(f, "{kind} 摘要校验失败：期望 {expected}，实际 {actual}"),
            Self::SequenceConflict { detail } => write!(f, "序号或审计链冲突：{detail}"),
            Self::BaselineMismatch { detail } => write!(f, "基线快照不匹配：{detail}"),
            Self::ApprovalRequired { target, detail } => {
                write!(f, "受保护主线审批门禁拒绝（{target}）：{detail}")
            }
            Self::Serialization { format, detail } => write!(f, "{format} 编解码失败：{detail}"),
            Self::PayloadTooLarge { actual, limit } => {
                write!(f, "载荷体积超限：{actual} 字节 > 上限 {limit} 字节")
            }
            Self::NotFound { target } => write!(f, "未找到目标：{target}"),
            Self::InjectedFault { stage } => write!(f, "触发确定性故障注入：{stage}"),
            Self::Io { action, detail } => write!(f, "存储 I/O 操作 `{action}` 失败：{detail}"),
        }
    }
}

impl std::error::Error for NarrativeQuestDeltaPatchStoreError {}

impl From<NarrativeQuestDeltaPatchStoreError> for PersistError {
    fn from(value: NarrativeQuestDeltaPatchStoreError) -> Self {
        Self::MalformedPayload(value.to_string())
    }
}

/// 叙事任务图增量补丁原子存储引擎。
#[derive(Debug, Clone)]
pub struct NarrativeQuestDeltaPatchStore {
    root_dir: PathBuf,
    config: NarrativeQuestDeltaPatchStoreConfig,
}

impl NarrativeQuestDeltaPatchStore {
    /// 使用默认配置打开（必要时创建）存储目录。
    pub fn open(root_dir: impl AsRef<Path>) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        Self::open_with_config(root_dir, NarrativeQuestDeltaPatchStoreConfig::default())
    }

    /// 使用自定义配置打开（必要时创建）存储目录。
    pub fn open_with_config(
        root_dir: impl AsRef<Path>,
        config: NarrativeQuestDeltaPatchStoreConfig,
    ) -> Result<Self, NarrativeQuestDeltaPatchStoreError> {
        config.validate()?;
        let root_dir = root_dir.as_ref().to_path_buf();
        let store = Self { root_dir, config };
        fs::create_dir_all(&store.root_dir).map_err(|err| {
            NarrativeQuestDeltaPatchStoreError::Io {
                action: "create_root_dir",
                detail: err.to_string(),
            }
        })?;
        fs::create_dir_all(store.history_dir()).map_err(|err| {
            NarrativeQuestDeltaPatchStoreError::Io {
                action: "create_history_dir",
                detail: err.to_string(),
            }
        })?;
        fs::create_dir_all(store.quarantine_dir()).map_err(|err| {
            NarrativeQuestDeltaPatchStoreError::Io {
                action: "create_quarantine_dir",
                detail: err.to_string(),
            }
        })?;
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
        self.root_dir
            .join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    /// 返回活跃快照轮转备份路径。
    #[must_use]
    pub fn backup_path(&self) -> PathBuf {
        self.root_dir.join(format!(
            "{NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX}"
        ))
    }

    /// 返回有界历史环目录路径。
    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    /// 返回损坏隔离区目录路径。
    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    /// 返回当前生效存储配置。
    #[must_use]
    pub const fn config(&self) -> &NarrativeQuestDeltaPatchStoreConfig {
        &self.config
    }

    /// 原子保存新的叙事任务图增量补丁快照。
    pub fn save_snapshot(
        &self,
        snapshot: &NarrativeQuestDeltaPatchSnapshot,
    ) -> Result<NarrativeQuestDeltaPatchSaveReport, NarrativeQuestDeltaPatchStoreError> {
        self.save_snapshot_with_fault(snapshot, NarrativeQuestDeltaPatchFaultInjection::None)
    }

    /// 支持故障注入的原子保存接口（`.tmp` 写入 + `sync_all` + `.bak` 轮转 + 原子替换 + 回读校验）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &NarrativeQuestDeltaPatchSnapshot,
        fault: NarrativeQuestDeltaPatchFaultInjection,
    ) -> Result<NarrativeQuestDeltaPatchSaveReport, NarrativeQuestDeltaPatchStoreError> {
        snapshot.validate()?;

        let previous_active = if self.active_path().exists() {
            Some(self.read_validated_ron_file(&self.active_path())?)
        } else {
            None
        };

        if let Some(prev) = &previous_active {
            if snapshot.sequence <= prev.sequence {
                return Err(NarrativeQuestDeltaPatchStoreError::SequenceConflict {
                    detail: format!(
                        "新补丁序号 {} 必须严格大于当前活跃序号 {}",
                        snapshot.sequence, prev.sequence
                    ),
                });
            }
            if let Some(expected_prev_hash) = &snapshot.previous_snapshot_blake3_hex
                && expected_prev_hash != &prev.content_blake3_hex
            {
                return Err(NarrativeQuestDeltaPatchStoreError::SequenceConflict {
                    detail: format!(
                        "前驱快照摘要不匹配：声明 `{expected_prev_hash}`，当前活跃 `{}`",
                        prev.content_blake3_hex
                    ),
                });
            }
        }

        let canonical_ron = to_canonical_narrative_quest_delta_patch_ron(snapshot)?;
        let payload_bytes = canonical_ron.as_bytes();
        if payload_bytes.len() > self.config.max_payload_bytes {
            return Err(NarrativeQuestDeltaPatchStoreError::PayloadTooLarge {
                actual: payload_bytes.len(),
                limit: self.config.max_payload_bytes,
            });
        }

        let active_path = self.active_path();
        let backup_path = self.backup_path();

        let mut tmp = Builder::new()
            .prefix(".narrative_quest_delta_patch_")
            .suffix(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX)
            .tempfile_in(&self.root_dir)
            .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "create_temp_file",
                detail: err.to_string(),
            })?;
        tmp.write_all(payload_bytes)
            .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "write_temp_file",
                detail: err.to_string(),
            })?;
        tmp.as_file()
            .sync_all()
            .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "sync_temp_file",
                detail: err.to_string(),
            })?;

        if fault == NarrativeQuestDeltaPatchFaultInjection::FailBeforeReplace {
            drop(tmp);
            return Err(NarrativeQuestDeltaPatchStoreError::InjectedFault {
                stage: "FailBeforeReplace",
            });
        }

        let had_active = active_path.exists();
        if had_active {
            fs::copy(&active_path, &backup_path).map_err(|err| {
                NarrativeQuestDeltaPatchStoreError::Io {
                    action: "create_backup",
                    detail: err.to_string(),
                }
            })?;
            sync_file_path(&backup_path)?;
        }

        if fault == NarrativeQuestDeltaPatchFaultInjection::FailDuringReplaceRollback {
            drop(tmp);
            if had_active && backup_path.exists() {
                let _ = fs::copy(&backup_path, &active_path);
                let _ = fs::remove_file(&backup_path);
            }
            return Err(NarrativeQuestDeltaPatchStoreError::InjectedFault {
                stage: "FailDuringReplaceRollback",
            });
        }

        if fault == NarrativeQuestDeltaPatchFaultInjection::SimulateHalfWriteCrash {
            drop(tmp);
            let half_len = payload_bytes.len() / 2;
            fs::write(&active_path, &payload_bytes[..half_len]).map_err(|err| {
                NarrativeQuestDeltaPatchStoreError::Io {
                    action: "simulate_half_write",
                    detail: err.to_string(),
                }
            })?;
            return Err(NarrativeQuestDeltaPatchStoreError::InjectedFault {
                stage: "SimulateHalfWriteCrash",
            });
        }

        persist_temp_atomic(tmp, &active_path)?;
        sync_file_path(&active_path)?;

        // 回读逐字节与语义校验。
        let readback_bytes =
            fs::read(&active_path).map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "readback_verify",
                detail: err.to_string(),
            })?;
        if readback_bytes != payload_bytes {
            if had_active && backup_path.exists() {
                let _ = fs::copy(&backup_path, &active_path);
            }
            return Err(NarrativeQuestDeltaPatchStoreError::Io {
                action: "readback_verify",
                detail: String::from("回读字节与写入载荷不一致"),
            });
        }
        let readback_snapshot = parse_narrative_quest_delta_patch_ron_bytes(&readback_bytes)?;
        if &readback_snapshot != snapshot {
            if had_active && backup_path.exists() {
                let _ = fs::copy(&backup_path, &active_path);
            }
            return Err(NarrativeQuestDeltaPatchStoreError::Io {
                action: "readback_semantic_verify",
                detail: String::from("回读语义快照与写入对象不一致"),
            });
        }

        // 将前驱活跃快照归档至有界历史环。
        let archived_previous_sequence = if let Some(prev) = &previous_active {
            self.write_history_entry(prev)?;
            Some(prev.sequence)
        } else {
            None
        };
        let pruned_history_entries = self.prune_history()?;

        if backup_path.exists() {
            let _ = fs::remove_file(&backup_path);
        }

        Ok(NarrativeQuestDeltaPatchSaveReport {
            patch_id: snapshot.patch_id.clone(),
            sequence: snapshot.sequence,
            bytes_written: payload_bytes.len(),
            archived_previous_sequence,
            pruned_history_entries,
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
        })
    }

    /// 严格读取当前活跃补丁快照（损坏时不自动回退，显式报错）。
    pub fn load_active(
        &self,
    ) -> Result<Option<NarrativeQuestDeltaPatchSnapshot>, NarrativeQuestDeltaPatchStoreError> {
        let active_path = self.active_path();
        if !active_path.exists() {
            return Ok(None);
        }
        let snapshot = self.read_validated_ron_file(&active_path)?;
        Ok(Some(snapshot))
    }

    /// 自愈模式读取当前活跃补丁快照（遇到损坏自动隔离并按 `.bak` -> 最新有效历史恢复）。
    pub fn load_active_safe(
        &self,
    ) -> Result<NarrativeQuestDeltaPatchSafeLoadOutcome, NarrativeQuestDeltaPatchStoreError> {
        if self.active_path().exists()
            && let Ok(snapshot) = self.read_validated_ron_file(&self.active_path())
        {
            return Ok(NarrativeQuestDeltaPatchSafeLoadOutcome {
                snapshot: Some(snapshot),
                recovered: false,
                source: NarrativeQuestDeltaPatchRecoverySource::Active,
                quarantined_files: Vec::new(),
            });
        }
        let report = self.recover()?;
        Ok(NarrativeQuestDeltaPatchSafeLoadOutcome {
            snapshot: report.active_snapshot,
            recovered: !matches!(
                report.source,
                NarrativeQuestDeltaPatchRecoverySource::Active
                    | NarrativeQuestDeltaPatchRecoverySource::Empty
            ),
            source: report.source,
            quarantined_files: report.quarantined_files,
        })
    }

    /// 幂等崩溃恢复：清理残留 `.tmp`、校验活跃文件、隔离坏文件并按 `.bak` -> 历史环恢复。
    pub fn recover(
        &self,
    ) -> Result<NarrativeQuestDeltaPatchRecoveryReport, NarrativeQuestDeltaPatchStoreError> {
        let cleaned_temp_files = self.clean_temp_files()?;
        let mut quarantined_files = Vec::new();

        let active_path = self.active_path();
        if active_path.exists() {
            if let Ok(snapshot) = self.read_validated_ron_file(&active_path) {
                if self.backup_path().exists() {
                    let _ = fs::remove_file(self.backup_path());
                }
                let pruned_quarantine_files = self.prune_quarantine()?;
                return Ok(NarrativeQuestDeltaPatchRecoveryReport {
                    source: NarrativeQuestDeltaPatchRecoverySource::Active,
                    active_snapshot: Some(snapshot),
                    cleaned_temp_files,
                    quarantined_files,
                    pruned_quarantine_files,
                });
            }
            let q_path = self.quarantine_file(&active_path, "active")?;
            quarantined_files.push(q_path);
        }

        let backup_path = self.backup_path();
        if backup_path.exists() {
            match self.read_validated_ron_file(&backup_path) {
                Ok(snapshot) => {
                    self.write_canonical_active_raw(&snapshot)?;
                    let _ = fs::remove_file(&backup_path);
                    let pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(NarrativeQuestDeltaPatchRecoveryReport {
                        source: NarrativeQuestDeltaPatchRecoverySource::Backup,
                        active_snapshot: Some(snapshot),
                        cleaned_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(_) => {
                    let q_path = self.quarantine_file(&backup_path, "backup")?;
                    quarantined_files.push(q_path);
                }
            }
        }

        // 从历史环按序号降序寻找最新有效快照。
        let mut history_files = self.list_history_file_paths()?;
        history_files.sort();
        history_files.reverse();
        for path in history_files {
            match self.read_validated_ron_file(&path) {
                Ok(snapshot) => {
                    self.write_canonical_active_raw(&snapshot)?;
                    let pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(NarrativeQuestDeltaPatchRecoveryReport {
                        source: NarrativeQuestDeltaPatchRecoverySource::History,
                        active_snapshot: Some(snapshot),
                        cleaned_temp_files,
                        quarantined_files,
                        pruned_quarantine_files,
                    });
                }
                Err(_) => {
                    let q_path = self.quarantine_file(&path, "history")?;
                    quarantined_files.push(q_path);
                }
            }
        }

        let pruned_quarantine_files = self.prune_quarantine()?;
        Ok(NarrativeQuestDeltaPatchRecoveryReport {
            source: NarrativeQuestDeltaPatchRecoverySource::Empty,
            active_snapshot: None,
            cleaned_temp_files,
            quarantined_files,
            pruned_quarantine_files,
        })
    }

    /// 严格从 `.bak` 备份恢复活跃文件（`.bak` 不存在或损坏时直接报错）。
    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
        let backup_path = self.backup_path();
        if !backup_path.exists() {
            return Err(NarrativeQuestDeltaPatchStoreError::NotFound {
                target: String::from("backup (.bak)"),
            });
        }
        let snapshot = self.read_validated_ron_file(&backup_path)?;
        self.write_canonical_active_raw(&snapshot)?;
        let _ = fs::remove_file(&backup_path);
        Ok(snapshot)
    }

    /// 列出所有有效历史快照与当前活跃快照摘要（按 `sequence` 升序去重）。
    pub fn list_history(
        &self,
    ) -> Result<Vec<NarrativeQuestDeltaPatchSummary>, NarrativeQuestDeltaPatchStoreError> {
        let mut by_seq: BTreeMap<u64, NarrativeQuestDeltaPatchSummary> = BTreeMap::new();
        for path in self.list_history_file_paths()? {
            if let Ok(snapshot) = self.read_validated_ron_file(&path) {
                by_seq.insert(snapshot.sequence, snapshot.summary());
            }
        }
        if let Some(active) = self.load_active()? {
            by_seq.insert(active.sequence, active.summary());
        }
        Ok(by_seq.into_values().collect())
    }

    /// 按逻辑序号读取历史或当前活跃快照。
    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
        if let Some(active) = self.load_active()?
            && active.sequence == sequence
        {
            return Ok(active);
        }
        let path = self.history_file_path(sequence);
        if path.exists() {
            return self.read_validated_ron_file(&path);
        }
        Err(NarrativeQuestDeltaPatchStoreError::NotFound {
            target: format!("sequence={sequence}"),
        })
    }

    /// 按 `patch_id` 查找当前活跃或历史快照。
    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
        validate_narrative_quest_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(active);
        }
        let mut paths = self.list_history_file_paths()?;
        paths.sort();
        paths.reverse();
        for path in paths {
            if let Ok(snapshot) = self.read_validated_ron_file(&path)
                && snapshot.patch_id == patch_id
            {
                return Ok(snapshot);
            }
        }
        Err(NarrativeQuestDeltaPatchStoreError::NotFound {
            target: format!("patch_id={patch_id}"),
        })
    }

    /// 列出当前隔离区中的损坏文件记录（按文件名升序）。
    pub fn list_quarantine(
        &self,
    ) -> Result<Vec<NarrativeQuestDeltaPatchQuarantineRecord>, NarrativeQuestDeltaPatchStoreError>
    {
        let mut records = Vec::new();
        let entries = fs::read_dir(self.quarantine_dir()).map_err(|err| {
            NarrativeQuestDeltaPatchStoreError::Io {
                action: "read_quarantine_dir",
                detail: err.to_string(),
            }
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "read_quarantine_entry",
                detail: err.to_string(),
            })?;
            let path = entry.path();
            if path.is_file() {
                let file_name = entry.file_name().to_string_lossy().into_owned();
                let byte_len = entry
                    .metadata()
                    .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                        action: "stat_quarantine_file",
                        detail: err.to_string(),
                    })?
                    .len();
                records.push(NarrativeQuestDeltaPatchQuarantineRecord {
                    file_name,
                    path,
                    byte_len,
                });
            }
        }
        records.sort_by(|a, b| a.file_name.cmp(&b.file_name));
        Ok(records)
    }

    /// 原子回滚活跃快照到指定历史序号。
    pub fn rollback_to_sequence(
        &self,
        target_sequence: u64,
    ) -> Result<NarrativeQuestDeltaPatchRollbackReport, NarrativeQuestDeltaPatchStoreError> {
        let target_snapshot = self.load_history_sequence(target_sequence)?;
        let previous_active = self.load_active()?;
        let previous_active_sequence = previous_active.as_ref().map(|s| s.sequence);

        if let Some(prev) = &previous_active
            && prev.sequence != target_snapshot.sequence
        {
            self.write_history_entry(prev)?;
        }
        self.write_canonical_active_raw(&target_snapshot)?;
        let _ = self.prune_history()?;

        Ok(NarrativeQuestDeltaPatchRollbackReport {
            restored_patch_id: target_snapshot.patch_id,
            restored_sequence: target_snapshot.sequence,
            previous_active_sequence,
            content_blake3_hex: target_snapshot.content_blake3_hex,
        })
    }

    /// 原子回滚活跃快照到指定 `patch_id`。
    pub fn rollback_to_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<NarrativeQuestDeltaPatchRollbackReport, NarrativeQuestDeltaPatchStoreError> {
        let target = self.load_by_patch_id(patch_id)?;
        self.rollback_to_sequence(target.sequence)
    }

    /// 比对存储中任意两个逻辑序号快照的结构化差异。
    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<NarrativeQuestDeltaPatchDiff, NarrativeQuestDeltaPatchStoreError> {
        let from_snap = self.load_history_sequence(from_sequence)?;
        let to_snap = self.load_history_sequence(to_sequence)?;
        Ok(diff_narrative_quest_delta_patch_snapshots(
            &from_snap, &to_snap,
        ))
    }

    /// 使用默认零放行审批策略，将当前活跃补丁应用到指定基线快照。
    pub fn apply_active_to_baseline(
        &self,
        baseline: &NarrativeQuestSetBaselineSnapshot,
    ) -> Result<NarrativeQuestSetBaselineSnapshot, NarrativeQuestDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(
            baseline,
            &NarrativeQuestDeltaApprovalOptions::default(),
        )
    }

    /// 使用显式审批策略，将当前活跃补丁应用到指定基线快照。
    pub fn apply_active_to_baseline_with_options(
        &self,
        baseline: &NarrativeQuestSetBaselineSnapshot,
        options: &NarrativeQuestDeltaApprovalOptions,
    ) -> Result<NarrativeQuestSetBaselineSnapshot, NarrativeQuestDeltaPatchStoreError> {
        let active =
            self.load_active()?
                .ok_or_else(|| NarrativeQuestDeltaPatchStoreError::NotFound {
                    target: String::from("active narrative quest delta patch"),
                })?;
        apply_narrative_quest_delta_patch_to_baseline_with_options(baseline, &active, options)
    }

    /// 从给定基线出发，按序号升序安全回放存储中的连续补丁链直至最新活跃快照。
    pub fn replay_history_onto_baseline(
        &self,
        baseline: &NarrativeQuestSetBaselineSnapshot,
        options: &NarrativeQuestDeltaApprovalOptions,
    ) -> Result<NarrativeQuestSetBaselineSnapshot, NarrativeQuestDeltaPatchStoreError> {
        baseline.validate()?;
        let summaries = self.list_history()?;
        if summaries.is_empty() {
            return Err(NarrativeQuestDeltaPatchStoreError::NotFound {
                target: String::from("history chain"),
            });
        }

        let mut current = baseline.clone();
        let mut applied_any = false;
        for summary in summaries {
            let patch = self.load_history_sequence(summary.sequence)?;
            if !applied_any
                && (patch.base_revision != current.revision
                    || patch.base_snapshot_blake3_hex != current.compute_blake3_hex())
            {
                continue;
            }
            current = apply_narrative_quest_delta_patch_to_baseline_with_options(
                &current, &patch, options,
            )?;
            applied_any = true;
        }
        if !applied_any {
            return Err(NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
                detail: String::from("历史环中不存在与给定基线修订号及摘要匹配的起始补丁"),
            });
        }
        Ok(current)
    }

    fn history_file_path(&self, sequence: u64) -> PathBuf {
        self.history_dir().join(format!(
            "seq_{sequence:020}.{NARRATIVE_QUEST_DELTA_PATCH_FILE_EXTENSION}"
        ))
    }

    fn write_history_entry(
        &self,
        snapshot: &NarrativeQuestDeltaPatchSnapshot,
    ) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        let path = self.history_file_path(snapshot.sequence);
        let canonical_ron = to_canonical_narrative_quest_delta_patch_ron(snapshot)?;
        let mut tmp = Builder::new()
            .prefix(".history_")
            .suffix(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX)
            .tempfile_in(self.history_dir())
            .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "create_history_temp",
                detail: err.to_string(),
            })?;
        tmp.write_all(canonical_ron.as_bytes()).map_err(|err| {
            NarrativeQuestDeltaPatchStoreError::Io {
                action: "write_history_temp",
                detail: err.to_string(),
            }
        })?;
        tmp.as_file()
            .sync_all()
            .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "sync_history_temp",
                detail: err.to_string(),
            })?;
        persist_temp_atomic(tmp, &path)?;
        sync_file_path(&path)?;
        Ok(())
    }

    fn write_canonical_active_raw(
        &self,
        snapshot: &NarrativeQuestDeltaPatchSnapshot,
    ) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        let canonical_ron = to_canonical_narrative_quest_delta_patch_ron(snapshot)?;
        let mut tmp = Builder::new()
            .prefix(".recover_")
            .suffix(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX)
            .tempfile_in(&self.root_dir)
            .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "create_recover_temp",
                detail: err.to_string(),
            })?;
        tmp.write_all(canonical_ron.as_bytes()).map_err(|err| {
            NarrativeQuestDeltaPatchStoreError::Io {
                action: "write_recover_temp",
                detail: err.to_string(),
            }
        })?;
        tmp.as_file()
            .sync_all()
            .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "sync_recover_temp",
                detail: err.to_string(),
            })?;
        let active_path = self.active_path();
        persist_temp_atomic(tmp, &active_path)?;
        sync_file_path(&active_path)?;
        Ok(())
    }

    fn list_history_file_paths(&self) -> Result<Vec<PathBuf>, NarrativeQuestDeltaPatchStoreError> {
        let mut paths = Vec::new();
        let entries = fs::read_dir(self.history_dir()).map_err(|err| {
            NarrativeQuestDeltaPatchStoreError::Io {
                action: "read_history_dir",
                detail: err.to_string(),
            }
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "read_history_entry",
                detail: err.to_string(),
            })?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext == NARRATIVE_QUEST_DELTA_PATCH_FILE_EXTENSION)
            {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }

    fn prune_history(&self) -> Result<usize, NarrativeQuestDeltaPatchStoreError> {
        let paths = self.list_history_file_paths()?;
        if paths.len() <= self.config.max_history {
            return Ok(0);
        }
        let to_remove = paths.len() - self.config.max_history;
        for path in paths.into_iter().take(to_remove) {
            let _ = fs::remove_file(path);
        }
        Ok(to_remove)
    }

    fn clean_temp_files(&self) -> Result<usize, NarrativeQuestDeltaPatchStoreError> {
        let mut cleaned = 0;
        for dir in [&self.root_dir, &self.history_dir()] {
            let entries =
                fs::read_dir(dir).map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                    action: "scan_temp_files",
                    detail: err.to_string(),
                })?;
            for entry in entries {
                let entry = entry.map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                    action: "scan_temp_entry",
                    detail: err.to_string(),
                })?;
                let path = entry.path();
                if path.is_file()
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX))
                {
                    let _ = fs::remove_file(path);
                    cleaned += 1;
                }
            }
        }
        Ok(cleaned)
    }

    fn quarantine_file(
        &self,
        source_path: &Path,
        tag: &str,
    ) -> Result<PathBuf, NarrativeQuestDeltaPatchStoreError> {
        let raw_bytes = fs::read(source_path).unwrap_or_default();
        let digest = encode_hex(blake3::hash(&raw_bytes).as_bytes());
        let short_hash = &digest[..12];
        let existing_count = self.list_quarantine()?.len();
        let mut idx = existing_count + 1;
        let dest = loop {
            let candidate = self.quarantine_dir().join(format!(
                "q_{idx:06}_{tag}_{short_hash}{NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_SUFFIX}"
            ));
            if !candidate.exists() {
                break candidate;
            }
            idx += 1;
        };
        if fs::rename(source_path, &dest).is_err() {
            fs::copy(source_path, &dest).map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
                action: "quarantine_copy",
                detail: err.to_string(),
            })?;
            let _ = fs::remove_file(source_path);
        }
        Ok(dest)
    }

    fn prune_quarantine(&self) -> Result<usize, NarrativeQuestDeltaPatchStoreError> {
        let records = self.list_quarantine()?;
        if records.len() <= self.config.max_quarantine {
            return Ok(0);
        }
        let to_remove = records.len() - self.config.max_quarantine;
        for record in records.into_iter().take(to_remove) {
            let _ = fs::remove_file(record.path);
        }
        Ok(to_remove)
    }

    fn read_validated_ron_file(
        &self,
        path: &Path,
    ) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
        let bytes = fs::read(path).map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
            action: "read_snapshot_file",
            detail: err.to_string(),
        })?;
        if bytes.len() > self.config.max_payload_bytes {
            return Err(NarrativeQuestDeltaPatchStoreError::PayloadTooLarge {
                actual: bytes.len(),
                limit: self.config.max_payload_bytes,
            });
        }
        parse_narrative_quest_delta_patch_ron_bytes(&bytes)
    }
}

/// 使用默认零放行审批选项将叙事任务图增量补丁应用到基线快照。
pub fn apply_narrative_quest_delta_patch_to_baseline(
    baseline: &NarrativeQuestSetBaselineSnapshot,
    patch: &NarrativeQuestDeltaPatchSnapshot,
) -> Result<NarrativeQuestSetBaselineSnapshot, NarrativeQuestDeltaPatchStoreError> {
    apply_narrative_quest_delta_patch_to_baseline_with_options(
        baseline,
        patch,
        &NarrativeQuestDeltaApprovalOptions::default(),
    )
}

/// 使用显式审批选项将叙事任务图增量补丁安全应用到基线快照（失败时零副作用返回错误）。
pub fn apply_narrative_quest_delta_patch_to_baseline_with_options(
    baseline: &NarrativeQuestSetBaselineSnapshot,
    patch: &NarrativeQuestDeltaPatchSnapshot,
    options: &NarrativeQuestDeltaApprovalOptions,
) -> Result<NarrativeQuestSetBaselineSnapshot, NarrativeQuestDeltaPatchStoreError> {
    baseline.validate()?;
    patch.validate()?;

    if baseline.workspace_id != patch.workspace_id {
        return Err(NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
            detail: format!(
                "工作区标识不匹配：baseline=`{}` vs patch=`{}`",
                baseline.workspace_id, patch.workspace_id
            ),
        });
    }
    if baseline.revision != patch.base_revision {
        return Err(NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
            detail: format!(
                "修订号不匹配：baseline={} vs patch.base_revision={}",
                baseline.revision, patch.base_revision
            ),
        });
    }
    let baseline_digest = baseline.compute_blake3_hex();
    if baseline_digest != patch.base_snapshot_blake3_hex {
        return Err(NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
            detail: format!(
                "基线摘要漂移：baseline=`{baseline_digest}` vs patch.base_snapshot_blake3_hex=`{}`",
                patch.base_snapshot_blake3_hex
            ),
        });
    }

    // 预检审批门禁：先全部检查，任何拒绝均零副作用返回错误。
    for (quest_id, change) in &patch.quest_deltas {
        match change.op {
            NarrativeQuestDeltaOpKind::Add => {
                if baseline.quests.contains_key(quest_id) {
                    return Err(NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
                        detail: format!("Add 任务 `{quest_id}` 已存在于基线中"),
                    });
                }
            }
            NarrativeQuestDeltaOpKind::Update => {
                let existing = baseline.quests.get(quest_id).ok_or_else(|| {
                    NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
                        detail: format!("Update 目标任务 `{quest_id}` 不存在于基线中"),
                    }
                })?;
                let after = change.after.as_ref().ok_or_else(|| {
                    NarrativeQuestDeltaPatchStoreError::InvalidField {
                        field: "quest_deltas",
                        detail: format!("Update 任务 `{quest_id}` 缺少 after 记录"),
                    }
                })?;
                let is_locked = existing.protection.is_protected()
                    || baseline.protected_mainline_quest_ids.contains(quest_id);
                let is_downgrade =
                    after.protection.strictness_rank() < existing.protection.strictness_rank();
                if (is_locked || is_downgrade) && !options.is_locked_quest_approved(quest_id) {
                    return Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired {
                        target: quest_id.clone(),
                        detail: format!(
                            "受保护/主线任务 `{quest_id}`（{}）修改或保护级别降级需显式审批",
                            existing.protection.as_str()
                        ),
                    });
                }
                let removed_or_downgraded =
                    compute_removed_or_downgraded_protected_stages(existing, after);
                for stage_id in &removed_or_downgraded {
                    if !options.is_protected_stage_approved(quest_id, stage_id) {
                        return Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired {
                            target: format!("{quest_id}::{stage_id}"),
                            detail: format!(
                                "任务 `{quest_id}` 的受保护阶段 `{stage_id}` 移除或降级需显式审批"
                            ),
                        });
                    }
                }
            }
            NarrativeQuestDeltaOpKind::Remove => {
                let existing = baseline.quests.get(quest_id).ok_or_else(|| {
                    NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
                        detail: format!("Remove 目标任务 `{quest_id}` 不存在于基线中"),
                    }
                })?;
                let is_locked = existing.protection.is_protected()
                    || baseline.protected_mainline_quest_ids.contains(quest_id);
                if is_locked && !options.is_locked_quest_approved(quest_id) {
                    return Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired {
                        target: quest_id.clone(),
                        detail: format!(
                            "受保护/主线任务 `{quest_id}`（{}）禁止在未审批时删除",
                            existing.protection.as_str()
                        ),
                    });
                }
                for stage_id in existing.effective_protected_stages() {
                    if !options.is_protected_stage_approved(quest_id, &stage_id) {
                        return Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired {
                            target: format!("{quest_id}::{stage_id}"),
                            detail: format!(
                                "删除任务 `{quest_id}` 会移除受保护阶段 `{stage_id}`，需显式审批"
                            ),
                        });
                    }
                }
            }
        }
    }

    if !patch.protected_mainline_quest_deltas.is_empty()
        && !options.allow_protected_mainline_policy_change
    {
        let first_key = patch
            .protected_mainline_quest_deltas
            .keys()
            .next()
            .cloned()
            .unwrap_or_default();
        return Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired {
            target: first_key,
            detail: String::from("变更 protected_mainline_quest_ids 策略集合需显式审批"),
        });
    }

    // 克隆后执行合并。
    let mut next = baseline.clone();
    next.revision = patch.target_revision;

    if let Some(loc_delta) = &patch.default_locale_delta {
        if next.default_locale != loc_delta.before {
            return Err(NarrativeQuestDeltaPatchStoreError::BaselineMismatch {
                detail: format!(
                    "default_locale 变更前值不匹配：baseline=`{}` vs delta.before=`{}`",
                    next.default_locale, loc_delta.before
                ),
            });
        }
        next.default_locale = loc_delta.after.clone();
    }

    for (quest_id, change) in &patch.quest_deltas {
        match change.op {
            NarrativeQuestDeltaOpKind::Add | NarrativeQuestDeltaOpKind::Update => {
                let after = change
                    .after
                    .as_ref()
                    .ok_or_else(|| NarrativeQuestDeltaPatchStoreError::InvalidField {
                        field: "quest_deltas",
                        detail: format!("任务 `{quest_id}` 缺少 after 记录"),
                    })?
                    .clone();
                next.quests.insert(quest_id.clone(), after);
            }
            NarrativeQuestDeltaOpKind::Remove => {
                next.quests.remove(quest_id);
            }
        }
    }

    for (quest_id, op) in &patch.protected_mainline_quest_deltas {
        match op {
            NarrativeQuestProtectedDeltaOp::Add => {
                next.protected_mainline_quest_ids.insert(quest_id.clone());
            }
            NarrativeQuestProtectedDeltaOp::Remove => {
                next.protected_mainline_quest_ids.remove(quest_id);
            }
        }
    }

    next.validate()?;
    let actual_target_digest = next.compute_blake3_hex();
    if actual_target_digest != patch.target_snapshot_blake3_hex {
        return Err(NarrativeQuestDeltaPatchStoreError::DigestMismatch {
            kind: "target_snapshot_blake3_hex",
            expected: patch.target_snapshot_blake3_hex.clone(),
            actual: actual_target_digest,
        });
    }
    Ok(next)
}

/// 比对两份任务图增量补丁快照并生成确定性结构化差异报告。
#[must_use]
pub fn diff_narrative_quest_delta_patch_snapshots(
    from: &NarrativeQuestDeltaPatchSnapshot,
    to: &NarrativeQuestDeltaPatchSnapshot,
) -> NarrativeQuestDeltaPatchDiff {
    let mut entries = Vec::new();

    if from.default_locale_delta != to.default_locale_delta {
        entries.push(NarrativeQuestDeltaPatchDiffEntry {
            target_key: String::from("meta:default_locale_delta"),
            change_kind: match (&from.default_locale_delta, &to.default_locale_delta) {
                (None, Some(_)) => NarrativeQuestDeltaPatchDiffChangeKind::Added,
                (Some(_), None) => NarrativeQuestDeltaPatchDiffChangeKind::Removed,
                _ => NarrativeQuestDeltaPatchDiffChangeKind::Modified,
            },
            before: from
                .default_locale_delta
                .as_ref()
                .map(|d| format!("{}->{}", d.before, d.after)),
            after: to
                .default_locale_delta
                .as_ref()
                .map(|d| format!("{}->{}", d.before, d.after)),
        });
    }

    let mut all_quests: BTreeSet<&str> = BTreeSet::new();
    for k in from.quest_deltas.keys() {
        all_quests.insert(k.as_str());
    }
    for k in to.quest_deltas.keys() {
        all_quests.insert(k.as_str());
    }
    for quest_id in all_quests {
        match (
            from.quest_deltas.get(quest_id),
            to.quest_deltas.get(quest_id),
        ) {
            (None, Some(after)) => entries.push(NarrativeQuestDeltaPatchDiffEntry {
                target_key: format!("quest:{quest_id}"),
                change_kind: NarrativeQuestDeltaPatchDiffChangeKind::Added,
                before: None,
                after: Some(after.op.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(NarrativeQuestDeltaPatchDiffEntry {
                target_key: format!("quest:{quest_id}"),
                change_kind: NarrativeQuestDeltaPatchDiffChangeKind::Removed,
                before: Some(before.op.as_str().to_owned()),
                after: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(NarrativeQuestDeltaPatchDiffEntry {
                    target_key: format!("quest:{quest_id}"),
                    change_kind: NarrativeQuestDeltaPatchDiffChangeKind::Modified,
                    before: Some(before.op.as_str().to_owned()),
                    after: Some(after.op.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_prot: BTreeSet<&str> = BTreeSet::new();
    for k in from.protected_mainline_quest_deltas.keys() {
        all_prot.insert(k.as_str());
    }
    for k in to.protected_mainline_quest_deltas.keys() {
        all_prot.insert(k.as_str());
    }
    for quest_id in all_prot {
        match (
            from.protected_mainline_quest_deltas.get(quest_id),
            to.protected_mainline_quest_deltas.get(quest_id),
        ) {
            (None, Some(after)) => entries.push(NarrativeQuestDeltaPatchDiffEntry {
                target_key: format!("protected:{quest_id}"),
                change_kind: NarrativeQuestDeltaPatchDiffChangeKind::Added,
                before: None,
                after: Some(after.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(NarrativeQuestDeltaPatchDiffEntry {
                target_key: format!("protected:{quest_id}"),
                change_kind: NarrativeQuestDeltaPatchDiffChangeKind::Removed,
                before: Some(before.as_str().to_owned()),
                after: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(NarrativeQuestDeltaPatchDiffEntry {
                    target_key: format!("protected:{quest_id}"),
                    change_kind: NarrativeQuestDeltaPatchDiffChangeKind::Modified,
                    before: Some(before.as_str().to_owned()),
                    after: Some(after.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.update(&from.sequence.to_le_bytes());
    hasher.update(&to.sequence.to_le_bytes());
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_u64(&mut hasher, entries.len() as u64);
    for entry in &entries {
        hash_str(&mut hasher, &entry.target_key);
        hash_str(&mut hasher, entry.change_kind.as_str());
        hash_opt_str(&mut hasher, entry.before.as_deref());
        hash_opt_str(&mut hasher, entry.after.as_deref());
    }
    let diff_blake3_hex = encode_hex(hasher.finalize().as_bytes());

    NarrativeQuestDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex,
    }
}

/// 校验叙事任务/阶段/目标/转移/标记规范标识符（小写 ASCII `[a-z0-9._-]`，禁路径穿越）。
pub fn validate_narrative_quest_id(id: &str) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_ID_LEN {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "id",
            detail: format!(
                "标识 `{id}` 长度必须在 1..={NARRATIVE_QUEST_DELTA_PATCH_MAX_ID_LEN} 之间"
            ),
        });
    }
    if id.contains("..") || id.contains('/') || id.contains('\\') || id.contains('\0') {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "id",
            detail: format!("标识 `{id}` 禁止包含路径分隔符或 `..`"),
        });
    }
    if id.starts_with('.') || id.ends_with('.') {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "id",
            detail: format!("标识 `{id}` 禁止以 `.` 开头或结尾"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "id",
            detail: format!("标识 `{id}` 必须以小写 ASCII 字母或数字开头"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "id",
            detail: format!("标识 `{id}` 仅允许小写 ASCII 字母、数字、`.`、`_`、`-`"),
        });
    }
    Ok(())
}

/// 校验任务图增量补丁唯一标识（长度 `3..=64`）。
pub fn validate_narrative_quest_patch_id(
    patch_id: &str,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    if patch_id.len() < NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            detail: format!(
                "patch_id `{patch_id}` 长度不能小于 {NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN}"
            ),
        });
    }
    validate_narrative_quest_id(patch_id)
}

/// 将叙事任务图增量补丁快照序列化为规范 LF 换行 RON 字符串。
pub fn to_canonical_narrative_quest_delta_patch_ron(
    snapshot: &NarrativeQuestDeltaPatchSnapshot,
) -> Result<String, NarrativeQuestDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_narrative_quest_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将叙事任务图增量补丁快照序列化为规范 LF 换行 RON 并写入可复用缓冲区。
pub fn to_canonical_narrative_quest_delta_patch_ron_into(
    snapshot: &NarrativeQuestDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            NarrativeQuestDeltaPatchStoreError::Serialization {
                format: "RON",
                detail: err.to_string(),
            }
        })?;
    out.push_str(&encoded.replace("\r\n", "\n"));
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

/// 解析并校验 RON 字符串（支持 CRLF 容错读取，拒绝未知字段与超深嵌套）。
pub fn parse_narrative_quest_delta_patch_ron_str(
    input: &str,
) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
    if input.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeQuestDeltaPatchStoreError::PayloadTooLarge {
            actual: input.len(),
            limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let normalized = input.replace("\r\n", "\n");
    validate_ron_text_safety(
        &normalized,
        "narrative_quest_delta_patch_snapshot",
        DEFAULT_MAX_NESTING_DEPTH,
    )
    .map_err(|err| NarrativeQuestDeltaPatchStoreError::Serialization {
        format: "RON",
        detail: err.to_string(),
    })?;
    let snapshot: NarrativeQuestDeltaPatchSnapshot = ron::from_str(&normalized).map_err(|err| {
        NarrativeQuestDeltaPatchStoreError::Serialization {
            format: "RON",
            detail: err.to_string(),
        }
    })?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 解析并校验 UTF-8 RON 字节切片。
pub fn parse_narrative_quest_delta_patch_ron_bytes(
    bytes: &[u8],
) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
    if bytes.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeQuestDeltaPatchStoreError::PayloadTooLarge {
            actual: bytes.len(),
            limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        NarrativeQuestDeltaPatchStoreError::Serialization {
            format: "RON",
            detail: format!("UTF-8 解码失败：{err}"),
        }
    })?;
    parse_narrative_quest_delta_patch_ron_str(text)
}

/// 将叙事任务图增量补丁快照序列化为手写确定性规范 JSON 字符串（零外部依赖）。
pub fn to_canonical_narrative_quest_delta_patch_json(
    snapshot: &NarrativeQuestDeltaPatchSnapshot,
) -> Result<String, NarrativeQuestDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_narrative_quest_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

/// 将叙事任务图增量补丁快照序列化为手写确定性规范 JSON 并写入可复用缓冲区。
pub fn to_canonical_narrative_quest_delta_patch_json_into(
    snapshot: &NarrativeQuestDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push('{');
    let mut first = true;
    json_field_u64(
        out,
        &mut first,
        "schema_version",
        u64::from(snapshot.schema_version),
    );
    json_field_str(out, &mut first, "patch_id", &snapshot.patch_id);
    json_field_u64(out, &mut first, "sequence", snapshot.sequence);
    json_field_str(out, &mut first, "workspace_id", &snapshot.workspace_id);
    json_field_u64(out, &mut first, "base_revision", snapshot.base_revision);
    json_field_u64(out, &mut first, "target_revision", snapshot.target_revision);
    json_field_str(
        out,
        &mut first,
        "base_snapshot_blake3_hex",
        &snapshot.base_snapshot_blake3_hex,
    );
    json_field_str(
        out,
        &mut first,
        "target_snapshot_blake3_hex",
        &snapshot.target_snapshot_blake3_hex,
    );
    json_field_opt_str(
        out,
        &mut first,
        "previous_snapshot_blake3_hex",
        snapshot.previous_snapshot_blake3_hex.as_deref(),
    );
    json_field_str(out, &mut first, "author", &snapshot.author);
    json_field_str(out, &mut first, "reason", &snapshot.reason);

    json_field_key(out, &mut first, "default_locale_delta");
    write_json_opt_string_change(out, snapshot.default_locale_delta.as_ref());

    json_field_key(out, &mut first, "quest_deltas");
    out.push('{');
    for (idx, (quest_id, change)) in snapshot.quest_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, quest_id);
        out.push(':');
        write_json_quest_change(out, change);
    }
    out.push('}');

    json_field_key(out, &mut first, "protected_mainline_quest_deltas");
    out.push('{');
    for (idx, (quest_id, op)) in snapshot.protected_mainline_quest_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, quest_id);
        out.push(':');
        write_json_string(out, op.as_str());
    }
    out.push('}');

    json_field_key(out, &mut first, "approval_notes");
    write_json_str_map(out, &snapshot.approval_notes);

    json_field_key(out, &mut first, "stats");
    write_json_stats(out, &snapshot.stats);

    json_field_key(out, &mut first, "preflight_audit");
    write_json_preflight_audit(out, &snapshot.preflight_audit);

    json_field_str(
        out,
        &mut first,
        "payload_blake3_hex",
        &snapshot.payload_blake3_hex,
    );
    json_field_str(
        out,
        &mut first,
        "content_blake3_hex",
        &snapshot.content_blake3_hex,
    );
    out.push_str("}\n");
    Ok(())
}

/// 解析并严格校验确定性 JSON 字符串（拒绝浮点数、重复键、未知字段与超深嵌套）。
pub fn parse_narrative_quest_delta_patch_json_str(
    input: &str,
) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
    if input.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeQuestDeltaPatchStoreError::PayloadTooLarge {
            actual: input.len(),
            limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let mut parser = StrictJsonParser::new(input);
    let value = parser.parse_root()?;
    let snapshot = decode_snapshot_from_json(&value)?;
    snapshot.validate()?;
    Ok(snapshot)
}

/// 解析并严格校验 UTF-8 JSON 字节切片。
pub fn parse_narrative_quest_delta_patch_json_bytes(
    bytes: &[u8],
) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
    if bytes.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(NarrativeQuestDeltaPatchStoreError::PayloadTooLarge {
            actual: bytes.len(),
            limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        NarrativeQuestDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: format!("UTF-8 解码失败：{err}"),
        }
    })?;
    parse_narrative_quest_delta_patch_json_str(text)
}

// ---------------------------------------------------------------------------
// 内部校验、审计、哈希与落盘辅助函数
// ---------------------------------------------------------------------------

fn compute_removed_or_downgraded_protected_stages(
    before: &NarrativeQuestDeltaGraphRecord,
    after: &NarrativeQuestDeltaGraphRecord,
) -> BTreeSet<String> {
    let mut affected = BTreeSet::new();
    for stage_id in before.effective_protected_stages() {
        let removed = !after.stages.contains_key(&stage_id);
        let protection_dropped = after.stages.get(&stage_id).is_some_and(|after_stage| {
            let was_explicit = before.protected_stage_ids.contains(&stage_id);
            let now_explicit = after.protected_stage_ids.contains(&stage_id);
            let was_milestone = before
                .stages
                .get(&stage_id)
                .is_some_and(|s| s.protected_milestone);
            let was_protected_entry =
                before.protection.is_protected() && before.entry_stage_id == stage_id;
            let now_protected_entry =
                after.protection.is_protected() && after.entry_stage_id == stage_id;
            (was_explicit && !now_explicit)
                || (was_milestone && !after_stage.protected_milestone)
                || (was_protected_entry && !now_protected_entry)
        });
        if removed || protection_dropped {
            affected.insert(stage_id);
        }
    }
    affected
}

fn compute_stats(
    default_locale_changed: bool,
    quest_deltas: &BTreeMap<String, NarrativeQuestDeltaQuestChange>,
    protected_deltas: &BTreeMap<String, NarrativeQuestProtectedDeltaOp>,
) -> NarrativeQuestDeltaPatchStats {
    let mut added_quests = 0u32;
    let mut updated_quests = 0u32;
    let mut removed_quests = 0u32;
    for change in quest_deltas.values() {
        match change.op {
            NarrativeQuestDeltaOpKind::Add => added_quests += 1,
            NarrativeQuestDeltaOpKind::Update => updated_quests += 1,
            NarrativeQuestDeltaOpKind::Remove => removed_quests += 1,
        }
    }
    let mut protected_quests_added = 0u32;
    let mut protected_quests_removed = 0u32;
    for op in protected_deltas.values() {
        match op {
            NarrativeQuestProtectedDeltaOp::Add => protected_quests_added += 1,
            NarrativeQuestProtectedDeltaOp::Remove => protected_quests_removed += 1,
        }
    }
    let total_operations = u32::from(default_locale_changed)
        + added_quests
        + updated_quests
        + removed_quests
        + protected_quests_added
        + protected_quests_removed;
    NarrativeQuestDeltaPatchStats {
        default_locale_changed,
        added_quests,
        updated_quests,
        removed_quests,
        protected_quests_added,
        protected_quests_removed,
        total_operations,
    }
}

fn compute_preflight_audit(
    base: &NarrativeQuestSetBaselineSnapshot,
    quest_deltas: &BTreeMap<String, NarrativeQuestDeltaQuestChange>,
    protected_deltas: &BTreeMap<String, NarrativeQuestProtectedDeltaOp>,
) -> NarrativeQuestDeltaPreflightAudit {
    let mut locked_quest_mutations = 0u32;
    let mut protected_stage_mutations = 0u32;
    let mut findings = Vec::new();

    for (quest_id, change) in quest_deltas {
        match change.op {
            NarrativeQuestDeltaOpKind::Add => {}
            NarrativeQuestDeltaOpKind::Update => {
                if let Some(existing) = base.quests.get(quest_id) {
                    let is_locked = existing.protection.is_protected()
                        || base.protected_mainline_quest_ids.contains(quest_id);
                    let is_downgrade = change.after.as_ref().is_some_and(|after| {
                        after.protection.strictness_rank() < existing.protection.strictness_rank()
                    });
                    if is_locked || is_downgrade {
                        locked_quest_mutations += 1;
                        findings.push(NarrativeQuestDeltaAuditFinding {
                            code: String::from("LOCKED_QUEST_MUTATION"),
                            severity: NarrativeQuestDeltaAuditSeverity::Warning,
                            target_key: Some(quest_id.clone()),
                            message: format!(
                                "受保护/主线任务 `{quest_id}` 发生修改或保护级别降级，需要显式审批"
                            ),
                        });
                    }
                }
                for stage_id in &change.removed_protected_stage_ids {
                    protected_stage_mutations += 1;
                    findings.push(NarrativeQuestDeltaAuditFinding {
                        code: String::from("PROTECTED_STAGE_MUTATION"),
                        severity: NarrativeQuestDeltaAuditSeverity::Warning,
                        target_key: Some(format!("{quest_id}::{stage_id}")),
                        message: format!(
                            "任务 `{quest_id}` 的受保护阶段 `{stage_id}` 被移除或降级，需要显式审批"
                        ),
                    });
                }
            }
            NarrativeQuestDeltaOpKind::Remove => {
                if let Some(existing) = base.quests.get(quest_id) {
                    let is_locked = existing.protection.is_protected()
                        || base.protected_mainline_quest_ids.contains(quest_id);
                    if is_locked {
                        locked_quest_mutations += 1;
                        findings.push(NarrativeQuestDeltaAuditFinding {
                            code: String::from("LOCKED_QUEST_REMOVAL"),
                            severity: NarrativeQuestDeltaAuditSeverity::Warning,
                            target_key: Some(quest_id.clone()),
                            message: format!("受保护/主线任务 `{quest_id}` 被删除，需要显式审批"),
                        });
                    }
                }
                for stage_id in &change.removed_protected_stage_ids {
                    protected_stage_mutations += 1;
                    findings.push(NarrativeQuestDeltaAuditFinding {
                        code: String::from("PROTECTED_STAGE_REMOVAL"),
                        severity: NarrativeQuestDeltaAuditSeverity::Warning,
                        target_key: Some(format!("{quest_id}::{stage_id}")),
                        message: format!(
                            "删除任务 `{quest_id}` 将移除受保护阶段 `{stage_id}`，需要显式审批"
                        ),
                    });
                }
            }
        }
    }

    let protected_mainline_policy_changes =
        u32::try_from(protected_deltas.len()).unwrap_or(u32::MAX);
    for (quest_id, op) in protected_deltas {
        findings.push(NarrativeQuestDeltaAuditFinding {
            code: String::from("PROTECTED_MAINLINE_POLICY_CHANGE"),
            severity: NarrativeQuestDeltaAuditSeverity::Warning,
            target_key: Some(quest_id.clone()),
            message: format!(
                "protected_mainline_quest_ids 对任务 `{quest_id}` 执行 `{}`，需要显式审批",
                op.as_str()
            ),
        });
    }

    let requires_approval = locked_quest_mutations > 0
        || protected_stage_mutations > 0
        || protected_mainline_policy_changes > 0;
    let verdict = if requires_approval {
        NarrativeQuestDeltaPreflightVerdict::RequiresApproval
    } else {
        NarrativeQuestDeltaPreflightVerdict::Clean
    };

    NarrativeQuestDeltaPreflightAudit {
        verdict,
        requires_approval,
        locked_quest_mutations,
        protected_stage_mutations,
        protected_mainline_policy_changes,
        findings,
    }
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    if workspace_id.len() < NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN
        || workspace_id.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_WORKSPACE_ID_LEN
    {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            detail: format!(
                "workspace_id 长度必须在 {NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN}..={NARRATIVE_QUEST_DELTA_PATCH_MAX_WORKSPACE_ID_LEN} 之间"
            ),
        });
    }
    if workspace_id.starts_with('.') || workspace_id.ends_with('.') || workspace_id.contains("..") {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            detail: format!("workspace_id `{workspace_id}` 禁止首尾点号或连续 `..`"),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            detail: format!("workspace_id `{workspace_id}` 包含非法字符"),
        });
    }
    Ok(())
}

fn validate_locale(
    field: &'static str,
    locale: &str,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    validate_bcp47_locale(locale, field)
        .map(|_| ())
        .map_err(|err| NarrativeQuestDeltaPatchStoreError::InvalidField {
            field,
            detail: err.to_string(),
        })
}

fn validate_loc_key(
    field: &'static str,
    key: &str,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    if key.is_empty() || key.len() > MAX_NAME_LEN {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field,
            detail: format!("本地化键 `{key}` 长度必须在 1..={MAX_NAME_LEN} 之间"),
        });
    }
    if key
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field,
            detail: format!("本地化键 `{key}` 不可包含空白或控制字符"),
        });
    }
    Ok(())
}

fn validate_text_field(
    field: &'static str,
    text: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    let trimmed = text.trim();
    if trimmed.len() < min_len || text.len() > max_len {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field,
            detail: format!("文本长度必须在 {min_len}..={max_len} 之间"),
        });
    }
    if text.chars().any(char::is_control) {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field,
            detail: String::from("文本禁止包含控制字符"),
        });
    }
    Ok(())
}

fn validate_flag_pair(
    subject: &str,
    required: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    for (field, set) in [("required_flags", required), ("forbidden_flags", forbidden)] {
        if set.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field,
                actual: set.len(),
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT,
            });
        }
        for flag in set {
            validate_narrative_quest_id(flag)?;
        }
    }
    for flag in required {
        if forbidden.contains(flag) {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                quest_id: subject.to_owned(),
                detail: format!("标记 `{flag}` 同时出现在 required_flags 与 forbidden_flags 中"),
            });
        }
    }
    Ok(())
}

fn validate_flag_sets(
    subject: &str,
    required: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
    set_flags: &BTreeSet<String>,
    clear_flags: &BTreeSet<String>,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    validate_flag_pair(subject, required, forbidden)?;
    for (field, set) in [("set_flags", set_flags), ("clear_flags", clear_flags)] {
        if set.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT {
            return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
                field,
                actual: set.len(),
                limit: NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT,
            });
        }
        for flag in set {
            validate_narrative_quest_id(flag)?;
        }
    }
    for flag in set_flags {
        if clear_flags.contains(flag) {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidGraph {
                quest_id: subject.to_owned(),
                detail: format!("标记 `{flag}` 同时出现在 set_flags 与 clear_flags 中"),
            });
        }
    }
    Ok(())
}

fn validate_tags(
    field: &'static str,
    tags: &BTreeSet<String>,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
            field,
            actual: tags.len(),
            limit: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_TAG_LEN
            || tag.trim() != tag
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field,
                detail: format!("标签 `{tag}` 非法"),
            });
        }
    }
    Ok(())
}

fn validate_metadata(
    metadata: &BTreeMap<String, String>,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(NarrativeQuestDeltaPatchStoreError::LimitExceeded {
            field: "metadata",
            actual: metadata.len(),
            limit: MAX_METADATA_COUNT,
        });
    }
    for (key, value) in metadata {
        if key.is_empty()
            || key.len() > MAX_METADATA_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "metadata.key",
                detail: format!("元数据键 `{key}` 非法"),
            });
        }
        if value.len() > MAX_METADATA_VALUE_LEN
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
                field: "metadata.value",
                detail: format!("元数据键 `{key}` 对应的值非法"),
            });
        }
    }
    Ok(())
}

fn validate_hex_digest(
    field: &'static str,
    digest: &str,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    if digest.len() != DIGEST_HEX_LEN
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(NarrativeQuestDeltaPatchStoreError::InvalidField {
            field,
            detail: format!("必须为 {DIGEST_HEX_LEN} 位小写十六进制 BLAKE3 摘要"),
        });
    }
    Ok(())
}

fn persist_temp_atomic(
    mut tmp: NamedTempFile,
    target: &Path,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    let mut attempt = 0usize;
    loop {
        match tmp.persist(target) {
            Ok(_) => return Ok(()),
            Err(err) => {
                attempt += 1;
                if attempt >= ATOMIC_PERSIST_MAX_ATTEMPTS {
                    return Err(NarrativeQuestDeltaPatchStoreError::Io {
                        action: "persist_atomic",
                        detail: err.error.to_string(),
                    });
                }
                tmp = err.file;
                std::thread::yield_now();
            }
        }
    }
}

fn sync_file_path(path: &Path) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
            action: "open_for_sync",
            detail: err.to_string(),
        })?;
    file.sync_all()
        .map_err(|err| NarrativeQuestDeltaPatchStoreError::Io {
            action: "sync_file",
            detail: err.to_string(),
        })
}

fn hash_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn hash_bool(hasher: &mut blake3::Hasher, value: bool) {
    hasher.update(&[u8::from(value)]);
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hash_u64(hasher, value.len() as u64);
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

fn hash_str_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hash_u64(hasher, set.len() as u64);
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_str_map(hasher: &mut blake3::Hasher, map: &BTreeMap<String, String>) {
    hash_u64(hasher, map.len() as u64);
    for (k, v) in map {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }
}

fn hash_opt_string_change(
    hasher: &mut blake3::Hasher,
    change: Option<&NarrativeQuestDeltaStringChange>,
) {
    match change {
        Some(c) => {
            hasher.update(&[1]);
            hash_str(hasher, &c.before);
            hash_str(hasher, &c.after);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_objective(hasher: &mut blake3::Hasher, obj: &NarrativeQuestDeltaObjective) {
    hash_str(hasher, &obj.objective_id);
    hash_str(hasher, &obj.label_loc_key);
    hasher.update(&obj.required_count.to_le_bytes());
    hash_bool(hasher, obj.optional);
    hash_str_set(hasher, &obj.required_flags);
    hash_str_set(hasher, &obj.forbidden_flags);
}

fn hash_transition(hasher: &mut blake3::Hasher, trans: &NarrativeQuestDeltaTransition) {
    hash_str(hasher, &trans.transition_id);
    hash_str(hasher, &trans.target_stage_id);
    hasher.update(&trans.priority.to_le_bytes());
    hash_str_set(hasher, &trans.required_flags);
    hash_str_set(hasher, &trans.forbidden_flags);
    hash_str_set(hasher, &trans.set_flags);
    hash_str_set(hasher, &trans.clear_flags);
    hash_str_set(hasher, &trans.reward_tags);
}

fn hash_stage(hasher: &mut blake3::Hasher, stage: &NarrativeQuestDeltaStage) {
    hash_str(hasher, &stage.stage_id);
    hash_str(hasher, stage.kind.as_str());
    hash_str(hasher, &stage.title_loc_key);
    hash_str(hasher, &stage.journal_loc_key);
    hash_u64(hasher, stage.objectives.len() as u64);
    for obj in &stage.objectives {
        hash_objective(hasher, obj);
    }
    hash_u64(hasher, stage.transitions.len() as u64);
    for trans in &stage.transitions {
        hash_transition(hasher, trans);
    }
    hash_str_set(hasher, &stage.required_flags);
    hash_str_set(hasher, &stage.forbidden_flags);
    hash_str_set(hasher, &stage.set_flags);
    hash_str_set(hasher, &stage.clear_flags);
    hash_str_set(hasher, &stage.reward_tags);
    hash_bool(hasher, stage.protected_milestone);
    hash_str_set(hasher, &stage.tags);
    hash_str_map(hasher, &stage.metadata);
}

fn hash_quest_record(hasher: &mut blake3::Hasher, quest: &NarrativeQuestDeltaGraphRecord) {
    hash_str(hasher, &quest.quest_id);
    hash_str(hasher, &quest.title_loc_key);
    hash_str(hasher, &quest.summary_loc_key);
    hash_str(hasher, quest.protection.as_str());
    hash_str(hasher, &quest.entry_stage_id);
    hash_str_set(hasher, &quest.protected_stage_ids);
    hash_str_set(hasher, &quest.prerequisite_quest_ids);
    hash_str_set(hasher, &quest.reward_tags);
    hash_str_set(hasher, &quest.tags);
    hash_str_map(hasher, &quest.metadata);
    hash_u64(hasher, quest.stages.len() as u64);
    for (id, stage) in &quest.stages {
        hash_str(hasher, id);
        hash_stage(hasher, stage);
    }
}

fn hash_quest_change(hasher: &mut blake3::Hasher, change: &NarrativeQuestDeltaQuestChange) {
    hash_str(hasher, &change.quest_id);
    hash_str(hasher, change.op.as_str());
    hash_opt_str(hasher, change.before_protection.map(|p| p.as_str()));
    match &change.after {
        Some(after) => {
            hasher.update(&[1]);
            hash_quest_record(hasher, after);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_str_set(hasher, &change.removed_protected_stage_ids);
}

fn hash_stats(hasher: &mut blake3::Hasher, stats: &NarrativeQuestDeltaPatchStats) {
    hash_bool(hasher, stats.default_locale_changed);
    hasher.update(&stats.added_quests.to_le_bytes());
    hasher.update(&stats.updated_quests.to_le_bytes());
    hasher.update(&stats.removed_quests.to_le_bytes());
    hasher.update(&stats.protected_quests_added.to_le_bytes());
    hasher.update(&stats.protected_quests_removed.to_le_bytes());
    hasher.update(&stats.total_operations.to_le_bytes());
}

fn hash_preflight_audit(hasher: &mut blake3::Hasher, audit: &NarrativeQuestDeltaPreflightAudit) {
    hash_str(hasher, audit.verdict.as_str());
    hash_bool(hasher, audit.requires_approval);
    hasher.update(&audit.locked_quest_mutations.to_le_bytes());
    hasher.update(&audit.protected_stage_mutations.to_le_bytes());
    hasher.update(&audit.protected_mainline_policy_changes.to_le_bytes());
    hash_u64(hasher, audit.findings.len() as u64);
    for finding in &audit.findings {
        hash_str(hasher, &finding.code);
        hash_str(hasher, finding.severity.as_str());
        hash_opt_str(hasher, finding.target_key.as_deref());
        hash_str(hasher, &finding.message);
    }
}

// ---------------------------------------------------------------------------
// 手写确定性 JSON 编码器（零外部依赖、LF 规范输出）
// ---------------------------------------------------------------------------

fn json_field_key(out: &mut String, first: &mut bool, key: &str) {
    if !*first {
        out.push(',');
    }
    *first = false;
    write_json_string(out, key);
    out.push(':');
}

fn json_field_str(out: &mut String, first: &mut bool, key: &str, value: &str) {
    json_field_key(out, first, key);
    write_json_string(out, value);
}

fn json_field_opt_str(out: &mut String, first: &mut bool, key: &str, value: Option<&str>) {
    json_field_key(out, first, key);
    match value {
        Some(v) => write_json_string(out, v),
        None => out.push_str("null"),
    }
}

fn json_field_u64(out: &mut String, first: &mut bool, key: &str, value: u64) {
    json_field_key(out, first, key);
    let _ = write!(out, "{value}");
}

fn json_field_bool(out: &mut String, first: &mut bool, key: &str, value: bool) {
    json_field_key(out, first, key);
    out.push_str(if value { "true" } else { "false" });
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

fn write_json_str_set(out: &mut String, set: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, item);
    }
    out.push(']');
}

fn write_json_str_map(out: &mut String, map: &BTreeMap<String, String>) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, k);
        out.push(':');
        write_json_string(out, v);
    }
    out.push('}');
}

fn write_json_opt_string_change(
    out: &mut String,
    change: Option<&NarrativeQuestDeltaStringChange>,
) {
    match change {
        None => out.push_str("null"),
        Some(c) => {
            out.push('{');
            let mut first = true;
            json_field_str(out, &mut first, "before", &c.before);
            json_field_str(out, &mut first, "after", &c.after);
            out.push('}');
        }
    }
}

fn write_json_objective(out: &mut String, obj: &NarrativeQuestDeltaObjective) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "objective_id", &obj.objective_id);
    json_field_str(out, &mut first, "label_loc_key", &obj.label_loc_key);
    json_field_u64(
        out,
        &mut first,
        "required_count",
        u64::from(obj.required_count),
    );
    json_field_bool(out, &mut first, "optional", obj.optional);
    json_field_key(out, &mut first, "required_flags");
    write_json_str_set(out, &obj.required_flags);
    json_field_key(out, &mut first, "forbidden_flags");
    write_json_str_set(out, &obj.forbidden_flags);
    out.push('}');
}

fn write_json_transition(out: &mut String, trans: &NarrativeQuestDeltaTransition) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "transition_id", &trans.transition_id);
    json_field_str(out, &mut first, "target_stage_id", &trans.target_stage_id);
    json_field_u64(out, &mut first, "priority", u64::from(trans.priority));
    json_field_key(out, &mut first, "required_flags");
    write_json_str_set(out, &trans.required_flags);
    json_field_key(out, &mut first, "forbidden_flags");
    write_json_str_set(out, &trans.forbidden_flags);
    json_field_key(out, &mut first, "set_flags");
    write_json_str_set(out, &trans.set_flags);
    json_field_key(out, &mut first, "clear_flags");
    write_json_str_set(out, &trans.clear_flags);
    json_field_key(out, &mut first, "reward_tags");
    write_json_str_set(out, &trans.reward_tags);
    out.push('}');
}

fn write_json_stage(out: &mut String, stage: &NarrativeQuestDeltaStage) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "stage_id", &stage.stage_id);
    json_field_str(out, &mut first, "kind", stage.kind.as_str());
    json_field_str(out, &mut first, "title_loc_key", &stage.title_loc_key);
    json_field_str(out, &mut first, "journal_loc_key", &stage.journal_loc_key);
    json_field_key(out, &mut first, "objectives");
    out.push('[');
    for (idx, obj) in stage.objectives.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_objective(out, obj);
    }
    out.push(']');
    json_field_key(out, &mut first, "transitions");
    out.push('[');
    for (idx, trans) in stage.transitions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_transition(out, trans);
    }
    out.push(']');
    json_field_key(out, &mut first, "required_flags");
    write_json_str_set(out, &stage.required_flags);
    json_field_key(out, &mut first, "forbidden_flags");
    write_json_str_set(out, &stage.forbidden_flags);
    json_field_key(out, &mut first, "set_flags");
    write_json_str_set(out, &stage.set_flags);
    json_field_key(out, &mut first, "clear_flags");
    write_json_str_set(out, &stage.clear_flags);
    json_field_key(out, &mut first, "reward_tags");
    write_json_str_set(out, &stage.reward_tags);
    json_field_bool(
        out,
        &mut first,
        "protected_milestone",
        stage.protected_milestone,
    );
    json_field_key(out, &mut first, "tags");
    write_json_str_set(out, &stage.tags);
    json_field_key(out, &mut first, "metadata");
    write_json_str_map(out, &stage.metadata);
    out.push('}');
}

fn write_json_quest_record(out: &mut String, quest: &NarrativeQuestDeltaGraphRecord) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "quest_id", &quest.quest_id);
    json_field_str(out, &mut first, "title_loc_key", &quest.title_loc_key);
    json_field_str(out, &mut first, "summary_loc_key", &quest.summary_loc_key);
    json_field_str(out, &mut first, "protection", quest.protection.as_str());
    json_field_str(out, &mut first, "entry_stage_id", &quest.entry_stage_id);
    json_field_key(out, &mut first, "protected_stage_ids");
    write_json_str_set(out, &quest.protected_stage_ids);
    json_field_key(out, &mut first, "prerequisite_quest_ids");
    write_json_str_set(out, &quest.prerequisite_quest_ids);
    json_field_key(out, &mut first, "reward_tags");
    write_json_str_set(out, &quest.reward_tags);
    json_field_key(out, &mut first, "tags");
    write_json_str_set(out, &quest.tags);
    json_field_key(out, &mut first, "metadata");
    write_json_str_map(out, &quest.metadata);
    json_field_key(out, &mut first, "stages");
    out.push('{');
    for (idx, (stage_id, stage)) in quest.stages.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_string(out, stage_id);
        out.push(':');
        write_json_stage(out, stage);
    }
    out.push('}');
    out.push('}');
}

fn write_json_quest_change(out: &mut String, change: &NarrativeQuestDeltaQuestChange) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "quest_id", &change.quest_id);
    json_field_str(out, &mut first, "op", change.op.as_str());
    json_field_opt_str(
        out,
        &mut first,
        "before_protection",
        change.before_protection.map(|p| p.as_str()),
    );
    json_field_key(out, &mut first, "after");
    match &change.after {
        Some(after) => write_json_quest_record(out, after),
        None => out.push_str("null"),
    }
    json_field_key(out, &mut first, "removed_protected_stage_ids");
    write_json_str_set(out, &change.removed_protected_stage_ids);
    out.push('}');
}

fn write_json_stats(out: &mut String, stats: &NarrativeQuestDeltaPatchStats) {
    out.push('{');
    let mut first = true;
    json_field_bool(
        out,
        &mut first,
        "default_locale_changed",
        stats.default_locale_changed,
    );
    json_field_u64(
        out,
        &mut first,
        "added_quests",
        u64::from(stats.added_quests),
    );
    json_field_u64(
        out,
        &mut first,
        "updated_quests",
        u64::from(stats.updated_quests),
    );
    json_field_u64(
        out,
        &mut first,
        "removed_quests",
        u64::from(stats.removed_quests),
    );
    json_field_u64(
        out,
        &mut first,
        "protected_quests_added",
        u64::from(stats.protected_quests_added),
    );
    json_field_u64(
        out,
        &mut first,
        "protected_quests_removed",
        u64::from(stats.protected_quests_removed),
    );
    json_field_u64(
        out,
        &mut first,
        "total_operations",
        u64::from(stats.total_operations),
    );
    out.push('}');
}

fn write_json_preflight_audit(out: &mut String, audit: &NarrativeQuestDeltaPreflightAudit) {
    out.push('{');
    let mut first = true;
    json_field_str(out, &mut first, "verdict", audit.verdict.as_str());
    json_field_bool(
        out,
        &mut first,
        "requires_approval",
        audit.requires_approval,
    );
    json_field_u64(
        out,
        &mut first,
        "locked_quest_mutations",
        u64::from(audit.locked_quest_mutations),
    );
    json_field_u64(
        out,
        &mut first,
        "protected_stage_mutations",
        u64::from(audit.protected_stage_mutations),
    );
    json_field_u64(
        out,
        &mut first,
        "protected_mainline_policy_changes",
        u64::from(audit.protected_mainline_policy_changes),
    );
    json_field_key(out, &mut first, "findings");
    out.push('[');
    for (idx, finding) in audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        let mut f_first = true;
        json_field_str(out, &mut f_first, "code", &finding.code);
        json_field_str(out, &mut f_first, "severity", finding.severity.as_str());
        json_field_opt_str(
            out,
            &mut f_first,
            "target_key",
            finding.target_key.as_deref(),
        );
        json_field_str(out, &mut f_first, "message", &finding.message);
        out.push('}');
    }
    out.push(']');
    out.push('}');
}

// ---------------------------------------------------------------------------
// 手写严格 JSON 解析器（拒绝浮点数、重复键、未知字段与超深嵌套）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn err(detail: impl Into<String>) -> NarrativeQuestDeltaPatchStoreError {
        NarrativeQuestDeltaPatchStoreError::Serialization {
            format: "JSON",
            detail: detail.into(),
        }
    }

    fn parse_root(&mut self) -> Result<JsonVal, NarrativeQuestDeltaPatchStoreError> {
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(Self::err(format!("第 {} 字节处存在多余尾随内容", self.pos)));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, NarrativeQuestDeltaPatchStoreError> {
        self.skip_ws();
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| Self::err("意外的 JSON 输入结束"))?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err(Self::err(format!("第 {} 字节处非法字面量", self.pos)))
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err(Self::err(format!("第 {} 字节处非法字面量", self.pos)))
                }
            }
            b'n' => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err(Self::err(format!("第 {} 字节处非法字面量", self.pos)))
                }
            }
            b'-' => Err(Self::err("禁止负数或浮点数")),
            b'0'..=b'9' => Ok(JsonVal::U64(self.parse_u64()?)),
            other => Err(Self::err(format!(
                "第 {} 字节处意外字符 `{}`",
                self.pos,
                char::from(other)
            ))),
        }
    }

    fn enter_container(&mut self) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
        self.depth += 1;
        if self.depth > DEFAULT_MAX_NESTING_DEPTH {
            return Err(Self::err(format!(
                "JSON 嵌套深度超过上限 {DEFAULT_MAX_NESTING_DEPTH}"
            )));
        }
        Ok(())
    }

    fn leave_container(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_object(&mut self) -> Result<JsonVal, NarrativeQuestDeltaPatchStoreError> {
        self.enter_container()?;
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.leave_container();
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(Self::err(format!("第 {} 字节处缺少 `:`", self.pos)));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(Self::err(format!("JSON 对象中存在重复键 `{key}`")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(Self::err(format!("第 {} 字节处期望 `,` 或 `}}`", self.pos))),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonVal, NarrativeQuestDeltaPatchStoreError> {
        self.enter_container()?;
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.leave_container();
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    self.leave_container();
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(Self::err(format!("第 {} 字节处期望 `,` 或 `]`", self.pos))),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, NarrativeQuestDeltaPatchStoreError> {
        self.skip_ws();
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(Self::err(format!(
                "第 {} 字节处期望字符串起始引号",
                self.pos
            )));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| Self::err("JSON 字符串转义未闭合"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                Self::err(format!("非法 Unicode 转义 \\u{code:04x}"))
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(Self::err(format!("非法转义符 \\{}", char::from(other))));
                        }
                    }
                }
                b if b < 0x20 => return Err(Self::err("JSON 字符串中禁止未转义控制字符")),
                _ => {
                    let start = self.pos - 1;
                    while let Some(&next) = self.bytes.get(self.pos) {
                        if next == b'"' || next == b'\\' || next < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| Self::err("JSON 字符串包含非法 UTF-8"))?;
                    out.push_str(slice);
                }
            }
        }
        Err(Self::err("未闭合的 JSON 字符串"))
    }

    fn parse_hex4(&mut self) -> Result<u16, NarrativeQuestDeltaPatchStoreError> {
        let mut val = 0u16;
        for _ in 0..4 {
            let b = *self
                .bytes
                .get(self.pos)
                .ok_or_else(|| Self::err("截断的 \\uXXXX 转义"))?;
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(Self::err("非法 \\uXXXX 十六进制字符")),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_u64(&mut self) -> Result<u64, NarrativeQuestDeltaPatchStoreError> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(Self::err("严格拒绝 JSON 浮点数与科学计数法"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| Self::err("整数包含非法 UTF-8"))?;
        if s.len() > 1 && s.starts_with('0') {
            return Err(Self::err(format!("JSON 整数禁止前导零 `{s}`")));
        }
        s.parse::<u64>()
            .map_err(|err| Self::err(format!("非法无符号整数 `{s}`：{err}")))
    }
}

fn json_err(detail: impl Into<String>) -> NarrativeQuestDeltaPatchStoreError {
    NarrativeQuestDeltaPatchStoreError::Serialization {
        format: "JSON",
        detail: detail.into(),
    }
}

fn as_object<'a>(
    val: &'a JsonVal,
    ctx: &str,
) -> Result<&'a BTreeMap<String, JsonVal>, NarrativeQuestDeltaPatchStoreError> {
    match val {
        JsonVal::Object(map) => Ok(map),
        _ => Err(json_err(format!("{ctx} 必须为 JSON 对象"))),
    }
}

fn ensure_known_fields(
    map: &BTreeMap<String, JsonVal>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), NarrativeQuestDeltaPatchStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(format!("{ctx} 包含未知字段 `{key}`")));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonVal>,
    key: &str,
    ctx: &str,
) -> Result<&'a JsonVal, NarrativeQuestDeltaPatchStoreError> {
    map.get(key)
        .ok_or_else(|| json_err(format!("{ctx} 缺少必填字段 `{key}`")))
}

fn as_str<'a>(val: &'a JsonVal, ctx: &str) -> Result<&'a str, NarrativeQuestDeltaPatchStoreError> {
    match val {
        JsonVal::Str(s) => Ok(s.as_str()),
        _ => Err(json_err(format!("{ctx} 必须为字符串"))),
    }
}

fn as_opt_string(
    val: &JsonVal,
    ctx: &str,
) -> Result<Option<String>, NarrativeQuestDeltaPatchStoreError> {
    match val {
        JsonVal::Null => Ok(None),
        JsonVal::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(format!("{ctx} 必须为字符串或 null"))),
    }
}

fn as_bool(val: &JsonVal, ctx: &str) -> Result<bool, NarrativeQuestDeltaPatchStoreError> {
    match val {
        JsonVal::Bool(b) => Ok(*b),
        _ => Err(json_err(format!("{ctx} 必须为布尔值"))),
    }
}

fn as_u64(val: &JsonVal, ctx: &str) -> Result<u64, NarrativeQuestDeltaPatchStoreError> {
    match val {
        JsonVal::U64(n) => Ok(*n),
        _ => Err(json_err(format!("{ctx} 必须为无符号整数"))),
    }
}

fn as_u32(val: &JsonVal, ctx: &str) -> Result<u32, NarrativeQuestDeltaPatchStoreError> {
    let n = as_u64(val, ctx)?;
    u32::try_from(n).map_err(|_| json_err(format!("{ctx} 数值 {n} 超出 u32 范围")))
}

fn as_str_set(
    val: &JsonVal,
    ctx: &str,
) -> Result<BTreeSet<String>, NarrativeQuestDeltaPatchStoreError> {
    match val {
        JsonVal::Array(items) => {
            let mut set = BTreeSet::new();
            for item in items {
                let s = as_str(item, ctx)?;
                if !set.insert(s.to_owned()) {
                    return Err(json_err(format!("{ctx} 包含重复元素 `{s}`")));
                }
            }
            Ok(set)
        }
        _ => Err(json_err(format!("{ctx} 必须为字符串数组"))),
    }
}

fn as_str_map(
    val: &JsonVal,
    ctx: &str,
) -> Result<BTreeMap<String, String>, NarrativeQuestDeltaPatchStoreError> {
    let obj = as_object(val, ctx)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        out.insert(k.clone(), as_str(v, ctx)?.to_owned());
    }
    Ok(out)
}

fn decode_opt_string_change(
    val: &JsonVal,
    ctx: &str,
) -> Result<Option<NarrativeQuestDeltaStringChange>, NarrativeQuestDeltaPatchStoreError> {
    match val {
        JsonVal::Null => Ok(None),
        JsonVal::Object(map) => {
            ensure_known_fields(map, &["before", "after"], ctx)?;
            Ok(Some(NarrativeQuestDeltaStringChange {
                before: as_str(req_field(map, "before", ctx)?, "before")?.to_owned(),
                after: as_str(req_field(map, "after", ctx)?, "after")?.to_owned(),
            }))
        }
        _ => Err(json_err(format!("{ctx} 必须为对象或 null"))),
    }
}

fn decode_objective(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaObjective, NarrativeQuestDeltaPatchStoreError> {
    let ctx = "NarrativeQuestDeltaObjective";
    let map = as_object(val, ctx)?;
    ensure_known_fields(
        map,
        &[
            "objective_id",
            "label_loc_key",
            "required_count",
            "optional",
            "required_flags",
            "forbidden_flags",
        ],
        ctx,
    )?;
    Ok(NarrativeQuestDeltaObjective {
        objective_id: as_str(req_field(map, "objective_id", ctx)?, "objective_id")?.to_owned(),
        label_loc_key: as_str(req_field(map, "label_loc_key", ctx)?, "label_loc_key")?.to_owned(),
        required_count: as_u32(req_field(map, "required_count", ctx)?, "required_count")?,
        optional: as_bool(req_field(map, "optional", ctx)?, "optional")?,
        required_flags: as_str_set(req_field(map, "required_flags", ctx)?, "required_flags")?,
        forbidden_flags: as_str_set(req_field(map, "forbidden_flags", ctx)?, "forbidden_flags")?,
    })
}

fn decode_transition(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaTransition, NarrativeQuestDeltaPatchStoreError> {
    let ctx = "NarrativeQuestDeltaTransition";
    let map = as_object(val, ctx)?;
    ensure_known_fields(
        map,
        &[
            "transition_id",
            "target_stage_id",
            "priority",
            "required_flags",
            "forbidden_flags",
            "set_flags",
            "clear_flags",
            "reward_tags",
        ],
        ctx,
    )?;
    Ok(NarrativeQuestDeltaTransition {
        transition_id: as_str(req_field(map, "transition_id", ctx)?, "transition_id")?.to_owned(),
        target_stage_id: as_str(req_field(map, "target_stage_id", ctx)?, "target_stage_id")?
            .to_owned(),
        priority: as_u32(req_field(map, "priority", ctx)?, "priority")?,
        required_flags: as_str_set(req_field(map, "required_flags", ctx)?, "required_flags")?,
        forbidden_flags: as_str_set(req_field(map, "forbidden_flags", ctx)?, "forbidden_flags")?,
        set_flags: as_str_set(req_field(map, "set_flags", ctx)?, "set_flags")?,
        clear_flags: as_str_set(req_field(map, "clear_flags", ctx)?, "clear_flags")?,
        reward_tags: as_str_set(req_field(map, "reward_tags", ctx)?, "reward_tags")?,
    })
}

fn decode_stage(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaStage, NarrativeQuestDeltaPatchStoreError> {
    let ctx = "NarrativeQuestDeltaStage";
    let map = as_object(val, ctx)?;
    ensure_known_fields(
        map,
        &[
            "stage_id",
            "kind",
            "title_loc_key",
            "journal_loc_key",
            "objectives",
            "transitions",
            "required_flags",
            "forbidden_flags",
            "set_flags",
            "clear_flags",
            "reward_tags",
            "protected_milestone",
            "tags",
            "metadata",
        ],
        ctx,
    )?;
    let objectives = match req_field(map, "objectives", ctx)? {
        JsonVal::Array(arr) => arr
            .iter()
            .map(decode_objective)
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(json_err("objectives 必须为数组")),
    };
    let transitions = match req_field(map, "transitions", ctx)? {
        JsonVal::Array(arr) => arr
            .iter()
            .map(decode_transition)
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(json_err("transitions 必须为数组")),
    };
    Ok(NarrativeQuestDeltaStage {
        stage_id: as_str(req_field(map, "stage_id", ctx)?, "stage_id")?.to_owned(),
        kind: NarrativeQuestDeltaStageKind::from_str_strict(as_str(
            req_field(map, "kind", ctx)?,
            "kind",
        )?)?,
        title_loc_key: as_str(req_field(map, "title_loc_key", ctx)?, "title_loc_key")?.to_owned(),
        journal_loc_key: as_str(req_field(map, "journal_loc_key", ctx)?, "journal_loc_key")?
            .to_owned(),
        objectives,
        transitions,
        required_flags: as_str_set(req_field(map, "required_flags", ctx)?, "required_flags")?,
        forbidden_flags: as_str_set(req_field(map, "forbidden_flags", ctx)?, "forbidden_flags")?,
        set_flags: as_str_set(req_field(map, "set_flags", ctx)?, "set_flags")?,
        clear_flags: as_str_set(req_field(map, "clear_flags", ctx)?, "clear_flags")?,
        reward_tags: as_str_set(req_field(map, "reward_tags", ctx)?, "reward_tags")?,
        protected_milestone: as_bool(
            req_field(map, "protected_milestone", ctx)?,
            "protected_milestone",
        )?,
        tags: as_str_set(req_field(map, "tags", ctx)?, "tags")?,
        metadata: as_str_map(req_field(map, "metadata", ctx)?, "metadata")?,
    })
}

fn decode_quest_record(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaGraphRecord, NarrativeQuestDeltaPatchStoreError> {
    let ctx = "NarrativeQuestDeltaGraphRecord";
    let map = as_object(val, ctx)?;
    ensure_known_fields(
        map,
        &[
            "quest_id",
            "title_loc_key",
            "summary_loc_key",
            "protection",
            "entry_stage_id",
            "protected_stage_ids",
            "prerequisite_quest_ids",
            "reward_tags",
            "tags",
            "metadata",
            "stages",
        ],
        ctx,
    )?;
    let stages_obj = as_object(req_field(map, "stages", ctx)?, "stages")?;
    let mut stages = BTreeMap::new();
    for (k, v) in stages_obj {
        stages.insert(k.clone(), decode_stage(v)?);
    }
    Ok(NarrativeQuestDeltaGraphRecord {
        quest_id: as_str(req_field(map, "quest_id", ctx)?, "quest_id")?.to_owned(),
        title_loc_key: as_str(req_field(map, "title_loc_key", ctx)?, "title_loc_key")?.to_owned(),
        summary_loc_key: as_str(req_field(map, "summary_loc_key", ctx)?, "summary_loc_key")?
            .to_owned(),
        protection: NarrativeQuestDeltaProtectionPolicy::from_str_strict(as_str(
            req_field(map, "protection", ctx)?,
            "protection",
        )?)?,
        entry_stage_id: as_str(req_field(map, "entry_stage_id", ctx)?, "entry_stage_id")?
            .to_owned(),
        protected_stage_ids: as_str_set(
            req_field(map, "protected_stage_ids", ctx)?,
            "protected_stage_ids",
        )?,
        prerequisite_quest_ids: as_str_set(
            req_field(map, "prerequisite_quest_ids", ctx)?,
            "prerequisite_quest_ids",
        )?,
        reward_tags: as_str_set(req_field(map, "reward_tags", ctx)?, "reward_tags")?,
        tags: as_str_set(req_field(map, "tags", ctx)?, "tags")?,
        metadata: as_str_map(req_field(map, "metadata", ctx)?, "metadata")?,
        stages,
    })
}

fn decode_quest_change(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaQuestChange, NarrativeQuestDeltaPatchStoreError> {
    let ctx = "NarrativeQuestDeltaQuestChange";
    let map = as_object(val, ctx)?;
    ensure_known_fields(
        map,
        &[
            "quest_id",
            "op",
            "before_protection",
            "after",
            "removed_protected_stage_ids",
        ],
        ctx,
    )?;
    let before_protection = match req_field(map, "before_protection", ctx)? {
        JsonVal::Null => None,
        other => Some(NarrativeQuestDeltaProtectionPolicy::from_str_strict(
            as_str(other, "before_protection")?,
        )?),
    };
    let after = match req_field(map, "after", ctx)? {
        JsonVal::Null => None,
        other => Some(decode_quest_record(other)?),
    };
    Ok(NarrativeQuestDeltaQuestChange {
        quest_id: as_str(req_field(map, "quest_id", ctx)?, "quest_id")?.to_owned(),
        op: NarrativeQuestDeltaOpKind::from_str_strict(as_str(req_field(map, "op", ctx)?, "op")?)?,
        before_protection,
        after,
        removed_protected_stage_ids: as_str_set(
            req_field(map, "removed_protected_stage_ids", ctx)?,
            "removed_protected_stage_ids",
        )?,
    })
}

fn decode_stats(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaPatchStats, NarrativeQuestDeltaPatchStoreError> {
    let ctx = "NarrativeQuestDeltaPatchStats";
    let map = as_object(val, ctx)?;
    ensure_known_fields(
        map,
        &[
            "default_locale_changed",
            "added_quests",
            "updated_quests",
            "removed_quests",
            "protected_quests_added",
            "protected_quests_removed",
            "total_operations",
        ],
        ctx,
    )?;
    Ok(NarrativeQuestDeltaPatchStats {
        default_locale_changed: as_bool(
            req_field(map, "default_locale_changed", ctx)?,
            "default_locale_changed",
        )?,
        added_quests: as_u32(req_field(map, "added_quests", ctx)?, "added_quests")?,
        updated_quests: as_u32(req_field(map, "updated_quests", ctx)?, "updated_quests")?,
        removed_quests: as_u32(req_field(map, "removed_quests", ctx)?, "removed_quests")?,
        protected_quests_added: as_u32(
            req_field(map, "protected_quests_added", ctx)?,
            "protected_quests_added",
        )?,
        protected_quests_removed: as_u32(
            req_field(map, "protected_quests_removed", ctx)?,
            "protected_quests_removed",
        )?,
        total_operations: as_u32(req_field(map, "total_operations", ctx)?, "total_operations")?,
    })
}

fn decode_preflight_audit(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaPreflightAudit, NarrativeQuestDeltaPatchStoreError> {
    let ctx = "NarrativeQuestDeltaPreflightAudit";
    let map = as_object(val, ctx)?;
    ensure_known_fields(
        map,
        &[
            "verdict",
            "requires_approval",
            "locked_quest_mutations",
            "protected_stage_mutations",
            "protected_mainline_policy_changes",
            "findings",
        ],
        ctx,
    )?;
    let findings = match req_field(map, "findings", ctx)? {
        JsonVal::Array(arr) => arr
            .iter()
            .map(|item| {
                let fctx = "NarrativeQuestDeltaAuditFinding";
                let fmap = as_object(item, fctx)?;
                ensure_known_fields(fmap, &["code", "severity", "target_key", "message"], fctx)?;
                Ok(NarrativeQuestDeltaAuditFinding {
                    code: as_str(req_field(fmap, "code", fctx)?, "code")?.to_owned(),
                    severity: NarrativeQuestDeltaAuditSeverity::from_str_strict(as_str(
                        req_field(fmap, "severity", fctx)?,
                        "severity",
                    )?)?,
                    target_key: as_opt_string(req_field(fmap, "target_key", fctx)?, "target_key")?,
                    message: as_str(req_field(fmap, "message", fctx)?, "message")?.to_owned(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(json_err("findings 必须为数组")),
    };
    Ok(NarrativeQuestDeltaPreflightAudit {
        verdict: NarrativeQuestDeltaPreflightVerdict::from_str_strict(as_str(
            req_field(map, "verdict", ctx)?,
            "verdict",
        )?)?,
        requires_approval: as_bool(
            req_field(map, "requires_approval", ctx)?,
            "requires_approval",
        )?,
        locked_quest_mutations: as_u32(
            req_field(map, "locked_quest_mutations", ctx)?,
            "locked_quest_mutations",
        )?,
        protected_stage_mutations: as_u32(
            req_field(map, "protected_stage_mutations", ctx)?,
            "protected_stage_mutations",
        )?,
        protected_mainline_policy_changes: as_u32(
            req_field(map, "protected_mainline_policy_changes", ctx)?,
            "protected_mainline_policy_changes",
        )?,
        findings,
    })
}

fn decode_snapshot_from_json(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStoreError> {
    let ctx = "NarrativeQuestDeltaPatchSnapshot";
    let map = as_object(val, ctx)?;
    ensure_known_fields(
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
            "default_locale_delta",
            "quest_deltas",
            "protected_mainline_quest_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        ctx,
    )?;

    let quest_deltas_obj = as_object(req_field(map, "quest_deltas", ctx)?, "quest_deltas")?;
    let mut quest_deltas = BTreeMap::new();
    for (k, v) in quest_deltas_obj {
        quest_deltas.insert(k.clone(), decode_quest_change(v)?);
    }

    let prot_deltas_obj = as_object(
        req_field(map, "protected_mainline_quest_deltas", ctx)?,
        "protected_mainline_quest_deltas",
    )?;
    let mut protected_mainline_quest_deltas = BTreeMap::new();
    for (k, v) in prot_deltas_obj {
        protected_mainline_quest_deltas.insert(
            k.clone(),
            NarrativeQuestProtectedDeltaOp::from_str_strict(as_str(
                v,
                "protected_mainline_quest_deltas",
            )?)?,
        );
    }

    Ok(NarrativeQuestDeltaPatchSnapshot {
        schema_version: as_u32(req_field(map, "schema_version", ctx)?, "schema_version")?,
        patch_id: as_str(req_field(map, "patch_id", ctx)?, "patch_id")?.to_owned(),
        sequence: as_u64(req_field(map, "sequence", ctx)?, "sequence")?,
        workspace_id: as_str(req_field(map, "workspace_id", ctx)?, "workspace_id")?.to_owned(),
        base_revision: as_u64(req_field(map, "base_revision", ctx)?, "base_revision")?,
        target_revision: as_u64(req_field(map, "target_revision", ctx)?, "target_revision")?,
        base_snapshot_blake3_hex: as_str(
            req_field(map, "base_snapshot_blake3_hex", ctx)?,
            "base_snapshot_blake3_hex",
        )?
        .to_owned(),
        target_snapshot_blake3_hex: as_str(
            req_field(map, "target_snapshot_blake3_hex", ctx)?,
            "target_snapshot_blake3_hex",
        )?
        .to_owned(),
        previous_snapshot_blake3_hex: as_opt_string(
            req_field(map, "previous_snapshot_blake3_hex", ctx)?,
            "previous_snapshot_blake3_hex",
        )?,
        author: as_str(req_field(map, "author", ctx)?, "author")?.to_owned(),
        reason: as_str(req_field(map, "reason", ctx)?, "reason")?.to_owned(),
        default_locale_delta: decode_opt_string_change(
            req_field(map, "default_locale_delta", ctx)?,
            "default_locale_delta",
        )?,
        quest_deltas,
        protected_mainline_quest_deltas,
        approval_notes: as_str_map(req_field(map, "approval_notes", ctx)?, "approval_notes")?,
        stats: decode_stats(req_field(map, "stats", ctx)?)?,
        preflight_audit: decode_preflight_audit(req_field(map, "preflight_audit", ctx)?)?,
        payload_blake3_hex: as_str(
            req_field(map, "payload_blake3_hex", ctx)?,
            "payload_blake3_hex",
        )?
        .to_owned(),
        content_blake3_hex: as_str(
            req_field(map, "content_blake3_hex", ctx)?,
            "content_blake3_hex",
        )?
        .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_main_quest() -> NarrativeQuestDeltaGraphRecord {
        let mut trans_boss =
            NarrativeQuestDeltaTransition::new("tr.to_boss", "stage.boss", 10).expect("tr");
        trans_boss.set_flags.insert(String::from("flag.met_elder"));

        let mut trans_win =
            NarrativeQuestDeltaTransition::new("tr.win", "stage.complete", 1).expect("tr");
        trans_win
            .required_flags
            .insert(String::from("flag.met_elder"));
        trans_win.reward_tags.insert(String::from("reward:crown"));

        let trans_fail =
            NarrativeQuestDeltaTransition::new("tr.fail", "stage.failed", 2).expect("tr");

        let start = NarrativeQuestDeltaStage {
            stage_id: String::from("stage.wake"),
            kind: NarrativeQuestDeltaStageKind::Start,
            title_loc_key: String::from("quest.main.wake.title"),
            journal_loc_key: String::from("quest.main.wake.journal"),
            objectives: vec![
                NarrativeQuestDeltaObjective::new("obj.talk_elder", "quest.main.obj.elder", 1)
                    .expect("obj"),
            ],
            transitions: vec![trans_boss],
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: true,
            tags: BTreeSet::from([String::from("act1")]),
            metadata: BTreeMap::from([(String::from("track"), String::from("persist"))]),
        };

        let boss = NarrativeQuestDeltaStage {
            stage_id: String::from("stage.boss"),
            kind: NarrativeQuestDeltaStageKind::Checkpoint,
            title_loc_key: String::from("quest.main.boss.title"),
            journal_loc_key: String::from("quest.main.boss.journal"),
            objectives: vec![
                NarrativeQuestDeltaObjective::new("obj.defeat_boss", "quest.main.obj.boss", 1)
                    .expect("obj"),
            ],
            transitions: vec![trans_win, trans_fail],
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: true,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        let complete = NarrativeQuestDeltaStage {
            stage_id: String::from("stage.complete"),
            kind: NarrativeQuestDeltaStageKind::Completed,
            title_loc_key: String::from("quest.main.complete.title"),
            journal_loc_key: String::from("quest.main.complete.journal"),
            objectives: Vec::new(),
            transitions: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::from([String::from("reward:xp_1000")]),
            protected_milestone: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        let failed = NarrativeQuestDeltaStage {
            stage_id: String::from("stage.failed"),
            kind: NarrativeQuestDeltaStageKind::Failed,
            title_loc_key: String::from("quest.main.failed.title"),
            journal_loc_key: String::from("quest.main.failed.journal"),
            objectives: Vec::new(),
            transitions: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        NarrativeQuestDeltaGraphRecord {
            quest_id: String::from("quest.main_01"),
            title_loc_key: String::from("quest.main.title"),
            summary_loc_key: String::from("quest.main.summary"),
            protection: NarrativeQuestDeltaProtectionPolicy::MainlineCore,
            entry_stage_id: String::from("stage.wake"),
            protected_stage_ids: BTreeSet::from([String::from("stage.wake")]),
            prerequisite_quest_ids: BTreeSet::new(),
            reward_tags: BTreeSet::from([String::from("reward:act1_clear")]),
            tags: BTreeSet::from([String::from("mainline")]),
            metadata: BTreeMap::new(),
            stages: BTreeMap::from([
                (String::from("stage.wake"), start),
                (String::from("stage.boss"), boss),
                (String::from("stage.complete"), complete),
                (String::from("stage.failed"), failed),
            ]),
        }
    }

    fn sample_side_quest() -> NarrativeQuestDeltaGraphRecord {
        let start = NarrativeQuestDeltaStage {
            stage_id: String::from("stage.start"),
            kind: NarrativeQuestDeltaStageKind::Start,
            title_loc_key: String::from("quest.side.start.title"),
            journal_loc_key: String::from("quest.side.start.journal"),
            objectives: vec![
                NarrativeQuestDeltaObjective::new("obj.herbs", "quest.side.obj.herbs", 5)
                    .expect("obj"),
            ],
            transitions: vec![
                NarrativeQuestDeltaTransition::new("tr.done", "stage.done", 1).expect("tr"),
            ],
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        let done = NarrativeQuestDeltaStage {
            stage_id: String::from("stage.done"),
            kind: NarrativeQuestDeltaStageKind::Completed,
            title_loc_key: String::from("quest.side.done.title"),
            journal_loc_key: String::from("quest.side.done.journal"),
            objectives: Vec::new(),
            transitions: Vec::new(),
            required_flags: BTreeSet::new(),
            forbidden_flags: BTreeSet::new(),
            set_flags: BTreeSet::new(),
            clear_flags: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            protected_milestone: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        NarrativeQuestDeltaGraphRecord {
            quest_id: String::from("quest.side_herbs"),
            title_loc_key: String::from("quest.side.title"),
            summary_loc_key: String::from("quest.side.summary"),
            protection: NarrativeQuestDeltaProtectionPolicy::Standard,
            entry_stage_id: String::from("stage.start"),
            protected_stage_ids: BTreeSet::new(),
            prerequisite_quest_ids: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            tags: BTreeSet::from([String::from("side")]),
            metadata: BTreeMap::new(),
            stages: BTreeMap::from([
                (String::from("stage.start"), start),
                (String::from("stage.done"), done),
            ]),
        }
    }

    fn sample_baseline_v1() -> NarrativeQuestSetBaselineSnapshot {
        NarrativeQuestSetBaselineSnapshot {
            workspace_id: String::from("campaign.act1"),
            revision: 1,
            default_locale: String::from("en-US"),
            quests: BTreeMap::from([
                (String::from("quest.main_01"), sample_main_quest()),
                (String::from("quest.side_herbs"), sample_side_quest()),
            ]),
            protected_mainline_quest_ids: BTreeSet::from([String::from("quest.main_01")]),
        }
    }

    #[test]
    fn unit_dual_digest_roundtrip_and_tamper_rejection() {
        let v1 = sample_baseline_v1();
        let mut v2 = v1.clone();
        v2.revision = 2;
        v2.default_locale = String::from("zh-CN");
        v2.quests
            .get_mut("quest.side_herbs")
            .expect("side")
            .reward_tags
            .insert(String::from("reward:gold_50"));

        let params = NarrativeQuestDeltaPatchBuildParams {
            patch_id: "quest_patch_001",
            sequence: 1,
            author: "narrative_designer",
            reason: "update side quest reward and default locale",
            previous_snapshot_blake3_hex: None,
            approval_notes: BTreeMap::from([(String::from("ticket"), String::from("SPEC-297"))]),
        };
        let snap =
            NarrativeQuestDeltaPatchSnapshot::from_baselines(&params, &v1, &v2).expect("build");
        assert_eq!(
            snap.preflight_audit.verdict,
            NarrativeQuestDeltaPreflightVerdict::Clean
        );
        assert!(snap.stats.default_locale_changed);
        assert_eq!(snap.stats.updated_quests, 1);

        let mut ron_buf = String::new();
        to_canonical_narrative_quest_delta_patch_ron_into(&snap, &mut ron_buf).expect("ron");
        assert!(!ron_buf.contains('\r'));
        assert_eq!(
            parse_narrative_quest_delta_patch_ron_str(&ron_buf).expect("parse ron"),
            snap
        );

        let mut json_buf = String::new();
        to_canonical_narrative_quest_delta_patch_json_into(&snap, &mut json_buf).expect("json");
        assert!(!json_buf.contains('\r'));
        assert_eq!(
            parse_narrative_quest_delta_patch_json_str(&json_buf).expect("parse json"),
            snap
        );

        // 篡改 payload 摘要应被拒绝。
        let mut tampered = snap.clone();
        tampered.payload_blake3_hex = "0".repeat(DIGEST_HEX_LEN);
        assert!(matches!(
            tampered.validate(),
            Err(NarrativeQuestDeltaPatchStoreError::DigestMismatch {
                kind: "payload_blake3_hex",
                ..
            })
        ));

        // 拒绝 JSON 未知字段、重复键与浮点数。
        let unknown = json_buf.replacen("\"sequence\":1,", "\"sequence\":1,\"rogue\":true,", 1);
        assert!(parse_narrative_quest_delta_patch_json_str(&unknown).is_err());

        let dup = json_buf.replacen("\"sequence\":1,", "\"sequence\":1,\"sequence\":1,", 1);
        assert!(parse_narrative_quest_delta_patch_json_str(&dup).is_err());

        let float_num = json_buf.replacen("\"sequence\":1,", "\"sequence\":1.5,", 1);
        assert!(parse_narrative_quest_delta_patch_json_str(&float_num).is_err());
    }

    #[test]
    fn unit_store_save_fault_recover_and_protected_gate() {
        let dir = TempDir::new().expect("tempdir");
        let store = NarrativeQuestDeltaPatchStore::open(dir.path()).expect("open");

        let v1 = sample_baseline_v1();
        let mut v2 = v1.clone();
        v2.revision = 2;
        v2.quests
            .get_mut("quest.side_herbs")
            .expect("side")
            .tags
            .insert(String::from("updated"));

        let p1 = NarrativeQuestDeltaPatchSnapshot::from_baselines(
            &NarrativeQuestDeltaPatchBuildParams {
                patch_id: "quest_patch_001",
                sequence: 1,
                author: "dev",
                reason: "side quest tag",
                previous_snapshot_blake3_hex: None,
                approval_notes: BTreeMap::new(),
            },
            &v1,
            &v2,
        )
        .expect("p1");
        let r1 = store.save_snapshot(&p1).expect("save p1");
        assert_eq!(r1.sequence, 1);

        let mut v3 = v2.clone();
        v3.revision = 3;
        v3.quests.get_mut("quest.main_01").expect("main").protection =
            NarrativeQuestDeltaProtectionPolicy::Standard;
        let p2 = NarrativeQuestDeltaPatchSnapshot::from_baselines(
            &NarrativeQuestDeltaPatchBuildParams {
                patch_id: "quest_patch_002",
                sequence: 2,
                author: "dev",
                reason: "downgrade mainline protection",
                previous_snapshot_blake3_hex: Some(&p1.content_blake3_hex),
                approval_notes: BTreeMap::new(),
            },
            &v2,
            &v3,
        )
        .expect("p2");
        assert!(p2.preflight_audit.requires_approval);

        // 半写崩溃注入 -> 严格读取报错 -> recover 从 .bak 自愈并隔离坏文件。
        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                NarrativeQuestDeltaPatchFaultInjection::SimulateHalfWriteCrash,
            ),
            Err(NarrativeQuestDeltaPatchStoreError::InjectedFault {
                stage: "SimulateHalfWriteCrash"
            })
        ));
        assert!(store.load_active().is_err());

        let rec = store.recover().expect("recover");
        assert_eq!(rec.source, NarrativeQuestDeltaPatchRecoverySource::Backup);
        assert_eq!(rec.active_snapshot.as_ref(), Some(&p1));
        assert_eq!(rec.quarantined_files.len(), 1);

        // 无审批应用 p2 必须零副作用拒绝。
        let denied = apply_narrative_quest_delta_patch_to_baseline(&v2, &p2);
        assert!(matches!(
            denied,
            Err(NarrativeQuestDeltaPatchStoreError::ApprovalRequired { .. })
        ));
    }
}
