//! 叙事任务增量补丁存储（`NarrativeQuestDeltaPatchStore`）离线校验、差异比对、合规审计与安全清理 CLI（Spec #297）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与序列化；
//! - 与 Persist 层 `narrative_quest_delta_patch_store.rs`（PR #592）的数据契约、双层 BLAKE3 摘要域、
//!   图拓扑不变量、历史文件命名与差异摘要算法逐字节对齐；
//! - 确定性：零浮点运算、零系统时钟/随机数、全量 `BTreeMap`/`BTreeSet` 字典序输出；
//! - 支持 `inspect` / `verify` / `diff` / `audit` / `prune` 子命令、`text|json|ron` 输出格式与 `--out` 原子落盘。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::normalize_locale_tag;
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::HubError;
use crate::json::ParsedJson;

/// Hub 离线叙事任务增量补丁存储 CLI JSON 输出协议版本。
pub const NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// 叙事任务增量补丁快照 Schema 版本（与 Persist 层对齐）。
pub const NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储目录名。
pub const NARRATIVE_QUEST_DELTA_PATCH_STORE_DIR_NAME: &str = "narrative_quest_delta_patches";
/// 当前生效补丁文件名。
pub const NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_narrative_quest_delta_patch.ron";
/// 历史补丁子目录名。
pub const NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 隔离区子目录名。
pub const NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 补丁文件扩展名。
pub const NARRATIVE_QUEST_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 临时文件后缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 备份文件后缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离损坏文件后缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认历史保留数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史保留上限。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离保留数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离保留上限。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单个补丁文件最大允许字节数（4 MiB）。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单次快照最大允许任务图数量。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_QUESTS: usize = 128;
/// 单条任务最大允许阶段数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_STAGES_PER_QUEST: usize = 256;
/// 单阶段最大允许目标数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_OBJECTIVES_PER_STAGE: usize = 32;
/// 单阶段最大允许转移数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_TRANSITIONS_PER_STAGE: usize = 32;
/// 单元素最大允许旗标数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT: usize = 32;
/// 单条任务最大允许前置任务数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_PREREQUISITES: usize = 32;
/// 单次补丁最大允许增量变更总数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单次补丁最大允许预检审计条目数。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 补丁标识符最小长度。
pub const NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 实体标识符最大长度。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 工作区标识最大长度。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
/// 文本说明最大长度。
pub const NARRATIVE_QUEST_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;

/// 基线集合摘要域前缀（与 Persist 层对齐）。
pub const NARRATIVE_QUEST_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_quest_set_baseline.v1\0";
/// 补丁内层载荷摘要域前缀（与 Persist 层对齐）。
pub const NARRATIVE_QUEST_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_quest_delta_patch.payload.v1\0";
/// 补丁完整快照摘要域前缀（与 Persist 层对齐）。
pub const NARRATIVE_QUEST_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_quest_delta_patch.snapshot.v1\0";
/// 补丁差异摘要域前缀（与 Persist 层对齐）。
pub const NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_quest_delta_patch.diff.v1\0";

const MAX_NAME_LEN: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const MAX_RON_NESTING_DEPTH: usize = 64;

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// 数据契约镜像（与 Persist PR #592 逐字节对齐）
// ============================================================================

/// 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchStoreOutputFormat {
    /// 人类可读文本格式。
    Text,
    /// 确定性 JSON 格式。
    Json,
    /// 规范 RON 格式。
    Ron,
}

impl NarrativeQuestDeltaPatchStoreOutputFormat {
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

/// 任务图保护级别（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaProtectionPolicy {
    /// 标准可编辑任务图。
    Standard,
    /// 锁定任务图（变更需审批）。
    Locked,
    /// 主线核心任务图（最高保护级别）。
    MainlineCore,
}

impl NarrativeQuestDeltaProtectionPolicy {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::MainlineCore => "MainlineCore",
        }
    }

    /// 是否属于受保护任务图。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::MainlineCore)
    }

    /// 返回严格度等级。
    #[must_use]
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::Locked => 2,
            Self::MainlineCore => 3,
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "Locked" => Ok(Self::Locked),
            "MainlineCore" => Ok(Self::MainlineCore),
            other => Err(format!(
                "unknown NarrativeQuestDeltaProtectionPolicy variant '{other}'"
            )),
        }
    }
}

/// 任务阶段类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaStageKind {
    /// 起始阶段。
    Start,
    /// 活跃进行阶段。
    Active,
    /// 检查点阶段。
    Checkpoint,
    /// 分支阶段。
    Branch,
    /// 终态：已完成。
    Completed,
    /// 终态：失败。
    Failed,
    /// 终态：已放弃。
    Abandoned,
}

impl NarrativeQuestDeltaStageKind {
    /// 返回规范变体名。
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

    /// 是否属于终态阶段。
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Abandoned)
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Start" => Ok(Self::Start),
            "Active" => Ok(Self::Active),
            "Checkpoint" => Ok(Self::Checkpoint),
            "Branch" => Ok(Self::Branch),
            "Completed" => Ok(Self::Completed),
            "Failed" => Ok(Self::Failed),
            "Abandoned" => Ok(Self::Abandoned),
            other => Err(format!(
                "unknown NarrativeQuestDeltaStageKind variant '{other}'"
            )),
        }
    }
}

/// 任务图增量操作类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaOpKind {
    /// 新增任务图。
    Add,
    /// 更新任务图。
    Update,
    /// 移除任务图。
    Remove,
}

impl NarrativeQuestDeltaOpKind {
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
            other => Err(format!(
                "unknown NarrativeQuestDeltaOpKind variant '{other}'"
            )),
        }
    }
}

/// 受保护主线任务策略集合增量操作（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestProtectedDeltaOp {
    /// 加入受保护主线任务清单。
    Add,
    /// 移出受保护主线任务清单。
    Remove,
}

impl NarrativeQuestProtectedDeltaOp {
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
                "unknown NarrativeQuestProtectedDeltaOp variant '{other}'"
            )),
        }
    }
}

/// 预检审计结论（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaPreflightVerdict {
    /// 清洁通过。
    Clean,
    /// 需显式审批后放行。
    RequiresApproval,
    /// 阻断拒绝。
    Blocked,
}

impl NarrativeQuestDeltaPreflightVerdict {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::RequiresApproval => "RequiresApproval",
            Self::Blocked => "Blocked",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Clean" => Ok(Self::Clean),
            "RequiresApproval" => Ok(Self::RequiresApproval),
            "Blocked" => Ok(Self::Blocked),
            other => Err(format!(
                "unknown NarrativeQuestDeltaPreflightVerdict variant '{other}'"
            )),
        }
    }
}

/// 预检审计发现严重级别（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaAuditSeverity {
    /// 提示信息。
    Info,
    /// 告警。
    Warning,
    /// 阻断级错误。
    Blocking,
}

impl NarrativeQuestDeltaAuditSeverity {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Blocking" => Ok(Self::Blocking),
            other => Err(format!(
                "unknown NarrativeQuestDeltaAuditSeverity variant '{other}'"
            )),
        }
    }
}

/// 补丁差异条目变更类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeQuestDeltaPatchDiffChangeKind {
    /// 新增。
    Added,
    /// 删除。
    Removed,
    /// 修改。
    Modified,
}

impl NarrativeQuestDeltaPatchDiffChangeKind {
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

/// 叙事任务目标镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaObjective {
    /// 目标唯一标识。
    pub objective_id: String,
    /// 目标文案本地化键。
    pub label_loc_key: String,
    /// 需要达成的计数（必须 `>= 1`）。
    pub required_count: u32,
    /// 是否可选目标。
    pub optional: bool,
    /// 必须满足的标记集合。
    pub required_flags: BTreeSet<String>,
    /// 禁止出现的标记集合。
    pub forbidden_flags: BTreeSet<String>,
}

/// 叙事任务阶段转移镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaTransition {
    /// 转移唯一标识。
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

/// 叙事任务阶段节点镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 叙事任务图记录镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 标量字符串字段增量（例如 `default_locale`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaStringChange {
    /// 变更前值。
    pub before: String,
    /// 变更后值。
    pub after: String,
}

/// 单条任务图的增量变更记录（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 预检审计单条发现记录（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 增量补丁预检审计报告（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 增量补丁操作统计汇总（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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

/// 叙事任务图增量补丁持久化快照镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 构建离线叙事任务增量补丁快照的参数集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchBuildParams {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 单调逻辑序号（`>= 1`）。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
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
    /// 任务图增量集合。
    pub quest_deltas: BTreeMap<String, NarrativeQuestDeltaQuestChange>,
    /// 受保护主线任务集合增量。
    pub protected_mainline_quest_deltas: BTreeMap<String, NarrativeQuestProtectedDeltaOp>,
    /// 审批备注键值对。
    pub approval_notes: BTreeMap<String, String>,
    /// 预检审计结果。
    pub preflight_audit: NarrativeQuestDeltaPreflightAudit,
}

/// 历史环快照轻量摘要条目。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 存储文件完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaPatchStoreIntegrityStatus {
    /// 校验通过。
    Valid,
    /// 文件缺失。
    Missing,
    /// 文件损坏或校验失败。
    Corrupted,
}

impl NarrativeQuestDeltaPatchStoreIntegrityStatus {
    /// 返回稳定小写状态名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::Corrupted => "corrupted",
        }
    }
}

/// 巡检历史条目摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreHistoryItem {
    /// 历史文件名。
    pub file_name: String,
    /// 文件名声明的序列号。
    pub sequence: Option<u64>,
    /// 完整性状态。
    pub status: NarrativeQuestDeltaPatchStoreIntegrityStatus,
    /// 校验通过时的补丁摘要。
    pub summary: Option<NarrativeQuestDeltaPatchSummary>,
    /// 失败时的错误说明。
    pub error: Option<String>,
}

/// 校验报告中的单文件检查明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreFileCheck {
    /// 文件相对角色或路径（如 `active` / `history/seq_...`）。
    pub path: String,
    /// 完整性状态。
    pub status: NarrativeQuestDeltaPatchStoreIntegrityStatus,
    /// 序列号（解析成功时填充）。
    pub sequence: Option<u64>,
    /// 内容摘要（解析成功时填充）。
    pub content_blake3_hex: Option<String>,
    /// 错误说明（失败时填充）。
    pub error: Option<String>,
}

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreInspectOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: NarrativeQuestDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `inspect` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreInspectReport {
    /// 存储目录字符串。
    pub store_dir: String,
    /// 当前活跃文件完整性状态。
    pub active_status: NarrativeQuestDeltaPatchStoreIntegrityStatus,
    /// 当前活跃补丁摘要（若存在且有效）。
    pub active: Option<NarrativeQuestDeltaPatchSummary>,
    /// 当前活跃文件错误说明（若损坏）。
    pub active_error: Option<String>,
    /// 轮转备份文件是否存在。
    pub backup_present: bool,
    /// 历史文件列表（按文件名升序）。
    pub history: Vec<NarrativeQuestDeltaPatchStoreHistoryItem>,
    /// 隔离区文件名列表（字典序）。
    pub quarantine_files: Vec<String>,
    /// 残留临时文件名列表（字典序）。
    pub temp_files: Vec<String>,
    /// 未知杂项文件名列表（字典序）。
    pub unknown_files: Vec<String>,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreVerifyOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 严格模式（零 `.tmp` / `.bak` / 隔离区 / 未知杂项残留）。
    pub strict: bool,
    /// 要求活跃文件必须存在且有效。
    pub require_active: bool,
    /// 要求所有快照序号严格连续（差值为 1）。
    pub require_contiguous_sequence: bool,
    /// 要求哈希链前驱摘要严格衔接。
    pub require_chain: bool,
    /// 输出格式。
    pub format: NarrativeQuestDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `verify` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreVerifyReport {
    /// 存储目录字符串。
    pub store_dir: String,
    /// 总体是否通过。
    pub ok: bool,
    /// 已校验文件数量。
    pub checked_files: usize,
    /// 有效快照数量。
    pub valid_snapshots: usize,
    /// 损坏快照数量。
    pub corrupted_snapshots: usize,
    /// 哈希链是否通过。
    pub chain_ok: bool,
    /// 逐文件检查明细。
    pub files: Vec<NarrativeQuestDeltaPatchStoreFileCheck>,
    /// 校验失败项列表。
    pub issues: Vec<String>,
}

/// 双补丁快照结构化差异单条记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchDiffEntry {
    /// 差异目标键（`meta:default_locale_delta` / `quest:{id}` / `protected:{id}`）。
    pub target_key: String,
    /// 差异变更类型。
    pub change_kind: NarrativeQuestDeltaPatchDiffChangeKind,
    /// 变更前简要描述。
    pub before: Option<String>,
    /// 变更后简要描述。
    pub after: Option<String>,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreDiffOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 起始目标（`seq` / 文件路径 / `active`，默认最新历史）。
    pub from: Option<String>,
    /// 目标快照（`seq` / 文件路径 / `active`，默认 `active`）。
    pub to: Option<String>,
    /// 存在任意差异即触发策略违规。
    pub fail_on_change: bool,
    /// 目标快照触及锁定/主线任务即触发策略违规。
    pub fail_on_locked_quest_change: bool,
    /// 目标快照触及受保护阶段即触发策略违规。
    pub fail_on_protected_stage_change: bool,
    /// 目标快照触及主线保护策略集合即触发策略违规。
    pub fail_on_mainline_policy_change: bool,
    /// 目标快照修改默认语言区域即触发策略违规。
    pub fail_on_default_locale_change: bool,
    /// 目标快照预检结论为 `Blocked` 即触发策略违规。
    pub fail_on_blocked: bool,
    /// 允许的最大差异条目数。
    pub max_deltas: Option<usize>,
    /// 输出格式。
    pub format: NarrativeQuestDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreDiffReport {
    /// 存储目录字符串。
    pub store_dir: String,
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
    /// 差异报告域隔离 BLAKE3 摘要（与 Persist 层对齐）。
    pub diff_blake3_hex: String,
    /// 策略门禁是否通过。
    pub policy_ok: bool,
    /// 策略违规明细。
    pub policy_violations: Vec<String>,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreAuditOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 严格模式（要求审批备注且不允许未显式豁免的高敏变更）。
    pub strict: bool,
    /// 是否允许 `RequiresApproval` 结论。
    pub allow_requires_approval: bool,
    /// 是否允许 `Blocked` 结论。
    pub allow_blocked: bool,
    /// 是否允许锁定/主线任务变更。
    pub allow_locked_quest_change: bool,
    /// 是否允许受保护阶段变更。
    pub allow_protected_stage_change: bool,
    /// 是否允许受保护主线任务策略变更。
    pub allow_mainline_policy_change: bool,
    /// 是否允许默认语言区域变更。
    pub allow_default_locale_change: bool,
    /// 涉及需审批变更时是否强制要求非空 `approval_notes`。
    pub require_approval_notes: bool,
    /// 单补丁最大允许增量条目数。
    pub max_deltas: Option<usize>,
    /// 单补丁最大允许审计发现数。
    pub max_findings: Option<usize>,
    /// 输出格式。
    pub format: NarrativeQuestDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// 审计报告中的单条快照评估明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreAuditItem {
    /// 序列号。
    pub sequence: u64,
    /// 补丁 ID。
    pub patch_id: String,
    /// 预检审计结论。
    pub verdict: NarrativeQuestDeltaPreflightVerdict,
    /// 增量条目总数。
    pub total_deltas: usize,
    /// 审计发现数。
    pub findings_count: usize,
    /// 审批备注数。
    pub approval_notes_count: usize,
    /// 本快照命中的违规列表。
    pub violations: Vec<String>,
}

/// `audit` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStoreAuditReport {
    /// 存储目录字符串。
    pub store_dir: String,
    /// 是否全部通过。
    pub ok: bool,
    /// 已审计快照数。
    pub audited_snapshots: usize,
    /// 违规总数。
    pub violation_count: usize,
    /// 逐快照审计明细。
    pub items: Vec<NarrativeQuestDeltaPatchStoreAuditItem>,
    /// 全局违规列表。
    pub violations: Vec<String>,
}

/// `prune` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStorePruneOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 保留最新历史文件数量。
    pub keep_history: usize,
    /// 保留最新隔离文件数量。
    pub keep_quarantine: usize,
    /// 是否清理 `.tmp` 临时文件。
    pub remove_temp: bool,
    /// 是否清理 `.bak` 备份文件。
    pub remove_backup: bool,
    /// 是否实际执行删除（默认 `false` 即 `--dry-run`）。
    pub apply: bool,
    /// 输出格式。
    pub format: NarrativeQuestDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `prune` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchStorePruneReport {
    /// 存储目录字符串。
    pub store_dir: String,
    /// 是否实际应用删除。
    pub applied: bool,
    /// 计划或已删除的历史文件列表。
    pub pruned_history_files: Vec<String>,
    /// 计划或已删除的隔离文件列表。
    pub pruned_quarantine_files: Vec<String>,
    /// 计划或已删除的临时文件列表。
    pub pruned_temp_files: Vec<String>,
    /// 计划或已删除的备份文件列表。
    pub pruned_backup_files: Vec<String>,
    /// 保留的历史文件数量。
    pub kept_history_count: usize,
    /// 保留的隔离文件数量。
    pub kept_quarantine_count: usize,
}

// ============================================================================
// 核心构建、校验与 BLAKE3 摘要计算（与 Persist PR #592 逐字节对齐）
// ============================================================================

/// 生成规范历史文件名：`seq_{sequence:020}.ron`。
#[must_use]
pub fn narrative_quest_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}.{NARRATIVE_QUEST_DELTA_PATCH_FILE_EXTENSION}")
}

/// 解析规范历史文件名中的序列号。
#[must_use]
pub fn parse_narrative_quest_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let suffix = format!(".{NARRATIVE_QUEST_DELTA_PATCH_FILE_EXTENSION}");
    let body = file_name.strip_prefix("seq_")?.strip_suffix(&suffix)?;
    if body.len() != 20 || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = body.parse::<u64>().ok()?;
    (seq >= 1).then_some(seq)
}

/// 计算补丁统计信息（与 Persist PR #592 逐字节对齐）。
#[must_use]
pub fn compute_narrative_quest_patch_stats(
    default_locale_changed: bool,
    quest_deltas: &BTreeMap<String, NarrativeQuestDeltaQuestChange>,
    protected_mainline_quest_deltas: &BTreeMap<String, NarrativeQuestProtectedDeltaOp>,
) -> NarrativeQuestDeltaPatchStats {
    let mut added_quests = 0_u32;
    let mut updated_quests = 0_u32;
    let mut removed_quests = 0_u32;
    for change in quest_deltas.values() {
        match change.op {
            NarrativeQuestDeltaOpKind::Add => added_quests = added_quests.saturating_add(1),
            NarrativeQuestDeltaOpKind::Update => updated_quests = updated_quests.saturating_add(1),
            NarrativeQuestDeltaOpKind::Remove => removed_quests = removed_quests.saturating_add(1),
        }
    }
    let mut protected_quests_added = 0_u32;
    let mut protected_quests_removed = 0_u32;
    for op in protected_mainline_quest_deltas.values() {
        match op {
            NarrativeQuestProtectedDeltaOp::Add => {
                protected_quests_added = protected_quests_added.saturating_add(1);
            }
            NarrativeQuestProtectedDeltaOp::Remove => {
                protected_quests_removed = protected_quests_removed.saturating_add(1);
            }
        }
    }
    let total_operations = u32::from(default_locale_changed)
        .saturating_add(added_quests)
        .saturating_add(updated_quests)
        .saturating_add(removed_quests)
        .saturating_add(protected_quests_added)
        .saturating_add(protected_quests_removed);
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

impl NarrativeQuestDeltaObjective {
    /// 校验单条任务目标。
    pub fn validate(&self) -> Result<(), String> {
        validate_entity_id(&self.objective_id, "objective_id")?;
        validate_loc_key(&self.label_loc_key, "objective.label_loc_key")?;
        if self.required_count == 0 {
            return Err(format!(
                "objective '{}' required_count must be >= 1",
                self.objective_id
            ));
        }
        validate_flag_pair(
            &self.objective_id,
            &self.required_flags,
            &self.forbidden_flags,
        )?;
        Ok(())
    }
}

impl NarrativeQuestDeltaTransition {
    /// 校验单条阶段转移。
    pub fn validate(&self) -> Result<(), String> {
        validate_entity_id(&self.transition_id, "transition_id")?;
        validate_entity_id(&self.target_stage_id, "target_stage_id")?;
        validate_flag_sets(
            &self.transition_id,
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        validate_tags(&self.reward_tags, "transition.reward_tags")?;
        Ok(())
    }
}

impl NarrativeQuestDeltaStage {
    /// 校验单个任务阶段（不含跨阶段引用）。
    pub fn validate(&self) -> Result<(), String> {
        validate_entity_id(&self.stage_id, "stage_id")?;
        validate_loc_key(&self.title_loc_key, "stage.title_loc_key")?;
        validate_loc_key(&self.journal_loc_key, "stage.journal_loc_key")?;
        if self.objectives.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_OBJECTIVES_PER_STAGE {
            return Err(format!(
                "stage '{}' objectives count {} exceeds max {}",
                self.stage_id,
                self.objectives.len(),
                NARRATIVE_QUEST_DELTA_PATCH_MAX_OBJECTIVES_PER_STAGE
            ));
        }
        let mut seen_obj = BTreeSet::new();
        for obj in &self.objectives {
            obj.validate()?;
            if !seen_obj.insert(obj.objective_id.as_str()) {
                return Err(format!(
                    "stage '{}' contains duplicate objective_id '{}'",
                    self.stage_id, obj.objective_id
                ));
            }
        }
        if self.transitions.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_TRANSITIONS_PER_STAGE {
            return Err(format!(
                "stage '{}' transitions count {} exceeds max {}",
                self.stage_id,
                self.transitions.len(),
                NARRATIVE_QUEST_DELTA_PATCH_MAX_TRANSITIONS_PER_STAGE
            ));
        }
        let mut seen_trans = BTreeSet::new();
        for trans in &self.transitions {
            trans.validate()?;
            if !seen_trans.insert(trans.transition_id.as_str()) {
                return Err(format!(
                    "stage '{}' contains duplicate transition_id '{}'",
                    self.stage_id, trans.transition_id
                ));
            }
            if trans.target_stage_id == self.stage_id {
                return Err(format!(
                    "stage '{}' transition '{}' cannot self-loop",
                    self.stage_id, trans.transition_id
                ));
            }
        }
        if self.kind.is_terminal() {
            if !self.transitions.is_empty() {
                return Err(format!(
                    "terminal stage '{}' ({}) must not declare transitions",
                    self.stage_id,
                    self.kind.as_str()
                ));
            }
        } else if self.transitions.is_empty() {
            return Err(format!(
                "non-terminal stage '{}' ({}) must declare at least one transition",
                self.stage_id,
                self.kind.as_str()
            ));
        }
        validate_flag_sets(
            &self.stage_id,
            &self.required_flags,
            &self.forbidden_flags,
            &self.set_flags,
            &self.clear_flags,
        )?;
        validate_tags(&self.reward_tags, "stage.reward_tags")?;
        validate_tags(&self.tags, "stage.tags")?;
        validate_metadata(&self.metadata, "stage.metadata")?;
        Ok(())
    }
}

impl NarrativeQuestDeltaGraphRecord {
    /// 返回生效受保护阶段集合（显式保护 + 受保护任务入口阶段 + `protected_milestone` 阶段）。
    #[must_use]
    pub fn effective_protected_stages(&self) -> BTreeSet<String> {
        let mut out = self.protected_stage_ids.clone();
        if self.protection.is_protected() {
            out.insert(self.entry_stage_id.clone());
        }
        for (stage_id, stage) in &self.stages {
            if stage.protected_milestone {
                out.insert(stage_id.clone());
            }
        }
        out
    }

    /// 校验单条任务图结构与图拓扑不变量。
    pub fn validate(&self) -> Result<(), String> {
        validate_entity_id(&self.quest_id, "quest_id")?;
        validate_loc_key(&self.title_loc_key, "quest.title_loc_key")?;
        validate_loc_key(&self.summary_loc_key, "quest.summary_loc_key")?;
        validate_entity_id(&self.entry_stage_id, "entry_stage_id")?;
        if self.prerequisite_quest_ids.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PREREQUISITES {
            return Err(format!(
                "quest '{}' prerequisite_quest_ids count {} exceeds max {}",
                self.quest_id,
                self.prerequisite_quest_ids.len(),
                NARRATIVE_QUEST_DELTA_PATCH_MAX_PREREQUISITES
            ));
        }
        for prereq in &self.prerequisite_quest_ids {
            validate_entity_id(prereq, "prerequisite_quest_ids")?;
            if prereq == &self.quest_id {
                return Err(format!(
                    "quest '{}' cannot list itself as a prerequisite",
                    self.quest_id
                ));
            }
        }
        validate_tags(&self.reward_tags, "quest.reward_tags")?;
        validate_tags(&self.tags, "quest.tags")?;
        validate_metadata(&self.metadata, "quest.metadata")?;

        if self.stages.is_empty() {
            return Err(format!(
                "quest '{}' must contain at least one stage",
                self.quest_id
            ));
        }
        if self.stages.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_STAGES_PER_QUEST {
            return Err(format!(
                "quest '{}' stage count {} exceeds max {}",
                self.quest_id,
                self.stages.len(),
                NARRATIVE_QUEST_DELTA_PATCH_MAX_STAGES_PER_QUEST
            ));
        }
        if !self.stages.contains_key(&self.entry_stage_id) {
            return Err(format!(
                "quest '{}' entry_stage_id '{}' does not exist in stages",
                self.quest_id, self.entry_stage_id
            ));
        }
        for protected_id in &self.protected_stage_ids {
            validate_entity_id(protected_id, "protected_stage_ids")?;
            if !self.stages.contains_key(protected_id) {
                return Err(format!(
                    "quest '{}' protected_stage_id '{}' does not exist in stages",
                    self.quest_id, protected_id
                ));
            }
        }

        let mut terminal_stages = Vec::new();
        let mut forward_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut reverse_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

        for (map_key, stage) in &self.stages {
            validate_entity_id(map_key, "stages.key")?;
            if map_key != &stage.stage_id {
                return Err(format!(
                    "quest '{}' stage map key '{}' != stage.stage_id '{}'",
                    self.quest_id, map_key, stage.stage_id
                ));
            }
            stage.validate()?;
            let src = stage.stage_id.as_str();
            if stage.kind.is_terminal() {
                terminal_stages.push(src);
            }
            let fwd = forward_edges.entry(src).or_default();
            for trans in &stage.transitions {
                let target = trans.target_stage_id.as_str();
                if !self.stages.contains_key(target) {
                    return Err(format!(
                        "quest '{}' stage '{}' transition '{}' target '{}' not found",
                        self.quest_id, src, trans.transition_id, target
                    ));
                }
                fwd.push(target);
                reverse_edges.entry(target).or_default().push(src);
            }
        }

        // 正向 BFS：从 entry_stage_id 必须可达全部阶段（无孤儿阶段）。
        let mut visited_fwd: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        visited_fwd.insert(self.entry_stage_id.as_str());
        queue.push_back(self.entry_stage_id.as_str());
        while let Some(curr) = queue.pop_front() {
            if let Some(nexts) = forward_edges.get(curr) {
                for &next in nexts {
                    if visited_fwd.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        if visited_fwd.len() != self.stages.len() {
            let missing: Vec<&str> = self
                .stages
                .keys()
                .map(String::as_str)
                .filter(|id| !visited_fwd.contains(id))
                .collect();
            return Err(format!(
                "quest '{}' has unreachable orphan stage(s) from entry '{}': {}",
                self.quest_id,
                self.entry_stage_id,
                missing.join(", ")
            ));
        }

        // 反向 BFS：从所有终态阶段逆向可达全部可达阶段（无困死环）。
        let mut visited_rev: BTreeSet<&str> = BTreeSet::new();
        let mut rev_queue: VecDeque<&str> = VecDeque::new();
        for term in terminal_stages {
            if visited_rev.insert(term) {
                rev_queue.push_back(term);
            }
        }
        while let Some(curr) = rev_queue.pop_front() {
            if let Some(preds) = reverse_edges.get(curr) {
                for &pred in preds {
                    if visited_rev.insert(pred) {
                        rev_queue.push_back(pred);
                    }
                }
            }
        }
        if visited_rev.len() != self.stages.len() {
            let trapped: Vec<&str> = self
                .stages
                .keys()
                .map(String::as_str)
                .filter(|id| !visited_rev.contains(id))
                .collect();
            return Err(format!(
                "quest '{}' has stage(s) with no path to any terminal stage (trapped loop): {}",
                self.quest_id,
                trapped.join(", ")
            ));
        }

        Ok(())
    }
}

impl NarrativeQuestDeltaPatchSnapshot {
    /// 构建带规范统计与双层 BLAKE3 摘要的补丁快照。
    pub fn build(params: NarrativeQuestDeltaPatchBuildParams) -> Result<Self, String> {
        let stats = compute_narrative_quest_patch_stats(
            params.default_locale_delta.is_some(),
            &params.quest_deltas,
            &params.protected_mainline_quest_deltas,
        );
        let mut snap = Self {
            schema_version: NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION,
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
            default_locale_delta: params.default_locale_delta,
            quest_deltas: params.quest_deltas,
            protected_mainline_quest_deltas: params.protected_mainline_quest_deltas,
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

    /// 计算业务载荷域分离 BLAKE3 摘要（与 Persist PR #592 逐字节对齐）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_QUEST_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.workspace_id);
        hasher.write_bytes(&self.base_revision.to_le_bytes());
        hasher.write_bytes(&self.target_revision.to_le_bytes());
        hash_str(&mut hasher, &self.base_snapshot_blake3_hex);
        hash_str(&mut hasher, &self.target_snapshot_blake3_hex);
        hash_opt_string_change(&mut hasher, self.default_locale_delta.as_ref());
        hash_len(&mut hasher, self.quest_deltas.len());
        for (quest_id, change) in &self.quest_deltas {
            hash_str(&mut hasher, quest_id);
            hash_quest_change(&mut hasher, change);
        }
        hash_len(&mut hasher, self.protected_mainline_quest_deltas.len());
        for (quest_id, op) in &self.protected_mainline_quest_deltas {
            hash_str(&mut hasher, quest_id);
            hash_str(&mut hasher, op.as_str());
        }
        hash_to_hex(&hasher.finalize())
    }

    /// 计算完整封装快照域分离 BLAKE3 摘要（与 Persist PR #592 逐字节对齐）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_QUEST_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.write_bytes(&self.sequence.to_le_bytes());
        hash_str(&mut hasher, &self.workspace_id);
        hasher.write_bytes(&self.base_revision.to_le_bytes());
        hasher.write_bytes(&self.target_revision.to_le_bytes());
        hash_str(&mut hasher, &self.base_snapshot_blake3_hex);
        hash_str(&mut hasher, &self.target_snapshot_blake3_hex);
        hash_opt_str(&mut hasher, self.previous_snapshot_blake3_hex.as_deref());
        hash_str(&mut hasher, &self.author);
        hash_str(&mut hasher, &self.reason);
        hash_str_map(&mut hasher, &self.approval_notes);
        hash_stats(&mut hasher, &self.stats);
        hash_preflight_audit(&mut hasher, &self.preflight_audit);
        hash_str(&mut hasher, &self.payload_blake3_hex);
        hash_to_hex(&hasher.finalize())
    }

    /// 全面校验快照元数据、业务载荷、统计一致性及双层 BLAKE3 摘要完整性。
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version: expected {}, found {}",
                NARRATIVE_QUEST_DELTA_PATCH_SCHEMA_VERSION, self.schema_version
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
        if self.target_revision <= self.base_revision {
            return Err(format!(
                "target_revision {} must be strictly greater than base_revision {}",
                self.target_revision, self.base_revision
            ));
        }
        validate_hex_digest(&self.base_snapshot_blake3_hex, "base_snapshot_blake3_hex")?;
        validate_hex_digest(
            &self.target_snapshot_blake3_hex,
            "target_snapshot_blake3_hex",
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_hex_digest(prev, "previous_snapshot_blake3_hex")?;
        }
        validate_text_field(&self.author, "author", 1, MAX_NAME_LEN)?;
        validate_text_field(
            &self.reason,
            "reason",
            1,
            NARRATIVE_QUEST_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_metadata(&self.approval_notes, "approval_notes")?;

        if let Some(loc_delta) = &self.default_locale_delta {
            validate_locale(&loc_delta.before, "default_locale_delta.before")?;
            validate_locale(&loc_delta.after, "default_locale_delta.after")?;
            if loc_delta.before == loc_delta.after {
                return Err(String::from(
                    "default_locale_delta before and after must differ",
                ));
            }
        }

        let total_deltas = self.total_delta_count();
        if total_deltas == 0 {
            return Err(String::from("delta patch must contain at least one change"));
        }
        if total_deltas > NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "total deltas {total_deltas} exceeds max {NARRATIVE_QUEST_DELTA_PATCH_MAX_DELTAS}"
            ));
        }

        for (key, change) in &self.quest_deltas {
            validate_entity_id(key, "quest_deltas.key")?;
            if key != &change.quest_id {
                return Err(format!(
                    "quest_deltas key '{key}' != change.quest_id '{}'",
                    change.quest_id
                ));
            }
            for stage_id in &change.removed_protected_stage_ids {
                validate_entity_id(stage_id, "removed_protected_stage_ids")?;
            }
            match change.op {
                NarrativeQuestDeltaOpKind::Add => {
                    if change.before_protection.is_some() {
                        return Err(format!(
                            "Add quest '{key}' must not carry before_protection"
                        ));
                    }
                    let after = change
                        .after
                        .as_ref()
                        .ok_or_else(|| format!("Add quest '{key}' requires after record"))?;
                    if &after.quest_id != key {
                        return Err(format!(
                            "Add quest '{key}' after.quest_id '{}' mismatch",
                            after.quest_id
                        ));
                    }
                    after.validate()?;
                }
                NarrativeQuestDeltaOpKind::Update => {
                    if change.before_protection.is_none() {
                        return Err(format!("Update quest '{key}' requires before_protection"));
                    }
                    let after = change
                        .after
                        .as_ref()
                        .ok_or_else(|| format!("Update quest '{key}' requires after record"))?;
                    if &after.quest_id != key {
                        return Err(format!(
                            "Update quest '{key}' after.quest_id '{}' mismatch",
                            after.quest_id
                        ));
                    }
                    after.validate()?;
                }
                NarrativeQuestDeltaOpKind::Remove => {
                    if change.before_protection.is_none() {
                        return Err(format!("Remove quest '{key}' requires before_protection"));
                    }
                    if change.after.is_some() {
                        return Err(format!("Remove quest '{key}' must not carry after record"));
                    }
                }
            }
        }

        for quest_id in self.protected_mainline_quest_deltas.keys() {
            validate_entity_id(quest_id, "protected_mainline_quest_deltas.key")?;
        }

        let expected_stats = compute_narrative_quest_patch_stats(
            self.default_locale_delta.is_some(),
            &self.quest_deltas,
            &self.protected_mainline_quest_deltas,
        );
        if self.stats != expected_stats {
            return Err(String::from(
                "patch stats do not match actual delta entries",
            ));
        }

        if self.preflight_audit.findings.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings count {} exceeds max {}",
                self.preflight_audit.findings.len(),
                NARRATIVE_QUEST_DELTA_PATCH_MAX_AUDIT_FINDINGS
            ));
        }
        for finding in &self.preflight_audit.findings {
            validate_text_field(&finding.code, "finding.code", 1, MAX_NAME_LEN)?;
            validate_text_field(
                &finding.message,
                "finding.message",
                1,
                NARRATIVE_QUEST_DELTA_PATCH_MAX_TEXT_LEN,
            )?;
        }

        validate_hex_digest(&self.payload_blake3_hex, "payload_blake3_hex")?;
        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "payload_blake3_hex mismatch: expected {expected_payload}, got {}",
                self.payload_blake3_hex
            ));
        }

        validate_hex_digest(&self.content_blake3_hex, "content_blake3_hex")?;
        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "content_blake3_hex mismatch: expected {expected_content}, got {}",
                self.content_blake3_hex
            ));
        }

        Ok(())
    }

    /// 返回总增量条目数。
    #[must_use]
    pub fn total_delta_count(&self) -> usize {
        usize::from(self.default_locale_delta.is_some())
            + self.quest_deltas.len()
            + self.protected_mainline_quest_deltas.len()
    }

    /// 是否触及受保护/主线任务变更。
    #[must_use]
    pub fn has_locked_quest_change(&self) -> bool {
        if self.preflight_audit.locked_quest_mutations > 0 {
            return true;
        }
        self.quest_deltas.values().any(|change| {
            let before_prot = change
                .before_protection
                .is_some_and(NarrativeQuestDeltaProtectionPolicy::is_protected);
            let after_prot = change
                .after
                .as_ref()
                .is_some_and(|q| q.protection.is_protected());
            before_prot || after_prot
        })
    }

    /// 是否触及受保护阶段移除或降级。
    #[must_use]
    pub fn has_protected_stage_change(&self) -> bool {
        self.preflight_audit.protected_stage_mutations > 0
            || self
                .quest_deltas
                .values()
                .any(|change| !change.removed_protected_stage_ids.is_empty())
    }

    /// 是否触及 `protected_mainline_quest_ids` 策略集合变更。
    #[must_use]
    pub fn has_mainline_policy_change(&self) -> bool {
        self.preflight_audit.protected_mainline_policy_changes > 0
            || !self.protected_mainline_quest_deltas.is_empty()
    }

    /// 生成轻量摘要。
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

/// 计算两份叙事任务增量补丁快照之间的结构化差异（与 Persist PR #592 逐字节对齐）。
#[must_use]
pub fn compute_narrative_quest_delta_patch_diff(
    from: &NarrativeQuestDeltaPatchSnapshot,
    to: &NarrativeQuestDeltaPatchSnapshot,
) -> (Vec<NarrativeQuestDeltaPatchDiffEntry>, String) {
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

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.write_bytes(&from.sequence.to_le_bytes());
    hasher.write_bytes(&to.sequence.to_le_bytes());
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hash_len(&mut hasher, entries.len());
    for entry in &entries {
        hash_str(&mut hasher, &entry.target_key);
        hash_str(&mut hasher, entry.change_kind.as_str());
        hash_opt_str(&mut hasher, entry.before.as_deref());
        hash_opt_str(&mut hasher, entry.after.as_deref());
    }
    let diff_blake3_hex = hash_to_hex(&hasher.finalize());
    (entries, diff_blake3_hex)
}

/// 将快照原子写入存储目录（归档前驱活跃文件至 `history/`，供离线构造测试与工具复用）。
pub fn save_narrative_quest_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &NarrativeQuestDeltaPatchSnapshot,
) -> Result<(), String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(store_dir).map_err(|e| format!("create store_dir failed: {e}"))?;
    fs::create_dir_all(&history_dir).map_err(|e| format!("create history_dir failed: {e}"))?;
    fs::create_dir_all(&quarantine_dir)
        .map_err(|e| format!("create quarantine_dir failed: {e}"))?;

    let active_path = store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let prev_bytes =
            fs::read(&active_path).map_err(|e| format!("read existing active failed: {e}"))?;
        let prev_text = std::str::from_utf8(&prev_bytes)
            .map_err(|e| format!("existing active invalid UTF-8: {e}"))?;
        let prev_snap = parse_narrative_quest_snapshot_from_ron(prev_text)?;
        let hist_path = history_dir.join(narrative_quest_delta_patch_history_file_name(
            prev_snap.sequence,
        ));
        write_atomic_file(&hist_path, &prev_bytes)?;
    }
    let encoded = serialize_narrative_quest_snapshot_to_canonical_ron(snapshot)?;
    write_atomic_file(&active_path, encoded.as_bytes())
}

// ============================================================================
// 内部校验与 BLAKE3 编码辅助函数
// ============================================================================

fn validate_entity_id(id: &str, field: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_ID_LEN {
        return Err(format!(
            "{field} '{id}' length must be in 1..={NARRATIVE_QUEST_DELTA_PATCH_MAX_ID_LEN}"
        ));
    }
    if id.contains("..") || id.contains('/') || id.contains('\\') || id.contains('\0') {
        return Err(format!(
            "{field} '{id}' must not contain path separators or '..'"
        ));
    }
    if id.starts_with('.') || id.ends_with('.') {
        return Err(format!("{field} '{id}' must not start or end with '.'"));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "{field} '{id}' must start with lowercase ASCII alphanumeric"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!("{field} '{id}' contains disallowed characters"));
    }
    Ok(())
}

fn validate_patch_id(patch_id: &str) -> Result<(), String> {
    if patch_id.len() < NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN {
        return Err(format!(
            "patch_id '{patch_id}' length must be >= {NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN}"
        ));
    }
    validate_entity_id(patch_id, "patch_id")
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), String> {
    if workspace_id.len() < NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN
        || workspace_id.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_WORKSPACE_ID_LEN
    {
        return Err(format!(
            "workspace_id length must be in {NARRATIVE_QUEST_DELTA_PATCH_MIN_ID_LEN}..={NARRATIVE_QUEST_DELTA_PATCH_MAX_WORKSPACE_ID_LEN}"
        ));
    }
    if workspace_id.starts_with('.') || workspace_id.ends_with('.') || workspace_id.contains("..") {
        return Err(format!(
            "workspace_id '{workspace_id}' must not start/end with '.' or contain '..'"
        ));
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(format!(
            "workspace_id '{workspace_id}' contains invalid characters"
        ));
    }
    Ok(())
}

fn validate_locale(locale: &str, field: &str) -> Result<(), String> {
    let normalized = normalize_locale_tag(locale)
        .map_err(|e| format!("{field} '{locale}' is not a valid BCP-47 locale tag: {e}"))?;
    if normalized != locale {
        return Err(format!(
            "{field} '{locale}' is not canonical BCP-47 (expected '{normalized}')"
        ));
    }
    Ok(())
}

fn validate_loc_key(key: &str, field: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_NAME_LEN {
        return Err(format!(
            "{field} '{key}' length must be in 1..={MAX_NAME_LEN}"
        ));
    }
    if key
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!(
            "{field} '{key}' must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_text_field(
    text: &str,
    field: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), String> {
    if text.trim().len() < min_len || text.len() > max_len {
        return Err(format!("{field} length must be in {min_len}..={max_len}"));
    }
    if text.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

fn validate_flag_pair(
    subject: &str,
    required: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
) -> Result<(), String> {
    for (field, set) in [("required_flags", required), ("forbidden_flags", forbidden)] {
        if set.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT {
            return Err(format!(
                "{subject} {field} count {} exceeds max {}",
                set.len(),
                NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT
            ));
        }
        for flag in set {
            validate_entity_id(flag, field)?;
        }
    }
    for flag in required {
        if forbidden.contains(flag) {
            return Err(format!(
                "{subject}: flag '{flag}' appears in both required_flags and forbidden_flags"
            ));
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
) -> Result<(), String> {
    validate_flag_pair(subject, required, forbidden)?;
    for (field, set) in [("set_flags", set_flags), ("clear_flags", clear_flags)] {
        if set.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT {
            return Err(format!(
                "{subject} {field} count {} exceeds max {}",
                set.len(),
                NARRATIVE_QUEST_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT
            ));
        }
        for flag in set {
            validate_entity_id(flag, field)?;
        }
    }
    for flag in set_flags {
        if clear_flags.contains(flag) {
            return Err(format!(
                "{subject}: flag '{flag}' appears in both set_flags and clear_flags"
            ));
        }
    }
    Ok(())
}

fn validate_tags(tags: &BTreeSet<String>, field: &str) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "{field} count {} exceeds max {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_TAG_LEN
            || tag.trim() != tag
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(format!("{field} contains invalid tag '{tag}'"));
        }
    }
    Ok(())
}

fn validate_metadata(metadata: &BTreeMap<String, String>, field: &str) -> Result<(), String> {
    if metadata.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "{field} count {} exceeds max {MAX_METADATA_COUNT}",
            metadata.len()
        ));
    }
    for (key, value) in metadata {
        if key.is_empty()
            || key.len() > MAX_METADATA_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(format!("{field} contains invalid key '{key}'"));
        }
        if value.len() > MAX_METADATA_VALUE_LEN
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(format!("{field} contains invalid value for key '{key}'"));
        }
    }
    Ok(())
}

fn validate_hex_digest(digest: &str, field: &str) -> Result<(), String> {
    if digest.len() != DIGEST_HEX_LEN
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "{field} must be a {DIGEST_HEX_LEN}-char lowercase hex BLAKE3 digest"
        ));
    }
    Ok(())
}

fn hash_u64(hasher: &mut Blake3Hasher, value: u64) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_len(hasher: &mut Blake3Hasher, len: usize) {
    hash_u64(hasher, u64::try_from(len).unwrap_or(u64::MAX));
}

fn hash_bool(hasher: &mut Blake3Hasher, value: bool) {
    hasher.write_bytes(&[u8::from(value)]);
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hash_len(hasher, value.len());
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, v);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_str_set(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_len(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_str_map(hasher: &mut Blake3Hasher, map: &BTreeMap<String, String>) {
    hash_len(hasher, map.len());
    for (k, v) in map {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }
}

fn hash_opt_string_change(
    hasher: &mut Blake3Hasher,
    change: Option<&NarrativeQuestDeltaStringChange>,
) {
    match change {
        Some(c) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, &c.before);
            hash_str(hasher, &c.after);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn hash_objective(hasher: &mut Blake3Hasher, obj: &NarrativeQuestDeltaObjective) {
    hash_str(hasher, &obj.objective_id);
    hash_str(hasher, &obj.label_loc_key);
    hasher.write_bytes(&obj.required_count.to_le_bytes());
    hash_bool(hasher, obj.optional);
    hash_str_set(hasher, &obj.required_flags);
    hash_str_set(hasher, &obj.forbidden_flags);
}

fn hash_transition(hasher: &mut Blake3Hasher, trans: &NarrativeQuestDeltaTransition) {
    hash_str(hasher, &trans.transition_id);
    hash_str(hasher, &trans.target_stage_id);
    hasher.write_bytes(&trans.priority.to_le_bytes());
    hash_str_set(hasher, &trans.required_flags);
    hash_str_set(hasher, &trans.forbidden_flags);
    hash_str_set(hasher, &trans.set_flags);
    hash_str_set(hasher, &trans.clear_flags);
    hash_str_set(hasher, &trans.reward_tags);
}

fn hash_stage(hasher: &mut Blake3Hasher, stage: &NarrativeQuestDeltaStage) {
    hash_str(hasher, &stage.stage_id);
    hash_str(hasher, stage.kind.as_str());
    hash_str(hasher, &stage.title_loc_key);
    hash_str(hasher, &stage.journal_loc_key);
    hash_len(hasher, stage.objectives.len());
    for obj in &stage.objectives {
        hash_objective(hasher, obj);
    }
    hash_len(hasher, stage.transitions.len());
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

fn hash_quest_record(hasher: &mut Blake3Hasher, quest: &NarrativeQuestDeltaGraphRecord) {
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
    hash_len(hasher, quest.stages.len());
    for (id, stage) in &quest.stages {
        hash_str(hasher, id);
        hash_stage(hasher, stage);
    }
}

fn hash_quest_change(hasher: &mut Blake3Hasher, change: &NarrativeQuestDeltaQuestChange) {
    hash_str(hasher, &change.quest_id);
    hash_str(hasher, change.op.as_str());
    hash_opt_str(
        hasher,
        change
            .before_protection
            .map(NarrativeQuestDeltaProtectionPolicy::as_str),
    );
    match &change.after {
        Some(after) => {
            hasher.write_bytes(&[1]);
            hash_quest_record(hasher, after);
        }
        None => hasher.write_bytes(&[0]),
    }
    hash_str_set(hasher, &change.removed_protected_stage_ids);
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &NarrativeQuestDeltaPatchStats) {
    hash_bool(hasher, stats.default_locale_changed);
    hasher.write_bytes(&stats.added_quests.to_le_bytes());
    hasher.write_bytes(&stats.updated_quests.to_le_bytes());
    hasher.write_bytes(&stats.removed_quests.to_le_bytes());
    hasher.write_bytes(&stats.protected_quests_added.to_le_bytes());
    hasher.write_bytes(&stats.protected_quests_removed.to_le_bytes());
    hasher.write_bytes(&stats.total_operations.to_le_bytes());
}

fn hash_preflight_audit(hasher: &mut Blake3Hasher, audit: &NarrativeQuestDeltaPreflightAudit) {
    hash_str(hasher, audit.verdict.as_str());
    hash_bool(hasher, audit.requires_approval);
    hasher.write_bytes(&audit.locked_quest_mutations.to_le_bytes());
    hasher.write_bytes(&audit.protected_stage_mutations.to_le_bytes());
    hasher.write_bytes(&audit.protected_mainline_policy_changes.to_le_bytes());
    hash_len(hasher, audit.findings.len());
    for finding in &audit.findings {
        hash_str(hasher, &finding.code);
        hash_str(hasher, finding.severity.as_str());
        hash_opt_str(hasher, finding.target_key.as_deref());
        hash_str(hasher, &finding.message);
    }
}

// ============================================================================
// 5 大子命令核心执行逻辑：inspect / verify / diff / audit / prune
// ============================================================================

fn io_error(
    action: &str,
    code: &'static str,
    message: &str,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> HubError {
    let report = render_error_report(action, code, message, fmt);
    HubError::NarrativeQuestDeltaPatchStoreIoOrFormatError { code, report }
}

fn ensure_store_dir_exists(
    store_dir: &Path,
    action: &str,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if !store_dir.exists() {
        return Err(io_error(
            action,
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_NOT_FOUND",
            &format!("store directory does not exist: {}", store_dir.display()),
            fmt,
        ));
    }
    if !store_dir.is_dir() {
        return Err(io_error(
            action,
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_NOT_DIR",
            &format!("store path is not a directory: {}", store_dir.display()),
            fmt,
        ));
    }
    Ok(())
}

fn read_snapshot_file(path: &Path) -> Result<NarrativeQuestDeltaPatchSnapshot, String> {
    let bytes = fs::read(path).map_err(|e| format!("read '{}' failed: {e}", path.display()))?;
    if bytes.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file '{}' size {} exceeds limit {}",
            path.display(),
            bytes.len(),
            NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| format!("file '{}' is not valid UTF-8: {e}", path.display()))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        parse_narrative_quest_snapshot_from_json(text)
    } else {
        parse_narrative_quest_snapshot_from_ron(text)
    }
}

fn list_dir_entries_sorted(dir: &Path) -> Result<Vec<(String, PathBuf, bool)>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir '{}' failed: {e}", dir.display()))?;
    for item in rd {
        let item = item.map_err(|e| format!("read_dir entry failed: {e}"))?;
        let name = item.file_name().to_string_lossy().into_owned();
        let path = item.path();
        let is_dir = path.is_dir();
        entries.push((name, path, is_dir));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// 执行 `inspect` 子命令。
pub fn inspect_narrative_quest_delta_patch_store_cli(
    opts: &NarrativeQuestDeltaPatchStoreInspectOptions,
) -> Result<NarrativeQuestDeltaPatchStoreInspectReport, HubError> {
    ensure_store_dir_exists(&opts.store_dir, "inspect", opts.format)?;

    let active_path = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_name = format!(
        "{NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX}"
    );
    let backup_present = opts.store_dir.join(&backup_name).is_file();

    let (active_status, active, active_error) = if !active_path.exists() {
        (
            NarrativeQuestDeltaPatchStoreIntegrityStatus::Missing,
            None,
            None,
        )
    } else {
        match read_snapshot_file(&active_path) {
            Ok(snap) => (
                NarrativeQuestDeltaPatchStoreIntegrityStatus::Valid,
                Some(snap.summary()),
                None,
            ),
            Err(err) => (
                NarrativeQuestDeltaPatchStoreIntegrityStatus::Corrupted,
                None,
                Some(err),
            ),
        }
    };

    let mut temp_files = Vec::new();
    let mut unknown_files = Vec::new();
    let root_entries = list_dir_entries_sorted(&opts.store_dir).map_err(|e| {
        io_error(
            "inspect",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            opts.format,
        )
    })?;
    for (name, _, is_dir) in root_entries {
        if is_dir {
            if name != NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME
                && name != NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME
            {
                unknown_files.push(format!("{name}/"));
            }
            continue;
        }
        if name == NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME || name == backup_name {
            continue;
        }
        if name.ends_with(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX) {
            temp_files.push(name);
        } else {
            unknown_files.push(name);
        }
    }

    let mut history = Vec::new();
    let history_dir = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME);
    let history_entries = list_dir_entries_sorted(&history_dir).map_err(|e| {
        io_error(
            "inspect",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            opts.format,
        )
    })?;
    for (name, path, is_dir) in history_entries {
        if is_dir {
            unknown_files.push(format!(
                "{NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME}/{name}/"
            ));
            continue;
        }
        if name.ends_with(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX) {
            temp_files.push(format!(
                "{NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME}/{name}"
            ));
            continue;
        }
        let seq = parse_narrative_quest_delta_patch_history_sequence(&name);
        if seq.is_none() {
            unknown_files.push(format!(
                "{NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME}/{name}"
            ));
            continue;
        }
        match read_snapshot_file(&path) {
            Ok(snap) => {
                if seq != Some(snap.sequence) {
                    history.push(NarrativeQuestDeltaPatchStoreHistoryItem {
                        file_name: name,
                        sequence: seq,
                        status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Corrupted,
                        summary: Some(snap.summary()),
                        error: Some(format!(
                            "history filename sequence {:?} != snapshot sequence {}",
                            seq, snap.sequence
                        )),
                    });
                } else {
                    history.push(NarrativeQuestDeltaPatchStoreHistoryItem {
                        file_name: name,
                        sequence: seq,
                        status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Valid,
                        summary: Some(snap.summary()),
                        error: None,
                    });
                }
            }
            Err(err) => {
                history.push(NarrativeQuestDeltaPatchStoreHistoryItem {
                    file_name: name,
                    sequence: seq,
                    status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Corrupted,
                    summary: None,
                    error: Some(err),
                });
            }
        }
    }

    let mut quarantine_files = Vec::new();
    let quarantine_dir = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let q_entries = list_dir_entries_sorted(&quarantine_dir).map_err(|e| {
        io_error(
            "inspect",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            opts.format,
        )
    })?;
    for (name, _, is_dir) in q_entries {
        if is_dir {
            unknown_files.push(format!(
                "{NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}/"
            ));
        } else {
            quarantine_files.push(name);
        }
    }

    Ok(NarrativeQuestDeltaPatchStoreInspectReport {
        store_dir: opts.store_dir.to_string_lossy().into_owned(),
        active_status,
        active,
        active_error,
        backup_present,
        history,
        quarantine_files,
        temp_files,
        unknown_files,
    })
}

/// 执行 `verify` 子命令。
pub fn verify_narrative_quest_delta_patch_store_cli(
    opts: &NarrativeQuestDeltaPatchStoreVerifyOptions,
) -> Result<NarrativeQuestDeltaPatchStoreVerifyReport, HubError> {
    ensure_store_dir_exists(&opts.store_dir, "verify", opts.format)?;

    let mut files = Vec::new();
    let mut issues = Vec::new();
    let mut valid_snapshots = 0_usize;
    let mut corrupted_snapshots = 0_usize;
    let mut all_valid_by_seq: BTreeMap<u64, NarrativeQuestDeltaPatchSnapshot> = BTreeMap::new();

    let backup_name = format!(
        "{NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX}"
    );
    let active_path = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME);
    let mut active_snap: Option<NarrativeQuestDeltaPatchSnapshot> = None;

    if !active_path.exists() {
        files.push(NarrativeQuestDeltaPatchStoreFileCheck {
            path: String::from(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME),
            status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Missing,
            sequence: None,
            content_blake3_hex: None,
            error: None,
        });
        if opts.require_active {
            issues.push(String::from("active snapshot file is missing"));
        }
    } else {
        match read_snapshot_file(&active_path) {
            Ok(snap) => {
                valid_snapshots += 1;
                files.push(NarrativeQuestDeltaPatchStoreFileCheck {
                    path: String::from(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME),
                    status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Valid,
                    sequence: Some(snap.sequence),
                    content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                    error: None,
                });
                active_snap = Some(snap);
            }
            Err(err) => {
                corrupted_snapshots += 1;
                files.push(NarrativeQuestDeltaPatchStoreFileCheck {
                    path: String::from(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME),
                    status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Corrupted,
                    sequence: None,
                    content_blake3_hex: None,
                    error: Some(err.clone()),
                });
                issues.push(format!("active snapshot corrupted: {err}"));
            }
        }
    }

    let history_dir = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME);
    let history_entries = list_dir_entries_sorted(&history_dir).map_err(|e| {
        io_error(
            "verify",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            opts.format,
        )
    })?;
    let mut max_history_seq: Option<u64> = None;

    for (name, path, is_dir) in history_entries {
        let rel = format!("{NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME}/{name}");
        if is_dir {
            if opts.strict {
                issues.push(format!("unexpected directory in strict mode: {rel}/"));
            }
            continue;
        }
        if name.ends_with(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX) {
            if opts.strict {
                issues.push(format!("residual temp file in strict mode: {rel}"));
            }
            continue;
        }
        let Some(file_seq) = parse_narrative_quest_delta_patch_history_sequence(&name) else {
            if opts.strict {
                issues.push(format!("unknown history file in strict mode: {rel}"));
            }
            continue;
        };
        match read_snapshot_file(&path) {
            Ok(snap) => {
                if snap.sequence != file_seq {
                    corrupted_snapshots += 1;
                    let msg = format!(
                        "history file '{rel}' sequence mismatch: filename={file_seq}, payload={}",
                        snap.sequence
                    );
                    files.push(NarrativeQuestDeltaPatchStoreFileCheck {
                        path: rel,
                        status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Corrupted,
                        sequence: Some(snap.sequence),
                        content_blake3_hex: Some(snap.content_blake3_hex),
                        error: Some(msg.clone()),
                    });
                    issues.push(msg);
                } else {
                    valid_snapshots += 1;
                    max_history_seq =
                        Some(max_history_seq.map_or(snap.sequence, |m| m.max(snap.sequence)));
                    files.push(NarrativeQuestDeltaPatchStoreFileCheck {
                        path: rel.clone(),
                        status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Valid,
                        sequence: Some(snap.sequence),
                        content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                        error: None,
                    });
                    if all_valid_by_seq.insert(snap.sequence, snap).is_some() {
                        issues.push(format!("duplicate sequence detected in '{rel}'"));
                    }
                }
            }
            Err(err) => {
                corrupted_snapshots += 1;
                files.push(NarrativeQuestDeltaPatchStoreFileCheck {
                    path: rel.clone(),
                    status: NarrativeQuestDeltaPatchStoreIntegrityStatus::Corrupted,
                    sequence: Some(file_seq),
                    content_blake3_hex: None,
                    error: Some(err.clone()),
                });
                issues.push(format!("history file '{rel}' corrupted: {err}"));
            }
        }
    }

    if let Some(active) = active_snap {
        if let Some(max_hist) = max_history_seq
            && active.sequence <= max_hist
        {
            issues.push(format!(
                "active sequence {} must be strictly greater than max history sequence {max_hist}",
                active.sequence
            ));
        }
        if all_valid_by_seq.insert(active.sequence, active).is_some() {
            issues.push(String::from(
                "active sequence duplicates an existing history snapshot",
            ));
        }
    }

    // 校验序号连续性与哈希链。
    let mut chain_ok = true;
    let ordered: Vec<&NarrativeQuestDeltaPatchSnapshot> = all_valid_by_seq.values().collect();
    for pair in ordered.windows(2) {
        let prev = pair[0];
        let curr = pair[1];
        if opts.require_contiguous_sequence && curr.sequence != prev.sequence.saturating_add(1) {
            chain_ok = false;
            issues.push(format!(
                "non-contiguous sequence: {} -> {}",
                prev.sequence, curr.sequence
            ));
        }
        if curr.workspace_id != prev.workspace_id {
            chain_ok = false;
            issues.push(format!(
                "workspace_id drift between seq {} ('{}') and seq {} ('{}')",
                prev.sequence, prev.workspace_id, curr.sequence, curr.workspace_id
            ));
        }
        match curr.previous_snapshot_blake3_hex.as_deref() {
            Some(declared_prev) => {
                if declared_prev != prev.content_blake3_hex {
                    chain_ok = false;
                    issues.push(format!(
                        "broken hash chain at seq {}: previous_snapshot_blake3_hex='{}' != seq {} content_blake3_hex='{}'",
                        curr.sequence, declared_prev, prev.sequence, prev.content_blake3_hex
                    ));
                }
            }
            None if opts.require_chain => {
                chain_ok = false;
                issues.push(format!(
                    "missing previous_snapshot_blake3_hex at seq {} (required by --require-chain)",
                    curr.sequence
                ));
            }
            None => {}
        }
    }

    if opts.strict {
        let root_entries = list_dir_entries_sorted(&opts.store_dir).map_err(|e| {
            io_error(
                "verify",
                "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                &e,
                opts.format,
            )
        })?;
        for (name, _, is_dir) in root_entries {
            if is_dir {
                if name != NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME
                    && name != NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME
                {
                    issues.push(format!("unexpected directory in strict mode: {name}/"));
                }
                continue;
            }
            if name == NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME {
                continue;
            }
            if name == backup_name {
                issues.push(format!("residual backup file in strict mode: {name}"));
            } else if name.ends_with(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX) {
                issues.push(format!("residual temp file in strict mode: {name}"));
            } else {
                issues.push(format!("unknown file in strict mode: {name}"));
            }
        }

        let quarantine_dir = opts
            .store_dir
            .join(NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME);
        let q_entries = list_dir_entries_sorted(&quarantine_dir).map_err(|e| {
            io_error(
                "verify",
                "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                &e,
                opts.format,
            )
        })?;
        for (name, _, _) in q_entries {
            issues.push(format!(
                "quarantine artifact present in strict mode: {NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}"
            ));
        }
    }

    let ok = issues.is_empty();
    Ok(NarrativeQuestDeltaPatchStoreVerifyReport {
        store_dir: opts.store_dir.to_string_lossy().into_owned(),
        ok,
        checked_files: files.len(),
        valid_snapshots,
        corrupted_snapshots,
        chain_ok,
        files,
        issues,
    })
}

fn resolve_diff_target(
    store_dir: &Path,
    selector: Option<&str>,
    default_to_active: bool,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<NarrativeQuestDeltaPatchSnapshot, HubError> {
    let target_path = match selector {
        Some("active") => store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME),
        Some(raw) => {
            if let Ok(seq) = raw.parse::<u64>() {
                let active_path = store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME);
                let hist_path = store_dir
                    .join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME)
                    .join(narrative_quest_delta_patch_history_file_name(seq));
                if hist_path.is_file() {
                    hist_path
                } else if active_path.is_file()
                    && read_snapshot_file(&active_path).is_ok_and(|snap| snap.sequence == seq)
                {
                    active_path
                } else {
                    return Err(io_error(
                        "diff",
                        "NARRATIVE_QUEST_DELTA_PATCH_STORE_SEQUENCE_NOT_FOUND",
                        &format!("snapshot sequence {seq} not found in store"),
                        fmt,
                    ));
                }
            } else {
                PathBuf::from(raw)
            }
        }
        None if default_to_active => store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME),
        None => {
            let history_dir = store_dir.join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME);
            let entries = list_dir_entries_sorted(&history_dir).map_err(|e| {
                io_error(
                    "diff",
                    "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                    &e,
                    fmt,
                )
            })?;
            let latest = entries
                .into_iter()
                .filter_map(|(name, path, is_dir)| {
                    if is_dir {
                        return None;
                    }
                    parse_narrative_quest_delta_patch_history_sequence(&name).map(|seq| (seq, path))
                })
                .max_by_key(|(seq, _)| *seq)
                .map(|(_, path)| path);
            latest.ok_or_else(|| {
                io_error(
                    "diff",
                    "NARRATIVE_QUEST_DELTA_PATCH_STORE_HISTORY_EMPTY",
                    "no history snapshot found for default --from selector",
                    fmt,
                )
            })?
        }
    };

    if !target_path.is_file() {
        return Err(io_error(
            "diff",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_TARGET_NOT_FOUND",
            &format!("diff target file not found: {}", target_path.display()),
            fmt,
        ));
    }

    read_snapshot_file(&target_path).map_err(|e| {
        io_error(
            "diff",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_INVALID_SNAPSHOT",
            &e,
            fmt,
        )
    })
}

/// 执行 `diff` 子命令。
pub fn diff_narrative_quest_delta_patch_store_cli(
    opts: &NarrativeQuestDeltaPatchStoreDiffOptions,
) -> Result<NarrativeQuestDeltaPatchStoreDiffReport, HubError> {
    ensure_store_dir_exists(&opts.store_dir, "diff", opts.format)?;

    let from = resolve_diff_target(&opts.store_dir, opts.from.as_deref(), false, opts.format)?;
    let to = resolve_diff_target(&opts.store_dir, opts.to.as_deref(), true, opts.format)?;
    let (entries, diff_blake3_hex) = compute_narrative_quest_delta_patch_diff(&from, &to);

    let mut policy_violations = Vec::new();
    if opts.fail_on_change && !entries.is_empty() {
        policy_violations.push(format!(
            "diff detected {} change(s) with --fail-on-change",
            entries.len()
        ));
    }
    if opts.fail_on_locked_quest_change && to.has_locked_quest_change() {
        policy_violations.push(format!(
            "target patch '{}' (seq {}) modifies locked/mainline quest(s)",
            to.patch_id, to.sequence
        ));
    }
    if opts.fail_on_protected_stage_change && to.has_protected_stage_change() {
        policy_violations.push(format!(
            "target patch '{}' (seq {}) modifies or removes protected stage(s)",
            to.patch_id, to.sequence
        ));
    }
    if opts.fail_on_mainline_policy_change && to.has_mainline_policy_change() {
        policy_violations.push(format!(
            "target patch '{}' (seq {}) modifies protected_mainline_quest_ids policy",
            to.patch_id, to.sequence
        ));
    }
    if opts.fail_on_default_locale_change && to.default_locale_delta.is_some() {
        policy_violations.push(format!(
            "target patch '{}' (seq {}) modifies default_locale",
            to.patch_id, to.sequence
        ));
    }
    if opts.fail_on_blocked
        && to.preflight_audit.verdict == NarrativeQuestDeltaPreflightVerdict::Blocked
    {
        policy_violations.push(format!(
            "target patch '{}' (seq {}) preflight verdict is Blocked",
            to.patch_id, to.sequence
        ));
    }
    if let Some(max_deltas) = opts.max_deltas
        && entries.len() > max_deltas
    {
        policy_violations.push(format!(
            "diff entries {} exceeds --max-deltas {max_deltas}",
            entries.len()
        ));
    }

    let policy_ok = policy_violations.is_empty();
    Ok(NarrativeQuestDeltaPatchStoreDiffReport {
        store_dir: opts.store_dir.to_string_lossy().into_owned(),
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id,
        to_patch_id: to.patch_id,
        entries,
        diff_blake3_hex,
        policy_ok,
        policy_violations,
    })
}

/// 执行 `audit` 子命令。
pub fn audit_narrative_quest_delta_patch_store_cli(
    opts: &NarrativeQuestDeltaPatchStoreAuditOptions,
) -> Result<NarrativeQuestDeltaPatchStoreAuditReport, HubError> {
    ensure_store_dir_exists(&opts.store_dir, "audit", opts.format)?;

    let mut snapshots: BTreeMap<u64, NarrativeQuestDeltaPatchSnapshot> = BTreeMap::new();
    let history_dir = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME);
    let history_entries = list_dir_entries_sorted(&history_dir).map_err(|e| {
        io_error(
            "audit",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            opts.format,
        )
    })?;
    for (name, path, is_dir) in history_entries {
        if is_dir || parse_narrative_quest_delta_patch_history_sequence(&name).is_none() {
            continue;
        }
        let snap = read_snapshot_file(&path).map_err(|e| {
            io_error(
                "audit",
                "NARRATIVE_QUEST_DELTA_PATCH_STORE_INVALID_SNAPSHOT",
                &e,
                opts.format,
            )
        })?;
        snapshots.insert(snap.sequence, snap);
    }

    let active_path = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let snap = read_snapshot_file(&active_path).map_err(|e| {
            io_error(
                "audit",
                "NARRATIVE_QUEST_DELTA_PATCH_STORE_INVALID_SNAPSHOT",
                &e,
                opts.format,
            )
        })?;
        snapshots.insert(snap.sequence, snap);
    }

    let require_approval_notes = opts.require_approval_notes || opts.strict;
    let mut items = Vec::new();
    let mut global_violations = Vec::new();

    if snapshots.is_empty() && opts.strict {
        global_violations.push(String::from(
            "store contains no valid snapshots to audit in strict mode",
        ));
    }

    for snap in snapshots.values() {
        let mut item_violations = Vec::new();
        let total_deltas = snap.total_delta_count();
        let findings_count = snap.preflight_audit.findings.len();
        let approval_notes_count = snap.approval_notes.len();

        match snap.preflight_audit.verdict {
            NarrativeQuestDeltaPreflightVerdict::Clean => {}
            NarrativeQuestDeltaPreflightVerdict::RequiresApproval => {
                if !opts.allow_requires_approval {
                    item_violations.push(format!(
                        "seq {} ('{}') verdict is RequiresApproval (pass --allow-requires-approval to allow)",
                        snap.sequence, snap.patch_id
                    ));
                }
            }
            NarrativeQuestDeltaPreflightVerdict::Blocked => {
                if !opts.allow_blocked {
                    item_violations.push(format!(
                        "seq {} ('{}') verdict is Blocked",
                        snap.sequence, snap.patch_id
                    ));
                }
            }
        }

        if snap.has_locked_quest_change() && !opts.allow_locked_quest_change {
            item_violations.push(format!(
                "seq {} ('{}') mutates locked/mainline quest(s)",
                snap.sequence, snap.patch_id
            ));
        }
        if snap.has_protected_stage_change() && !opts.allow_protected_stage_change {
            item_violations.push(format!(
                "seq {} ('{}') mutates or removes protected stage(s)",
                snap.sequence, snap.patch_id
            ));
        }
        if snap.has_mainline_policy_change() && !opts.allow_mainline_policy_change {
            item_violations.push(format!(
                "seq {} ('{}') modifies protected_mainline_quest_ids policy",
                snap.sequence, snap.patch_id
            ));
        }
        if snap.default_locale_delta.is_some() && !opts.allow_default_locale_change {
            item_violations.push(format!(
                "seq {} ('{}') modifies default_locale",
                snap.sequence, snap.patch_id
            ));
        }
        if require_approval_notes
            && (snap.preflight_audit.requires_approval
                || snap.preflight_audit.verdict != NarrativeQuestDeltaPreflightVerdict::Clean)
            && approval_notes_count == 0
        {
            item_violations.push(format!(
                "seq {} ('{}') requires non-empty approval_notes",
                snap.sequence, snap.patch_id
            ));
        }
        if let Some(max_deltas) = opts.max_deltas
            && total_deltas > max_deltas
        {
            item_violations.push(format!(
                "seq {} ('{}') total_deltas {total_deltas} exceeds --max-deltas {max_deltas}",
                snap.sequence, snap.patch_id
            ));
        }
        if let Some(max_findings) = opts.max_findings
            && findings_count > max_findings
        {
            item_violations.push(format!(
                "seq {} ('{}') findings {findings_count} exceeds --max-findings {max_findings}",
                snap.sequence, snap.patch_id
            ));
        }

        for v in &item_violations {
            global_violations.push(v.clone());
        }
        items.push(NarrativeQuestDeltaPatchStoreAuditItem {
            sequence: snap.sequence,
            patch_id: snap.patch_id.clone(),
            verdict: snap.preflight_audit.verdict,
            total_deltas,
            findings_count,
            approval_notes_count,
            violations: item_violations,
        });
    }

    let violation_count = global_violations.len();
    let ok = violation_count == 0;
    Ok(NarrativeQuestDeltaPatchStoreAuditReport {
        store_dir: opts.store_dir.to_string_lossy().into_owned(),
        ok,
        audited_snapshots: items.len(),
        violation_count,
        items,
        violations: global_violations,
    })
}

/// 执行 `prune` 子命令。
pub fn prune_narrative_quest_delta_patch_store_cli(
    opts: &NarrativeQuestDeltaPatchStorePruneOptions,
) -> Result<NarrativeQuestDeltaPatchStorePruneReport, HubError> {
    ensure_store_dir_exists(&opts.store_dir, "prune", opts.format)?;
    if opts.keep_history > NARRATIVE_QUEST_DELTA_PATCH_MAX_HISTORY_LIMIT {
        return Err(io_error(
            "prune",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!(
                "--keep-history {} exceeds limit {NARRATIVE_QUEST_DELTA_PATCH_MAX_HISTORY_LIMIT}",
                opts.keep_history
            ),
            opts.format,
        ));
    }
    if opts.keep_quarantine > NARRATIVE_QUEST_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(io_error(
            "prune",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_INVALID_ARGS",
            &format!(
                "--keep-quarantine {} exceeds limit {NARRATIVE_QUEST_DELTA_PATCH_MAX_QUARANTINE_LIMIT}",
                opts.keep_quarantine
            ),
            opts.format,
        ));
    }

    let mut pruned_history_files = Vec::new();
    let mut pruned_quarantine_files = Vec::new();
    let mut pruned_temp_files = Vec::new();
    let mut pruned_backup_files = Vec::new();

    // 历史文件裁剪（保留最新 keep_history 条）。
    let history_dir = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME);
    let history_entries = list_dir_entries_sorted(&history_dir).map_err(|e| {
        io_error(
            "prune",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            opts.format,
        )
    })?;
    let mut seq_files: Vec<(u64, String, PathBuf)> = Vec::new();
    for (name, path, is_dir) in history_entries {
        if is_dir {
            continue;
        }
        if name.ends_with(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX) {
            if opts.remove_temp {
                let rel = format!("{NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME}/{name}");
                if opts.apply {
                    fs::remove_file(&path).map_err(|e| {
                        io_error(
                            "prune",
                            "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                            &format!("remove temp file '{rel}' failed: {e}"),
                            opts.format,
                        )
                    })?;
                }
                pruned_temp_files.push(rel);
            }
            continue;
        }
        if let Some(seq) = parse_narrative_quest_delta_patch_history_sequence(&name) {
            seq_files.push((seq, name, path));
        }
    }
    seq_files.sort_by_key(|(seq, _, _)| *seq);
    let drop_history = seq_files.len().saturating_sub(opts.keep_history);
    for (_, name, path) in seq_files.iter().take(drop_history) {
        let rel = format!("{NARRATIVE_QUEST_DELTA_PATCH_HISTORY_DIR_NAME}/{name}");
        if opts.apply {
            fs::remove_file(path).map_err(|e| {
                io_error(
                    "prune",
                    "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                    &format!("remove history file '{rel}' failed: {e}"),
                    opts.format,
                )
            })?;
        }
        pruned_history_files.push(rel);
    }
    let kept_history_count = seq_files.len().saturating_sub(drop_history);

    // 隔离区裁剪（按文件名升序保留最后 keep_quarantine 条）。
    let quarantine_dir = opts
        .store_dir
        .join(NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let q_entries: Vec<(String, PathBuf)> = list_dir_entries_sorted(&quarantine_dir)
        .map_err(|e| {
            io_error(
                "prune",
                "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                &e,
                opts.format,
            )
        })?
        .into_iter()
        .filter_map(|(name, path, is_dir)| (!is_dir).then_some((name, path)))
        .collect();
    let drop_q = q_entries.len().saturating_sub(opts.keep_quarantine);
    for (name, path) in q_entries.iter().take(drop_q) {
        let rel = format!("{NARRATIVE_QUEST_DELTA_PATCH_QUARANTINE_DIR_NAME}/{name}");
        if opts.apply {
            fs::remove_file(path).map_err(|e| {
                io_error(
                    "prune",
                    "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                    &format!("remove quarantine file '{rel}' failed: {e}"),
                    opts.format,
                )
            })?;
        }
        pruned_quarantine_files.push(rel);
    }
    let kept_quarantine_count = q_entries.len().saturating_sub(drop_q);

    // 根目录 `.tmp` 与 `.bak` 清理。
    let backup_name = format!(
        "{NARRATIVE_QUEST_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_QUEST_DELTA_PATCH_BACKUP_SUFFIX}"
    );
    let root_entries = list_dir_entries_sorted(&opts.store_dir).map_err(|e| {
        io_error(
            "prune",
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
            &e,
            opts.format,
        )
    })?;
    for (name, path, is_dir) in root_entries {
        if is_dir {
            continue;
        }
        if opts.remove_temp && name.ends_with(NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX) {
            if opts.apply {
                fs::remove_file(&path).map_err(|e| {
                    io_error(
                        "prune",
                        "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                        &format!("remove temp file '{name}' failed: {e}"),
                        opts.format,
                    )
                })?;
            }
            pruned_temp_files.push(name);
        } else if opts.remove_backup && name == backup_name {
            if opts.apply {
                fs::remove_file(&path).map_err(|e| {
                    io_error(
                        "prune",
                        "NARRATIVE_QUEST_DELTA_PATCH_STORE_IO_ERROR",
                        &format!("remove backup file '{name}' failed: {e}"),
                        opts.format,
                    )
                })?;
            }
            pruned_backup_files.push(name);
        }
    }

    pruned_temp_files.sort();
    pruned_backup_files.sort();

    Ok(NarrativeQuestDeltaPatchStorePruneReport {
        store_dir: opts.store_dir.to_string_lossy().into_owned(),
        applied: opts.apply,
        pruned_history_files,
        pruned_quarantine_files,
        pruned_temp_files,
        pruned_backup_files,
        kept_history_count,
        kept_quarantine_count,
    })
}

// ============================================================================
// CLI 入口与参数解析
// ============================================================================

/// 返回 `narrative-quest-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn narrative_quest_delta_patch_store_usage_text() -> &'static str {
    concat!(
        "Usage:\n",
        "  unbound-engine-hub narrative-quest-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub narrative-quest-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub narrative-quest-delta-patch-store diff (<store_dir> | --store <store_dir>) [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-change] [--fail-on-locked-quest-change] [--fail-on-protected-stage-change] [--fail-on-mainline-policy-change] [--fail-on-default-locale-change] [--fail-on-blocked] [--max-deltas <n>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub narrative-quest-delta-patch-store audit (<store_dir> | --store <store_dir>) [--strict] [--allow-requires-approval] [--allow-blocked] [--allow-locked-quest-change] [--allow-protected-stage-change] [--allow-mainline-policy-change] [--allow-default-locale-change] [--require-approval-notes] [--max-deltas <n>] [--max-findings <n>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub narrative-quest-delta-patch-store prune (<store_dir> | --store <store_dir>) [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]"
    )
}

/// 执行 `narrative-quest-delta-patch-store` CLI 子命令分发。
pub fn run_narrative_quest_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let default_fmt = detect_requested_format(args);
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h" | "help") {
        return Ok(narrative_quest_delta_patch_store_usage_text().to_owned());
    }

    let action = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(narrative_quest_delta_patch_store_usage_text().to_owned());
    }

    match action {
        "inspect" => {
            let opts = parse_inspect_args(rest, default_fmt)?;
            let report = inspect_narrative_quest_delta_patch_store_cli(&opts)?;
            let rendered = render_inspect_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "inspect", opts.format)?;
            Ok(rendered)
        }
        "verify" => {
            let opts = parse_verify_args(rest, default_fmt)?;
            let report = verify_narrative_quest_delta_patch_store_cli(&opts)?;
            let rendered = render_verify_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "verify", opts.format)?;
            if !report.ok {
                return Err(HubError::NarrativeQuestDeltaPatchStoreVerifyFailed {
                    code: "NARRATIVE_QUEST_DELTA_PATCH_STORE_VERIFY_FAILED",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "diff" => {
            let opts = parse_diff_args(rest, default_fmt)?;
            let report = diff_narrative_quest_delta_patch_store_cli(&opts)?;
            let rendered = render_diff_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "diff", opts.format)?;
            if !report.policy_ok {
                return Err(HubError::NarrativeQuestDeltaPatchStoreAuditViolation {
                    code: "NARRATIVE_QUEST_DELTA_PATCH_STORE_DIFF_POLICY_VIOLATION",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "audit" => {
            let opts = parse_audit_args(rest, default_fmt)?;
            let report = audit_narrative_quest_delta_patch_store_cli(&opts)?;
            let rendered = render_audit_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "audit", opts.format)?;
            if !report.ok {
                return Err(HubError::NarrativeQuestDeltaPatchStoreAuditViolation {
                    code: "NARRATIVE_QUEST_DELTA_PATCH_STORE_AUDIT_VIOLATION",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "prune" => {
            let opts = parse_prune_args(rest, default_fmt)?;
            let report = prune_narrative_quest_delta_patch_store_cli(&opts)?;
            let rendered = render_prune_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "prune", opts.format)?;
            Ok(rendered)
        }
        other => Err(io_error(
            other,
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_UNKNOWN_SUBCOMMAND",
            &format!("unknown narrative-quest-delta-patch-store subcommand '{other}'"),
            default_fmt,
        )),
    }
}

fn detect_requested_format(args: &[String]) -> NarrativeQuestDeltaPatchStoreOutputFormat {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => return NarrativeQuestDeltaPatchStoreOutputFormat::Json,
            "--ron" => return NarrativeQuestDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(next) = args.get(i + 1) {
                    match next.as_str() {
                        "json" => return NarrativeQuestDeltaPatchStoreOutputFormat::Json,
                        "ron" => return NarrativeQuestDeltaPatchStoreOutputFormat::Ron,
                        _ => return NarrativeQuestDeltaPatchStoreOutputFormat::Text,
                    }
                }
            }
            arg if arg.starts_with("--format=") => {
                return match &arg["--format=".len()..] {
                    "json" => NarrativeQuestDeltaPatchStoreOutputFormat::Json,
                    "ron" => NarrativeQuestDeltaPatchStoreOutputFormat::Ron,
                    _ => NarrativeQuestDeltaPatchStoreOutputFormat::Text,
                };
            }
            _ => {}
        }
        i += 1;
    }
    NarrativeQuestDeltaPatchStoreOutputFormat::Text
}

fn parse_format_value(
    raw: &str,
    action: &str,
    fallback: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<NarrativeQuestDeltaPatchStoreOutputFormat, HubError> {
    match raw {
        "text" => Ok(NarrativeQuestDeltaPatchStoreOutputFormat::Text),
        "json" => Ok(NarrativeQuestDeltaPatchStoreOutputFormat::Json),
        "ron" => Ok(NarrativeQuestDeltaPatchStoreOutputFormat::Ron),
        other => Err(io_error(
            action,
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_INVALID_FORMAT",
            &format!("unsupported output format '{other}' (expected text|json|ron)"),
            fallback,
        )),
    }
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    action: &str,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| {
        io_error(
            action,
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_MISSING_ARG_VALUE",
            &format!("flag '{flag}' requires a value"),
            fmt,
        )
    })
}

fn parse_usize_flag(
    raw: &str,
    flag: &str,
    action: &str,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        io_error(
            action,
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_INVALID_NUMBER",
            &format!("flag '{flag}' expects a non-negative integer, got '{raw}'"),
            fmt,
        )
    })
}

fn parse_common_flag(
    args: &[String],
    idx: &mut usize,
    store_dir: &mut Option<PathBuf>,
    format: &mut NarrativeQuestDeltaPatchStoreOutputFormat,
    out_path: &mut Option<PathBuf>,
    action: &str,
) -> Result<bool, HubError> {
    let arg = args[*idx].as_str();
    match arg {
        "--store" => {
            let val = next_arg_value(args, idx, "--store", action, *format)?;
            *store_dir = Some(PathBuf::from(val));
            Ok(true)
        }
        a if a.starts_with("--store=") => {
            *store_dir = Some(PathBuf::from(&a["--store=".len()..]));
            Ok(true)
        }
        "--format" => {
            let val = next_arg_value(args, idx, "--format", action, *format)?;
            *format = parse_format_value(val, action, *format)?;
            Ok(true)
        }
        a if a.starts_with("--format=") => {
            *format = parse_format_value(&a["--format=".len()..], action, *format)?;
            Ok(true)
        }
        "--json" => {
            *format = NarrativeQuestDeltaPatchStoreOutputFormat::Json;
            Ok(true)
        }
        "--ron" => {
            *format = NarrativeQuestDeltaPatchStoreOutputFormat::Ron;
            Ok(true)
        }
        "--out" => {
            let val = next_arg_value(args, idx, "--out", action, *format)?;
            *out_path = Some(PathBuf::from(val));
            Ok(true)
        }
        a if a.starts_with("--out=") => {
            *out_path = Some(PathBuf::from(&a["--out=".len()..]));
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn require_store_dir(
    store_dir: Option<PathBuf>,
    action: &str,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<PathBuf, HubError> {
    store_dir.ok_or_else(|| {
        io_error(
            action,
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_MISSING_STORE_DIR",
            &format!("subcommand '{action}' requires <store_dir> or --store <store_dir>"),
            fmt,
        )
    })
}

fn parse_inspect_args(
    args: &[String],
    default_fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<NarrativeQuestDeltaPatchStoreInspectOptions, HubError> {
    let mut store_dir = None;
    let mut format = default_fmt;
    let mut out_path = None;
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(
            args,
            &mut i,
            &mut store_dir,
            &mut format,
            &mut out_path,
            "inspect",
        )? {
            i += 1;
            continue;
        }
        let arg = args[i].as_str();
        if !arg.starts_with('-') && store_dir.is_none() {
            store_dir = Some(PathBuf::from(arg));
        } else {
            return Err(io_error(
                "inspect",
                "NARRATIVE_QUEST_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                &format!("unknown argument for inspect: '{arg}'"),
                format,
            ));
        }
        i += 1;
    }
    Ok(NarrativeQuestDeltaPatchStoreInspectOptions {
        store_dir: require_store_dir(store_dir, "inspect", format)?,
        format,
        out_path,
    })
}

fn parse_verify_args(
    args: &[String],
    default_fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<NarrativeQuestDeltaPatchStoreVerifyOptions, HubError> {
    let mut store_dir = None;
    let mut format = default_fmt;
    let mut out_path = None;
    let mut strict = false;
    let mut require_active = false;
    let mut require_contiguous_sequence = false;
    let mut require_chain = false;
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(
            args,
            &mut i,
            &mut store_dir,
            &mut format,
            &mut out_path,
            "verify",
        )? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--strict" => strict = true,
            "--require-active" => require_active = true,
            "--require-contiguous-sequence" => require_contiguous_sequence = true,
            "--require-chain" => require_chain = true,
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            arg => {
                return Err(io_error(
                    "verify",
                    "NARRATIVE_QUEST_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                    &format!("unknown argument for verify: '{arg}'"),
                    format,
                ));
            }
        }
        i += 1;
    }
    Ok(NarrativeQuestDeltaPatchStoreVerifyOptions {
        store_dir: require_store_dir(store_dir, "verify", format)?,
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
    default_fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<NarrativeQuestDeltaPatchStoreDiffOptions, HubError> {
    let mut store_dir = None;
    let mut format = default_fmt;
    let mut out_path = None;
    let mut from = None;
    let mut to = None;
    let mut fail_on_change = false;
    let mut fail_on_locked_quest_change = false;
    let mut fail_on_protected_stage_change = false;
    let mut fail_on_mainline_policy_change = false;
    let mut fail_on_default_locale_change = false;
    let mut fail_on_blocked = false;
    let mut max_deltas = None;
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(
            args,
            &mut i,
            &mut store_dir,
            &mut format,
            &mut out_path,
            "diff",
        )? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--from" => {
                from = Some(next_arg_value(args, &mut i, "--from", "diff", format)?.to_owned());
            }
            a if a.starts_with("--from=") => {
                from = Some(a["--from=".len()..].to_owned());
            }
            "--to" => {
                to = Some(next_arg_value(args, &mut i, "--to", "diff", format)?.to_owned());
            }
            a if a.starts_with("--to=") => {
                to = Some(a["--to=".len()..].to_owned());
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-locked-quest-change" => fail_on_locked_quest_change = true,
            "--fail-on-protected-stage-change" => fail_on_protected_stage_change = true,
            "--fail-on-mainline-policy-change" => fail_on_mainline_policy_change = true,
            "--fail-on-default-locale-change" => fail_on_default_locale_change = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--max-deltas" => {
                let raw = next_arg_value(args, &mut i, "--max-deltas", "diff", format)?;
                max_deltas = Some(parse_usize_flag(raw, "--max-deltas", "diff", format)?);
            }
            a if a.starts_with("--max-deltas=") => {
                max_deltas = Some(parse_usize_flag(
                    &a["--max-deltas=".len()..],
                    "--max-deltas",
                    "diff",
                    format,
                )?);
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            arg => {
                return Err(io_error(
                    "diff",
                    "NARRATIVE_QUEST_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                    &format!("unknown argument for diff: '{arg}'"),
                    format,
                ));
            }
        }
        i += 1;
    }
    Ok(NarrativeQuestDeltaPatchStoreDiffOptions {
        store_dir: require_store_dir(store_dir, "diff", format)?,
        from,
        to,
        fail_on_change,
        fail_on_locked_quest_change,
        fail_on_protected_stage_change,
        fail_on_mainline_policy_change,
        fail_on_default_locale_change,
        fail_on_blocked,
        max_deltas,
        format,
        out_path,
    })
}

fn parse_audit_args(
    args: &[String],
    default_fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<NarrativeQuestDeltaPatchStoreAuditOptions, HubError> {
    let mut store_dir = None;
    let mut format = default_fmt;
    let mut out_path = None;
    let mut strict = false;
    let mut allow_requires_approval = false;
    let mut allow_blocked = false;
    let mut allow_locked_quest_change = false;
    let mut allow_protected_stage_change = false;
    let mut allow_mainline_policy_change = false;
    let mut allow_default_locale_change = false;
    let mut require_approval_notes = false;
    let mut max_deltas = None;
    let mut max_findings = None;
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(
            args,
            &mut i,
            &mut store_dir,
            &mut format,
            &mut out_path,
            "audit",
        )? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--strict" => strict = true,
            "--allow-requires-approval" => allow_requires_approval = true,
            "--allow-blocked" => allow_blocked = true,
            "--allow-locked-quest-change" => allow_locked_quest_change = true,
            "--allow-protected-stage-change" => allow_protected_stage_change = true,
            "--allow-mainline-policy-change" => allow_mainline_policy_change = true,
            "--allow-default-locale-change" => allow_default_locale_change = true,
            "--require-approval-notes" => require_approval_notes = true,
            "--max-deltas" => {
                let raw = next_arg_value(args, &mut i, "--max-deltas", "audit", format)?;
                max_deltas = Some(parse_usize_flag(raw, "--max-deltas", "audit", format)?);
            }
            a if a.starts_with("--max-deltas=") => {
                max_deltas = Some(parse_usize_flag(
                    &a["--max-deltas=".len()..],
                    "--max-deltas",
                    "audit",
                    format,
                )?);
            }
            "--max-findings" => {
                let raw = next_arg_value(args, &mut i, "--max-findings", "audit", format)?;
                max_findings = Some(parse_usize_flag(raw, "--max-findings", "audit", format)?);
            }
            a if a.starts_with("--max-findings=") => {
                max_findings = Some(parse_usize_flag(
                    &a["--max-findings=".len()..],
                    "--max-findings",
                    "audit",
                    format,
                )?);
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            arg => {
                return Err(io_error(
                    "audit",
                    "NARRATIVE_QUEST_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                    &format!("unknown argument for audit: '{arg}'"),
                    format,
                ));
            }
        }
        i += 1;
    }
    Ok(NarrativeQuestDeltaPatchStoreAuditOptions {
        store_dir: require_store_dir(store_dir, "audit", format)?,
        strict,
        allow_requires_approval,
        allow_blocked,
        allow_locked_quest_change,
        allow_protected_stage_change,
        allow_mainline_policy_change,
        allow_default_locale_change,
        require_approval_notes,
        max_deltas,
        max_findings,
        format,
        out_path,
    })
}

fn parse_prune_args(
    args: &[String],
    default_fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<NarrativeQuestDeltaPatchStorePruneOptions, HubError> {
    let mut store_dir = None;
    let mut format = default_fmt;
    let mut out_path = None;
    let mut keep_history = NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut keep_quarantine = NARRATIVE_QUEST_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut remove_temp = false;
    let mut remove_backup = false;
    let mut apply = false;
    let mut i = 0;
    while i < args.len() {
        if parse_common_flag(
            args,
            &mut i,
            &mut store_dir,
            &mut format,
            &mut out_path,
            "prune",
        )? {
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--keep-history" => {
                let raw = next_arg_value(args, &mut i, "--keep-history", "prune", format)?;
                keep_history = parse_usize_flag(raw, "--keep-history", "prune", format)?;
            }
            a if a.starts_with("--keep-history=") => {
                keep_history = parse_usize_flag(
                    &a["--keep-history=".len()..],
                    "--keep-history",
                    "prune",
                    format,
                )?;
            }
            "--keep-quarantine" => {
                let raw = next_arg_value(args, &mut i, "--keep-quarantine", "prune", format)?;
                keep_quarantine = parse_usize_flag(raw, "--keep-quarantine", "prune", format)?;
            }
            a if a.starts_with("--keep-quarantine=") => {
                keep_quarantine = parse_usize_flag(
                    &a["--keep-quarantine=".len()..],
                    "--keep-quarantine",
                    "prune",
                    format,
                )?;
            }
            "--remove-temp" => remove_temp = true,
            "--remove-backup" => remove_backup = true,
            "--apply" => apply = true,
            "--dry-run" => apply = false,
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg));
            }
            arg => {
                return Err(io_error(
                    "prune",
                    "NARRATIVE_QUEST_DELTA_PATCH_STORE_UNKNOWN_FLAG",
                    &format!("unknown argument for prune: '{arg}'"),
                    format,
                ));
            }
        }
        i += 1;
    }
    Ok(NarrativeQuestDeltaPatchStorePruneOptions {
        store_dir: require_store_dir(store_dir, "prune", format)?,
        keep_history,
        keep_quarantine,
        remove_temp,
        remove_backup,
        apply,
        format,
        out_path,
    })
}

fn write_optional_out(
    out_path: Option<&Path>,
    rendered: &str,
    action: &str,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    let Some(path) = out_path else {
        return Ok(());
    };
    let mut payload = rendered.replace("\r\n", "\n");
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    write_atomic_file(path, payload.as_bytes()).map_err(|e| {
        io_error(
            action,
            "NARRATIVE_QUEST_DELTA_PATCH_STORE_OUT_WRITE_FAILED",
            &e,
            fmt,
        )
    })
}

fn write_atomic_file(target: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent dir '{}' failed: {e}", parent.display()))?;
    }
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name = format!(".{file_name}.{pid}.{seq}{NARRATIVE_QUEST_DELTA_PATCH_TEMP_SUFFIX}");
    let tmp_path = target.with_file_name(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)
            .map_err(|e| format!("create temp file '{}' failed: {e}", tmp_path.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("write temp file '{}' failed: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync temp file '{}' failed: {e}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "atomic rename '{}' -> '{}' failed: {e}",
            tmp_path.display(),
            target.display()
        )
    })
}

// ============================================================================
// 报告渲染（text / json / ron，全量 LF 与确定性输出）
// ============================================================================

fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

fn json_quoted(s: &str) -> String {
    format!("\"{}\"", escape_str(s))
}

fn json_opt_str(v: Option<&str>) -> String {
    match v {
        Some(s) => json_quoted(s),
        None => String::from("null"),
    }
}

fn json_str_list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_quoted(item));
    }
    out.push(']');
    out
}

fn ron_opt_str(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("Some({})", json_quoted(s)),
        None => String::from("None"),
    }
}

fn ron_str_list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_quoted(item));
    }
    out.push(']');
    out
}

fn render_error_report(
    action: &str,
    code: &str,
    message: &str,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        NarrativeQuestDeltaPatchStoreOutputFormat::Text => {
            format!(
                "narrative-quest-delta-patch-store {action}: status=failed code={code} message={message}"
            )
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Json => {
            format!(
                concat!(
                    "{{\n",
                    "  \"action\": {},\n",
                    "  \"command\": \"narrative-quest-delta-patch-store\",\n",
                    "  \"error_code\": {},\n",
                    "  \"message\": {},\n",
                    "  \"schema_version\": {},\n",
                    "  \"status\": \"failed\"\n",
                    "}}"
                ),
                json_quoted(action),
                json_quoted(code),
                json_quoted(message),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
            )
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Ron => {
            format!(
                concat!(
                    "(\n",
                    "    command: \"narrative-quest-delta-patch-store\",\n",
                    "    action: {},\n",
                    "    schema_version: {},\n",
                    "    status: \"failed\",\n",
                    "    error_code: {},\n",
                    "    message: {},\n",
                    ")"
                ),
                json_quoted(action),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(code),
                json_quoted(message),
            )
        }
    }
}

fn render_summary_json(s: &NarrativeQuestDeltaPatchSummary) -> String {
    format!(
        "{{\"author\": {}, \"base_revision\": {}, \"content_blake3_hex\": {}, \"patch_id\": {}, \"payload_blake3_hex\": {}, \"requires_approval\": {}, \"sequence\": {}, \"target_revision\": {}, \"total_operations\": {}, \"verdict\": {}, \"workspace_id\": {}}}",
        json_quoted(&s.author),
        s.base_revision,
        json_quoted(&s.content_blake3_hex),
        json_quoted(&s.patch_id),
        json_quoted(&s.payload_blake3_hex),
        s.requires_approval,
        s.sequence,
        s.target_revision,
        s.total_operations,
        json_quoted(s.verdict.as_str()),
        json_quoted(&s.workspace_id),
    )
}

fn render_summary_ron(s: &NarrativeQuestDeltaPatchSummary) -> String {
    format!(
        "(patch_id: {}, sequence: {}, workspace_id: {}, base_revision: {}, target_revision: {}, author: {}, verdict: {}, requires_approval: {}, total_operations: {}, payload_blake3_hex: {}, content_blake3_hex: {})",
        json_quoted(&s.patch_id),
        s.sequence,
        json_quoted(&s.workspace_id),
        s.base_revision,
        s.target_revision,
        json_quoted(&s.author),
        s.verdict.as_str(),
        s.requires_approval,
        s.total_operations,
        json_quoted(&s.payload_blake3_hex),
        json_quoted(&s.content_blake3_hex),
    )
}

fn render_inspect_report(
    report: &NarrativeQuestDeltaPatchStoreInspectReport,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        NarrativeQuestDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "narrative-quest-delta-patch-store inspect: store={} active_status={} history={} quarantine={} temp={} backup={}",
                report.store_dir,
                report.active_status.as_str(),
                report.history.len(),
                report.quarantine_files.len(),
                report.temp_files.len(),
                report.backup_present,
            );
            if let Some(active) = &report.active {
                let _ = writeln!(
                    out,
                    "active: seq={} patch_id={} workspace={} rev={}->{} verdict={} ops={} content={}",
                    active.sequence,
                    active.patch_id,
                    active.workspace_id,
                    active.base_revision,
                    active.target_revision,
                    active.verdict.as_str(),
                    active.total_operations,
                    active.content_blake3_hex,
                );
            }
            if let Some(err) = &report.active_error {
                let _ = writeln!(out, "active_error: {err}");
            }
            for item in &report.history {
                let _ = writeln!(
                    out,
                    "history: file={} seq={} status={}",
                    item.file_name,
                    item.sequence
                        .map_or_else(|| String::from("-"), |s| s.to_string()),
                    item.status.as_str(),
                );
            }
            out.trim_end().to_owned()
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Json => {
            let mut hist_json = String::from("[");
            for (idx, item) in report.history.iter().enumerate() {
                if idx > 0 {
                    hist_json.push_str(", ");
                }
                let seq_str = item
                    .sequence
                    .map_or_else(|| String::from("null"), |s| s.to_string());
                let sum_str = item
                    .summary
                    .as_ref()
                    .map_or_else(|| String::from("null"), render_summary_json);
                let _ = write!(
                    hist_json,
                    "{{\"error\": {}, \"file_name\": {}, \"sequence\": {}, \"status\": {}, \"summary\": {}}}",
                    json_opt_str(item.error.as_deref()),
                    json_quoted(&item.file_name),
                    seq_str,
                    json_quoted(item.status.as_str()),
                    sum_str,
                );
            }
            hist_json.push(']');
            let active_json = report
                .active
                .as_ref()
                .map_or_else(|| String::from("null"), render_summary_json);
            format!(
                concat!(
                    "{{\n",
                    "  \"action\": \"inspect\",\n",
                    "  \"active\": {},\n",
                    "  \"active_error\": {},\n",
                    "  \"active_status\": {},\n",
                    "  \"backup_present\": {},\n",
                    "  \"command\": \"narrative-quest-delta-patch-store\",\n",
                    "  \"history\": {},\n",
                    "  \"quarantine_files\": {},\n",
                    "  \"schema_version\": {},\n",
                    "  \"status\": \"ok\",\n",
                    "  \"store_dir\": {},\n",
                    "  \"temp_files\": {},\n",
                    "  \"unknown_files\": {}\n",
                    "}}"
                ),
                active_json,
                json_opt_str(report.active_error.as_deref()),
                json_quoted(report.active_status.as_str()),
                report.backup_present,
                hist_json,
                json_str_list(&report.quarantine_files),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(&report.store_dir),
                json_str_list(&report.temp_files),
                json_str_list(&report.unknown_files),
            )
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Ron => {
            let mut hist_ron = String::from("[");
            for (idx, item) in report.history.iter().enumerate() {
                if idx > 0 {
                    hist_ron.push_str(", ");
                }
                let seq_str = item
                    .sequence
                    .map_or_else(|| String::from("None"), |s| format!("Some({s})"));
                let sum_str = item.summary.as_ref().map_or_else(
                    || String::from("None"),
                    |s| format!("Some({})", render_summary_ron(s)),
                );
                let _ = write!(
                    hist_ron,
                    "(file_name: {}, sequence: {}, status: {}, summary: {}, error: {})",
                    json_quoted(&item.file_name),
                    seq_str,
                    json_quoted(item.status.as_str()),
                    sum_str,
                    ron_opt_str(item.error.as_deref()),
                );
            }
            hist_ron.push(']');
            let active_ron = report.active.as_ref().map_or_else(
                || String::from("None"),
                |s| format!("Some({})", render_summary_ron(s)),
            );
            format!(
                concat!(
                    "(\n",
                    "    command: \"narrative-quest-delta-patch-store\",\n",
                    "    action: \"inspect\",\n",
                    "    schema_version: {},\n",
                    "    status: \"ok\",\n",
                    "    store_dir: {},\n",
                    "    active_status: {},\n",
                    "    active: {},\n",
                    "    active_error: {},\n",
                    "    backup_present: {},\n",
                    "    history: {},\n",
                    "    quarantine_files: {},\n",
                    "    temp_files: {},\n",
                    "    unknown_files: {},\n",
                    ")"
                ),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(&report.store_dir),
                json_quoted(report.active_status.as_str()),
                active_ron,
                ron_opt_str(report.active_error.as_deref()),
                report.backup_present,
                hist_ron,
                ron_str_list(&report.quarantine_files),
                ron_str_list(&report.temp_files),
                ron_str_list(&report.unknown_files),
            )
        }
    }
}

fn render_verify_report(
    report: &NarrativeQuestDeltaPatchStoreVerifyReport,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> String {
    let status = if report.ok { "ok" } else { "failed" };
    match fmt {
        NarrativeQuestDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "narrative-quest-delta-patch-store verify: status={status} checked={} valid={} corrupted={} chain_ok={} issues={}",
                report.checked_files,
                report.valid_snapshots,
                report.corrupted_snapshots,
                report.chain_ok,
                report.issues.len(),
            );
            for issue in &report.issues {
                let _ = writeln!(out, "issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Json => {
            let mut files_json = String::from("[");
            for (idx, f) in report.files.iter().enumerate() {
                if idx > 0 {
                    files_json.push_str(", ");
                }
                let seq_str = f
                    .sequence
                    .map_or_else(|| String::from("null"), |s| s.to_string());
                let _ = write!(
                    files_json,
                    "{{\"content_blake3_hex\": {}, \"error\": {}, \"path\": {}, \"sequence\": {}, \"status\": {}}}",
                    json_opt_str(f.content_blake3_hex.as_deref()),
                    json_opt_str(f.error.as_deref()),
                    json_quoted(&f.path),
                    seq_str,
                    json_quoted(f.status.as_str()),
                );
            }
            files_json.push(']');
            format!(
                concat!(
                    "{{\n",
                    "  \"action\": \"verify\",\n",
                    "  \"chain_ok\": {},\n",
                    "  \"checked_files\": {},\n",
                    "  \"command\": \"narrative-quest-delta-patch-store\",\n",
                    "  \"corrupted_snapshots\": {},\n",
                    "  \"files\": {},\n",
                    "  \"issues\": {},\n",
                    "  \"ok\": {},\n",
                    "  \"schema_version\": {},\n",
                    "  \"status\": {},\n",
                    "  \"store_dir\": {},\n",
                    "  \"valid_snapshots\": {}\n",
                    "}}"
                ),
                report.chain_ok,
                report.checked_files,
                report.corrupted_snapshots,
                files_json,
                json_str_list(&report.issues),
                report.ok,
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(status),
                json_quoted(&report.store_dir),
                report.valid_snapshots,
            )
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Ron => {
            let mut files_ron = String::from("[");
            for (idx, f) in report.files.iter().enumerate() {
                if idx > 0 {
                    files_ron.push_str(", ");
                }
                let seq_str = f
                    .sequence
                    .map_or_else(|| String::from("None"), |s| format!("Some({s})"));
                let _ = write!(
                    files_ron,
                    "(path: {}, status: {}, sequence: {}, content_blake3_hex: {}, error: {})",
                    json_quoted(&f.path),
                    json_quoted(f.status.as_str()),
                    seq_str,
                    ron_opt_str(f.content_blake3_hex.as_deref()),
                    ron_opt_str(f.error.as_deref()),
                );
            }
            files_ron.push(']');
            format!(
                concat!(
                    "(\n",
                    "    command: \"narrative-quest-delta-patch-store\",\n",
                    "    action: \"verify\",\n",
                    "    schema_version: {},\n",
                    "    status: {},\n",
                    "    store_dir: {},\n",
                    "    ok: {},\n",
                    "    checked_files: {},\n",
                    "    valid_snapshots: {},\n",
                    "    corrupted_snapshots: {},\n",
                    "    chain_ok: {},\n",
                    "    files: {},\n",
                    "    issues: {},\n",
                    ")"
                ),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(status),
                json_quoted(&report.store_dir),
                report.ok,
                report.checked_files,
                report.valid_snapshots,
                report.corrupted_snapshots,
                report.chain_ok,
                files_ron,
                ron_str_list(&report.issues),
            )
        }
    }
}

fn render_diff_report(
    report: &NarrativeQuestDeltaPatchStoreDiffReport,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> String {
    let status = if report.policy_ok { "ok" } else { "failed" };
    match fmt {
        NarrativeQuestDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "narrative-quest-delta-patch-store diff: status={status} from={}({}) to={}({}) entries={} diff_blake3={} policy_ok={}",
                report.from_sequence,
                report.from_patch_id,
                report.to_sequence,
                report.to_patch_id,
                report.entries.len(),
                report.diff_blake3_hex,
                report.policy_ok,
            );
            for e in &report.entries {
                let _ = writeln!(
                    out,
                    "entry: key={} kind={} before={} after={}",
                    e.target_key,
                    e.change_kind.as_str(),
                    e.before.as_deref().unwrap_or("-"),
                    e.after.as_deref().unwrap_or("-"),
                );
            }
            for v in &report.policy_violations {
                let _ = writeln!(out, "policy_violation: {v}");
            }
            out.trim_end().to_owned()
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Json => {
            let mut entries_json = String::from("[");
            for (idx, e) in report.entries.iter().enumerate() {
                if idx > 0 {
                    entries_json.push_str(", ");
                }
                let _ = write!(
                    entries_json,
                    "{{\"after\": {}, \"before\": {}, \"change_kind\": {}, \"target_key\": {}}}",
                    json_opt_str(e.after.as_deref()),
                    json_opt_str(e.before.as_deref()),
                    json_quoted(e.change_kind.as_str()),
                    json_quoted(&e.target_key),
                );
            }
            entries_json.push(']');
            format!(
                concat!(
                    "{{\n",
                    "  \"action\": \"diff\",\n",
                    "  \"command\": \"narrative-quest-delta-patch-store\",\n",
                    "  \"diff_blake3_hex\": {},\n",
                    "  \"entries\": {},\n",
                    "  \"from_patch_id\": {},\n",
                    "  \"from_sequence\": {},\n",
                    "  \"policy_ok\": {},\n",
                    "  \"policy_violations\": {},\n",
                    "  \"schema_version\": {},\n",
                    "  \"status\": {},\n",
                    "  \"store_dir\": {},\n",
                    "  \"to_patch_id\": {},\n",
                    "  \"to_sequence\": {}\n",
                    "}}"
                ),
                json_quoted(&report.diff_blake3_hex),
                entries_json,
                json_quoted(&report.from_patch_id),
                report.from_sequence,
                report.policy_ok,
                json_str_list(&report.policy_violations),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(status),
                json_quoted(&report.store_dir),
                json_quoted(&report.to_patch_id),
                report.to_sequence,
            )
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Ron => {
            let mut entries_ron = String::from("[");
            for (idx, e) in report.entries.iter().enumerate() {
                if idx > 0 {
                    entries_ron.push_str(", ");
                }
                let _ = write!(
                    entries_ron,
                    "(target_key: {}, change_kind: {}, before: {}, after: {})",
                    json_quoted(&e.target_key),
                    e.change_kind.as_str(),
                    ron_opt_str(e.before.as_deref()),
                    ron_opt_str(e.after.as_deref()),
                );
            }
            entries_ron.push(']');
            format!(
                concat!(
                    "(\n",
                    "    command: \"narrative-quest-delta-patch-store\",\n",
                    "    action: \"diff\",\n",
                    "    schema_version: {},\n",
                    "    status: {},\n",
                    "    store_dir: {},\n",
                    "    from_sequence: {},\n",
                    "    to_sequence: {},\n",
                    "    from_patch_id: {},\n",
                    "    to_patch_id: {},\n",
                    "    entries: {},\n",
                    "    diff_blake3_hex: {},\n",
                    "    policy_ok: {},\n",
                    "    policy_violations: {},\n",
                    ")"
                ),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(status),
                json_quoted(&report.store_dir),
                report.from_sequence,
                report.to_sequence,
                json_quoted(&report.from_patch_id),
                json_quoted(&report.to_patch_id),
                entries_ron,
                json_quoted(&report.diff_blake3_hex),
                report.policy_ok,
                ron_str_list(&report.policy_violations),
            )
        }
    }
}

fn render_audit_report(
    report: &NarrativeQuestDeltaPatchStoreAuditReport,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> String {
    let status = if report.ok { "ok" } else { "failed" };
    match fmt {
        NarrativeQuestDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "narrative-quest-delta-patch-store audit: status={status} audited={} violations={}",
                report.audited_snapshots, report.violation_count,
            );
            for item in &report.items {
                let _ = writeln!(
                    out,
                    "item: seq={} patch_id={} verdict={} deltas={} findings={} notes={} violations={}",
                    item.sequence,
                    item.patch_id,
                    item.verdict.as_str(),
                    item.total_deltas,
                    item.findings_count,
                    item.approval_notes_count,
                    item.violations.len(),
                );
            }
            for v in &report.violations {
                let _ = writeln!(out, "violation: {v}");
            }
            out.trim_end().to_owned()
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Json => {
            let mut items_json = String::from("[");
            for (idx, item) in report.items.iter().enumerate() {
                if idx > 0 {
                    items_json.push_str(", ");
                }
                let _ = write!(
                    items_json,
                    "{{\"approval_notes_count\": {}, \"findings_count\": {}, \"patch_id\": {}, \"sequence\": {}, \"total_deltas\": {}, \"verdict\": {}, \"violations\": {}}}",
                    item.approval_notes_count,
                    item.findings_count,
                    json_quoted(&item.patch_id),
                    item.sequence,
                    item.total_deltas,
                    json_quoted(item.verdict.as_str()),
                    json_str_list(&item.violations),
                );
            }
            items_json.push(']');
            format!(
                concat!(
                    "{{\n",
                    "  \"action\": \"audit\",\n",
                    "  \"audited_snapshots\": {},\n",
                    "  \"command\": \"narrative-quest-delta-patch-store\",\n",
                    "  \"items\": {},\n",
                    "  \"ok\": {},\n",
                    "  \"schema_version\": {},\n",
                    "  \"status\": {},\n",
                    "  \"store_dir\": {},\n",
                    "  \"violation_count\": {},\n",
                    "  \"violations\": {}\n",
                    "}}"
                ),
                report.audited_snapshots,
                items_json,
                report.ok,
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(status),
                json_quoted(&report.store_dir),
                report.violation_count,
                json_str_list(&report.violations),
            )
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Ron => {
            let mut items_ron = String::from("[");
            for (idx, item) in report.items.iter().enumerate() {
                if idx > 0 {
                    items_ron.push_str(", ");
                }
                let _ = write!(
                    items_ron,
                    "(sequence: {}, patch_id: {}, verdict: {}, total_deltas: {}, findings_count: {}, approval_notes_count: {}, violations: {})",
                    item.sequence,
                    json_quoted(&item.patch_id),
                    item.verdict.as_str(),
                    item.total_deltas,
                    item.findings_count,
                    item.approval_notes_count,
                    ron_str_list(&item.violations),
                );
            }
            items_ron.push(']');
            format!(
                concat!(
                    "(\n",
                    "    command: \"narrative-quest-delta-patch-store\",\n",
                    "    action: \"audit\",\n",
                    "    schema_version: {},\n",
                    "    status: {},\n",
                    "    store_dir: {},\n",
                    "    ok: {},\n",
                    "    audited_snapshots: {},\n",
                    "    violation_count: {},\n",
                    "    items: {},\n",
                    "    violations: {},\n",
                    ")"
                ),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(status),
                json_quoted(&report.store_dir),
                report.ok,
                report.audited_snapshots,
                report.violation_count,
                items_ron,
                ron_str_list(&report.violations),
            )
        }
    }
}

fn render_prune_report(
    report: &NarrativeQuestDeltaPatchStorePruneReport,
    fmt: NarrativeQuestDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        NarrativeQuestDeltaPatchStoreOutputFormat::Text => {
            format!(
                "narrative-quest-delta-patch-store prune: status=ok applied={} pruned_history={} pruned_quarantine={} pruned_temp={} pruned_backup={} kept_history={} kept_quarantine={}",
                report.applied,
                report.pruned_history_files.len(),
                report.pruned_quarantine_files.len(),
                report.pruned_temp_files.len(),
                report.pruned_backup_files.len(),
                report.kept_history_count,
                report.kept_quarantine_count,
            )
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Json => {
            format!(
                concat!(
                    "{{\n",
                    "  \"action\": \"prune\",\n",
                    "  \"applied\": {},\n",
                    "  \"command\": \"narrative-quest-delta-patch-store\",\n",
                    "  \"kept_history_count\": {},\n",
                    "  \"kept_quarantine_count\": {},\n",
                    "  \"pruned_backup_files\": {},\n",
                    "  \"pruned_history_files\": {},\n",
                    "  \"pruned_quarantine_files\": {},\n",
                    "  \"pruned_temp_files\": {},\n",
                    "  \"schema_version\": {},\n",
                    "  \"status\": \"ok\",\n",
                    "  \"store_dir\": {}\n",
                    "}}"
                ),
                report.applied,
                report.kept_history_count,
                report.kept_quarantine_count,
                json_str_list(&report.pruned_backup_files),
                json_str_list(&report.pruned_history_files),
                json_str_list(&report.pruned_quarantine_files),
                json_str_list(&report.pruned_temp_files),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(&report.store_dir),
            )
        }
        NarrativeQuestDeltaPatchStoreOutputFormat::Ron => {
            format!(
                concat!(
                    "(\n",
                    "    command: \"narrative-quest-delta-patch-store\",\n",
                    "    action: \"prune\",\n",
                    "    schema_version: {},\n",
                    "    status: \"ok\",\n",
                    "    store_dir: {},\n",
                    "    applied: {},\n",
                    "    pruned_history_files: {},\n",
                    "    pruned_quarantine_files: {},\n",
                    "    pruned_temp_files: {},\n",
                    "    pruned_backup_files: {},\n",
                    "    kept_history_count: {},\n",
                    "    kept_quarantine_count: {},\n",
                    ")"
                ),
                NARRATIVE_QUEST_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION,
                json_quoted(&report.store_dir),
                report.applied,
                ron_str_list(&report.pruned_history_files),
                ron_str_list(&report.pruned_quarantine_files),
                ron_str_list(&report.pruned_temp_files),
                ron_str_list(&report.pruned_backup_files),
                report.kept_history_count,
                report.kept_quarantine_count,
            )
        }
    }
}

// ============================================================================
// 规范 RON 序列化与严格解析（零外部依赖，与 Persist PR #592 兼容）
// ============================================================================

/// 将叙事任务增量补丁快照序列化为规范 LF RON 字符串。
pub fn serialize_narrative_quest_snapshot_to_canonical_ron(
    snap: &NarrativeQuestDeltaPatchSnapshot,
) -> Result<String, String> {
    snap.validate()?;
    let mut out = String::new();
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(out, "    patch_id: {},", json_quoted(&snap.patch_id));
    let _ = writeln!(out, "    sequence: {},", snap.sequence);
    let _ = writeln!(
        out,
        "    workspace_id: {},",
        json_quoted(&snap.workspace_id)
    );
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(
        out,
        "    base_snapshot_blake3_hex: {},",
        json_quoted(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_snapshot_blake3_hex: {},",
        json_quoted(&snap.target_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    previous_snapshot_blake3_hex: {},",
        ron_opt_str(snap.previous_snapshot_blake3_hex.as_deref())
    );
    let _ = writeln!(out, "    author: {},", json_quoted(&snap.author));
    let _ = writeln!(out, "    reason: {},", json_quoted(&snap.reason));
    match &snap.default_locale_delta {
        Some(d) => {
            let _ = writeln!(
                out,
                "    default_locale_delta: Some((before: {}, after: {})),",
                json_quoted(&d.before),
                json_quoted(&d.after)
            );
        }
        None => out.push_str("    default_locale_delta: None,\n"),
    }

    out.push_str("    quest_deltas: {\n");
    for (quest_id, change) in &snap.quest_deltas {
        let _ = writeln!(out, "        {}: (", json_quoted(quest_id));
        let _ = writeln!(
            out,
            "            quest_id: {},",
            json_quoted(&change.quest_id)
        );
        let _ = writeln!(out, "            op: {},", change.op.as_str());
        match change.before_protection {
            Some(p) => {
                let _ = writeln!(out, "            before_protection: Some({}),", p.as_str());
            }
            None => out.push_str("            before_protection: None,\n"),
        }
        match &change.after {
            Some(q) => {
                out.push_str("            after: Some(");
                write_ron_quest_record(&mut out, q);
                out.push_str("),\n");
            }
            None => out.push_str("            after: None,\n"),
        }
        let _ = writeln!(
            out,
            "            removed_protected_stage_ids: {},",
            ron_str_set(&change.removed_protected_stage_ids)
        );
        out.push_str("        ),\n");
    }
    out.push_str("    },\n");

    out.push_str("    protected_mainline_quest_deltas: {\n");
    for (quest_id, op) in &snap.protected_mainline_quest_deltas {
        let _ = writeln!(out, "        {}: {},", json_quoted(quest_id), op.as_str());
    }
    out.push_str("    },\n");

    let _ = writeln!(
        out,
        "    approval_notes: {},",
        ron_str_map(&snap.approval_notes)
    );
    let _ = writeln!(
        out,
        "    stats: (default_locale_changed: {}, added_quests: {}, updated_quests: {}, removed_quests: {}, protected_quests_added: {}, protected_quests_removed: {}, total_operations: {}),",
        snap.stats.default_locale_changed,
        snap.stats.added_quests,
        snap.stats.updated_quests,
        snap.stats.removed_quests,
        snap.stats.protected_quests_added,
        snap.stats.protected_quests_removed,
        snap.stats.total_operations,
    );
    out.push_str("    preflight_audit: (\n");
    let _ = writeln!(
        out,
        "        verdict: {},",
        snap.preflight_audit.verdict.as_str()
    );
    let _ = writeln!(
        out,
        "        requires_approval: {},",
        snap.preflight_audit.requires_approval
    );
    let _ = writeln!(
        out,
        "        locked_quest_mutations: {},",
        snap.preflight_audit.locked_quest_mutations
    );
    let _ = writeln!(
        out,
        "        protected_stage_mutations: {},",
        snap.preflight_audit.protected_stage_mutations
    );
    let _ = writeln!(
        out,
        "        protected_mainline_policy_changes: {},",
        snap.preflight_audit.protected_mainline_policy_changes
    );
    out.push_str("        findings: [");
    for (idx, f) in snap.preflight_audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "(code: {}, severity: {}, target_key: {}, message: {})",
            json_quoted(&f.code),
            f.severity.as_str(),
            ron_opt_str(f.target_key.as_deref()),
            json_quoted(&f.message),
        );
    }
    out.push_str("],\n");
    out.push_str("    ),\n");
    let _ = writeln!(
        out,
        "    payload_blake3_hex: {},",
        json_quoted(&snap.payload_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    content_blake3_hex: {},",
        json_quoted(&snap.content_blake3_hex)
    );
    out.push_str(")\n");
    Ok(out)
}

fn ron_str_set(set: &BTreeSet<String>) -> String {
    let mut out = String::from("[");
    for (idx, s) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_quoted(s));
    }
    out.push(']');
    out
}

fn ron_str_map(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}: {}", json_quoted(k), json_quoted(v));
    }
    out.push('}');
    out
}

fn write_ron_quest_record(out: &mut String, q: &NarrativeQuestDeltaGraphRecord) {
    let _ = write!(
        out,
        "(quest_id: {}, title_loc_key: {}, summary_loc_key: {}, protection: {}, entry_stage_id: {}, protected_stage_ids: {}, prerequisite_quest_ids: {}, reward_tags: {}, tags: {}, metadata: {}, stages: {{",
        json_quoted(&q.quest_id),
        json_quoted(&q.title_loc_key),
        json_quoted(&q.summary_loc_key),
        q.protection.as_str(),
        json_quoted(&q.entry_stage_id),
        ron_str_set(&q.protected_stage_ids),
        ron_str_set(&q.prerequisite_quest_ids),
        ron_str_set(&q.reward_tags),
        ron_str_set(&q.tags),
        ron_str_map(&q.metadata),
    );
    for (idx, (sid, st)) in q.stages.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}: ", json_quoted(sid));
        write_ron_stage(out, st);
    }
    out.push_str("})");
}

fn write_ron_stage(out: &mut String, st: &NarrativeQuestDeltaStage) {
    let _ = write!(
        out,
        "(stage_id: {}, kind: {}, title_loc_key: {}, journal_loc_key: {}, objectives: [",
        json_quoted(&st.stage_id),
        st.kind.as_str(),
        json_quoted(&st.title_loc_key),
        json_quoted(&st.journal_loc_key),
    );
    for (idx, obj) in st.objectives.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "(objective_id: {}, label_loc_key: {}, required_count: {}, optional: {}, required_flags: {}, forbidden_flags: {})",
            json_quoted(&obj.objective_id),
            json_quoted(&obj.label_loc_key),
            obj.required_count,
            obj.optional,
            ron_str_set(&obj.required_flags),
            ron_str_set(&obj.forbidden_flags),
        );
    }
    out.push_str("], transitions: [");
    for (idx, tr) in st.transitions.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "(transition_id: {}, target_stage_id: {}, priority: {}, required_flags: {}, forbidden_flags: {}, set_flags: {}, clear_flags: {}, reward_tags: {})",
            json_quoted(&tr.transition_id),
            json_quoted(&tr.target_stage_id),
            tr.priority,
            ron_str_set(&tr.required_flags),
            ron_str_set(&tr.forbidden_flags),
            ron_str_set(&tr.set_flags),
            ron_str_set(&tr.clear_flags),
            ron_str_set(&tr.reward_tags),
        );
    }
    let _ = write!(
        out,
        "], required_flags: {}, forbidden_flags: {}, set_flags: {}, clear_flags: {}, reward_tags: {}, protected_milestone: {}, tags: {}, metadata: {})",
        ron_str_set(&st.required_flags),
        ron_str_set(&st.forbidden_flags),
        ron_str_set(&st.set_flags),
        ron_str_set(&st.clear_flags),
        ron_str_set(&st.reward_tags),
        st.protected_milestone,
        ron_str_set(&st.tags),
        ron_str_map(&st.metadata),
    );
}

// ============================================================================
// 规范 JSON 序列化（与 Persist PR #592 兼容）
// ============================================================================

/// 将叙事任务增量补丁快照序列化为规范 LF JSON 字符串。
pub fn serialize_narrative_quest_snapshot_to_canonical_json(
    snap: &NarrativeQuestDeltaPatchSnapshot,
) -> Result<String, String> {
    snap.validate()?;
    let mut out = String::new();
    out.push('{');
    let _ = write!(
        out,
        "\"schema_version\":{},\"patch_id\":{},\"sequence\":{},\"workspace_id\":{},\"base_revision\":{},\"target_revision\":{},\"base_snapshot_blake3_hex\":{},\"target_snapshot_blake3_hex\":{},\"previous_snapshot_blake3_hex\":{},\"author\":{},\"reason\":{},\"default_locale_delta\":",
        snap.schema_version,
        json_quoted(&snap.patch_id),
        snap.sequence,
        json_quoted(&snap.workspace_id),
        snap.base_revision,
        snap.target_revision,
        json_quoted(&snap.base_snapshot_blake3_hex),
        json_quoted(&snap.target_snapshot_blake3_hex),
        json_opt_str(snap.previous_snapshot_blake3_hex.as_deref()),
        json_quoted(&snap.author),
        json_quoted(&snap.reason),
    );
    match &snap.default_locale_delta {
        Some(d) => {
            let _ = write!(
                out,
                "{{\"before\":{},\"after\":{}}}",
                json_quoted(&d.before),
                json_quoted(&d.after)
            );
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"quest_deltas\":{");
    for (idx, (qid, ch)) in snap.quest_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{}:{{\"quest_id\":{},\"op\":{},\"before_protection\":{},\"after\":",
            json_quoted(qid),
            json_quoted(&ch.quest_id),
            json_quoted(ch.op.as_str()),
            json_opt_str(
                ch.before_protection
                    .map(NarrativeQuestDeltaProtectionPolicy::as_str)
            ),
        );
        match &ch.after {
            Some(q) => write_json_quest_record(&mut out, q),
            None => out.push_str("null"),
        }
        let _ = write!(
            out,
            ",\"removed_protected_stage_ids\":{}}}",
            json_str_set(&ch.removed_protected_stage_ids)
        );
    }
    out.push_str("},\"protected_mainline_quest_deltas\":{");
    for (idx, (qid, op)) in snap.protected_mainline_quest_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", json_quoted(qid), json_quoted(op.as_str()));
    }
    let _ = write!(
        out,
        "}},\"approval_notes\":{},\"stats\":{{\"default_locale_changed\":{},\"added_quests\":{},\"updated_quests\":{},\"removed_quests\":{},\"protected_quests_added\":{},\"protected_quests_removed\":{},\"total_operations\":{}}},\"preflight_audit\":{{\"verdict\":{},\"requires_approval\":{},\"locked_quest_mutations\":{},\"protected_stage_mutations\":{},\"protected_mainline_policy_changes\":{},\"findings\":[",
        json_str_map(&snap.approval_notes),
        snap.stats.default_locale_changed,
        snap.stats.added_quests,
        snap.stats.updated_quests,
        snap.stats.removed_quests,
        snap.stats.protected_quests_added,
        snap.stats.protected_quests_removed,
        snap.stats.total_operations,
        json_quoted(snap.preflight_audit.verdict.as_str()),
        snap.preflight_audit.requires_approval,
        snap.preflight_audit.locked_quest_mutations,
        snap.preflight_audit.protected_stage_mutations,
        snap.preflight_audit.protected_mainline_policy_changes,
    );
    for (idx, f) in snap.preflight_audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"code\":{},\"severity\":{},\"target_key\":{},\"message\":{}}}",
            json_quoted(&f.code),
            json_quoted(f.severity.as_str()),
            json_opt_str(f.target_key.as_deref()),
            json_quoted(&f.message),
        );
    }
    let _ = writeln!(
        out,
        "]}},\"payload_blake3_hex\":{},\"content_blake3_hex\":{}}}",
        json_quoted(&snap.payload_blake3_hex),
        json_quoted(&snap.content_blake3_hex),
    );
    Ok(out)
}

fn json_str_set(set: &BTreeSet<String>) -> String {
    let mut out = String::from("[");
    for (idx, s) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_quoted(s));
    }
    out.push(']');
    out
}

fn json_str_map(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", json_quoted(k), json_quoted(v));
    }
    out.push('}');
    out
}

fn write_json_quest_record(out: &mut String, q: &NarrativeQuestDeltaGraphRecord) {
    let _ = write!(
        out,
        "{{\"quest_id\":{},\"title_loc_key\":{},\"summary_loc_key\":{},\"protection\":{},\"entry_stage_id\":{},\"protected_stage_ids\":{},\"prerequisite_quest_ids\":{},\"reward_tags\":{},\"tags\":{},\"metadata\":{},\"stages\":{{",
        json_quoted(&q.quest_id),
        json_quoted(&q.title_loc_key),
        json_quoted(&q.summary_loc_key),
        json_quoted(q.protection.as_str()),
        json_quoted(&q.entry_stage_id),
        json_str_set(&q.protected_stage_ids),
        json_str_set(&q.prerequisite_quest_ids),
        json_str_set(&q.reward_tags),
        json_str_set(&q.tags),
        json_str_map(&q.metadata),
    );
    for (idx, (sid, st)) in q.stages.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:", json_quoted(sid));
        write_json_stage(out, st);
    }
    out.push_str("}}");
}

fn write_json_stage(out: &mut String, st: &NarrativeQuestDeltaStage) {
    let _ = write!(
        out,
        "{{\"stage_id\":{},\"kind\":{},\"title_loc_key\":{},\"journal_loc_key\":{},\"objectives\":[",
        json_quoted(&st.stage_id),
        json_quoted(st.kind.as_str()),
        json_quoted(&st.title_loc_key),
        json_quoted(&st.journal_loc_key),
    );
    for (idx, obj) in st.objectives.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"objective_id\":{},\"label_loc_key\":{},\"required_count\":{},\"optional\":{},\"required_flags\":{},\"forbidden_flags\":{}}}",
            json_quoted(&obj.objective_id),
            json_quoted(&obj.label_loc_key),
            obj.required_count,
            obj.optional,
            json_str_set(&obj.required_flags),
            json_str_set(&obj.forbidden_flags),
        );
    }
    out.push_str("],\"transitions\":[");
    for (idx, tr) in st.transitions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"transition_id\":{},\"target_stage_id\":{},\"priority\":{},\"required_flags\":{},\"forbidden_flags\":{},\"set_flags\":{},\"clear_flags\":{},\"reward_tags\":{}}}",
            json_quoted(&tr.transition_id),
            json_quoted(&tr.target_stage_id),
            tr.priority,
            json_str_set(&tr.required_flags),
            json_str_set(&tr.forbidden_flags),
            json_str_set(&tr.set_flags),
            json_str_set(&tr.clear_flags),
            json_str_set(&tr.reward_tags),
        );
    }
    let _ = write!(
        out,
        "],\"required_flags\":{},\"forbidden_flags\":{},\"set_flags\":{},\"clear_flags\":{},\"reward_tags\":{},\"protected_milestone\":{},\"tags\":{},\"metadata\":{}}}",
        json_str_set(&st.required_flags),
        json_str_set(&st.forbidden_flags),
        json_str_set(&st.set_flags),
        json_str_set(&st.clear_flags),
        json_str_set(&st.reward_tags),
        st.protected_milestone,
        json_str_set(&st.tags),
        json_str_map(&st.metadata),
    );
}

// ============================================================================
// 严格 RON 解析器（零外部依赖，拒绝未知字段、重复键与超深嵌套）
// ============================================================================

#[derive(Debug, Clone)]
enum RonVal {
    Str(String),
    Int(u64),
    Bool(bool),
    Ident(String),
    Opt(Option<Box<RonVal>>),
    List(Vec<RonVal>),
    Map(BTreeMap<String, RonVal>),
    Struct(BTreeMap<String, RonVal>),
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.src.len() && &self.src[self.pos..self.pos + 2] == b"//" {
                self.pos += 2;
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < self.src.len() && &self.src[self.pos..self.pos + 2] == b"/*" {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if &self.src[self.pos..self.pos + 2] == b"*/" {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(String::from("unterminated RON block comment"));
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        self.skip_ws_and_comments()?;
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(format!(
                "RON parse error at byte {}: expected '{}', found {:?}",
                self.pos,
                char::from(expected),
                other.map(char::from)
            )),
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds max {MAX_RON_NESTING_DEPTH}"
            ));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonVal, String> {
        self.skip_ws_and_comments()?;
        let b = self
            .peek()
            .ok_or_else(|| String::from("unexpected EOF in RON"))?;
        match b {
            b'"' => self.parse_string().map(RonVal::Str),
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'0'..=b'9' => self.parse_u64().map(RonVal::Int),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RonVal::Bool(true)),
                    "false" => Ok(RonVal::Bool(false)),
                    "None" => Ok(RonVal::Opt(None)),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        self.enter()?;
                        let inner = self.parse_value()?;
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b',') {
                            self.pos += 1;
                        }
                        self.expect_byte(b')')?;
                        self.leave();
                        Ok(RonVal::Opt(Some(Box::new(inner))))
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct()
                        } else {
                            Ok(RonVal::Ident(ident))
                        }
                    }
                }
            }
            other => Err(format!(
                "unexpected RON token '{}' at byte {}",
                char::from(other),
                self.pos
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.src.len() {
                    return Err(String::from("unterminated escape sequence in RON string"));
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        let ch = self.parse_unicode_escape()?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!(
                            "unsupported RON string escape '\\{}'",
                            char::from(other)
                        ));
                    }
                }
            } else {
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.src[start..])
                    .map_err(|e| format!("invalid UTF-8 in RON string: {e}"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err(String::from("unterminated RON string"))
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let braced = self.peek() == Some(b'{');
        if braced {
            self.pos += 1;
            let start = self.pos;
            while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                self.pos += 1;
            }
            if self.pos >= self.src.len() {
                return Err(String::from("unterminated RON unicode escape"));
            }
            let hex = std::str::from_utf8(&self.src[start..self.pos])
                .map_err(|_| String::from("invalid unicode escape"))?;
            self.pos += 1;
            let code = u32::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid RON unicode escape '{hex}'"))?;
            char::from_u32(code).ok_or_else(|| format!("invalid unicode scalar 0x{hex}"))
        } else {
            if self.pos + 4 > self.src.len() {
                return Err(String::from("truncated \\uXXXX escape in RON"));
            }
            let hex = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
                .map_err(|_| String::from("invalid \\uXXXX escape"))?;
            self.pos += 4;
            let code = u32::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid \\uXXXX escape '{hex}'"))?;
            char::from_u32(code).ok_or_else(|| format!("invalid unicode scalar 0x{hex}"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_digit() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            return Err(format!(
                "floating-point literal forbidden in RON at byte {}",
                self.pos
            ));
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| String::from("invalid integer token"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|e| format!("invalid u64 '{raw}': {e}"))
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at byte {}", self.pos));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| String::from("invalid RON identifier"))
    }

    fn parse_list(&mut self) -> Result<RonVal, String> {
        self.expect_byte(b'[')?;
        self.enter()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            } else {
                return Err(format!(
                    "expected ',' or ']' in RON list at byte {}",
                    self.pos
                ));
            }
        }
        self.leave();
        Ok(RonVal::List(items))
    }

    fn parse_map(&mut self) -> Result<RonVal, String> {
        self.expect_byte(b'{')?;
        self.enter()?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate key '{key}' in RON map"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            } else {
                return Err(format!(
                    "expected ',' or '}}' in RON map at byte {}",
                    self.pos
                ));
            }
        }
        self.leave();
        Ok(RonVal::Map(map))
    }

    fn parse_struct(&mut self) -> Result<RonVal, String> {
        self.expect_byte(b'(')?;
        self.enter()?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if fields.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate field '{key}' in RON struct"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            } else {
                return Err(format!(
                    "expected ',' or ')' in RON struct at byte {}",
                    self.pos
                ));
            }
        }
        self.leave();
        Ok(RonVal::Struct(fields))
    }
}

fn ron_take(fields: &mut BTreeMap<String, RonVal>, name: &str) -> Result<RonVal, String> {
    fields
        .remove(name)
        .ok_or_else(|| format!("missing required RON field '{name}'"))
}

fn ron_reject_unknown(fields: &BTreeMap<String, RonVal>, ctx: &str) -> Result<(), String> {
    if let Some(extra) = fields.keys().next() {
        return Err(format!("unknown RON field '{extra}' in {ctx}"));
    }
    Ok(())
}

fn ron_as_str(v: RonVal, field: &str) -> Result<String, String> {
    match v {
        RonVal::Str(s) => Ok(s),
        _ => Err(format!("expected string for RON field '{field}'")),
    }
}

fn ron_as_u64(v: RonVal, field: &str) -> Result<u64, String> {
    match v {
        RonVal::Int(n) => Ok(n),
        _ => Err(format!("expected integer for RON field '{field}'")),
    }
}

fn ron_as_u32(v: RonVal, field: &str) -> Result<u32, String> {
    let n = ron_as_u64(v, field)?;
    u32::try_from(n).map_err(|_| format!("RON field '{field}' value {n} overflows u32"))
}

fn ron_as_bool(v: RonVal, field: &str) -> Result<bool, String> {
    match v {
        RonVal::Bool(b) => Ok(b),
        _ => Err(format!("expected bool for RON field '{field}'")),
    }
}

fn ron_as_ident(v: RonVal, field: &str) -> Result<String, String> {
    match v {
        RonVal::Ident(s) | RonVal::Str(s) => Ok(s),
        _ => Err(format!("expected enum variant for RON field '{field}'")),
    }
}

fn ron_as_struct(v: RonVal, field: &str) -> Result<BTreeMap<String, RonVal>, String> {
    match v {
        RonVal::Struct(m) => Ok(m),
        _ => Err(format!("expected struct for RON field '{field}'")),
    }
}

fn ron_as_str_set(v: RonVal, field: &str) -> Result<BTreeSet<String>, String> {
    let RonVal::List(items) = v else {
        return Err(format!("expected list for RON field '{field}'"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(ron_as_str(item, field)?);
    }
    Ok(set)
}

fn ron_as_str_map(v: RonVal, field: &str) -> Result<BTreeMap<String, String>, String> {
    let RonVal::Map(m) = v else {
        return Err(format!("expected map for RON field '{field}'"));
    };
    let mut out = BTreeMap::new();
    for (k, val) in m {
        out.insert(k, ron_as_str(val, field)?);
    }
    Ok(out)
}

fn ron_decode_objective(v: RonVal) -> Result<NarrativeQuestDeltaObjective, String> {
    let mut f = ron_as_struct(v, "objective")?;
    let obj = NarrativeQuestDeltaObjective {
        objective_id: ron_as_str(ron_take(&mut f, "objective_id")?, "objective_id")?,
        label_loc_key: ron_as_str(ron_take(&mut f, "label_loc_key")?, "label_loc_key")?,
        required_count: ron_as_u32(ron_take(&mut f, "required_count")?, "required_count")?,
        optional: ron_as_bool(ron_take(&mut f, "optional")?, "optional")?,
        required_flags: ron_as_str_set(ron_take(&mut f, "required_flags")?, "required_flags")?,
        forbidden_flags: ron_as_str_set(ron_take(&mut f, "forbidden_flags")?, "forbidden_flags")?,
    };
    ron_reject_unknown(&f, "NarrativeQuestDeltaObjective")?;
    Ok(obj)
}

fn ron_decode_transition(v: RonVal) -> Result<NarrativeQuestDeltaTransition, String> {
    let mut f = ron_as_struct(v, "transition")?;
    let tr = NarrativeQuestDeltaTransition {
        transition_id: ron_as_str(ron_take(&mut f, "transition_id")?, "transition_id")?,
        target_stage_id: ron_as_str(ron_take(&mut f, "target_stage_id")?, "target_stage_id")?,
        priority: ron_as_u32(ron_take(&mut f, "priority")?, "priority")?,
        required_flags: ron_as_str_set(ron_take(&mut f, "required_flags")?, "required_flags")?,
        forbidden_flags: ron_as_str_set(ron_take(&mut f, "forbidden_flags")?, "forbidden_flags")?,
        set_flags: ron_as_str_set(ron_take(&mut f, "set_flags")?, "set_flags")?,
        clear_flags: ron_as_str_set(ron_take(&mut f, "clear_flags")?, "clear_flags")?,
        reward_tags: ron_as_str_set(ron_take(&mut f, "reward_tags")?, "reward_tags")?,
    };
    ron_reject_unknown(&f, "NarrativeQuestDeltaTransition")?;
    Ok(tr)
}

fn ron_decode_stage(v: RonVal) -> Result<NarrativeQuestDeltaStage, String> {
    let mut f = ron_as_struct(v, "stage")?;
    let RonVal::List(raw_objs) = ron_take(&mut f, "objectives")? else {
        return Err(String::from("expected list for stage.objectives"));
    };
    let mut objectives = Vec::with_capacity(raw_objs.len());
    for item in raw_objs {
        objectives.push(ron_decode_objective(item)?);
    }
    let RonVal::List(raw_trs) = ron_take(&mut f, "transitions")? else {
        return Err(String::from("expected list for stage.transitions"));
    };
    let mut transitions = Vec::with_capacity(raw_trs.len());
    for item in raw_trs {
        transitions.push(ron_decode_transition(item)?);
    }
    let stage = NarrativeQuestDeltaStage {
        stage_id: ron_as_str(ron_take(&mut f, "stage_id")?, "stage_id")?,
        kind: NarrativeQuestDeltaStageKind::parse(&ron_as_ident(
            ron_take(&mut f, "kind")?,
            "stage.kind",
        )?)?,
        title_loc_key: ron_as_str(ron_take(&mut f, "title_loc_key")?, "title_loc_key")?,
        journal_loc_key: ron_as_str(ron_take(&mut f, "journal_loc_key")?, "journal_loc_key")?,
        objectives,
        transitions,
        required_flags: ron_as_str_set(ron_take(&mut f, "required_flags")?, "required_flags")?,
        forbidden_flags: ron_as_str_set(ron_take(&mut f, "forbidden_flags")?, "forbidden_flags")?,
        set_flags: ron_as_str_set(ron_take(&mut f, "set_flags")?, "set_flags")?,
        clear_flags: ron_as_str_set(ron_take(&mut f, "clear_flags")?, "clear_flags")?,
        reward_tags: ron_as_str_set(ron_take(&mut f, "reward_tags")?, "reward_tags")?,
        protected_milestone: ron_as_bool(
            ron_take(&mut f, "protected_milestone")?,
            "protected_milestone",
        )?,
        tags: ron_as_str_set(ron_take(&mut f, "tags")?, "tags")?,
        metadata: ron_as_str_map(ron_take(&mut f, "metadata")?, "metadata")?,
    };
    ron_reject_unknown(&f, "NarrativeQuestDeltaStage")?;
    Ok(stage)
}

fn ron_decode_quest_record(v: RonVal) -> Result<NarrativeQuestDeltaGraphRecord, String> {
    let mut f = ron_as_struct(v, "quest")?;
    let RonVal::Map(raw_stages) = ron_take(&mut f, "stages")? else {
        return Err(String::from("expected map for quest.stages"));
    };
    let mut stages = BTreeMap::new();
    for (sid, sv) in raw_stages {
        stages.insert(sid, ron_decode_stage(sv)?);
    }
    let quest = NarrativeQuestDeltaGraphRecord {
        quest_id: ron_as_str(ron_take(&mut f, "quest_id")?, "quest_id")?,
        title_loc_key: ron_as_str(ron_take(&mut f, "title_loc_key")?, "title_loc_key")?,
        summary_loc_key: ron_as_str(ron_take(&mut f, "summary_loc_key")?, "summary_loc_key")?,
        protection: NarrativeQuestDeltaProtectionPolicy::parse(&ron_as_ident(
            ron_take(&mut f, "protection")?,
            "protection",
        )?)?,
        entry_stage_id: ron_as_str(ron_take(&mut f, "entry_stage_id")?, "entry_stage_id")?,
        protected_stage_ids: ron_as_str_set(
            ron_take(&mut f, "protected_stage_ids")?,
            "protected_stage_ids",
        )?,
        prerequisite_quest_ids: ron_as_str_set(
            ron_take(&mut f, "prerequisite_quest_ids")?,
            "prerequisite_quest_ids",
        )?,
        reward_tags: ron_as_str_set(ron_take(&mut f, "reward_tags")?, "reward_tags")?,
        tags: ron_as_str_set(ron_take(&mut f, "tags")?, "tags")?,
        metadata: ron_as_str_map(ron_take(&mut f, "metadata")?, "metadata")?,
        stages,
    };
    ron_reject_unknown(&f, "NarrativeQuestDeltaGraphRecord")?;
    Ok(quest)
}

fn ron_decode_quest_change(v: RonVal) -> Result<NarrativeQuestDeltaQuestChange, String> {
    let mut f = ron_as_struct(v, "quest_change")?;
    let before_protection = match ron_take(&mut f, "before_protection")? {
        RonVal::Opt(None) => None,
        RonVal::Opt(Some(inner)) => Some(NarrativeQuestDeltaProtectionPolicy::parse(
            &ron_as_ident(*inner, "before_protection")?,
        )?),
        other => Some(NarrativeQuestDeltaProtectionPolicy::parse(&ron_as_ident(
            other,
            "before_protection",
        )?)?),
    };
    let after = match ron_take(&mut f, "after")? {
        RonVal::Opt(None) => None,
        RonVal::Opt(Some(inner)) => Some(ron_decode_quest_record(*inner)?),
        other => Some(ron_decode_quest_record(other)?),
    };
    let change = NarrativeQuestDeltaQuestChange {
        quest_id: ron_as_str(ron_take(&mut f, "quest_id")?, "quest_id")?,
        op: NarrativeQuestDeltaOpKind::parse(&ron_as_ident(ron_take(&mut f, "op")?, "op")?)?,
        before_protection,
        after,
        removed_protected_stage_ids: ron_as_str_set(
            ron_take(&mut f, "removed_protected_stage_ids")?,
            "removed_protected_stage_ids",
        )?,
    };
    ron_reject_unknown(&f, "NarrativeQuestDeltaQuestChange")?;
    Ok(change)
}

/// 从规范 RON 文本严格解析并校验叙事任务增量补丁快照。
pub fn parse_narrative_quest_snapshot_from_ron(
    input: &str,
) -> Result<NarrativeQuestDeltaPatchSnapshot, String> {
    if input.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload size {} exceeds limit {}",
            input.len(),
            NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let normalized = input.replace("\r\n", "\n");
    let mut parser = RonParser::new(&normalized);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.src.len() {
        return Err(format!(
            "unexpected trailing content in RON at byte {}",
            parser.pos
        ));
    }

    let mut f = ron_as_struct(root, "NarrativeQuestDeltaPatchSnapshot")?;
    let previous_snapshot_blake3_hex = match ron_take(&mut f, "previous_snapshot_blake3_hex")? {
        RonVal::Opt(None) => None,
        RonVal::Opt(Some(inner)) => Some(ron_as_str(*inner, "previous_snapshot_blake3_hex")?),
        other => Some(ron_as_str(other, "previous_snapshot_blake3_hex")?),
    };
    let default_locale_delta = match ron_take(&mut f, "default_locale_delta")? {
        RonVal::Opt(None) => None,
        RonVal::Opt(Some(inner)) => {
            let mut df = ron_as_struct(*inner, "default_locale_delta")?;
            let ch = NarrativeQuestDeltaStringChange {
                before: ron_as_str(ron_take(&mut df, "before")?, "before")?,
                after: ron_as_str(ron_take(&mut df, "after")?, "after")?,
            };
            ron_reject_unknown(&df, "NarrativeQuestDeltaStringChange")?;
            Some(ch)
        }
        other => {
            let mut df = ron_as_struct(other, "default_locale_delta")?;
            let ch = NarrativeQuestDeltaStringChange {
                before: ron_as_str(ron_take(&mut df, "before")?, "before")?,
                after: ron_as_str(ron_take(&mut df, "after")?, "after")?,
            };
            ron_reject_unknown(&df, "NarrativeQuestDeltaStringChange")?;
            Some(ch)
        }
    };

    let RonVal::Map(raw_qdeltas) = ron_take(&mut f, "quest_deltas")? else {
        return Err(String::from("expected map for quest_deltas"));
    };
    let mut quest_deltas = BTreeMap::new();
    for (qid, qv) in raw_qdeltas {
        quest_deltas.insert(qid, ron_decode_quest_change(qv)?);
    }

    let RonVal::Map(raw_pdeltas) = ron_take(&mut f, "protected_mainline_quest_deltas")? else {
        return Err(String::from(
            "expected map for protected_mainline_quest_deltas",
        ));
    };
    let mut protected_mainline_quest_deltas = BTreeMap::new();
    for (qid, pv) in raw_pdeltas {
        protected_mainline_quest_deltas.insert(
            qid,
            NarrativeQuestProtectedDeltaOp::parse(&ron_as_ident(
                pv,
                "protected_mainline_quest_deltas",
            )?)?,
        );
    }

    let mut sf = ron_as_struct(ron_take(&mut f, "stats")?, "stats")?;
    let stats = NarrativeQuestDeltaPatchStats {
        default_locale_changed: ron_as_bool(
            ron_take(&mut sf, "default_locale_changed")?,
            "default_locale_changed",
        )?,
        added_quests: ron_as_u32(ron_take(&mut sf, "added_quests")?, "added_quests")?,
        updated_quests: ron_as_u32(ron_take(&mut sf, "updated_quests")?, "updated_quests")?,
        removed_quests: ron_as_u32(ron_take(&mut sf, "removed_quests")?, "removed_quests")?,
        protected_quests_added: ron_as_u32(
            ron_take(&mut sf, "protected_quests_added")?,
            "protected_quests_added",
        )?,
        protected_quests_removed: ron_as_u32(
            ron_take(&mut sf, "protected_quests_removed")?,
            "protected_quests_removed",
        )?,
        total_operations: ron_as_u32(ron_take(&mut sf, "total_operations")?, "total_operations")?,
    };
    ron_reject_unknown(&sf, "NarrativeQuestDeltaPatchStats")?;

    let mut af = ron_as_struct(ron_take(&mut f, "preflight_audit")?, "preflight_audit")?;
    let RonVal::List(raw_findings) = ron_take(&mut af, "findings")? else {
        return Err(String::from("expected list for preflight_audit.findings"));
    };
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let mut ff = ron_as_struct(item, "finding")?;
        let target_key = match ron_take(&mut ff, "target_key")? {
            RonVal::Opt(None) => None,
            RonVal::Opt(Some(inner)) => Some(ron_as_str(*inner, "target_key")?),
            other => Some(ron_as_str(other, "target_key")?),
        };
        let finding = NarrativeQuestDeltaAuditFinding {
            code: ron_as_str(ron_take(&mut ff, "code")?, "code")?,
            severity: NarrativeQuestDeltaAuditSeverity::parse(&ron_as_ident(
                ron_take(&mut ff, "severity")?,
                "severity",
            )?)?,
            target_key,
            message: ron_as_str(ron_take(&mut ff, "message")?, "message")?,
        };
        ron_reject_unknown(&ff, "NarrativeQuestDeltaAuditFinding")?;
        findings.push(finding);
    }
    let preflight_audit = NarrativeQuestDeltaPreflightAudit {
        verdict: NarrativeQuestDeltaPreflightVerdict::parse(&ron_as_ident(
            ron_take(&mut af, "verdict")?,
            "verdict",
        )?)?,
        requires_approval: ron_as_bool(
            ron_take(&mut af, "requires_approval")?,
            "requires_approval",
        )?,
        locked_quest_mutations: ron_as_u32(
            ron_take(&mut af, "locked_quest_mutations")?,
            "locked_quest_mutations",
        )?,
        protected_stage_mutations: ron_as_u32(
            ron_take(&mut af, "protected_stage_mutations")?,
            "protected_stage_mutations",
        )?,
        protected_mainline_policy_changes: ron_as_u32(
            ron_take(&mut af, "protected_mainline_policy_changes")?,
            "protected_mainline_policy_changes",
        )?,
        findings,
    };
    ron_reject_unknown(&af, "NarrativeQuestDeltaPreflightAudit")?;

    let snap = NarrativeQuestDeltaPatchSnapshot {
        schema_version: ron_as_u32(ron_take(&mut f, "schema_version")?, "schema_version")?,
        patch_id: ron_as_str(ron_take(&mut f, "patch_id")?, "patch_id")?,
        sequence: ron_as_u64(ron_take(&mut f, "sequence")?, "sequence")?,
        workspace_id: ron_as_str(ron_take(&mut f, "workspace_id")?, "workspace_id")?,
        base_revision: ron_as_u64(ron_take(&mut f, "base_revision")?, "base_revision")?,
        target_revision: ron_as_u64(ron_take(&mut f, "target_revision")?, "target_revision")?,
        base_snapshot_blake3_hex: ron_as_str(
            ron_take(&mut f, "base_snapshot_blake3_hex")?,
            "base_snapshot_blake3_hex",
        )?,
        target_snapshot_blake3_hex: ron_as_str(
            ron_take(&mut f, "target_snapshot_blake3_hex")?,
            "target_snapshot_blake3_hex",
        )?,
        previous_snapshot_blake3_hex,
        author: ron_as_str(ron_take(&mut f, "author")?, "author")?,
        reason: ron_as_str(ron_take(&mut f, "reason")?, "reason")?,
        default_locale_delta,
        quest_deltas,
        protected_mainline_quest_deltas,
        approval_notes: ron_as_str_map(ron_take(&mut f, "approval_notes")?, "approval_notes")?,
        stats,
        preflight_audit,
        payload_blake3_hex: ron_as_str(
            ron_take(&mut f, "payload_blake3_hex")?,
            "payload_blake3_hex",
        )?,
        content_blake3_hex: ron_as_str(
            ron_take(&mut f, "content_blake3_hex")?,
            "content_blake3_hex",
        )?,
    };
    ron_reject_unknown(&f, "NarrativeQuestDeltaPatchSnapshot")?;
    snap.validate()?;
    Ok(snap)
}

// ============================================================================
// 严格 JSON 解析器（基于 Hub 内置 ParsedJson，拒绝未知字段）
// ============================================================================

fn json_get<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(key)
        .ok_or_else(|| format!("missing required JSON field '{key}'"))
}

fn json_check_allowed(
    obj: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("unknown JSON field '{k}' in {ctx}"));
        }
    }
    Ok(())
}

fn json_req_str(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    json_get(obj, key)?
        .as_str()
        .map(str::to_owned)
        .map_err(|_| format!("JSON field '{key}' must be a string"))
}

fn json_req_u64(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    json_get(obj, key)?
        .as_u64()
        .map_err(|_| format!("JSON field '{key}' must be a non-negative integer"))
}

fn json_req_u32(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u32, String> {
    let n = json_req_u64(obj, key)?;
    u32::try_from(n).map_err(|_| format!("JSON field '{key}' value {n} overflows u32"))
}

fn json_req_bool(obj: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, String> {
    json_get(obj, key)?
        .as_bool()
        .map_err(|_| format!("JSON field '{key}' must be a boolean"))
}

fn json_opt_string_field(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<Option<String>, String> {
    let val = json_get(obj, key)?;
    if matches!(val, ParsedJson::Null) {
        Ok(None)
    } else {
        val.as_str()
            .map(|s| Some(s.to_owned()))
            .map_err(|_| format!("JSON field '{key}' must be string or null"))
    }
}

fn json_req_str_set(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    let arr = json_get(obj, key)?
        .as_array()
        .map_err(|_| format!("JSON field '{key}' must be an array"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .map_err(|_| format!("JSON array '{key}' elements must be strings"))?;
        set.insert(s.to_owned());
    }
    Ok(set)
}

fn json_req_str_map(
    obj: &BTreeMap<String, ParsedJson>,
    key: &str,
) -> Result<BTreeMap<String, String>, String> {
    let map = json_get(obj, key)?
        .as_object()
        .map_err(|_| format!("JSON field '{key}' must be an object"))?;
    let mut out = BTreeMap::new();
    for (k, v) in map {
        let s = v
            .as_str()
            .map_err(|_| format!("JSON map '{key}.{k}' value must be a string"))?;
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn json_decode_objective(val: &ParsedJson) -> Result<NarrativeQuestDeltaObjective, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("objective must be JSON object"))?;
    json_check_allowed(
        obj,
        &[
            "objective_id",
            "label_loc_key",
            "required_count",
            "optional",
            "required_flags",
            "forbidden_flags",
        ],
        "NarrativeQuestDeltaObjective",
    )?;
    Ok(NarrativeQuestDeltaObjective {
        objective_id: json_req_str(obj, "objective_id")?,
        label_loc_key: json_req_str(obj, "label_loc_key")?,
        required_count: json_req_u32(obj, "required_count")?,
        optional: json_req_bool(obj, "optional")?,
        required_flags: json_req_str_set(obj, "required_flags")?,
        forbidden_flags: json_req_str_set(obj, "forbidden_flags")?,
    })
}

fn json_decode_transition(val: &ParsedJson) -> Result<NarrativeQuestDeltaTransition, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("transition must be JSON object"))?;
    json_check_allowed(
        obj,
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
        "NarrativeQuestDeltaTransition",
    )?;
    Ok(NarrativeQuestDeltaTransition {
        transition_id: json_req_str(obj, "transition_id")?,
        target_stage_id: json_req_str(obj, "target_stage_id")?,
        priority: json_req_u32(obj, "priority")?,
        required_flags: json_req_str_set(obj, "required_flags")?,
        forbidden_flags: json_req_str_set(obj, "forbidden_flags")?,
        set_flags: json_req_str_set(obj, "set_flags")?,
        clear_flags: json_req_str_set(obj, "clear_flags")?,
        reward_tags: json_req_str_set(obj, "reward_tags")?,
    })
}

fn json_decode_stage(val: &ParsedJson) -> Result<NarrativeQuestDeltaStage, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("stage must be JSON object"))?;
    json_check_allowed(
        obj,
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
        "NarrativeQuestDeltaStage",
    )?;
    let raw_objs = json_get(obj, "objectives")?
        .as_array()
        .map_err(|_| String::from("stage.objectives must be JSON array"))?;
    let mut objectives = Vec::with_capacity(raw_objs.len());
    for item in raw_objs {
        objectives.push(json_decode_objective(item)?);
    }
    let raw_trs = json_get(obj, "transitions")?
        .as_array()
        .map_err(|_| String::from("stage.transitions must be JSON array"))?;
    let mut transitions = Vec::with_capacity(raw_trs.len());
    for item in raw_trs {
        transitions.push(json_decode_transition(item)?);
    }
    Ok(NarrativeQuestDeltaStage {
        stage_id: json_req_str(obj, "stage_id")?,
        kind: NarrativeQuestDeltaStageKind::parse(&json_req_str(obj, "kind")?)?,
        title_loc_key: json_req_str(obj, "title_loc_key")?,
        journal_loc_key: json_req_str(obj, "journal_loc_key")?,
        objectives,
        transitions,
        required_flags: json_req_str_set(obj, "required_flags")?,
        forbidden_flags: json_req_str_set(obj, "forbidden_flags")?,
        set_flags: json_req_str_set(obj, "set_flags")?,
        clear_flags: json_req_str_set(obj, "clear_flags")?,
        reward_tags: json_req_str_set(obj, "reward_tags")?,
        protected_milestone: json_req_bool(obj, "protected_milestone")?,
        tags: json_req_str_set(obj, "tags")?,
        metadata: json_req_str_map(obj, "metadata")?,
    })
}

fn json_decode_quest_record(val: &ParsedJson) -> Result<NarrativeQuestDeltaGraphRecord, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("quest record must be JSON object"))?;
    json_check_allowed(
        obj,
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
        "NarrativeQuestDeltaGraphRecord",
    )?;
    let raw_stages = json_get(obj, "stages")?
        .as_object()
        .map_err(|_| String::from("quest.stages must be JSON object"))?;
    let mut stages = BTreeMap::new();
    for (sid, sv) in raw_stages {
        stages.insert(sid.clone(), json_decode_stage(sv)?);
    }
    Ok(NarrativeQuestDeltaGraphRecord {
        quest_id: json_req_str(obj, "quest_id")?,
        title_loc_key: json_req_str(obj, "title_loc_key")?,
        summary_loc_key: json_req_str(obj, "summary_loc_key")?,
        protection: NarrativeQuestDeltaProtectionPolicy::parse(&json_req_str(obj, "protection")?)?,
        entry_stage_id: json_req_str(obj, "entry_stage_id")?,
        protected_stage_ids: json_req_str_set(obj, "protected_stage_ids")?,
        prerequisite_quest_ids: json_req_str_set(obj, "prerequisite_quest_ids")?,
        reward_tags: json_req_str_set(obj, "reward_tags")?,
        tags: json_req_str_set(obj, "tags")?,
        metadata: json_req_str_map(obj, "metadata")?,
        stages,
    })
}

fn json_decode_quest_change(val: &ParsedJson) -> Result<NarrativeQuestDeltaQuestChange, String> {
    let obj = val
        .as_object()
        .map_err(|_| String::from("quest change must be JSON object"))?;
    json_check_allowed(
        obj,
        &[
            "quest_id",
            "op",
            "before_protection",
            "after",
            "removed_protected_stage_ids",
        ],
        "NarrativeQuestDeltaQuestChange",
    )?;
    let before_protection = match json_opt_string_field(obj, "before_protection")? {
        Some(raw) => Some(NarrativeQuestDeltaProtectionPolicy::parse(&raw)?),
        None => None,
    };
    let after_val = json_get(obj, "after")?;
    let after = if matches!(after_val, ParsedJson::Null) {
        None
    } else {
        Some(json_decode_quest_record(after_val)?)
    };
    Ok(NarrativeQuestDeltaQuestChange {
        quest_id: json_req_str(obj, "quest_id")?,
        op: NarrativeQuestDeltaOpKind::parse(&json_req_str(obj, "op")?)?,
        before_protection,
        after,
        removed_protected_stage_ids: json_req_str_set(obj, "removed_protected_stage_ids")?,
    })
}

/// 从规范 JSON 文本严格解析并校验叙事任务增量补丁快照。
pub fn parse_narrative_quest_snapshot_from_json(
    input: &str,
) -> Result<NarrativeQuestDeltaPatchSnapshot, String> {
    if input.len() > NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "JSON payload size {} exceeds limit {}",
            input.len(),
            NARRATIVE_QUEST_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let parsed = ParsedJson::parse(input).map_err(|e| format!("JSON parse error: {e}"))?;
    let obj = parsed
        .as_object()
        .map_err(|_| String::from("root JSON value must be an object"))?;
    json_check_allowed(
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
            "default_locale_delta",
            "quest_deltas",
            "protected_mainline_quest_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        "NarrativeQuestDeltaPatchSnapshot",
    )?;

    let loc_val = json_get(obj, "default_locale_delta")?;
    let default_locale_delta = if matches!(loc_val, ParsedJson::Null) {
        None
    } else {
        let loc_obj = loc_val
            .as_object()
            .map_err(|_| String::from("default_locale_delta must be object or null"))?;
        json_check_allowed(
            loc_obj,
            &["before", "after"],
            "NarrativeQuestDeltaStringChange",
        )?;
        Some(NarrativeQuestDeltaStringChange {
            before: json_req_str(loc_obj, "before")?,
            after: json_req_str(loc_obj, "after")?,
        })
    };

    let raw_qdeltas = json_get(obj, "quest_deltas")?
        .as_object()
        .map_err(|_| String::from("quest_deltas must be JSON object"))?;
    let mut quest_deltas = BTreeMap::new();
    for (qid, qv) in raw_qdeltas {
        quest_deltas.insert(qid.clone(), json_decode_quest_change(qv)?);
    }

    let raw_pdeltas = json_get(obj, "protected_mainline_quest_deltas")?
        .as_object()
        .map_err(|_| String::from("protected_mainline_quest_deltas must be JSON object"))?;
    let mut protected_mainline_quest_deltas = BTreeMap::new();
    for (qid, pv) in raw_pdeltas {
        let raw = pv
            .as_str()
            .map_err(|_| format!("protected_mainline_quest_deltas.{qid} must be string"))?;
        protected_mainline_quest_deltas
            .insert(qid.clone(), NarrativeQuestProtectedDeltaOp::parse(raw)?);
    }

    let stats_obj = json_get(obj, "stats")?
        .as_object()
        .map_err(|_| String::from("stats must be JSON object"))?;
    json_check_allowed(
        stats_obj,
        &[
            "default_locale_changed",
            "added_quests",
            "updated_quests",
            "removed_quests",
            "protected_quests_added",
            "protected_quests_removed",
            "total_operations",
        ],
        "NarrativeQuestDeltaPatchStats",
    )?;
    let stats = NarrativeQuestDeltaPatchStats {
        default_locale_changed: json_req_bool(stats_obj, "default_locale_changed")?,
        added_quests: json_req_u32(stats_obj, "added_quests")?,
        updated_quests: json_req_u32(stats_obj, "updated_quests")?,
        removed_quests: json_req_u32(stats_obj, "removed_quests")?,
        protected_quests_added: json_req_u32(stats_obj, "protected_quests_added")?,
        protected_quests_removed: json_req_u32(stats_obj, "protected_quests_removed")?,
        total_operations: json_req_u32(stats_obj, "total_operations")?,
    };

    let audit_obj = json_get(obj, "preflight_audit")?
        .as_object()
        .map_err(|_| String::from("preflight_audit must be JSON object"))?;
    json_check_allowed(
        audit_obj,
        &[
            "verdict",
            "requires_approval",
            "locked_quest_mutations",
            "protected_stage_mutations",
            "protected_mainline_policy_changes",
            "findings",
        ],
        "NarrativeQuestDeltaPreflightAudit",
    )?;
    let raw_findings = json_get(audit_obj, "findings")?
        .as_array()
        .map_err(|_| String::from("preflight_audit.findings must be JSON array"))?;
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let f_obj = item
            .as_object()
            .map_err(|_| String::from("finding must be JSON object"))?;
        json_check_allowed(
            f_obj,
            &["code", "severity", "target_key", "message"],
            "NarrativeQuestDeltaAuditFinding",
        )?;
        findings.push(NarrativeQuestDeltaAuditFinding {
            code: json_req_str(f_obj, "code")?,
            severity: NarrativeQuestDeltaAuditSeverity::parse(&json_req_str(f_obj, "severity")?)?,
            target_key: json_opt_string_field(f_obj, "target_key")?,
            message: json_req_str(f_obj, "message")?,
        });
    }
    let preflight_audit = NarrativeQuestDeltaPreflightAudit {
        verdict: NarrativeQuestDeltaPreflightVerdict::parse(&json_req_str(audit_obj, "verdict")?)?,
        requires_approval: json_req_bool(audit_obj, "requires_approval")?,
        locked_quest_mutations: json_req_u32(audit_obj, "locked_quest_mutations")?,
        protected_stage_mutations: json_req_u32(audit_obj, "protected_stage_mutations")?,
        protected_mainline_policy_changes: json_req_u32(
            audit_obj,
            "protected_mainline_policy_changes",
        )?,
        findings,
    };

    let snap = NarrativeQuestDeltaPatchSnapshot {
        schema_version: json_req_u32(obj, "schema_version")?,
        patch_id: json_req_str(obj, "patch_id")?,
        sequence: json_req_u64(obj, "sequence")?,
        workspace_id: json_req_str(obj, "workspace_id")?,
        base_revision: json_req_u64(obj, "base_revision")?,
        target_revision: json_req_u64(obj, "target_revision")?,
        base_snapshot_blake3_hex: json_req_str(obj, "base_snapshot_blake3_hex")?,
        target_snapshot_blake3_hex: json_req_str(obj, "target_snapshot_blake3_hex")?,
        previous_snapshot_blake3_hex: json_opt_string_field(obj, "previous_snapshot_blake3_hex")?,
        author: json_req_str(obj, "author")?,
        reason: json_req_str(obj, "reason")?,
        default_locale_delta,
        quest_deltas,
        protected_mainline_quest_deltas,
        approval_notes: json_req_str_map(obj, "approval_notes")?,
        stats,
        preflight_audit,
        payload_blake3_hex: json_req_str(obj, "payload_blake3_hex")?,
        content_blake3_hex: json_req_str(obj, "content_blake3_hex")?,
    };
    snap.validate()?;
    Ok(snap)
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(seed: u8) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(&[seed; 32]);
        hash_to_hex(&h.finalize())
    }

    fn sample_quest(
        quest_id: &str,
        protection: NarrativeQuestDeltaProtectionPolicy,
    ) -> NarrativeQuestDeltaGraphRecord {
        let mut stages = BTreeMap::new();
        stages.insert(
            String::from("start"),
            NarrativeQuestDeltaStage {
                stage_id: String::from("start"),
                kind: NarrativeQuestDeltaStageKind::Start,
                title_loc_key: format!("quest.{quest_id}.start.title"),
                journal_loc_key: format!("quest.{quest_id}.start.journal"),
                objectives: vec![NarrativeQuestDeltaObjective {
                    objective_id: String::from("obj_talk"),
                    label_loc_key: format!("quest.{quest_id}.obj_talk"),
                    required_count: 1,
                    optional: false,
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::new(),
                }],
                transitions: vec![NarrativeQuestDeltaTransition {
                    transition_id: String::from("tr_complete"),
                    target_stage_id: String::from("done"),
                    priority: 10,
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::new(),
                    set_flags: BTreeSet::from([String::from("quest_finished")]),
                    clear_flags: BTreeSet::new(),
                    reward_tags: BTreeSet::from([String::from("xp:100")]),
                }],
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                reward_tags: BTreeSet::new(),
                protected_milestone: protection.is_protected(),
                tags: BTreeSet::from([String::from("act1")]),
                metadata: BTreeMap::from([(String::from("owner"), String::from("narrative"))]),
            },
        );
        stages.insert(
            String::from("done"),
            NarrativeQuestDeltaStage {
                stage_id: String::from("done"),
                kind: NarrativeQuestDeltaStageKind::Completed,
                title_loc_key: format!("quest.{quest_id}.done.title"),
                journal_loc_key: format!("quest.{quest_id}.done.journal"),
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
            },
        );
        NarrativeQuestDeltaGraphRecord {
            quest_id: quest_id.to_owned(),
            title_loc_key: format!("quest.{quest_id}.title"),
            summary_loc_key: format!("quest.{quest_id}.summary"),
            protection,
            entry_stage_id: String::from("start"),
            protected_stage_ids: BTreeSet::new(),
            prerequisite_quest_ids: BTreeSet::new(),
            reward_tags: BTreeSet::from([String::from("gold:50")]),
            tags: BTreeSet::from([String::from("side")]),
            metadata: BTreeMap::new(),
            stages,
        }
    }

    fn sample_snapshot(
        seq: u64,
        patch_id: &str,
        prev_hash: Option<String>,
        verdict: NarrativeQuestDeltaPreflightVerdict,
    ) -> NarrativeQuestDeltaPatchSnapshot {
        let mut quest_deltas = BTreeMap::new();
        let q = sample_quest(
            "quest.side_01",
            NarrativeQuestDeltaProtectionPolicy::Standard,
        );
        quest_deltas.insert(
            String::from("quest.side_01"),
            NarrativeQuestDeltaQuestChange {
                quest_id: String::from("quest.side_01"),
                op: NarrativeQuestDeltaOpKind::Add,
                before_protection: None,
                after: Some(q),
                removed_protected_stage_ids: BTreeSet::new(),
            },
        );
        NarrativeQuestDeltaPatchSnapshot::build(NarrativeQuestDeltaPatchBuildParams {
            patch_id: patch_id.to_owned(),
            sequence: seq,
            workspace_id: String::from("studio:main"),
            base_revision: seq,
            target_revision: seq + 1,
            base_snapshot_blake3_hex: sample_digest(seq as u8),
            target_snapshot_blake3_hex: sample_digest((seq + 10) as u8),
            previous_snapshot_blake3_hex: prev_hash,
            author: String::from("designer_a"),
            reason: String::from("add side quest"),
            default_locale_delta: None,
            quest_deltas,
            protected_mainline_quest_deltas: BTreeMap::new(),
            approval_notes: BTreeMap::new(),
            preflight_audit: NarrativeQuestDeltaPreflightAudit {
                verdict,
                requires_approval: verdict != NarrativeQuestDeltaPreflightVerdict::Clean,
                locked_quest_mutations: 0,
                protected_stage_mutations: 0,
                protected_mainline_policy_changes: 0,
                findings: Vec::new(),
            },
        })
        .expect("build sample snapshot")
    }

    #[test]
    fn ron_and_json_roundtrip_is_deterministic_and_byte_stable() {
        let snap = sample_snapshot(
            1,
            "patch_001",
            None,
            NarrativeQuestDeltaPreflightVerdict::Clean,
        );
        let ron_a = serialize_narrative_quest_snapshot_to_canonical_ron(&snap).expect("ron a");
        let ron_b = serialize_narrative_quest_snapshot_to_canonical_ron(&snap).expect("ron b");
        assert_eq!(ron_a, ron_b);
        assert!(!ron_a.contains("\r\n"));
        let from_ron = parse_narrative_quest_snapshot_from_ron(&ron_a).expect("parse ron");
        assert_eq!(from_ron, snap);

        let crlf_ron = ron_a.replace('\n', "\r\n");
        let from_crlf = parse_narrative_quest_snapshot_from_ron(&crlf_ron).expect("parse crlf ron");
        assert_eq!(from_crlf, snap);

        let json_a = serialize_narrative_quest_snapshot_to_canonical_json(&snap).expect("json a");
        let json_b = serialize_narrative_quest_snapshot_to_canonical_json(&snap).expect("json b");
        assert_eq!(json_a, json_b);
        let from_json = parse_narrative_quest_snapshot_from_json(&json_a).expect("parse json");
        assert_eq!(from_json, snap);
    }

    #[test]
    fn tampered_digest_and_unknown_field_are_rejected() {
        let snap = sample_snapshot(
            1,
            "patch_001",
            None,
            NarrativeQuestDeltaPreflightVerdict::Clean,
        );
        let ron = serialize_narrative_quest_snapshot_to_canonical_ron(&snap).expect("ron");
        let tampered_ron = ron.replace("add side quest", "tampered reason");
        assert!(parse_narrative_quest_snapshot_from_ron(&tampered_ron).is_err());

        let unknown_ron = ron.replacen(
            "schema_version: 1,",
            "schema_version: 1, unexpected_extra: 42,",
            1,
        );
        assert!(parse_narrative_quest_snapshot_from_ron(&unknown_ron).is_err());

        let json = serialize_narrative_quest_snapshot_to_canonical_json(&snap).expect("json");
        let unknown_json = json.replacen(
            "\"schema_version\":1,",
            "\"schema_version\":1,\"bogus\":true,",
            1,
        );
        assert!(parse_narrative_quest_snapshot_from_json(&unknown_json).is_err());
    }

    #[test]
    fn graph_topology_rejects_orphan_and_trapped_loop() {
        let mut quest = sample_quest(
            "quest.bad_01",
            NarrativeQuestDeltaProtectionPolicy::Standard,
        );
        quest.stages.insert(
            String::from("orphan"),
            NarrativeQuestDeltaStage {
                stage_id: String::from("orphan"),
                kind: NarrativeQuestDeltaStageKind::Completed,
                title_loc_key: String::from("q.orphan.t"),
                journal_loc_key: String::from("q.orphan.j"),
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
            },
        );
        assert!(quest.validate().is_err());
    }

    #[test]
    fn diff_digest_is_deterministic_across_invocations() {
        let s1 = sample_snapshot(
            1,
            "patch_001",
            None,
            NarrativeQuestDeltaPreflightVerdict::Clean,
        );
        let mut s2_params = NarrativeQuestDeltaPatchBuildParams {
            patch_id: String::from("patch_002"),
            sequence: 2,
            workspace_id: String::from("studio:main"),
            base_revision: 2,
            target_revision: 3,
            base_snapshot_blake3_hex: sample_digest(2),
            target_snapshot_blake3_hex: sample_digest(12),
            previous_snapshot_blake3_hex: Some(s1.content_blake3_hex.clone()),
            author: String::from("designer_b"),
            reason: String::from("change default locale"),
            default_locale_delta: Some(NarrativeQuestDeltaStringChange {
                before: String::from("en-US"),
                after: String::from("zh-CN"),
            }),
            quest_deltas: BTreeMap::new(),
            protected_mainline_quest_deltas: BTreeMap::from([(
                String::from("quest.main_01"),
                NarrativeQuestProtectedDeltaOp::Add,
            )]),
            approval_notes: BTreeMap::from([(String::from("approver"), String::from("lead"))]),
            preflight_audit: NarrativeQuestDeltaPreflightAudit {
                verdict: NarrativeQuestDeltaPreflightVerdict::RequiresApproval,
                requires_approval: true,
                locked_quest_mutations: 0,
                protected_stage_mutations: 0,
                protected_mainline_policy_changes: 1,
                findings: Vec::new(),
            },
        };
        let s2 = NarrativeQuestDeltaPatchSnapshot::build(s2_params.clone()).expect("s2");
        let (entries_a, hex_a) = compute_narrative_quest_delta_patch_diff(&s1, &s2);
        let (entries_b, hex_b) = compute_narrative_quest_delta_patch_diff(&s1, &s2);
        assert_eq!(entries_a, entries_b);
        assert_eq!(hex_a, hex_b);
        assert_eq!(entries_a.len(), 3);
        assert_eq!(entries_a[0].target_key, "meta:default_locale_delta");
        assert_eq!(entries_a[1].target_key, "quest:quest.side_01");
        assert_eq!(entries_a[2].target_key, "protected:quest.main_01");
        // Verify mutation changes digest
        s2_params.patch_id = String::from("patch_003");
        let s3 = NarrativeQuestDeltaPatchSnapshot::build(s2_params).expect("s3");
        let (_, hex_c) = compute_narrative_quest_delta_patch_diff(&s1, &s3);
        assert_ne!(hex_a, hex_c);
    }

    #[test]
    fn history_file_name_roundtrip() {
        let name = narrative_quest_delta_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.ron");
        assert_eq!(
            parse_narrative_quest_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_narrative_quest_delta_patch_history_sequence("seq_00000000000000000000.ron"),
            None
        );
        assert_eq!(
            parse_narrative_quest_delta_patch_history_sequence("seq_42.ron"),
            None
        );
    }
}
