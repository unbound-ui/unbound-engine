//! 叙事对话增量补丁存储（`NarrativeDialogueDeltaPatchStore`）离线校验、差异比对、合规审计与安全清理 CLI（Spec #297）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与序列化；
//! - 与 Persist 层 `narrative_dialogue_delta_patch_store.rs`（PR #580）的数据契约、双层 BLAKE3 摘要域、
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

/// Hub 离线叙事对话增量补丁存储 CLI JSON 输出协议版本。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// 叙事对话增量补丁快照 Schema 版本（与 Persist 层对齐）。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储目录名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_DIR_NAME: &str = "narrative_dialogue_delta_patches";
/// 当前生效补丁文件名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_narrative_dialogue_delta_patch.ron";
/// 历史补丁子目录名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 隔离区子目录名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 补丁文件扩展名。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 临时文件后缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 备份文件后缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离损坏文件后缀。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认历史保留数量。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史保留上限。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离保留数量。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离保留上限。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单个补丁文件最大允许字节数（4 MiB）。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 单次快照最大允许对话图数量。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_GRAPHS: usize = 128;
/// 单张对话图最大允许节点数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_NODES_PER_GRAPH: usize = 512;
/// 单个节点最大允许选项数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_CHOICES_PER_NODE: usize = 32;
/// 单个节点或选项最大允许旗标数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT: usize = 32;
/// 单次补丁最大允许增量变更总数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单次补丁最大允许预检审计条目数。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 补丁标识符最小长度。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 实体标识符最大长度。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 工作区标识最大长度。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
/// 文本说明最大长度。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;

/// 基线集合摘要域前缀（与 Persist 层对齐）。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_dialogue_set_baseline.v1\0";
/// 补丁内层载荷摘要域前缀（与 Persist 层对齐）。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_dialogue_delta_patch.payload.v1\0";
/// 补丁完整快照摘要域前缀（与 Persist 层对齐）。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_dialogue_delta_patch.snapshot.v1\0";
/// 补丁差异摘要域前缀（与 Persist 层对齐）。
pub const NARRATIVE_DIALOGUE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.narrative_dialogue_delta_patch.diff.v1\0";

const MAX_NAME_LEN: usize = 128;
const MAX_LOC_KEY_LEN: usize = 128;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_METADATA_COUNT: usize = 32;
const MAX_METADATA_KEY_LEN: usize = 64;
const MAX_METADATA_VALUE_LEN: usize = 256;
const DIGEST_HEX_LEN: usize = 64;
const MAX_RON_NESTING_DEPTH: usize = 64;

static ATOMIC_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeDialogueDeltaPatchStoreOutputFormat {
    /// 人类可读文本格式。
    Text,
    /// 确定性 JSON 格式。
    Json,
    /// 规范 RON 格式。
    Ron,
}

impl NarrativeDialogueDeltaPatchStoreOutputFormat {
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

/// 对话图保护级别（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaProtectionPolicy {
    /// 标准可编辑对话图。
    Standard,
    /// 锁定对话图（变更需审批）。
    Locked,
    /// 主线核心对话图（最高保护级别）。
    MainlineCore,
}

impl NarrativeDialogueDeltaProtectionPolicy {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::MainlineCore => "MainlineCore",
        }
    }

    /// 是否属于受保护对话图。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::MainlineCore)
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Standard" => Ok(Self::Standard),
            "Locked" => Ok(Self::Locked),
            "MainlineCore" => Ok(Self::MainlineCore),
            other => Err(format!(
                "unknown NarrativeDialogueDeltaProtectionPolicy variant '{other}'"
            )),
        }
    }
}

/// 对话节点类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaNodeKind {
    /// 单句台词节点。
    Line,
    /// 玩家交互选项节点。
    Choice,
    /// 条件分支路由节点。
    Branch,
    /// 无条件跳转节点。
    Jump,
    /// 终结节点。
    End,
}

impl NarrativeDialogueDeltaNodeKind {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Line => "Line",
            Self::Choice => "Choice",
            Self::Branch => "Branch",
            Self::Jump => "Jump",
            Self::End => "End",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Line" => Ok(Self::Line),
            "Choice" => Ok(Self::Choice),
            "Branch" => Ok(Self::Branch),
            "Jump" => Ok(Self::Jump),
            "End" => Ok(Self::End),
            other => Err(format!(
                "unknown NarrativeDialogueDeltaNodeKind variant '{other}'"
            )),
        }
    }
}

/// 对话图增量操作类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaOpKind {
    /// 新增对话图。
    Add,
    /// 更新对话图。
    Update,
    /// 移除对话图。
    Remove,
}

impl NarrativeDialogueDeltaOpKind {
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
                "unknown NarrativeDialogueDeltaOpKind variant '{other}'"
            )),
        }
    }
}

/// 主线受保护图策略集合增量操作（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueProtectedGraphDeltaOp {
    /// 加入受保护主线图清单。
    Add,
    /// 移出受保护主线图清单。
    Remove,
}

impl NarrativeDialogueProtectedGraphDeltaOp {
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
                "unknown NarrativeDialogueProtectedGraphDeltaOp variant '{other}'"
            )),
        }
    }
}

/// 预检审计结论（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaPreflightVerdict {
    /// 直接通过。
    Approved,
    /// 需显式审批后放行。
    RequiresApproval,
    /// 拒绝阻断。
    Rejected,
}

impl NarrativeDialogueDeltaPreflightVerdict {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::RequiresApproval => "RequiresApproval",
            Self::Rejected => "Rejected",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Approved" => Ok(Self::Approved),
            "RequiresApproval" => Ok(Self::RequiresApproval),
            "Rejected" => Ok(Self::Rejected),
            other => Err(format!(
                "unknown NarrativeDialogueDeltaPreflightVerdict variant '{other}'"
            )),
        }
    }
}

/// 预检审计发现严重级别（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaAuditSeverity {
    /// 提示信息。
    Info,
    /// 告警。
    Warning,
    /// 错误。
    Error,
}

impl NarrativeDialogueDeltaAuditSeverity {
    /// 返回规范变体名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            other => Err(format!(
                "unknown NarrativeDialogueDeltaAuditSeverity variant '{other}'"
            )),
        }
    }
}

/// 补丁差异条目变更类型（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaPatchDiffChangeKind {
    /// 新增。
    Added,
    /// 删除。
    Removed,
    /// 修改。
    Modified,
}

impl NarrativeDialogueDeltaPatchDiffChangeKind {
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

/// 叙事对话选项镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaChoice {
    /// 选项标识符。
    pub choice_id: String,
    /// 本地化文本键。
    pub label_loc_key: String,
    /// 目标节点标识符。
    pub target_node_id: String,
    /// 展示/匹配优先级。
    pub priority: u32,
    /// 必须满足的旗标集合。
    pub required_flags: BTreeSet<String>,
    /// 禁止出现的旗标集合。
    pub forbidden_flags: BTreeSet<String>,
    /// 选择后设置的旗标集合。
    pub set_flags: BTreeSet<String>,
    /// 选择后清除的旗标集合。
    pub clear_flags: BTreeSet<String>,
}

/// 叙事对话节点镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaNode {
    /// 节点标识符。
    pub node_id: String,
    /// 节点类型。
    pub kind: NarrativeDialogueDeltaNodeKind,
    /// 说话人标识（可选）。
    pub speaker_id: Option<String>,
    /// 本地化台词键。
    pub text_loc_key: String,
    /// 顺序后继节点（`Line`/`Jump` 必填）。
    pub next_node_id: Option<String>,
    /// 选项列表（`Choice`/`Branch` 必填）。
    pub choices: Vec<NarrativeDialogueDeltaChoice>,
    /// 进入条件必须满足的旗标集合。
    pub required_flags: BTreeSet<String>,
    /// 进入条件禁止出现的旗标集合。
    pub forbidden_flags: BTreeSet<String>,
    /// 进入节点后设置的旗标集合。
    pub set_flags: BTreeSet<String>,
    /// 进入节点后清除的旗标集合。
    pub clear_flags: BTreeSet<String>,
    /// 是否为主线受保护节点。
    pub protected_mainline: bool,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据键值表。
    pub metadata: BTreeMap<String, String>,
}

/// 叙事对话图记录镜像（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaGraphRecord {
    /// 对话图标识符。
    pub graph_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 说明文本。
    pub description: String,
    /// 保护级别。
    pub protection: NarrativeDialogueDeltaProtectionPolicy,
    /// 入口节点标识符。
    pub entry_node_id: String,
    /// 图级显式声明的受保护节点集合。
    pub protected_node_ids: BTreeSet<String>,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据键值表。
    pub metadata: BTreeMap<String, String>,
    /// 节点映射表（键必须等于 `node.node_id`）。
    pub nodes: BTreeMap<String, NarrativeDialogueDeltaNode>,
}

/// 字符串头字段前后变更（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaStringChange {
    /// 变更前值。
    pub before: String,
    /// 变更后值。
    pub after: String,
}

/// 单张对话图的增量变更记录（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaGraphChange {
    /// 对话图标识符。
    pub graph_id: String,
    /// 操作类型。
    pub op: NarrativeDialogueDeltaOpKind,
    /// 变更前保护级别（`Update`/`Remove` 必填，`Add` 必须为 `None`）。
    pub before_protection: Option<NarrativeDialogueDeltaProtectionPolicy>,
    /// 变更后完整对话图记录（`Add`/`Update` 必填，`Remove` 必须为 `None`）。
    pub after: Option<NarrativeDialogueDeltaGraphRecord>,
    /// 本次变更中移除的受保护节点 ID 集合。
    pub removed_protected_node_ids: BTreeSet<String>,
}

/// 预检审计发现条目（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaAuditFinding {
    /// 稳定发现编码。
    pub code: String,
    /// 严重级别。
    pub severity: NarrativeDialogueDeltaAuditSeverity,
    /// 目标实体标识。
    pub target: String,
    /// 人类可读说明。
    pub message: String,
}

/// 预检审计摘要（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPreflightAudit {
    /// 审计结论。
    pub verdict: NarrativeDialogueDeltaPreflightVerdict,
    /// 是否需要锁定/主线图审批。
    pub requires_locked_graph_approval: bool,
    /// 是否需要受保护节点审批。
    pub requires_protected_node_approval: bool,
    /// 是否需要主线保护策略审批。
    pub requires_mainline_policy_approval: bool,
    /// 受影响的锁定/主线图 ID 集合。
    pub affected_locked_graph_ids: BTreeSet<String>,
    /// 受影响的受保护节点引用集合（`graph_id::node_id`）。
    pub affected_protected_node_refs: BTreeSet<String>,
    /// 审计发现列表。
    pub findings: Vec<NarrativeDialogueDeltaAuditFinding>,
}

/// 补丁增量统计信息（与 Persist 层对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStats {
    /// 新增对话图数量。
    pub added_graphs: u32,
    /// 更新对话图数量。
    pub updated_graphs: u32,
    /// 移除对话图数量。
    pub removed_graphs: u32,
    /// 新增受保护主线图策略数量。
    pub added_protected_mainline_graphs: u32,
    /// 移除受保护主线图策略数量。
    pub removed_protected_mainline_graphs: u32,
    /// 本次增量涉及的图后置节点总数。
    pub total_nodes_in_delta: u32,
}

impl NarrativeDialogueDeltaPatchStats {
    /// 返回图变更与主线策略变更总数。
    #[must_use]
    pub const fn total_graph_and_policy_changes(self) -> u32 {
        self.added_graphs
            .saturating_add(self.updated_graphs)
            .saturating_add(self.removed_graphs)
            .saturating_add(self.added_protected_mainline_graphs)
            .saturating_add(self.removed_protected_mainline_graphs)
    }
}

/// 叙事对话增量补丁快照（与 Persist 层逐字段对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchSnapshot {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 单调递增序列号（从 1 开始）。
    pub sequence: u64,
    /// 所属工作区标识。
    pub workspace_id: String,
    /// 基线版本号（>= 1）。
    pub base_revision: u64,
    /// 目标版本号（> base_revision）。
    pub target_revision: u64,
    /// 基线集合 BLAKE3 摘要（64 位小写 hex）。
    pub base_snapshot_blake3_hex: String,
    /// 目标集合 BLAKE3 摘要（64 位小写 hex）。
    pub target_snapshot_blake3_hex: String,
    /// 上一补丁快照的 `content_blake3_hex`（链式防篡改）。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 作者标识。
    pub author: String,
    /// 变更原因说明。
    pub reason: String,
    /// 默认语言区域变更。
    pub default_locale_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 默认对话图变更。
    pub default_graph_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 当前活跃对话图变更。
    pub active_graph_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 对话图增量变更映射表。
    pub graph_deltas: BTreeMap<String, NarrativeDialogueDeltaGraphChange>,
    /// 受保护主线图策略增量映射表。
    pub protected_mainline_graph_deltas: BTreeMap<String, NarrativeDialogueProtectedGraphDeltaOp>,
    /// 审批记录键值表。
    pub approval_notes: BTreeMap<String, String>,
    /// 增量统计。
    pub stats: NarrativeDialogueDeltaPatchStats,
    /// 预检审计结果。
    pub preflight_audit: NarrativeDialogueDeltaPreflightAudit,
    /// 内层载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 外层快照内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 构建规范补丁快照的入参（用于离线工具与测试夹具）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchBuildParams {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 序列号（>= 1）。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线版本（>= 1）。
    pub base_revision: u64,
    /// 目标版本（> base_revision）。
    pub target_revision: u64,
    /// 基线集合摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标集合摘要。
    pub target_snapshot_blake3_hex: String,
    /// 上一快照摘要。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 作者。
    pub author: String,
    /// 变更原因。
    pub reason: String,
    /// 默认语言变更。
    pub default_locale_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 默认对话图变更。
    pub default_graph_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 活跃对话图变更。
    pub active_graph_delta: Option<NarrativeDialogueDeltaStringChange>,
    /// 对话图增量变更表。
    pub graph_deltas: BTreeMap<String, NarrativeDialogueDeltaGraphChange>,
    /// 受保护主线图策略增量表。
    pub protected_mainline_graph_deltas: BTreeMap<String, NarrativeDialogueProtectedGraphDeltaOp>,
    /// 审批备注表。
    pub approval_notes: BTreeMap<String, String>,
    /// 预检审计。
    pub preflight_audit: NarrativeDialogueDeltaPreflightAudit,
}

/// 补丁摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchSummary {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 序列号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线版本。
    pub base_revision: u64,
    /// 目标版本。
    pub target_revision: u64,
    /// 作者。
    pub author: String,
    /// 预检审计结论。
    pub verdict: NarrativeDialogueDeltaPreflightVerdict,
    /// 统计信息。
    pub stats: NarrativeDialogueDeltaPatchStats,
    /// 总增量条目数（含头字段变更）。
    pub total_deltas: usize,
    /// 审计发现条目数。
    pub findings_count: usize,
    /// 内层载荷摘要。
    pub payload_blake3_hex: String,
    /// 外层内容摘要。
    pub content_blake3_hex: String,
    /// 上一快照摘要。
    pub previous_snapshot_blake3_hex: Option<String>,
}

/// 存储整体完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeDialogueDeltaPatchStoreIntegrityStatus {
    /// 健康。
    Healthy,
    /// 空存储目录。
    Empty,
    /// 存在降级或非阻断残留。
    Degraded,
    /// 存在校验失败或损坏。
    Corrupted,
}

impl NarrativeDialogueDeltaPatchStoreIntegrityStatus {
    /// 返回稳定小写状态名。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Empty => "empty",
            Self::Degraded => "degraded",
            Self::Corrupted => "corrupted",
        }
    }
}

/// 历史目录单项记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreHistoryItem {
    /// 历史文件名。
    pub file_name: String,
    /// 解析出的序号。
    pub sequence: u64,
    /// 补丁标识（校验通过时有值）。
    pub patch_id: Option<String>,
    /// 快照内容摘要（校验通过时有值）。
    pub content_blake3_hex: Option<String>,
    /// 上一快照摘要。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 预检审计结论。
    pub verdict: Option<NarrativeDialogueDeltaPreflightVerdict>,
    /// 文件大小（字节）。
    pub size_bytes: u64,
    /// 是否通过解析与校验。
    pub ok: bool,
    /// 错误说明（若失败）。
    pub error: Option<String>,
}

/// 单文件校验明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreFileCheck {
    /// 文件角色（`active` / `backup` / `history` / `temp` / `quarantine`）。
    pub role: String,
    /// 相对路径或文件名。
    pub path: String,
    /// 是否通过。
    pub ok: bool,
    /// 关联序列号。
    pub sequence: Option<u64>,
    /// 关联补丁 ID。
    pub patch_id: Option<String>,
    /// 关联内容摘要。
    pub content_blake3_hex: Option<String>,
    /// 失败原因列表。
    pub errors: Vec<String>,
}

/// `inspect` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreInspectOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 输出格式。
    pub format: NarrativeDialogueDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `inspect` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreInspectReport {
    /// 存储目录字符串。
    pub store_dir: String,
    /// 整体状态。
    pub status: NarrativeDialogueDeltaPatchStoreIntegrityStatus,
    /// 当前生效文件是否存在。
    pub active_exists: bool,
    /// 当前生效文件是否有效。
    pub active_ok: bool,
    /// 当前生效快照摘要。
    pub active_summary: Option<NarrativeDialogueDeltaPatchSummary>,
    /// 当前生效文件错误信息。
    pub active_error: Option<String>,
    /// 备份文件是否存在。
    pub backup_exists: bool,
    /// 历史快照列表（按序号升序）。
    pub history: Vec<NarrativeDialogueDeltaPatchStoreHistoryItem>,
    /// 隔离区文件名列表（字典序）。
    pub quarantine_files: Vec<String>,
    /// 临时残留文件名列表（字典序）。
    pub temp_files: Vec<String>,
    /// 链式连续性是否全部通过。
    pub chain_ok: bool,
    /// 诊断信息。
    pub notes: Vec<String>,
}

/// `verify` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreVerifyOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 严格模式（不允许 `.tmp`、`.bak` 或隔离文件残留）。
    pub strict: bool,
    /// 要求必须存在且有效的 active 文件。
    pub require_active: bool,
    /// 要求历史序号严格连续（每次 +1）。
    pub require_contiguous_sequence: bool,
    /// 要求相邻历史快照的 `previous_snapshot_blake3_hex` 形成完整哈希链。
    pub require_chain: bool,
    /// 输出格式。
    pub format: NarrativeDialogueDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `verify` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreVerifyReport {
    /// 存储目录字符串。
    pub store_dir: String,
    /// 是否全部通过。
    pub ok: bool,
    /// 严格模式标志。
    pub strict: bool,
    /// 已检查文件总数。
    pub checked_files: usize,
    /// 失败文件数。
    pub failed_files: usize,
    /// 哈希链错误列表。
    pub chain_errors: Vec<String>,
    /// 严格模式残留错误列表。
    pub hygiene_errors: Vec<String>,
    /// 逐文件检查明细。
    pub files: Vec<NarrativeDialogueDeltaPatchStoreFileCheck>,
}

/// 补丁差异条目（与 Persist 层对齐）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchDiffEntry {
    /// 差异作用域（`header` / `graph` / `protected_mainline`）。
    pub scope: String,
    /// 差异键。
    pub key: String,
    /// 变更类型。
    pub kind: NarrativeDialogueDeltaPatchDiffChangeKind,
    /// 变更前摘要。
    pub before_summary: Option<String>,
    /// 变更后摘要。
    pub after_summary: Option<String>,
}

/// `diff` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreDiffOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 起始快照定位（序号、`active` 或文件路径；缺省为倒数第二条历史）。
    pub from: Option<String>,
    /// 目标快照定位（序号、`active` 或文件路径；缺省为 `active` 或最新历史）。
    pub to: Option<String>,
    /// 存在任何差异即违规。
    pub fail_on_change: bool,
    /// 存在锁定/主线图变更即违规。
    pub fail_on_locked_graph_change: bool,
    /// 存在受保护节点变更即违规。
    pub fail_on_protected_node_change: bool,
    /// 存在受保护主线图策略变更即违规。
    pub fail_on_mainline_policy_change: bool,
    /// 存在头字段变更（默认语言/默认图/活跃图）即违规。
    pub fail_on_header_change: bool,
    /// 目标快照预检结论为 `Rejected` 即违规。
    pub fail_on_rejected: bool,
    /// 目标快照最大允许增量条目数。
    pub max_deltas: Option<usize>,
    /// 目标快照最大允许审计发现数。
    pub max_findings: Option<usize>,
    /// 输出格式。
    pub format: NarrativeDialogueDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `diff` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreDiffReport {
    /// 存储目录字符串。
    pub store_dir: String,
    /// 起始补丁 ID。
    pub from_patch_id: String,
    /// 目标补丁 ID。
    pub to_patch_id: String,
    /// 起始序号。
    pub from_sequence: u64,
    /// 目标序号。
    pub to_sequence: u64,
    /// 差异条目列表。
    pub entries: Vec<NarrativeDialogueDeltaPatchDiffEntry>,
    /// 确定性差异 BLAKE3 摘要（与 Persist 层逐字节一致）。
    pub diff_blake3_hex: String,
    /// 策略门禁是否通过。
    pub policy_ok: bool,
    /// 策略违规明细。
    pub policy_violations: Vec<String>,
}

/// `audit` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreAuditOptions {
    /// 存储目录路径。
    pub store_dir: PathBuf,
    /// 严格模式（收紧默认门禁：要求审批备注且不允许未显式豁免的高敏变更）。
    pub strict: bool,
    /// 是否允许 `RequiresApproval` 结论。
    pub allow_requires_approval: bool,
    /// 是否允许 `Rejected` 结论。
    pub allow_rejected: bool,
    /// 是否允许锁定/主线图变更。
    pub allow_locked_graph_change: bool,
    /// 是否允许受保护节点变更。
    pub allow_protected_node_change: bool,
    /// 是否允许受保护主线图策略变更。
    pub allow_mainline_policy_change: bool,
    /// 是否允许头字段变更（默认语言/默认图/活跃图）。
    pub allow_header_change: bool,
    /// 涉及需审批变更时是否强制要求非空 `approval_notes`。
    pub require_approval_notes: bool,
    /// 单补丁最大允许增量条目数。
    pub max_deltas: Option<usize>,
    /// 单补丁最大允许审计发现数。
    pub max_findings: Option<usize>,
    /// 输出格式。
    pub format: NarrativeDialogueDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// 审计报告中的单条快照评估明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStoreAuditItem {
    /// 序列号。
    pub sequence: u64,
    /// 补丁 ID。
    pub patch_id: String,
    /// 预检审计结论。
    pub verdict: NarrativeDialogueDeltaPreflightVerdict,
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
pub struct NarrativeDialogueDeltaPatchStoreAuditReport {
    /// 存储目录字符串。
    pub store_dir: String,
    /// 是否全部通过。
    pub ok: bool,
    /// 已审计快照数。
    pub audited_snapshots: usize,
    /// 违规总数。
    pub violation_count: usize,
    /// 逐快照审计明细。
    pub items: Vec<NarrativeDialogueDeltaPatchStoreAuditItem>,
    /// 全局违规列表。
    pub violations: Vec<String>,
}

/// `prune` 子命令选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStorePruneOptions {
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
    pub format: NarrativeDialogueDeltaPatchStoreOutputFormat,
    /// 可选落盘路径。
    pub out_path: Option<PathBuf>,
}

/// `prune` 子命令报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPatchStorePruneReport {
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
// 核心构建、校验与 BLAKE3 摘要计算（与 Persist PR #580 逐字节对齐）
// ============================================================================

/// 生成规范历史文件名：`seq_{sequence:020}.ron`。
#[must_use]
pub fn narrative_dialogue_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}.{NARRATIVE_DIALOGUE_DELTA_PATCH_FILE_EXTENSION}")
}

/// 解析规范历史文件名中的序列号。
#[must_use]
pub fn parse_narrative_dialogue_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let suffix = format!(".{NARRATIVE_DIALOGUE_DELTA_PATCH_FILE_EXTENSION}");
    let body = file_name.strip_prefix("seq_")?.strip_suffix(&suffix)?;
    if body.len() != 20 || !body.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq = body.parse::<u64>().ok()?;
    (seq >= 1).then_some(seq)
}

/// 计算补丁统计信息（与 Persist 层对齐）。
#[must_use]
pub fn compute_narrative_dialogue_patch_stats(
    graph_deltas: &BTreeMap<String, NarrativeDialogueDeltaGraphChange>,
    protected_mainline_graph_deltas: &BTreeMap<String, NarrativeDialogueProtectedGraphDeltaOp>,
) -> NarrativeDialogueDeltaPatchStats {
    let mut added_graphs = 0_u32;
    let mut updated_graphs = 0_u32;
    let mut removed_graphs = 0_u32;
    let mut total_nodes_in_delta = 0_u32;

    for change in graph_deltas.values() {
        match change.op {
            NarrativeDialogueDeltaOpKind::Add => added_graphs = added_graphs.saturating_add(1),
            NarrativeDialogueDeltaOpKind::Update => {
                updated_graphs = updated_graphs.saturating_add(1);
            }
            NarrativeDialogueDeltaOpKind::Remove => {
                removed_graphs = removed_graphs.saturating_add(1);
            }
        }
        if let Some(after) = &change.after {
            let n = u32::try_from(after.nodes.len()).unwrap_or(u32::MAX);
            total_nodes_in_delta = total_nodes_in_delta.saturating_add(n);
        }
    }

    let mut added_protected_mainline_graphs = 0_u32;
    let mut removed_protected_mainline_graphs = 0_u32;
    for op in protected_mainline_graph_deltas.values() {
        match op {
            NarrativeDialogueProtectedGraphDeltaOp::Add => {
                added_protected_mainline_graphs = added_protected_mainline_graphs.saturating_add(1);
            }
            NarrativeDialogueProtectedGraphDeltaOp::Remove => {
                removed_protected_mainline_graphs =
                    removed_protected_mainline_graphs.saturating_add(1);
            }
        }
    }

    NarrativeDialogueDeltaPatchStats {
        added_graphs,
        updated_graphs,
        removed_graphs,
        added_protected_mainline_graphs,
        removed_protected_mainline_graphs,
        total_nodes_in_delta,
    }
}

impl NarrativeDialogueDeltaGraphRecord {
    /// 返回生效受保护节点集合（图级 `protected_node_ids` 与节点级 `protected_mainline` 并集）。
    #[must_use]
    pub fn effective_protected_nodes(&self) -> BTreeSet<String> {
        let mut out = self.protected_node_ids.clone();
        for (node_id, node) in &self.nodes {
            if node.protected_mainline {
                out.insert(node_id.clone());
            }
        }
        out
    }

    /// 校验单张对话图结构与图拓扑不变量。
    pub fn validate(&self) -> Result<(), String> {
        validate_entity_id(&self.graph_id, "graph_id")?;
        validate_text_field(&self.display_name, "display_name", 1, MAX_NAME_LEN)?;
        validate_text_field(
            &self.description,
            "description",
            0,
            NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_entity_id(&self.entry_node_id, "entry_node_id")?;
        validate_tags(&self.tags, "graph.tags")?;
        validate_metadata(&self.metadata, "graph.metadata")?;

        if self.nodes.is_empty() {
            return Err(format!(
                "graph '{}' must contain at least one node",
                self.graph_id
            ));
        }
        if self.nodes.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_NODES_PER_GRAPH {
            return Err(format!(
                "graph '{}' node count {} exceeds max {}",
                self.graph_id,
                self.nodes.len(),
                NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_NODES_PER_GRAPH
            ));
        }
        if !self.nodes.contains_key(&self.entry_node_id) {
            return Err(format!(
                "graph '{}' entry_node_id '{}' does not exist in nodes",
                self.graph_id, self.entry_node_id
            ));
        }
        for protected_id in &self.protected_node_ids {
            validate_entity_id(protected_id, "protected_node_ids")?;
            if !self.nodes.contains_key(protected_id) {
                return Err(format!(
                    "graph '{}' protected_node_id '{}' does not exist in nodes",
                    self.graph_id, protected_id
                ));
            }
        }

        let mut end_nodes = Vec::new();
        let mut reverse_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut forward_edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

        for (map_key, node) in &self.nodes {
            if map_key != &node.node_id {
                return Err(format!(
                    "graph '{}' node map key '{}' != node.node_id '{}'",
                    self.graph_id, map_key, node.node_id
                ));
            }
            validate_node(node)?;
            let src = node.node_id.as_str();
            let fwd = forward_edges.entry(src).or_default();

            match node.kind {
                NarrativeDialogueDeltaNodeKind::End => {
                    end_nodes.push(src);
                }
                NarrativeDialogueDeltaNodeKind::Line | NarrativeDialogueDeltaNodeKind::Jump => {
                    if let Some(next_id) = node.next_node_id.as_deref() {
                        if !self.nodes.contains_key(next_id) {
                            return Err(format!(
                                "graph '{}' node '{}' next_node_id '{}' not found",
                                self.graph_id, src, next_id
                            ));
                        }
                        fwd.push(next_id);
                        reverse_edges.entry(next_id).or_default().push(src);
                    }
                }
                NarrativeDialogueDeltaNodeKind::Choice | NarrativeDialogueDeltaNodeKind::Branch => {
                    for choice in &node.choices {
                        let target = choice.target_node_id.as_str();
                        if !self.nodes.contains_key(target) {
                            return Err(format!(
                                "graph '{}' node '{}' choice '{}' target '{}' not found",
                                self.graph_id, src, choice.choice_id, target
                            ));
                        }
                        fwd.push(target);
                        reverse_edges.entry(target).or_default().push(src);
                    }
                }
            }
        }

        if end_nodes.is_empty() {
            return Err(format!(
                "graph '{}' must contain at least one End node",
                self.graph_id
            ));
        }

        // 正向 BFS：从 entry_node_id 必须可达全部节点（无孤立节点）。
        let mut visited_fwd: BTreeSet<&str> = BTreeSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        visited_fwd.insert(self.entry_node_id.as_str());
        queue.push_back(self.entry_node_id.as_str());
        while let Some(curr) = queue.pop_front() {
            if let Some(nexts) = forward_edges.get(curr) {
                for &next in nexts {
                    if visited_fwd.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        if visited_fwd.len() != self.nodes.len() {
            let missing: Vec<&str> = self
                .nodes
                .keys()
                .map(String::as_str)
                .filter(|id| !visited_fwd.contains(id))
                .collect();
            return Err(format!(
                "graph '{}' has unreachable orphan node(s) from entry '{}': {}",
                self.graph_id,
                self.entry_node_id,
                missing.join(", ")
            ));
        }

        // 反向 BFS：从所有 End 节点逆向可达全部节点（无无法结束的死循环陷阱）。
        let mut visited_rev: BTreeSet<&str> = BTreeSet::new();
        let mut rev_queue: VecDeque<&str> = VecDeque::new();
        for end in end_nodes {
            if visited_rev.insert(end) {
                rev_queue.push_back(end);
            }
        }
        while let Some(curr) = rev_queue.pop_front() {
            if let Some(prevs) = reverse_edges.get(curr) {
                for &prev in prevs {
                    if visited_rev.insert(prev) {
                        rev_queue.push_back(prev);
                    }
                }
            }
        }
        if visited_rev.len() != self.nodes.len() {
            let trapped: Vec<&str> = self
                .nodes
                .keys()
                .map(String::as_str)
                .filter(|id| !visited_rev.contains(id))
                .collect();
            return Err(format!(
                "graph '{}' has node(s) with no path to any End node (trapped loop): {}",
                self.graph_id,
                trapped.join(", ")
            ));
        }

        Ok(())
    }
}

impl NarrativeDialogueDeltaPatchSnapshot {
    /// 构建带规范统计与双层 BLAKE3 摘要的补丁快照。
    pub fn build(params: NarrativeDialogueDeltaPatchBuildParams) -> Result<Self, String> {
        let stats = compute_narrative_dialogue_patch_stats(
            &params.graph_deltas,
            &params.protected_mainline_graph_deltas,
        );
        let mut snap = Self {
            schema_version: NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION,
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
            default_graph_delta: params.default_graph_delta,
            active_graph_delta: params.active_graph_delta,
            graph_deltas: params.graph_deltas,
            protected_mainline_graph_deltas: params.protected_mainline_graph_deltas,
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

    /// 计算内层载荷 BLAKE3 摘要（与 Persist PR #580 逐字节对齐）。
    #[must_use]
    pub fn compute_payload_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_DIALOGUE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.workspace_id);
        hasher.write_bytes(&self.base_revision.to_le_bytes());
        hasher.write_bytes(&self.target_revision.to_le_bytes());
        hash_str(&mut hasher, &self.base_snapshot_blake3_hex);
        hash_str(&mut hasher, &self.target_snapshot_blake3_hex);
        hash_opt_string_change(&mut hasher, self.default_locale_delta.as_ref());
        hash_opt_string_change(&mut hasher, self.default_graph_delta.as_ref());
        hash_opt_string_change(&mut hasher, self.active_graph_delta.as_ref());

        hash_len(&mut hasher, self.graph_deltas.len());
        for (graph_id, change) in &self.graph_deltas {
            hash_str(&mut hasher, graph_id);
            hash_str(&mut hasher, &change.graph_id);
            hash_str(&mut hasher, change.op.as_str());
            hash_opt_str(
                &mut hasher,
                change
                    .before_protection
                    .map(NarrativeDialogueDeltaProtectionPolicy::as_str),
            );
            match &change.after {
                Some(after) => {
                    hasher.write_bytes(&[1]);
                    hash_graph_record(&mut hasher, after);
                }
                None => hasher.write_bytes(&[0]),
            }
            hash_str_set(&mut hasher, &change.removed_protected_node_ids);
        }

        hash_len(&mut hasher, self.protected_mainline_graph_deltas.len());
        for (graph_id, op) in &self.protected_mainline_graph_deltas {
            hash_str(&mut hasher, graph_id);
            hash_str(&mut hasher, op.as_str());
        }

        hash_to_hex(&hasher.finalize())
    }

    /// 计算完整快照 BLAKE3 摘要（与 Persist PR #580 逐字节对齐）。
    #[must_use]
    pub fn compute_content_blake3_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_DIALOGUE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.patch_id);
        hasher.write_bytes(&self.sequence.to_le_bytes());
        hash_opt_str(&mut hasher, self.previous_snapshot_blake3_hex.as_deref());
        hash_str(&mut hasher, &self.author);
        hash_str(&mut hasher, &self.reason);
        hash_str_map(&mut hasher, &self.approval_notes);

        hasher.write_bytes(&self.stats.added_graphs.to_le_bytes());
        hasher.write_bytes(&self.stats.updated_graphs.to_le_bytes());
        hasher.write_bytes(&self.stats.removed_graphs.to_le_bytes());
        hasher.write_bytes(&self.stats.added_protected_mainline_graphs.to_le_bytes());
        hasher.write_bytes(&self.stats.removed_protected_mainline_graphs.to_le_bytes());
        hasher.write_bytes(&self.stats.total_nodes_in_delta.to_le_bytes());

        hash_str(&mut hasher, self.preflight_audit.verdict.as_str());
        hasher.write_bytes(&[
            u8::from(self.preflight_audit.requires_locked_graph_approval),
            u8::from(self.preflight_audit.requires_protected_node_approval),
            u8::from(self.preflight_audit.requires_mainline_policy_approval),
        ]);
        hash_str_set(&mut hasher, &self.preflight_audit.affected_locked_graph_ids);
        hash_str_set(
            &mut hasher,
            &self.preflight_audit.affected_protected_node_refs,
        );
        hash_len(&mut hasher, self.preflight_audit.findings.len());
        for finding in &self.preflight_audit.findings {
            hash_str(&mut hasher, &finding.code);
            hash_str(&mut hasher, finding.severity.as_str());
            hash_str(&mut hasher, &finding.target);
            hash_str(&mut hasher, &finding.message);
        }

        hash_str(&mut hasher, &self.payload_blake3_hex);
        hash_to_hex(&hasher.finalize())
    }

    /// 返回总增量条目数（头字段变更 + 图变更 + 主线策略变更）。
    #[must_use]
    pub fn total_delta_count(&self) -> usize {
        let header_changes = usize::from(self.default_locale_delta.is_some())
            + usize::from(self.default_graph_delta.is_some())
            + usize::from(self.active_graph_delta.is_some());
        header_changes + self.graph_deltas.len() + self.protected_mainline_graph_deltas.len()
    }

    /// 返回受影响的锁定/主线图 ID 列表（字典序）。
    #[must_use]
    pub fn touched_locked_graphs(&self) -> BTreeSet<String> {
        let mut out = self.preflight_audit.affected_locked_graph_ids.clone();
        for (graph_id, change) in &self.graph_deltas {
            let before_protected = change
                .before_protection
                .is_some_and(NarrativeDialogueDeltaProtectionPolicy::is_protected);
            let after_protected = change
                .after
                .as_ref()
                .is_some_and(|g| g.protection.is_protected());
            if before_protected || after_protected {
                out.insert(graph_id.clone());
            }
        }
        out
    }

    /// 返回受影响的受保护节点引用集合（`graph_id::node_id`）。
    #[must_use]
    pub fn touched_protected_nodes(&self) -> BTreeSet<String> {
        let mut out = self.preflight_audit.affected_protected_node_refs.clone();
        for (graph_id, change) in &self.graph_deltas {
            for node_id in &change.removed_protected_node_ids {
                out.insert(format!("{graph_id}::{node_id}"));
            }
        }
        out
    }

    /// 完整校验字段、图拓扑、统计一致性和双层 BLAKE3 摘要。
    pub fn validate(&self) -> Result<(), String> {
        self.validate_fields()?;

        let expected_payload = self.compute_payload_blake3_hex();
        if self.payload_blake3_hex != expected_payload {
            return Err(format!(
                "payload_blake3_hex mismatch: expected '{expected_payload}', got '{}'",
                self.payload_blake3_hex
            ));
        }

        let expected_content = self.compute_content_blake3_hex();
        if self.content_blake3_hex != expected_content {
            return Err(format!(
                "content_blake3_hex mismatch: expected '{expected_content}', got '{}'",
                self.content_blake3_hex
            ));
        }

        Ok(())
    }

    /// 校验除摘要外的全部字段与语义不变量。
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {NARRATIVE_DIALOGUE_DELTA_PATCH_SCHEMA_VERSION})",
                self.schema_version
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
                "target_revision ({}) must be > base_revision ({})",
                self.target_revision, self.base_revision
            ));
        }
        validate_hex64(&self.base_snapshot_blake3_hex, "base_snapshot_blake3_hex")?;
        validate_hex64(
            &self.target_snapshot_blake3_hex,
            "target_snapshot_blake3_hex",
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_hex64(prev, "previous_snapshot_blake3_hex")?;
        }
        validate_text_field(&self.author, "author", 1, MAX_NAME_LEN)?;
        validate_text_field(
            &self.reason,
            "reason",
            1,
            NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        validate_metadata(&self.approval_notes, "approval_notes")?;

        if let Some(locale_delta) = &self.default_locale_delta {
            validate_locale_tag(&locale_delta.before, "default_locale_delta.before")?;
            validate_locale_tag(&locale_delta.after, "default_locale_delta.after")?;
            if locale_delta.before == locale_delta.after {
                return Err(String::from("default_locale_delta before == after"));
            }
        }
        if let Some(graph_delta) = &self.default_graph_delta {
            validate_entity_id(&graph_delta.before, "default_graph_delta.before")?;
            validate_entity_id(&graph_delta.after, "default_graph_delta.after")?;
            if graph_delta.before == graph_delta.after {
                return Err(String::from("default_graph_delta before == after"));
            }
        }
        if let Some(active_delta) = &self.active_graph_delta {
            validate_entity_id(&active_delta.before, "active_graph_delta.before")?;
            validate_entity_id(&active_delta.after, "active_graph_delta.after")?;
            if active_delta.before == active_delta.after {
                return Err(String::from("active_graph_delta before == after"));
            }
        }

        let total_deltas = self.total_delta_count();
        if total_deltas == 0 {
            return Err(String::from("patch must contain at least one delta entry"));
        }
        if total_deltas > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS {
            return Err(format!(
                "total_deltas ({total_deltas}) exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_DELTAS}"
            ));
        }
        if self.graph_deltas.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_GRAPHS {
            return Err(format!(
                "graph_deltas count ({}) exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_GRAPHS}",
                self.graph_deltas.len()
            ));
        }

        for (map_key, change) in &self.graph_deltas {
            if map_key != &change.graph_id {
                return Err(format!(
                    "graph_deltas map key '{map_key}' != change.graph_id '{}'",
                    change.graph_id
                ));
            }
            validate_entity_id(&change.graph_id, "graph_deltas.graph_id")?;
            for removed_node_id in &change.removed_protected_node_ids {
                validate_entity_id(removed_node_id, "removed_protected_node_ids")?;
            }
            match change.op {
                NarrativeDialogueDeltaOpKind::Add => {
                    if change.before_protection.is_some() {
                        return Err(format!(
                            "graph '{}' Add delta must have before_protection = None",
                            change.graph_id
                        ));
                    }
                    let Some(after) = &change.after else {
                        return Err(format!(
                            "graph '{}' Add delta must provide after graph record",
                            change.graph_id
                        ));
                    };
                    if after.graph_id != change.graph_id {
                        return Err(format!(
                            "graph '{}' Add after.graph_id '{}' mismatch",
                            change.graph_id, after.graph_id
                        ));
                    }
                    after.validate()?;
                }
                NarrativeDialogueDeltaOpKind::Update => {
                    if change.before_protection.is_none() {
                        return Err(format!(
                            "graph '{}' Update delta must provide before_protection",
                            change.graph_id
                        ));
                    }
                    let Some(after) = &change.after else {
                        return Err(format!(
                            "graph '{}' Update delta must provide after graph record",
                            change.graph_id
                        ));
                    };
                    if after.graph_id != change.graph_id {
                        return Err(format!(
                            "graph '{}' Update after.graph_id '{}' mismatch",
                            change.graph_id, after.graph_id
                        ));
                    }
                    after.validate()?;
                }
                NarrativeDialogueDeltaOpKind::Remove => {
                    if change.before_protection.is_none() {
                        return Err(format!(
                            "graph '{}' Remove delta must provide before_protection",
                            change.graph_id
                        ));
                    }
                    if change.after.is_some() {
                        return Err(format!(
                            "graph '{}' Remove delta must have after = None",
                            change.graph_id
                        ));
                    }
                }
            }
        }

        for graph_id in self.protected_mainline_graph_deltas.keys() {
            validate_entity_id(graph_id, "protected_mainline_graph_deltas.graph_id")?;
        }

        let expected_stats = compute_narrative_dialogue_patch_stats(
            &self.graph_deltas,
            &self.protected_mainline_graph_deltas,
        );
        if self.stats != expected_stats {
            return Err(format!(
                "stats mismatch: expected {:?}, got {:?}",
                expected_stats, self.stats
            ));
        }

        if self.preflight_audit.findings.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings count ({}) exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_AUDIT_FINDINGS}",
                self.preflight_audit.findings.len()
            ));
        }
        for finding in &self.preflight_audit.findings {
            validate_text_field(&finding.code, "finding.code", 1, MAX_METADATA_KEY_LEN)?;
            validate_text_field(&finding.target, "finding.target", 1, MAX_NAME_LEN)?;
            validate_text_field(
                &finding.message,
                "finding.message",
                1,
                NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_TEXT_LEN,
            )?;
        }

        validate_hex64(&self.payload_blake3_hex, "payload_blake3_hex")?;
        validate_hex64(&self.content_blake3_hex, "content_blake3_hex")?;

        Ok(())
    }

    /// 生成轻量摘要对象。
    #[must_use]
    pub fn summary(&self) -> NarrativeDialogueDeltaPatchSummary {
        NarrativeDialogueDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            author: self.author.clone(),
            verdict: self.preflight_audit.verdict,
            stats: self.stats,
            total_deltas: self.total_delta_count(),
            findings_count: self.preflight_audit.findings.len(),
            payload_blake3_hex: self.payload_blake3_hex.clone(),
            content_blake3_hex: self.content_blake3_hex.clone(),
            previous_snapshot_blake3_hex: self.previous_snapshot_blake3_hex.clone(),
        }
    }
}

/// 计算两个叙事对话增量补丁快照之间的确定性差异及 BLAKE3 摘要（与 Persist PR #580 逐字节对齐）。
#[must_use]
pub fn compute_narrative_dialogue_delta_patch_diff(
    from: &NarrativeDialogueDeltaPatchSnapshot,
    to: &NarrativeDialogueDeltaPatchSnapshot,
) -> (Vec<NarrativeDialogueDeltaPatchDiffEntry>, String) {
    let mut entries = Vec::new();

    compare_opt_header(
        &mut entries,
        "default_locale_delta",
        from.default_locale_delta.as_ref(),
        to.default_locale_delta.as_ref(),
    );
    compare_opt_header(
        &mut entries,
        "default_graph_delta",
        from.default_graph_delta.as_ref(),
        to.default_graph_delta.as_ref(),
    );
    compare_opt_header(
        &mut entries,
        "active_graph_delta",
        from.active_graph_delta.as_ref(),
        to.active_graph_delta.as_ref(),
    );

    let all_graph_ids: BTreeSet<&str> = from
        .graph_deltas
        .keys()
        .chain(to.graph_deltas.keys())
        .map(String::as_str)
        .collect();
    for graph_id in all_graph_ids {
        match (
            from.graph_deltas.get(graph_id),
            to.graph_deltas.get(graph_id),
        ) {
            (None, Some(after)) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("graph"),
                key: graph_id.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Added,
                before_summary: None,
                after_summary: Some(summarize_graph_change(after)),
            }),
            (Some(before), None) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("graph"),
                key: graph_id.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Removed,
                before_summary: Some(summarize_graph_change(before)),
                after_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                    scope: String::from("graph"),
                    key: graph_id.to_owned(),
                    kind: NarrativeDialogueDeltaPatchDiffChangeKind::Modified,
                    before_summary: Some(summarize_graph_change(before)),
                    after_summary: Some(summarize_graph_change(after)),
                });
            }
            _ => {}
        }
    }

    let all_mainline_ids: BTreeSet<&str> = from
        .protected_mainline_graph_deltas
        .keys()
        .chain(to.protected_mainline_graph_deltas.keys())
        .map(String::as_str)
        .collect();
    for graph_id in all_mainline_ids {
        match (
            from.protected_mainline_graph_deltas.get(graph_id),
            to.protected_mainline_graph_deltas.get(graph_id),
        ) {
            (None, Some(after)) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("protected_mainline"),
                key: graph_id.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Added,
                before_summary: None,
                after_summary: Some(after.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("protected_mainline"),
                key: graph_id.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Removed,
                before_summary: Some(before.as_str().to_owned()),
                after_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                    scope: String::from("protected_mainline"),
                    key: graph_id.to_owned(),
                    kind: NarrativeDialogueDeltaPatchDiffChangeKind::Modified,
                    before_summary: Some(before.as_str().to_owned()),
                    after_summary: Some(after.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_DIALOGUE_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &from.patch_id);
    hash_str(&mut hasher, &to.patch_id);
    hasher.write_bytes(&from.sequence.to_le_bytes());
    hasher.write_bytes(&to.sequence.to_le_bytes());
    hash_len(&mut hasher, entries.len());
    for entry in &entries {
        hash_str(&mut hasher, &entry.scope);
        hash_str(&mut hasher, &entry.key);
        hash_str(&mut hasher, entry.kind.as_str());
        hash_opt_str(&mut hasher, entry.before_summary.as_deref());
        hash_opt_str(&mut hasher, entry.after_summary.as_deref());
    }

    (entries, hash_to_hex(&hasher.finalize()))
}

/// 将补丁快照原子写入指定存储目录的 `active` 文件与 `history/seq_*.ron`。
pub fn save_narrative_dialogue_delta_patch_snapshot(
    store_dir: &Path,
    snapshot: &NarrativeDialogueDeltaPatchSnapshot,
) -> Result<(), String> {
    snapshot.validate()?;
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME);
    fs::create_dir_all(&history_dir).map_err(|err| {
        format!(
            "failed to create history dir '{}': {err}",
            history_dir.display()
        )
    })?;

    let ron = serialize_narrative_dialogue_snapshot_to_canonical_ron(snapshot);
    let history_path = history_dir.join(narrative_dialogue_delta_patch_history_file_name(
        snapshot.sequence,
    ));
    atomic_write_text(&history_path, &ron)?;

    let active_path = store_dir.join(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME);
    atomic_write_text(&active_path, &ron)?;
    Ok(())
}

// ============================================================================
// 校验辅助函数
// ============================================================================

fn validate_entity_id(id: &str, field: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_ID_LEN {
        return Err(format!(
            "{field} '{id}' length must be in 1..={NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_ID_LEN}"
        ));
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(format!(
            "{field} '{id}' cannot start/end with '.' or contain '..'"
        ));
    }
    let bytes = id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "{field} '{id}' must start with lowercase ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("{field} '{id}' contains invalid characters"));
    }
    Ok(())
}

fn validate_patch_id(patch_id: &str) -> Result<(), String> {
    if patch_id.len() < NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN {
        return Err(format!(
            "patch_id '{patch_id}' length must be >= {NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN}"
        ));
    }
    validate_entity_id(patch_id, "patch_id")
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), String> {
    if workspace_id.len() < NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN
        || workspace_id.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN
    {
        return Err(format!(
            "workspace_id '{workspace_id}' length must be in {NARRATIVE_DIALOGUE_DELTA_PATCH_MIN_ID_LEN}..={NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN}"
        ));
    }
    if workspace_id.starts_with('.') || workspace_id.ends_with('.') || workspace_id.contains("..") {
        return Err(format!(
            "workspace_id '{workspace_id}' cannot start/end with '.' or contain '..'"
        ));
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "workspace_id '{workspace_id}' contains invalid characters"
        ));
    }
    Ok(())
}

fn validate_loc_key(key: &str, field: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_LOC_KEY_LEN {
        return Err(format!(
            "{field} '{key}' length must be in 1..={MAX_LOC_KEY_LEN}"
        ));
    }
    if key
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!(
            "{field} '{key}' cannot contain whitespace or control chars"
        ));
    }
    Ok(())
}

fn validate_locale_tag(tag: &str, field: &str) -> Result<(), String> {
    let normalized = normalize_locale_tag(tag)
        .map_err(|err| format!("{field} '{tag}' is not a valid BCP-47 locale tag: {err}"))?;
    if normalized != tag {
        return Err(format!(
            "{field} '{tag}' must be normalized BCP-47 form '{normalized}'"
        ));
    }
    Ok(())
}

fn validate_text_field(
    val: &str,
    field: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), String> {
    if val.len() < min_len || val.len() > max_len {
        return Err(format!(
            "{field} length {} must be in {min_len}..={max_len}",
            val.len()
        ));
    }
    if val.contains('\0') || val.contains('\r') {
        return Err(format!("{field} cannot contain NUL or CR characters"));
    }
    Ok(())
}

fn validate_hex64(hex: &str, field: &str) -> Result<(), String> {
    if hex.len() != DIGEST_HEX_LEN
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "{field} '{hex}' must be 64 lowercase hexadecimal characters"
        ));
    }
    Ok(())
}

fn validate_flag_sets(
    required: &BTreeSet<String>,
    forbidden: &BTreeSet<String>,
    set: &BTreeSet<String>,
    clear: &BTreeSet<String>,
    context: &str,
) -> Result<(), String> {
    for (name, flags) in [
        ("required_flags", required),
        ("forbidden_flags", forbidden),
        ("set_flags", set),
        ("clear_flags", clear),
    ] {
        if flags.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT {
            return Err(format!(
                "{context}.{name} count {} exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_FLAGS_PER_ELEMENT}",
                flags.len()
            ));
        }
        for flag in flags {
            validate_entity_id(flag, name)?;
        }
    }
    if let Some(conflict) = required.intersection(forbidden).next() {
        return Err(format!(
            "{context} flag '{conflict}' appears in both required_flags and forbidden_flags"
        ));
    }
    if let Some(conflict) = set.intersection(clear).next() {
        return Err(format!(
            "{context} flag '{conflict}' appears in both set_flags and clear_flags"
        ));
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
        validate_text_field(tag, field, 1, MAX_TAG_LEN)?;
    }
    Ok(())
}

fn validate_metadata(map: &BTreeMap<String, String>, field: &str) -> Result<(), String> {
    if map.len() > MAX_METADATA_COUNT {
        return Err(format!(
            "{field} count {} exceeds max {MAX_METADATA_COUNT}",
            map.len()
        ));
    }
    for (k, v) in map {
        validate_text_field(k, field, 1, MAX_METADATA_KEY_LEN)?;
        validate_text_field(v, field, 0, MAX_METADATA_VALUE_LEN)?;
    }
    Ok(())
}

fn validate_node(node: &NarrativeDialogueDeltaNode) -> Result<(), String> {
    validate_entity_id(&node.node_id, "node_id")?;
    if let Some(speaker) = &node.speaker_id {
        validate_entity_id(speaker, "speaker_id")?;
    }
    validate_loc_key(&node.text_loc_key, "text_loc_key")?;
    validate_flag_sets(
        &node.required_flags,
        &node.forbidden_flags,
        &node.set_flags,
        &node.clear_flags,
        &format!("node '{}'", node.node_id),
    )?;
    validate_tags(&node.tags, "node.tags")?;
    validate_metadata(&node.metadata, "node.metadata")?;

    match node.kind {
        NarrativeDialogueDeltaNodeKind::End => {
            if node.next_node_id.is_some() || !node.choices.is_empty() {
                return Err(format!(
                    "End node '{}' cannot have next_node_id or choices",
                    node.node_id
                ));
            }
        }
        NarrativeDialogueDeltaNodeKind::Line | NarrativeDialogueDeltaNodeKind::Jump => {
            let Some(next_id) = &node.next_node_id else {
                return Err(format!(
                    "{} node '{}' must specify next_node_id",
                    node.kind.as_str(),
                    node.node_id
                ));
            };
            validate_entity_id(next_id, "next_node_id")?;
            if next_id == &node.node_id {
                return Err(format!(
                    "node '{}' cannot self-loop via next_node_id",
                    node.node_id
                ));
            }
            if !node.choices.is_empty() {
                return Err(format!(
                    "{} node '{}' cannot have choices",
                    node.kind.as_str(),
                    node.node_id
                ));
            }
        }
        NarrativeDialogueDeltaNodeKind::Choice | NarrativeDialogueDeltaNodeKind::Branch => {
            if node.next_node_id.is_some() {
                return Err(format!(
                    "{} node '{}' cannot have next_node_id",
                    node.kind.as_str(),
                    node.node_id
                ));
            }
            if node.choices.is_empty() {
                return Err(format!(
                    "{} node '{}' must have at least one choice",
                    node.kind.as_str(),
                    node.node_id
                ));
            }
            if node.choices.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_CHOICES_PER_NODE {
                return Err(format!(
                    "node '{}' choice count {} exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_CHOICES_PER_NODE}",
                    node.node_id,
                    node.choices.len()
                ));
            }
            let mut seen_choice_ids = BTreeSet::new();
            for choice in &node.choices {
                validate_entity_id(&choice.choice_id, "choice_id")?;
                if !seen_choice_ids.insert(choice.choice_id.as_str()) {
                    return Err(format!(
                        "node '{}' contains duplicate choice_id '{}'",
                        node.node_id, choice.choice_id
                    ));
                }
                validate_loc_key(&choice.label_loc_key, "label_loc_key")?;
                validate_entity_id(&choice.target_node_id, "target_node_id")?;
                if choice.target_node_id == node.node_id {
                    return Err(format!(
                        "node '{}' choice '{}' cannot self-loop",
                        node.node_id, choice.choice_id
                    ));
                }
                validate_flag_sets(
                    &choice.required_flags,
                    &choice.forbidden_flags,
                    &choice.set_flags,
                    &choice.clear_flags,
                    &format!("node '{}' choice '{}'", node.node_id, choice.choice_id),
                )?;
            }
        }
    }
    Ok(())
}

// ============================================================================
// BLAKE3 二进制哈希辅助（与 Persist PR #580 逐字节对齐）
// ============================================================================

fn hash_len(hasher: &mut Blake3Hasher, len: usize) {
    let n = u64::try_from(len).unwrap_or(u64::MAX);
    hasher.write_bytes(&n.to_le_bytes());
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

fn hash_opt_string_change(
    hasher: &mut Blake3Hasher,
    change: Option<&NarrativeDialogueDeltaStringChange>,
) {
    match change {
        Some(delta) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, &delta.before);
            hash_str(hasher, &delta.after);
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

fn hash_graph_record(hasher: &mut Blake3Hasher, graph: &NarrativeDialogueDeltaGraphRecord) {
    hash_str(hasher, &graph.graph_id);
    hash_str(hasher, &graph.display_name);
    hash_str(hasher, &graph.description);
    hash_str(hasher, graph.protection.as_str());
    hash_str(hasher, &graph.entry_node_id);
    hash_str_set(hasher, &graph.protected_node_ids);
    hash_str_set(hasher, &graph.tags);
    hash_str_map(hasher, &graph.metadata);
    hash_len(hasher, graph.nodes.len());
    for (node_id, node) in &graph.nodes {
        hash_str(hasher, node_id);
        hash_str(hasher, &node.node_id);
        hash_str(hasher, node.kind.as_str());
        hash_opt_str(hasher, node.speaker_id.as_deref());
        hash_str(hasher, &node.text_loc_key);
        hash_opt_str(hasher, node.next_node_id.as_deref());
        hash_len(hasher, node.choices.len());
        for choice in &node.choices {
            hash_str(hasher, &choice.choice_id);
            hash_str(hasher, &choice.label_loc_key);
            hash_str(hasher, &choice.target_node_id);
            hasher.write_bytes(&choice.priority.to_le_bytes());
            hash_str_set(hasher, &choice.required_flags);
            hash_str_set(hasher, &choice.forbidden_flags);
            hash_str_set(hasher, &choice.set_flags);
            hash_str_set(hasher, &choice.clear_flags);
        }
        hash_str_set(hasher, &node.required_flags);
        hash_str_set(hasher, &node.forbidden_flags);
        hash_str_set(hasher, &node.set_flags);
        hash_str_set(hasher, &node.clear_flags);
        hasher.write_bytes(&[u8::from(node.protected_mainline)]);
        hash_str_set(hasher, &node.tags);
        hash_str_map(hasher, &node.metadata);
    }
}

fn compare_opt_header(
    entries: &mut Vec<NarrativeDialogueDeltaPatchDiffEntry>,
    key: &str,
    from: Option<&NarrativeDialogueDeltaStringChange>,
    to: Option<&NarrativeDialogueDeltaStringChange>,
) {
    match (from, to) {
        (None, Some(after)) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
            scope: String::from("header"),
            key: key.to_owned(),
            kind: NarrativeDialogueDeltaPatchDiffChangeKind::Added,
            before_summary: None,
            after_summary: Some(format!("{} -> {}", after.before, after.after)),
        }),
        (Some(before), None) => entries.push(NarrativeDialogueDeltaPatchDiffEntry {
            scope: String::from("header"),
            key: key.to_owned(),
            kind: NarrativeDialogueDeltaPatchDiffChangeKind::Removed,
            before_summary: Some(format!("{} -> {}", before.before, before.after)),
            after_summary: None,
        }),
        (Some(before), Some(after)) if before != after => {
            entries.push(NarrativeDialogueDeltaPatchDiffEntry {
                scope: String::from("header"),
                key: key.to_owned(),
                kind: NarrativeDialogueDeltaPatchDiffChangeKind::Modified,
                before_summary: Some(format!("{} -> {}", before.before, before.after)),
                after_summary: Some(format!("{} -> {}", after.before, after.after)),
            });
        }
        _ => {}
    }
}

fn summarize_graph_change(change: &NarrativeDialogueDeltaGraphChange) -> String {
    let nodes = change.after.as_ref().map_or(0, |g| g.nodes.len());
    format!(
        "op={},nodes={},removed_protected={}",
        change.op.as_str(),
        nodes,
        change.removed_protected_node_ids.len()
    )
}

// ============================================================================
// 核心 CLI 操作：inspect / verify / diff / audit / prune
// ============================================================================

/// 执行离线 `inspect` 操作。
pub fn inspect_narrative_dialogue_delta_patch_store_cli(
    options: &NarrativeDialogueDeltaPatchStoreInspectOptions,
) -> Result<NarrativeDialogueDeltaPatchStoreInspectReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;

    let active_path = options
        .store_dir
        .join(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let backup_path = options.store_dir.join(format!(
        "{NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX}"
    ));
    let active_exists = active_path.is_file();
    let backup_exists = backup_path.is_file();

    let (active_ok, active_summary, active_error) = if active_exists {
        match load_and_validate_snapshot_file(&active_path) {
            Ok(snap) => (true, Some(snap.summary()), None),
            Err(err) => (false, None, Some(err)),
        }
    } else {
        (false, None, None)
    };

    let history = scan_history_items(&options.store_dir)
        .map_err(|err| io_format_error("STORE_SCAN_FAILED", "inspect", &err, options.format))?;
    let quarantine_files = list_named_files(
        &options
            .store_dir
            .join(NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME),
    )
    .map_err(|err| io_format_error("STORE_SCAN_FAILED", "inspect", &err, options.format))?;
    let temp_files = list_temp_files(&options.store_dir)
        .map_err(|err| io_format_error("STORE_SCAN_FAILED", "inspect", &err, options.format))?;

    let mut chain_ok = true;
    let mut prev_digest: Option<&str> = None;
    for item in &history {
        if !item.ok {
            chain_ok = false;
            continue;
        }
        if let Some(expected_prev) = prev_digest
            && item.previous_snapshot_blake3_hex.as_deref() != Some(expected_prev)
        {
            chain_ok = false;
        }
        prev_digest = item.content_blake3_hex.as_deref();
    }

    let mut notes = Vec::new();
    if backup_exists {
        notes.push(String::from("backup file present"));
    }
    if !temp_files.is_empty() {
        notes.push(format!("{} temporary file(s) present", temp_files.len()));
    }
    if !quarantine_files.is_empty() {
        notes.push(format!(
            "{} quarantined file(s) present",
            quarantine_files.len()
        ));
    }
    if !chain_ok {
        notes.push(String::from("history hash chain discontinuity detected"));
    }

    let any_history_failed = history.iter().any(|item| !item.ok);
    let status = if !active_exists && history.is_empty() && quarantine_files.is_empty() {
        NarrativeDialogueDeltaPatchStoreIntegrityStatus::Empty
    } else if (active_exists && !active_ok) || any_history_failed || !chain_ok {
        NarrativeDialogueDeltaPatchStoreIntegrityStatus::Corrupted
    } else if !quarantine_files.is_empty() || !temp_files.is_empty() || backup_exists {
        NarrativeDialogueDeltaPatchStoreIntegrityStatus::Degraded
    } else {
        NarrativeDialogueDeltaPatchStoreIntegrityStatus::Healthy
    };

    Ok(NarrativeDialogueDeltaPatchStoreInspectReport {
        store_dir: options.store_dir.display().to_string(),
        status,
        active_exists,
        active_ok,
        active_summary,
        active_error,
        backup_exists,
        history,
        quarantine_files,
        temp_files,
        chain_ok,
        notes,
    })
}

/// 执行离线 `verify` 操作。
pub fn verify_narrative_dialogue_delta_patch_store_cli(
    options: &NarrativeDialogueDeltaPatchStoreVerifyOptions,
) -> Result<NarrativeDialogueDeltaPatchStoreVerifyReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;

    let mut files = Vec::new();
    let mut chain_errors = Vec::new();
    let mut hygiene_errors = Vec::new();

    let active_path = options
        .store_dir
        .join(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME);
    let mut active_snap: Option<NarrativeDialogueDeltaPatchSnapshot> = None;

    if active_path.is_file() {
        match load_and_validate_snapshot_file(&active_path) {
            Ok(snap) => {
                files.push(NarrativeDialogueDeltaPatchStoreFileCheck {
                    role: String::from("active"),
                    path: String::from(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME),
                    ok: true,
                    sequence: Some(snap.sequence),
                    patch_id: Some(snap.patch_id.clone()),
                    content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                    errors: Vec::new(),
                });
                active_snap = Some(snap);
            }
            Err(err) => {
                files.push(NarrativeDialogueDeltaPatchStoreFileCheck {
                    role: String::from("active"),
                    path: String::from(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME),
                    ok: false,
                    sequence: None,
                    patch_id: None,
                    content_blake3_hex: None,
                    errors: vec![err],
                });
            }
        }
    } else if options.require_active {
        files.push(NarrativeDialogueDeltaPatchStoreFileCheck {
            role: String::from("active"),
            path: String::from(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME),
            ok: false,
            sequence: None,
            patch_id: None,
            content_blake3_hex: None,
            errors: vec![String::from("required active snapshot file is missing")],
        });
    }

    let backup_name = format!(
        "{NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX}"
    );
    let backup_path = options.store_dir.join(&backup_name);
    if backup_path.is_file() {
        match load_and_validate_snapshot_file(&backup_path) {
            Ok(snap) => {
                files.push(NarrativeDialogueDeltaPatchStoreFileCheck {
                    role: String::from("backup"),
                    path: backup_name.clone(),
                    ok: true,
                    sequence: Some(snap.sequence),
                    patch_id: Some(snap.patch_id),
                    content_blake3_hex: Some(snap.content_blake3_hex),
                    errors: Vec::new(),
                });
            }
            Err(err) => {
                files.push(NarrativeDialogueDeltaPatchStoreFileCheck {
                    role: String::from("backup"),
                    path: backup_name.clone(),
                    ok: false,
                    sequence: None,
                    patch_id: None,
                    content_blake3_hex: None,
                    errors: vec![err],
                });
            }
        }
        if options.strict {
            hygiene_errors.push(format!(
                "strict mode forbids leftover backup file '{backup_name}'"
            ));
        }
    }

    let history_dir = options
        .store_dir
        .join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut valid_history: Vec<NarrativeDialogueDeltaPatchSnapshot> = Vec::new();
    if history_dir.is_dir() {
        let mut entries = list_named_files(&history_dir)
            .map_err(|err| io_format_error("STORE_SCAN_FAILED", "verify", &err, options.format))?;
        entries.sort();
        for name in entries {
            let rel_path = format!("{NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME}/{name}");
            let full_path = history_dir.join(&name);
            let Some(file_seq) = parse_narrative_dialogue_delta_patch_history_sequence(&name)
            else {
                if options.strict {
                    hygiene_errors.push(format!(
                        "strict mode forbids non-canonical history file '{rel_path}'"
                    ));
                }
                continue;
            };
            match load_and_validate_snapshot_file(&full_path) {
                Ok(snap) => {
                    let mut errs = Vec::new();
                    if snap.sequence != file_seq {
                        errs.push(format!(
                            "filename sequence {file_seq} != snapshot.sequence {}",
                            snap.sequence
                        ));
                    }
                    let ok = errs.is_empty();
                    files.push(NarrativeDialogueDeltaPatchStoreFileCheck {
                        role: String::from("history"),
                        path: rel_path,
                        ok,
                        sequence: Some(snap.sequence),
                        patch_id: Some(snap.patch_id.clone()),
                        content_blake3_hex: Some(snap.content_blake3_hex.clone()),
                        errors: errs,
                    });
                    if ok {
                        valid_history.push(snap);
                    }
                }
                Err(err) => {
                    files.push(NarrativeDialogueDeltaPatchStoreFileCheck {
                        role: String::from("history"),
                        path: rel_path,
                        ok: false,
                        sequence: Some(file_seq),
                        patch_id: None,
                        content_blake3_hex: None,
                        errors: vec![err],
                    });
                }
            }
        }
    }

    valid_history.sort_by_key(|s| s.sequence);
    for pair in valid_history.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        if options.require_contiguous_sequence && curr.sequence != prev.sequence.saturating_add(1) {
            chain_errors.push(format!(
                "non-contiguous sequence: seq {} followed by seq {}",
                prev.sequence, curr.sequence
            ));
        }
        if options.require_chain
            && curr.previous_snapshot_blake3_hex.as_deref()
                != Some(prev.content_blake3_hex.as_str())
        {
            chain_errors.push(format!(
                "broken hash chain at seq {}: expected previous_snapshot_blake3_hex '{}', got '{:?}'",
                curr.sequence, prev.content_blake3_hex, curr.previous_snapshot_blake3_hex
            ));
        }
    }

    if let (Some(active), Some(latest)) = (&active_snap, valid_history.last())
        && (active.sequence != latest.sequence
            || active.content_blake3_hex != latest.content_blake3_hex)
    {
        chain_errors.push(format!(
            "active snapshot (seq {}, digest {}) does not match latest history (seq {}, digest {})",
            active.sequence, active.content_blake3_hex, latest.sequence, latest.content_blake3_hex
        ));
    }

    let temp_files = list_temp_files(&options.store_dir)
        .map_err(|err| io_format_error("STORE_SCAN_FAILED", "verify", &err, options.format))?;
    let quarantine_files = list_named_files(
        &options
            .store_dir
            .join(NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME),
    )
    .map_err(|err| io_format_error("STORE_SCAN_FAILED", "verify", &err, options.format))?;

    if options.strict {
        for temp in temp_files {
            hygiene_errors.push(format!("strict mode forbids leftover temp file '{temp}'"));
        }
        for q in quarantine_files {
            hygiene_errors.push(format!(
                "strict mode forbids leftover quarantine file '{NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME}/{q}'"
            ));
        }
    }

    let checked_files = files.len();
    let failed_files = files.iter().filter(|f| !f.ok).count();
    let ok = failed_files == 0 && chain_errors.is_empty() && hygiene_errors.is_empty();

    Ok(NarrativeDialogueDeltaPatchStoreVerifyReport {
        store_dir: options.store_dir.display().to_string(),
        ok,
        strict: options.strict,
        checked_files,
        failed_files,
        chain_errors,
        hygiene_errors,
        files,
    })
}

/// 执行离线 `diff` 操作。
pub fn diff_narrative_dialogue_delta_patch_store_cli(
    options: &NarrativeDialogueDeltaPatchStoreDiffOptions,
) -> Result<NarrativeDialogueDeltaPatchStoreDiffReport, HubError> {
    let (from_snap, to_snap) = resolve_diff_pair(
        &options.store_dir,
        options.from.as_deref(),
        options.to.as_deref(),
        options.format,
    )?;

    let (entries, diff_blake3_hex) =
        compute_narrative_dialogue_delta_patch_diff(&from_snap, &to_snap);

    let mut violations = Vec::new();
    if options.fail_on_change && !entries.is_empty() {
        violations.push(format!(
            "diff contains {} change(s) under --fail-on-change",
            entries.len()
        ));
    }
    if options.fail_on_locked_graph_change {
        let locked = to_snap.touched_locked_graphs();
        if !locked.is_empty() || to_snap.preflight_audit.requires_locked_graph_approval {
            violations.push(format!(
                "target patch '{}' touches locked/mainline graph(s): {}",
                to_snap.patch_id,
                join_set(&locked)
            ));
        }
    }
    if options.fail_on_protected_node_change {
        let nodes = to_snap.touched_protected_nodes();
        if !nodes.is_empty() || to_snap.preflight_audit.requires_protected_node_approval {
            violations.push(format!(
                "target patch '{}' modifies protected node(s): {}",
                to_snap.patch_id,
                join_set(&nodes)
            ));
        }
    }
    if options.fail_on_mainline_policy_change
        && (!to_snap.protected_mainline_graph_deltas.is_empty()
            || to_snap.preflight_audit.requires_mainline_policy_approval)
    {
        violations.push(format!(
            "target patch '{}' modifies protected mainline graph policy ({} entry/entries)",
            to_snap.patch_id,
            to_snap.protected_mainline_graph_deltas.len()
        ));
    }
    if options.fail_on_header_change
        && (to_snap.default_locale_delta.is_some()
            || to_snap.default_graph_delta.is_some()
            || to_snap.active_graph_delta.is_some())
    {
        violations.push(format!(
            "target patch '{}' modifies header pointer/locale fields",
            to_snap.patch_id
        ));
    }
    if options.fail_on_rejected
        && to_snap.preflight_audit.verdict == NarrativeDialogueDeltaPreflightVerdict::Rejected
    {
        violations.push(format!(
            "target patch '{}' has preflight verdict Rejected",
            to_snap.patch_id
        ));
    }
    if let Some(max_deltas) = options.max_deltas {
        let actual = to_snap.total_delta_count();
        if actual > max_deltas {
            violations.push(format!(
                "target patch '{}' delta count {actual} exceeds --max-deltas {max_deltas}",
                to_snap.patch_id
            ));
        }
    }
    if let Some(max_findings) = options.max_findings {
        let actual = to_snap.preflight_audit.findings.len();
        if actual > max_findings {
            violations.push(format!(
                "target patch '{}' findings count {actual} exceeds --max-findings {max_findings}",
                to_snap.patch_id
            ));
        }
    }

    let policy_ok = violations.is_empty();
    Ok(NarrativeDialogueDeltaPatchStoreDiffReport {
        store_dir: options.store_dir.display().to_string(),
        from_patch_id: from_snap.patch_id,
        to_patch_id: to_snap.patch_id,
        from_sequence: from_snap.sequence,
        to_sequence: to_snap.sequence,
        entries,
        diff_blake3_hex,
        policy_ok,
        policy_violations: violations,
    })
}

/// 执行离线 `audit` 操作。
pub fn audit_narrative_dialogue_delta_patch_store_cli(
    options: &NarrativeDialogueDeltaPatchStoreAuditOptions,
) -> Result<NarrativeDialogueDeltaPatchStoreAuditReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    let snapshots = collect_valid_store_snapshots(&options.store_dir, "audit", options.format)?;

    let require_approval_notes = options.require_approval_notes || options.strict;
    let mut items = Vec::with_capacity(snapshots.len());
    let mut global_violations = Vec::new();

    for snap in &snapshots {
        let mut snap_violations = Vec::new();
        let locked = snap.touched_locked_graphs();
        let protected_nodes = snap.touched_protected_nodes();
        let has_mainline_policy = !snap.protected_mainline_graph_deltas.is_empty()
            || snap.preflight_audit.requires_mainline_policy_approval;
        let has_header_change = snap.default_locale_delta.is_some()
            || snap.default_graph_delta.is_some()
            || snap.active_graph_delta.is_some();

        match snap.preflight_audit.verdict {
            NarrativeDialogueDeltaPreflightVerdict::Approved => {}
            NarrativeDialogueDeltaPreflightVerdict::RequiresApproval => {
                if !options.allow_requires_approval {
                    snap_violations.push(format!(
                        "seq {} ('{}') verdict is RequiresApproval",
                        snap.sequence, snap.patch_id
                    ));
                }
            }
            NarrativeDialogueDeltaPreflightVerdict::Rejected => {
                if !options.allow_rejected {
                    snap_violations.push(format!(
                        "seq {} ('{}') verdict is Rejected",
                        snap.sequence, snap.patch_id
                    ));
                }
            }
        }

        if !options.allow_locked_graph_change
            && (!locked.is_empty() || snap.preflight_audit.requires_locked_graph_approval)
        {
            snap_violations.push(format!(
                "seq {} ('{}') touches locked/mainline graph(s): {}",
                snap.sequence,
                snap.patch_id,
                join_set(&locked)
            ));
        }

        if !options.allow_protected_node_change
            && (!protected_nodes.is_empty()
                || snap.preflight_audit.requires_protected_node_approval)
        {
            snap_violations.push(format!(
                "seq {} ('{}') touches protected node(s): {}",
                snap.sequence,
                snap.patch_id,
                join_set(&protected_nodes)
            ));
        }

        if !options.allow_mainline_policy_change && has_mainline_policy {
            snap_violations.push(format!(
                "seq {} ('{}') mutates protected mainline graph policy",
                snap.sequence, snap.patch_id
            ));
        }

        if !options.allow_header_change && has_header_change {
            snap_violations.push(format!(
                "seq {} ('{}') mutates header locale/graph pointer",
                snap.sequence, snap.patch_id
            ));
        }

        let needs_approval = snap.preflight_audit.verdict
            != NarrativeDialogueDeltaPreflightVerdict::Approved
            || snap.preflight_audit.requires_locked_graph_approval
            || snap.preflight_audit.requires_protected_node_approval
            || snap.preflight_audit.requires_mainline_policy_approval;
        if require_approval_notes && needs_approval && snap.approval_notes.is_empty() {
            snap_violations.push(format!(
                "seq {} ('{}') requires approval_notes but none recorded",
                snap.sequence, snap.patch_id
            ));
        }

        if let Some(max_deltas) = options.max_deltas {
            let actual = snap.total_delta_count();
            if actual > max_deltas {
                snap_violations.push(format!(
                    "seq {} ('{}') delta count {actual} exceeds --max-deltas {max_deltas}",
                    snap.sequence, snap.patch_id
                ));
            }
        }

        if let Some(max_findings) = options.max_findings {
            let actual = snap.preflight_audit.findings.len();
            if actual > max_findings {
                snap_violations.push(format!(
                    "seq {} ('{}') findings count {actual} exceeds --max-findings {max_findings}",
                    snap.sequence, snap.patch_id
                ));
            }
        }

        global_violations.extend(snap_violations.iter().cloned());
        items.push(NarrativeDialogueDeltaPatchStoreAuditItem {
            sequence: snap.sequence,
            patch_id: snap.patch_id.clone(),
            verdict: snap.preflight_audit.verdict,
            total_deltas: snap.total_delta_count(),
            findings_count: snap.preflight_audit.findings.len(),
            approval_notes_count: snap.approval_notes.len(),
            violations: snap_violations,
        });
    }

    let violation_count = global_violations.len();
    Ok(NarrativeDialogueDeltaPatchStoreAuditReport {
        store_dir: options.store_dir.display().to_string(),
        ok: violation_count == 0,
        audited_snapshots: items.len(),
        violation_count,
        items,
        violations: global_violations,
    })
}

/// 执行离线 `prune` 操作（默认 `--dry-run`，传入 `--apply` 才实际删除）。
pub fn prune_narrative_dialogue_delta_patch_store_cli(
    options: &NarrativeDialogueDeltaPatchStorePruneOptions,
) -> Result<NarrativeDialogueDeltaPatchStorePruneReport, HubError> {
    ensure_store_dir_exists(&options.store_dir, options.format)?;
    if options.keep_history > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_HISTORY_LIMIT {
        return Err(io_format_error(
            "INVALID_KEEP_HISTORY",
            "prune",
            &format!(
                "--keep-history {} exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_HISTORY_LIMIT}",
                options.keep_history
            ),
            options.format,
        ));
    }
    if options.keep_quarantine > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
        return Err(io_format_error(
            "INVALID_KEEP_QUARANTINE",
            "prune",
            &format!(
                "--keep-quarantine {} exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_QUARANTINE_LIMIT}",
                options.keep_quarantine
            ),
            options.format,
        ));
    }

    let history_dir = options
        .store_dir
        .join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_files: Vec<(u64, String)> = Vec::new();
    if history_dir.is_dir() {
        for name in list_named_files(&history_dir)
            .map_err(|err| io_format_error("STORE_SCAN_FAILED", "prune", &err, options.format))?
        {
            if let Some(seq) = parse_narrative_dialogue_delta_patch_history_sequence(&name) {
                history_files.push((seq, name));
            }
        }
    }
    history_files.sort_by_key(|(seq, _)| *seq);

    let keep_h = options.keep_history.max(1);
    let prune_h_count = history_files.len().saturating_sub(keep_h);
    let mut pruned_history_files = Vec::new();
    for (_, name) in history_files.iter().take(prune_h_count) {
        if options.apply {
            fs::remove_file(history_dir.join(name)).map_err(|err| {
                io_format_error(
                    "PRUNE_IO_ERROR",
                    "prune",
                    &format!("failed to remove history '{name}': {err}"),
                    options.format,
                )
            })?;
        }
        pruned_history_files.push(name.clone());
    }
    let kept_history_count = history_files
        .len()
        .saturating_sub(pruned_history_files.len());

    let quarantine_dir = options
        .store_dir
        .join(NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let quarantine_files = list_named_files(&quarantine_dir)
        .map_err(|err| io_format_error("STORE_SCAN_FAILED", "prune", &err, options.format))?;
    let prune_q_count = quarantine_files
        .len()
        .saturating_sub(options.keep_quarantine);
    let mut pruned_quarantine_files = Vec::new();
    for name in quarantine_files.iter().take(prune_q_count) {
        if options.apply {
            fs::remove_file(quarantine_dir.join(name)).map_err(|err| {
                io_format_error(
                    "PRUNE_IO_ERROR",
                    "prune",
                    &format!("failed to remove quarantine '{name}': {err}"),
                    options.format,
                )
            })?;
        }
        pruned_quarantine_files.push(name.clone());
    }
    let kept_quarantine_count = quarantine_files
        .len()
        .saturating_sub(pruned_quarantine_files.len());

    let mut pruned_temp_files = Vec::new();
    if options.remove_temp {
        let temps = list_temp_files(&options.store_dir)
            .map_err(|err| io_format_error("STORE_SCAN_FAILED", "prune", &err, options.format))?;
        for rel in temps {
            if options.apply {
                fs::remove_file(options.store_dir.join(&rel)).map_err(|err| {
                    io_format_error(
                        "PRUNE_IO_ERROR",
                        "prune",
                        &format!("failed to remove temp '{rel}': {err}"),
                        options.format,
                    )
                })?;
            }
            pruned_temp_files.push(rel);
        }
    }

    let mut pruned_backup_files = Vec::new();
    if options.remove_backup {
        let backup_name = format!(
            "{NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME}{NARRATIVE_DIALOGUE_DELTA_PATCH_BACKUP_SUFFIX}"
        );
        let backup_path = options.store_dir.join(&backup_name);
        if backup_path.is_file() {
            if options.apply {
                fs::remove_file(&backup_path).map_err(|err| {
                    io_format_error(
                        "PRUNE_IO_ERROR",
                        "prune",
                        &format!("failed to remove backup '{backup_name}': {err}"),
                        options.format,
                    )
                })?;
            }
            pruned_backup_files.push(backup_name);
        }
    }

    Ok(NarrativeDialogueDeltaPatchStorePruneReport {
        store_dir: options.store_dir.display().to_string(),
        applied: options.apply,
        pruned_history_files,
        pruned_quarantine_files,
        pruned_temp_files,
        pruned_backup_files,
        kept_history_count,
        kept_quarantine_count,
    })
}

// ============================================================================
// CLI 参数解析与入口分发
// ============================================================================

/// 返回 `narrative-dialogue-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn narrative_dialogue_delta_patch_store_usage_text() -> &'static str {
    concat!(
        "Usage:\n",
        "  unbound-engine-hub narrative-dialogue-delta-patch-store inspect (<store_dir> | --store <store_dir>) [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub narrative-dialogue-delta-patch-store verify (<store_dir> | --store <store_dir>) [--strict] [--require-active] [--require-contiguous-sequence] [--require-chain] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub narrative-dialogue-delta-patch-store diff (<store_dir> | --store <store_dir>) [--from <seq|path|active>] [--to <seq|path|active>] [--fail-on-change] [--fail-on-locked-graph-change] [--fail-on-protected-node-change] [--fail-on-mainline-policy-change] [--fail-on-header-change] [--fail-on-rejected] [--max-deltas <n>] [--max-findings <n>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub narrative-dialogue-delta-patch-store audit (<store_dir> | --store <store_dir>) [--strict] [--allow-requires-approval] [--allow-rejected] [--allow-locked-graph-change] [--allow-protected-node-change] [--allow-mainline-policy-change] [--allow-header-change] [--require-approval-notes] [--max-deltas <n>] [--max-findings <n>] [--format text|json|ron] [--json] [--ron] [--out <path>]\n",
        "  unbound-engine-hub narrative-dialogue-delta-patch-store prune (<store_dir> | --store <store_dir>) [--keep-history <n>] [--keep-quarantine <n>] [--remove-temp] [--remove-backup] [--apply | --dry-run] [--format text|json|ron] [--json] [--ron] [--out <path>]"
    )
}

/// 运行 `narrative-dialogue-delta-patch-store` 子命令。
pub fn run_narrative_dialogue_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    let default_fmt = detect_requested_format(args);
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h" | "help") {
        return Ok(narrative_dialogue_delta_patch_store_usage_text().to_owned());
    }

    let action = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(narrative_dialogue_delta_patch_store_usage_text().to_owned());
    }

    match action {
        "inspect" => {
            let opts = parse_inspect_args(rest, default_fmt)?;
            let report = inspect_narrative_dialogue_delta_patch_store_cli(&opts)?;
            let rendered = render_inspect_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "inspect", opts.format)?;
            Ok(rendered)
        }
        "verify" => {
            let opts = parse_verify_args(rest, default_fmt)?;
            let report = verify_narrative_dialogue_delta_patch_store_cli(&opts)?;
            let rendered = render_verify_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "verify", opts.format)?;
            if !report.ok {
                return Err(HubError::NarrativeDialogueDeltaPatchStoreVerifyFailed {
                    code: "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "diff" => {
            let opts = parse_diff_args(rest, default_fmt)?;
            let report = diff_narrative_dialogue_delta_patch_store_cli(&opts)?;
            let rendered = render_diff_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "diff", opts.format)?;
            if !report.policy_ok {
                return Err(HubError::NarrativeDialogueDeltaPatchStoreAuditViolation {
                    code: "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_DIFF_POLICY_VIOLATION",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "audit" => {
            let opts = parse_audit_args(rest, default_fmt)?;
            let report = audit_narrative_dialogue_delta_patch_store_cli(&opts)?;
            let rendered = render_audit_report(&report, opts.format);
            write_optional_out(opts.out_path.as_deref(), &rendered, "audit", opts.format)?;
            if !report.ok {
                return Err(HubError::NarrativeDialogueDeltaPatchStoreAuditViolation {
                    code: "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_AUDIT_VIOLATION",
                    report: rendered,
                });
            }
            Ok(rendered)
        }
        "prune" => {
            let opts = parse_prune_args(rest, default_fmt)?;
            let report = prune_narrative_dialogue_delta_patch_store_cli(&opts)?;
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

fn detect_requested_format(args: &[String]) -> NarrativeDialogueDeltaPatchStoreOutputFormat {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => return NarrativeDialogueDeltaPatchStoreOutputFormat::Json,
            "--ron" => return NarrativeDialogueDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(next) = args.get(i + 1) {
                    if next == "json" {
                        return NarrativeDialogueDeltaPatchStoreOutputFormat::Json;
                    }
                    if next == "ron" {
                        return NarrativeDialogueDeltaPatchStoreOutputFormat::Ron;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    NarrativeDialogueDeltaPatchStoreOutputFormat::Text
}

fn parse_format_value(
    raw: &str,
    action: &str,
    fallback: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<NarrativeDialogueDeltaPatchStoreOutputFormat, HubError> {
    match raw {
        "text" => Ok(NarrativeDialogueDeltaPatchStoreOutputFormat::Text),
        "json" => Ok(NarrativeDialogueDeltaPatchStoreOutputFormat::Json),
        "ron" => Ok(NarrativeDialogueDeltaPatchStoreOutputFormat::Ron),
        other => Err(io_format_error(
            "INVALID_FORMAT",
            action,
            &format!("invalid --format value '{other}' (expected text|json|ron)"),
            fallback,
        )),
    }
}

fn next_arg<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    action: &str,
    fmt: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| {
        io_format_error(
            "MISSING_ARGUMENT_VALUE",
            action,
            &format!("missing value for {flag}"),
            fmt,
        )
    })
}

fn parse_usize_arg(
    raw: &str,
    flag: &str,
    action: &str,
    fmt: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        io_format_error(
            "INVALID_INTEGER",
            action,
            &format!("invalid non-negative integer for {flag}: '{raw}'"),
            fmt,
        )
    })
}

fn parse_inspect_args(
    args: &[String],
    fallback_fmt: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<NarrativeDialogueDeltaPatchStoreInspectOptions, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut format = NarrativeDialogueDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--store",
                    "inspect",
                    fallback_fmt,
                )?))
            }
            "--format" => {
                format = parse_format_value(
                    next_arg(args, &mut i, "--format", "inspect", fallback_fmt)?,
                    "inspect",
                    fallback_fmt,
                )?
            }
            "--json" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out",
                    "inspect",
                    fallback_fmt,
                )?))
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg))
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARGUMENT",
                    "inspect",
                    &format!("unknown argument '{other}'"),
                    fallback_fmt,
                ));
            }
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        io_format_error(
            "MISSING_STORE_DIR",
            "inspect",
            "missing required <store_dir> argument",
            format,
        )
    })?;
    Ok(NarrativeDialogueDeltaPatchStoreInspectOptions {
        store_dir,
        format,
        out_path,
    })
}

fn parse_verify_args(
    args: &[String],
    fallback_fmt: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<NarrativeDialogueDeltaPatchStoreVerifyOptions, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut require_active = false;
    let mut require_contiguous_sequence = false;
    let mut require_chain = false;
    let mut format = NarrativeDialogueDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--store",
                    "verify",
                    fallback_fmt,
                )?))
            }
            "--strict" => strict = true,
            "--require-active" => require_active = true,
            "--require-contiguous-sequence" => require_contiguous_sequence = true,
            "--require-chain" => require_chain = true,
            "--format" => {
                format = parse_format_value(
                    next_arg(args, &mut i, "--format", "verify", fallback_fmt)?,
                    "verify",
                    fallback_fmt,
                )?
            }
            "--json" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out",
                    "verify",
                    fallback_fmt,
                )?))
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg))
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARGUMENT",
                    "verify",
                    &format!("unknown argument '{other}'"),
                    fallback_fmt,
                ));
            }
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        io_format_error(
            "MISSING_STORE_DIR",
            "verify",
            "missing required <store_dir> argument",
            format,
        )
    })?;
    Ok(NarrativeDialogueDeltaPatchStoreVerifyOptions {
        store_dir,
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
    fallback_fmt: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<NarrativeDialogueDeltaPatchStoreDiffOptions, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut from: Option<String> = None;
    let mut to: Option<String> = None;
    let mut fail_on_change = false;
    let mut fail_on_locked_graph_change = false;
    let mut fail_on_protected_node_change = false;
    let mut fail_on_mainline_policy_change = false;
    let mut fail_on_header_change = false;
    let mut fail_on_rejected = false;
    let mut max_deltas: Option<usize> = None;
    let mut max_findings: Option<usize> = None;
    let mut format = NarrativeDialogueDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--store",
                    "diff",
                    fallback_fmt,
                )?))
            }
            "--from" => {
                from = Some(next_arg(args, &mut i, "--from", "diff", fallback_fmt)?.to_owned())
            }
            "--to" => to = Some(next_arg(args, &mut i, "--to", "diff", fallback_fmt)?.to_owned()),
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-locked-graph-change" => fail_on_locked_graph_change = true,
            "--fail-on-protected-node-change" => fail_on_protected_node_change = true,
            "--fail-on-mainline-policy-change" => fail_on_mainline_policy_change = true,
            "--fail-on-header-change" => fail_on_header_change = true,
            "--fail-on-rejected" => fail_on_rejected = true,
            "--max-deltas" => {
                let raw = next_arg(args, &mut i, "--max-deltas", "diff", fallback_fmt)?;
                max_deltas = Some(parse_usize_arg(raw, "--max-deltas", "diff", fallback_fmt)?);
            }
            "--max-findings" => {
                let raw = next_arg(args, &mut i, "--max-findings", "diff", fallback_fmt)?;
                max_findings = Some(parse_usize_arg(
                    raw,
                    "--max-findings",
                    "diff",
                    fallback_fmt,
                )?);
            }
            "--format" => {
                format = parse_format_value(
                    next_arg(args, &mut i, "--format", "diff", fallback_fmt)?,
                    "diff",
                    fallback_fmt,
                )?
            }
            "--json" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out",
                    "diff",
                    fallback_fmt,
                )?))
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg))
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARGUMENT",
                    "diff",
                    &format!("unknown argument '{other}'"),
                    fallback_fmt,
                ));
            }
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        io_format_error(
            "MISSING_STORE_DIR",
            "diff",
            "missing required <store_dir> argument",
            format,
        )
    })?;
    Ok(NarrativeDialogueDeltaPatchStoreDiffOptions {
        store_dir,
        from,
        to,
        fail_on_change,
        fail_on_locked_graph_change,
        fail_on_protected_node_change,
        fail_on_mainline_policy_change,
        fail_on_header_change,
        fail_on_rejected,
        max_deltas,
        max_findings,
        format,
        out_path,
    })
}

fn parse_audit_args(
    args: &[String],
    fallback_fmt: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<NarrativeDialogueDeltaPatchStoreAuditOptions, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut strict = false;
    let mut allow_requires_approval = false;
    let mut allow_rejected = false;
    let mut allow_locked_graph_change = false;
    let mut allow_protected_node_change = false;
    let mut allow_mainline_policy_change = false;
    let mut allow_header_change = false;
    let mut require_approval_notes = false;
    let mut max_deltas: Option<usize> = None;
    let mut max_findings: Option<usize> = None;
    let mut format = NarrativeDialogueDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--store",
                    "audit",
                    fallback_fmt,
                )?))
            }
            "--strict" => strict = true,
            "--allow-requires-approval" => allow_requires_approval = true,
            "--allow-rejected" => allow_rejected = true,
            "--allow-locked-graph-change" => allow_locked_graph_change = true,
            "--allow-protected-node-change" => allow_protected_node_change = true,
            "--allow-mainline-policy-change" => allow_mainline_policy_change = true,
            "--allow-header-change" => allow_header_change = true,
            "--require-approval-notes" => require_approval_notes = true,
            "--max-deltas" => {
                let raw = next_arg(args, &mut i, "--max-deltas", "audit", fallback_fmt)?;
                max_deltas = Some(parse_usize_arg(raw, "--max-deltas", "audit", fallback_fmt)?);
            }
            "--max-findings" => {
                let raw = next_arg(args, &mut i, "--max-findings", "audit", fallback_fmt)?;
                max_findings = Some(parse_usize_arg(
                    raw,
                    "--max-findings",
                    "audit",
                    fallback_fmt,
                )?);
            }
            "--format" => {
                format = parse_format_value(
                    next_arg(args, &mut i, "--format", "audit", fallback_fmt)?,
                    "audit",
                    fallback_fmt,
                )?
            }
            "--json" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out",
                    "audit",
                    fallback_fmt,
                )?))
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg))
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARGUMENT",
                    "audit",
                    &format!("unknown argument '{other}'"),
                    fallback_fmt,
                ));
            }
        }
        i += 1;
    }

    let store_dir = store_dir.ok_or_else(|| {
        io_format_error(
            "MISSING_STORE_DIR",
            "audit",
            "missing required <store_dir> argument",
            format,
        )
    })?;
    Ok(NarrativeDialogueDeltaPatchStoreAuditOptions {
        store_dir,
        strict,
        allow_requires_approval,
        allow_rejected,
        allow_locked_graph_change,
        allow_protected_node_change,
        allow_mainline_policy_change,
        allow_header_change,
        require_approval_notes,
        max_deltas,
        max_findings,
        format,
        out_path,
    })
}

fn parse_prune_args(
    args: &[String],
    fallback_fmt: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<NarrativeDialogueDeltaPatchStorePruneOptions, HubError> {
    let mut store_dir: Option<PathBuf> = None;
    let mut keep_history = NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut keep_quarantine = NARRATIVE_DIALOGUE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;
    let mut remove_temp = false;
    let mut remove_backup = false;
    let mut apply = false;
    let mut saw_apply = false;
    let mut saw_dry_run = false;
    let mut format = NarrativeDialogueDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--store",
                    "prune",
                    fallback_fmt,
                )?))
            }
            "--keep-history" => {
                let raw = next_arg(args, &mut i, "--keep-history", "prune", fallback_fmt)?;
                keep_history = parse_usize_arg(raw, "--keep-history", "prune", fallback_fmt)?;
            }
            "--keep-quarantine" => {
                let raw = next_arg(args, &mut i, "--keep-quarantine", "prune", fallback_fmt)?;
                keep_quarantine = parse_usize_arg(raw, "--keep-quarantine", "prune", fallback_fmt)?;
            }
            "--remove-temp" => remove_temp = true,
            "--remove-backup" => remove_backup = true,
            "--apply" => {
                apply = true;
                saw_apply = true;
            }
            "--dry-run" => {
                apply = false;
                saw_dry_run = true;
            }
            "--format" => {
                format = parse_format_value(
                    next_arg(args, &mut i, "--format", "prune", fallback_fmt)?,
                    "prune",
                    fallback_fmt,
                )?
            }
            "--json" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = NarrativeDialogueDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--out",
                    "prune",
                    fallback_fmt,
                )?))
            }
            arg if !arg.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(arg))
            }
            other => {
                return Err(io_format_error(
                    "UNKNOWN_ARGUMENT",
                    "prune",
                    &format!("unknown argument '{other}'"),
                    fallback_fmt,
                ));
            }
        }
        i += 1;
    }

    if saw_apply && saw_dry_run {
        return Err(io_format_error(
            "CONFLICTING_FLAGS",
            "prune",
            "--apply and --dry-run cannot be specified together",
            format,
        ));
    }

    let store_dir = store_dir.ok_or_else(|| {
        io_format_error(
            "MISSING_STORE_DIR",
            "prune",
            "missing required <store_dir> argument",
            format,
        )
    })?;
    Ok(NarrativeDialogueDeltaPatchStorePruneOptions {
        store_dir,
        keep_history,
        keep_quarantine,
        remove_temp,
        remove_backup,
        apply,
        format,
        out_path,
    })
}

// ============================================================================
// 存储文件系统扫描、快照加载与原子写入
// ============================================================================

fn ensure_store_dir_exists(
    store_dir: &Path,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if !store_dir.exists() || !store_dir.is_dir() {
        return Err(io_format_error(
            "STORE_DIR_NOT_FOUND",
            "store",
            &format!("store directory does not exist: '{}'", store_dir.display()),
            format,
        ));
    }
    Ok(())
}

fn load_and_validate_snapshot_file(
    path: &Path,
) -> Result<NarrativeDialogueDeltaPatchSnapshot, String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    if bytes.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "file '{}' size {} exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            path.display(),
            bytes.len()
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|err| format!("file '{}' is not valid UTF-8: {err}", path.display()))?;
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        parse_narrative_dialogue_snapshot_from_json(text)
    } else {
        parse_narrative_dialogue_snapshot_from_ron(text)
    }
}

fn scan_history_items(
    store_dir: &Path,
) -> Result<Vec<NarrativeDialogueDeltaPatchStoreHistoryItem>, String> {
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME);
    if !history_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for name in list_named_files(&history_dir)? {
        let Some(sequence) = parse_narrative_dialogue_delta_patch_history_sequence(&name) else {
            continue;
        };
        let path = history_dir.join(&name);
        let size_bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        match load_and_validate_snapshot_file(&path) {
            Ok(snap) => {
                let seq_ok = snap.sequence == sequence;
                items.push(NarrativeDialogueDeltaPatchStoreHistoryItem {
                    file_name: name,
                    sequence,
                    patch_id: Some(snap.patch_id),
                    content_blake3_hex: Some(snap.content_blake3_hex),
                    previous_snapshot_blake3_hex: snap.previous_snapshot_blake3_hex,
                    verdict: Some(snap.preflight_audit.verdict),
                    size_bytes,
                    ok: seq_ok,
                    error: if seq_ok {
                        None
                    } else {
                        Some(format!(
                            "filename sequence {sequence} != snapshot sequence {}",
                            snap.sequence
                        ))
                    },
                });
            }
            Err(err) => items.push(NarrativeDialogueDeltaPatchStoreHistoryItem {
                file_name: name,
                sequence,
                patch_id: None,
                content_blake3_hex: None,
                previous_snapshot_blake3_hex: None,
                verdict: None,
                size_bytes,
                ok: false,
                error: Some(err),
            }),
        }
    }
    items.sort_by_key(|item| item.sequence);
    Ok(items)
}

fn collect_valid_store_snapshots(
    store_dir: &Path,
    action: &str,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<Vec<NarrativeDialogueDeltaPatchSnapshot>, HubError> {
    let history_dir = store_dir.join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut snapshots = Vec::new();
    if history_dir.is_dir() {
        for name in list_named_files(&history_dir)
            .map_err(|err| io_format_error("STORE_SCAN_FAILED", action, &err, format))?
        {
            if parse_narrative_dialogue_delta_patch_history_sequence(&name).is_none() {
                continue;
            }
            let snap =
                load_and_validate_snapshot_file(&history_dir.join(&name)).map_err(|err| {
                    HubError::NarrativeDialogueDeltaPatchStoreVerifyFailed {
                        code: "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_SNAPSHOT_INVALID",
                        report: format_error_payload(
                            "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_SNAPSHOT_INVALID",
                            action,
                            &format!("history/{name}: {err}"),
                            crate::EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED,
                            format,
                        ),
                    }
                })?;
            snapshots.push(snap);
        }
    }
    snapshots.sort_by_key(|s| s.sequence);
    if snapshots.is_empty() {
        let active_path = store_dir.join(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME);
        if active_path.is_file() {
            let snap = load_and_validate_snapshot_file(&active_path).map_err(|err| {
                HubError::NarrativeDialogueDeltaPatchStoreVerifyFailed {
                    code: "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_SNAPSHOT_INVALID",
                    report: format_error_payload(
                        "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_SNAPSHOT_INVALID",
                        action,
                        &format!("active: {err}"),
                        crate::EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED,
                        format,
                    ),
                }
            })?;
            snapshots.push(snap);
        }
    }
    Ok(snapshots)
}

fn resolve_diff_pair(
    store_dir: &Path,
    from_spec: Option<&str>,
    to_spec: Option<&str>,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<
    (
        NarrativeDialogueDeltaPatchSnapshot,
        NarrativeDialogueDeltaPatchSnapshot,
    ),
    HubError,
> {
    if from_spec.is_none() || to_spec.is_none() {
        ensure_store_dir_exists(store_dir, format)?;
    }

    let from_snap = match from_spec {
        Some(spec) => load_snapshot_selector(store_dir, spec, "diff", format)?,
        None => {
            let snaps = collect_valid_store_snapshots(store_dir, "diff", format)?;
            if snaps.len() < 2 {
                return Err(io_format_error(
                    "INSUFFICIENT_HISTORY_FOR_DIFF",
                    "diff",
                    "diff requires at least 2 history snapshots when --from is omitted",
                    format,
                ));
            }
            snaps[snaps.len() - 2].clone()
        }
    };

    let to_snap = match to_spec {
        Some(spec) => load_snapshot_selector(store_dir, spec, "diff", format)?,
        None => {
            let active_path = store_dir.join(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME);
            if active_path.is_file() {
                load_and_validate_snapshot_file(&active_path).map_err(|err| {
                    HubError::NarrativeDialogueDeltaPatchStoreVerifyFailed {
                        code: "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_SNAPSHOT_INVALID",
                        report: format_error_payload(
                            "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_SNAPSHOT_INVALID",
                            "diff",
                            &err,
                            crate::EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED,
                            format,
                        ),
                    }
                })?
            } else {
                let snaps = collect_valid_store_snapshots(store_dir, "diff", format)?;
                snaps.last().cloned().ok_or_else(|| {
                    io_format_error(
                        "DIFF_TARGET_NOT_FOUND",
                        "diff",
                        "no active or history snapshot found for --to",
                        format,
                    )
                })?
            }
        }
    };

    Ok((from_snap, to_snap))
}

fn load_snapshot_selector(
    store_dir: &Path,
    selector: &str,
    action: &str,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<NarrativeDialogueDeltaPatchSnapshot, HubError> {
    let path = if selector == "active" {
        store_dir.join(NARRATIVE_DIALOGUE_DELTA_PATCH_ACTIVE_FILE_NAME)
    } else if let Ok(seq) = selector.parse::<u64>() {
        store_dir
            .join(NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(narrative_dialogue_delta_patch_history_file_name(seq))
    } else {
        PathBuf::from(selector)
    };

    if !path.is_file() {
        return Err(io_format_error(
            "SNAPSHOT_NOT_FOUND",
            action,
            &format!(
                "snapshot selector '{selector}' not found at '{}'",
                path.display()
            ),
            format,
        ));
    }

    load_and_validate_snapshot_file(&path).map_err(|err| {
        HubError::NarrativeDialogueDeltaPatchStoreVerifyFailed {
            code: "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_SNAPSHOT_INVALID",
            report: format_error_payload(
                "NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_SNAPSHOT_INVALID",
                action,
                &format!("'{}': {err}", path.display()),
                crate::EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_VERIFY_FAILED,
                format,
            ),
        }
    })
}

fn list_named_files(dir: &Path) -> Result<Vec<String>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read dir '{}': {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed to read dir entry: {err}"))?;
        if entry.path().is_file()
            && let Some(name) = entry.file_name().to_str()
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn list_temp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for name in list_named_files(store_dir)? {
        if name.ends_with(NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX) {
            out.push(name);
        }
    }
    for sub in [
        NARRATIVE_DIALOGUE_DELTA_PATCH_HISTORY_DIR_NAME,
        NARRATIVE_DIALOGUE_DELTA_PATCH_QUARANTINE_DIR_NAME,
    ] {
        for name in list_named_files(&store_dir.join(sub))? {
            if name.ends_with(NARRATIVE_DIALOGUE_DELTA_PATCH_TEMP_SUFFIX) {
                out.push(format!("{sub}/{name}"));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create parent '{}': {err}", parent.display()))?;
    }
    let seq = ATOMIC_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_path = path.with_file_name(format!("{file_name}.{pid}.{seq}.tmp"));

    let mut file = fs::File::create(&tmp_path)
        .map_err(|err| format!("failed to create temp '{}': {err}", tmp_path.display()))?;
    file.write_all(content.as_bytes())
        .map_err(|err| format!("failed to write temp '{}': {err}", tmp_path.display()))?;
    file.sync_all()
        .map_err(|err| format!("failed to sync temp '{}': {err}", tmp_path.display()))?;
    drop(file);

    fs::rename(&tmp_path, path)
        .map_err(|err| format!("failed to rename temp to '{}': {err}", path.display()))?;
    Ok(())
}

fn write_optional_out(
    out_path: Option<&Path>,
    content: &str,
    action: &str,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if let Some(path) = out_path {
        atomic_write_text(path, content)
            .map_err(|err| io_format_error("OUT_WRITE_FAILED", action, &err, format))?;
    }
    Ok(())
}

fn io_format_error(
    code: &'static str,
    action: &str,
    message: &str,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> HubError {
    HubError::NarrativeDialogueDeltaPatchStoreIoOrFormatError {
        code,
        report: format_error_payload(
            code,
            action,
            message,
            crate::EXIT_NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            format,
        ),
    }
}

fn format_error_payload(
    code: &str,
    action: &str,
    message: &str,
    exit_code: u8,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        NarrativeDialogueDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(
                out,
                "  \"schema_version\": {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": {},", json_quote(action));
            let _ = writeln!(out, "  \"status\": \"failed\",");
            let _ = writeln!(out, "  \"error_code\": {},", json_quote(code));
            let _ = writeln!(out, "  \"exit_code\": {exit_code},");
            let _ = writeln!(out, "  \"message\": {}", json_quote(message));
            out.push('}');
            out
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Ron => {
            format!(
                "(\n    schema_version: {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    command: \"narrative-dialogue-delta-patch-store\",\n    action: {},\n    status: \"failed\",\n    error_code: {},\n    exit_code: {exit_code},\n    message: {},\n)",
                ron_quote(action),
                ron_quote(code),
                ron_quote(message)
            )
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Text => {
            format!("[{code}] ({action}) {message}")
        }
    }
}

fn join_set(set: &BTreeSet<String>) -> String {
    if set.is_empty() {
        String::from("<none>")
    } else {
        set.iter().cloned().collect::<Vec<_>>().join(", ")
    }
}

// ============================================================================
// 报告渲染（Text / JSON / RON）
// ============================================================================

fn render_inspect_report(
    report: &NarrativeDialogueDeltaPatchStoreInspectReport,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        NarrativeDialogueDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: narrative-dialogue-delta-patch-store");
            let _ = writeln!(out, "action: inspect");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "status: {}", report.status.as_str());
            let _ = writeln!(out, "active_exists: {}", report.active_exists);
            let _ = writeln!(out, "active_ok: {}", report.active_ok);
            if let Some(summary) = &report.active_summary {
                let _ = writeln!(out, "active_patch_id: {}", summary.patch_id);
                let _ = writeln!(out, "active_sequence: {}", summary.sequence);
                let _ = writeln!(out, "active_verdict: {}", summary.verdict.as_str());
                let _ = writeln!(out, "active_digest: {}", summary.content_blake3_hex);
            }
            if let Some(err) = &report.active_error {
                let _ = writeln!(out, "active_error: {err}");
            }
            let _ = writeln!(out, "history_count: {}", report.history.len());
            let _ = writeln!(out, "quarantine_count: {}", report.quarantine_files.len());
            let _ = writeln!(out, "temp_count: {}", report.temp_files.len());
            let _ = writeln!(out, "chain_ok: {}", report.chain_ok);
            for note in &report.notes {
                let _ = writeln!(out, "note: {note}");
            }
            out.trim_end().to_owned()
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(
                out,
                "  \"schema_version\": {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"inspect\",");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quote(&report.store_dir));
            let _ = writeln!(out, "  \"status\": {},", json_quote(report.status.as_str()));
            let _ = writeln!(out, "  \"active_exists\": {},", report.active_exists);
            let _ = writeln!(out, "  \"active_ok\": {},", report.active_ok);
            match &report.active_summary {
                Some(s) => {
                    let _ = writeln!(out, "  \"active_patch_id\": {},", json_quote(&s.patch_id));
                    let _ = writeln!(out, "  \"active_sequence\": {},", s.sequence);
                    let _ = writeln!(
                        out,
                        "  \"active_verdict\": {},",
                        json_quote(s.verdict.as_str())
                    );
                    let _ = writeln!(
                        out,
                        "  \"active_content_blake3_hex\": {},",
                        json_quote(&s.content_blake3_hex)
                    );
                }
                None => {
                    let _ = writeln!(out, "  \"active_patch_id\": null,");
                    let _ = writeln!(out, "  \"active_sequence\": null,");
                    let _ = writeln!(out, "  \"active_verdict\": null,");
                    let _ = writeln!(out, "  \"active_content_blake3_hex\": null,");
                }
            }
            let _ = writeln!(
                out,
                "  \"active_error\": {},",
                json_opt_str(report.active_error.as_deref())
            );
            let _ = writeln!(out, "  \"backup_exists\": {},", report.backup_exists);
            let _ = writeln!(out, "  \"history_count\": {},", report.history.len());
            let _ = writeln!(
                out,
                "  \"quarantine_count\": {},",
                report.quarantine_files.len()
            );
            let _ = writeln!(out, "  \"temp_count\": {},", report.temp_files.len());
            let _ = writeln!(out, "  \"chain_ok\": {},", report.chain_ok);
            let _ = writeln!(out, "  \"notes\": {}", json_str_array(&report.notes));
            out.push('}');
            out
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "    action: \"inspect\",");
            let _ = writeln!(out, "    store_dir: {},", ron_quote(&report.store_dir));
            let _ = writeln!(out, "    status: {},", ron_quote(report.status.as_str()));
            let _ = writeln!(out, "    active_exists: {},", report.active_exists);
            let _ = writeln!(out, "    active_ok: {},", report.active_ok);
            let _ = writeln!(out, "    backup_exists: {},", report.backup_exists);
            let _ = writeln!(out, "    history_count: {},", report.history.len());
            let _ = writeln!(
                out,
                "    quarantine_count: {},",
                report.quarantine_files.len()
            );
            let _ = writeln!(out, "    temp_count: {},", report.temp_files.len());
            let _ = writeln!(out, "    chain_ok: {},", report.chain_ok);
            let _ = writeln!(out, "    notes: {},", ron_str_list(&report.notes));
            out.push(')');
            out
        }
    }
}

fn render_verify_report(
    report: &NarrativeDialogueDeltaPatchStoreVerifyReport,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        NarrativeDialogueDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: narrative-dialogue-delta-patch-store");
            let _ = writeln!(out, "action: verify");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "ok: {}", report.ok);
            let _ = writeln!(out, "strict: {}", report.strict);
            let _ = writeln!(out, "checked_files: {}", report.checked_files);
            let _ = writeln!(out, "failed_files: {}", report.failed_files);
            for err in &report.chain_errors {
                let _ = writeln!(out, "chain_error: {err}");
            }
            for err in &report.hygiene_errors {
                let _ = writeln!(out, "hygiene_error: {err}");
            }
            for f in &report.files {
                if !f.ok {
                    let _ = writeln!(out, "file_error [{}]: {}", f.path, f.errors.join("; "));
                }
            }
            out.trim_end().to_owned()
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(
                out,
                "  \"schema_version\": {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"verify\",");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quote(&report.store_dir));
            let _ = writeln!(out, "  \"ok\": {},", report.ok);
            let _ = writeln!(out, "  \"strict\": {},", report.strict);
            let _ = writeln!(out, "  \"checked_files\": {},", report.checked_files);
            let _ = writeln!(out, "  \"failed_files\": {},", report.failed_files);
            let _ = writeln!(
                out,
                "  \"chain_errors\": {},",
                json_str_array(&report.chain_errors)
            );
            let _ = writeln!(
                out,
                "  \"hygiene_errors\": {},",
                json_str_array(&report.hygiene_errors)
            );
            let _ = writeln!(out, "  \"files\": [");
            for (idx, f) in report.files.iter().enumerate() {
                let comma = if idx + 1 == report.files.len() {
                    ""
                } else {
                    ","
                };
                let seq_str = f
                    .sequence
                    .map_or_else(|| String::from("null"), |v| v.to_string());
                let _ = writeln!(
                    out,
                    "    {{\"role\": {}, \"path\": {}, \"ok\": {}, \"sequence\": {}, \"patch_id\": {}, \"content_blake3_hex\": {}, \"errors\": {}}}{comma}",
                    json_quote(&f.role),
                    json_quote(&f.path),
                    f.ok,
                    seq_str,
                    json_opt_str(f.patch_id.as_deref()),
                    json_opt_str(f.content_blake3_hex.as_deref()),
                    json_str_array(&f.errors),
                );
            }
            let _ = writeln!(out, "  ]");
            out.push('}');
            out
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "    action: \"verify\",");
            let _ = writeln!(out, "    store_dir: {},", ron_quote(&report.store_dir));
            let _ = writeln!(out, "    ok: {},", report.ok);
            let _ = writeln!(out, "    strict: {},", report.strict);
            let _ = writeln!(out, "    checked_files: {},", report.checked_files);
            let _ = writeln!(out, "    failed_files: {},", report.failed_files);
            let _ = writeln!(
                out,
                "    chain_errors: {},",
                ron_str_list(&report.chain_errors)
            );
            let _ = writeln!(
                out,
                "    hygiene_errors: {},",
                ron_str_list(&report.hygiene_errors)
            );
            out.push(')');
            out
        }
    }
}

fn render_diff_report(
    report: &NarrativeDialogueDeltaPatchStoreDiffReport,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        NarrativeDialogueDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: narrative-dialogue-delta-patch-store");
            let _ = writeln!(out, "action: diff");
            let _ = writeln!(
                out,
                "from: {} (seq {})",
                report.from_patch_id, report.from_sequence
            );
            let _ = writeln!(
                out,
                "to: {} (seq {})",
                report.to_patch_id, report.to_sequence
            );
            let _ = writeln!(out, "entries: {}", report.entries.len());
            let _ = writeln!(out, "diff_blake3_hex: {}", report.diff_blake3_hex);
            let _ = writeln!(out, "policy_ok: {}", report.policy_ok);
            for entry in &report.entries {
                let _ = writeln!(
                    out,
                    "  - [{}:{}] {}",
                    entry.scope,
                    entry.key,
                    entry.kind.as_str()
                );
            }
            for v in &report.policy_violations {
                let _ = writeln!(out, "policy_violation: {v}");
            }
            out.trim_end().to_owned()
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(
                out,
                "  \"schema_version\": {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"diff\",");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quote(&report.store_dir));
            let _ = writeln!(
                out,
                "  \"from_patch_id\": {},",
                json_quote(&report.from_patch_id)
            );
            let _ = writeln!(
                out,
                "  \"to_patch_id\": {},",
                json_quote(&report.to_patch_id)
            );
            let _ = writeln!(out, "  \"from_sequence\": {},", report.from_sequence);
            let _ = writeln!(out, "  \"to_sequence\": {},", report.to_sequence);
            let _ = writeln!(out, "  \"entry_count\": {},", report.entries.len());
            let _ = writeln!(
                out,
                "  \"diff_blake3_hex\": {},",
                json_quote(&report.diff_blake3_hex)
            );
            let _ = writeln!(out, "  \"policy_ok\": {},", report.policy_ok);
            let _ = writeln!(
                out,
                "  \"policy_violations\": {},",
                json_str_array(&report.policy_violations)
            );
            let _ = writeln!(out, "  \"entries\": [");
            for (idx, e) in report.entries.iter().enumerate() {
                let comma = if idx + 1 == report.entries.len() {
                    ""
                } else {
                    ","
                };
                let _ = writeln!(
                    out,
                    "    {{\"scope\": {}, \"key\": {}, \"kind\": {}, \"before_summary\": {}, \"after_summary\": {}}}{comma}",
                    json_quote(&e.scope),
                    json_quote(&e.key),
                    json_quote(e.kind.as_str()),
                    json_opt_str(e.before_summary.as_deref()),
                    json_opt_str(e.after_summary.as_deref()),
                );
            }
            let _ = writeln!(out, "  ]");
            out.push('}');
            out
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "    action: \"diff\",");
            let _ = writeln!(
                out,
                "    from_patch_id: {},",
                ron_quote(&report.from_patch_id)
            );
            let _ = writeln!(out, "    to_patch_id: {},", ron_quote(&report.to_patch_id));
            let _ = writeln!(out, "    from_sequence: {},", report.from_sequence);
            let _ = writeln!(out, "    to_sequence: {},", report.to_sequence);
            let _ = writeln!(out, "    entry_count: {},", report.entries.len());
            let _ = writeln!(
                out,
                "    diff_blake3_hex: {},",
                ron_quote(&report.diff_blake3_hex)
            );
            let _ = writeln!(out, "    policy_ok: {},", report.policy_ok);
            let _ = writeln!(
                out,
                "    policy_violations: {},",
                ron_str_list(&report.policy_violations)
            );
            out.push(')');
            out
        }
    }
}

fn render_audit_report(
    report: &NarrativeDialogueDeltaPatchStoreAuditReport,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        NarrativeDialogueDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: narrative-dialogue-delta-patch-store");
            let _ = writeln!(out, "action: audit");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "ok: {}", report.ok);
            let _ = writeln!(out, "audited_snapshots: {}", report.audited_snapshots);
            let _ = writeln!(out, "violation_count: {}", report.violation_count);
            for v in &report.violations {
                let _ = writeln!(out, "violation: {v}");
            }
            out.trim_end().to_owned()
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(
                out,
                "  \"schema_version\": {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"audit\",");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quote(&report.store_dir));
            let _ = writeln!(out, "  \"ok\": {},", report.ok);
            let _ = writeln!(
                out,
                "  \"audited_snapshots\": {},",
                report.audited_snapshots
            );
            let _ = writeln!(out, "  \"violation_count\": {},", report.violation_count);
            let _ = writeln!(
                out,
                "  \"violations\": {},",
                json_str_array(&report.violations)
            );
            let _ = writeln!(out, "  \"items\": [");
            for (idx, item) in report.items.iter().enumerate() {
                let comma = if idx + 1 == report.items.len() {
                    ""
                } else {
                    ","
                };
                let _ = writeln!(
                    out,
                    "    {{\"sequence\": {}, \"patch_id\": {}, \"verdict\": {}, \"total_deltas\": {}, \"findings_count\": {}, \"approval_notes_count\": {}, \"violations\": {}}}{comma}",
                    item.sequence,
                    json_quote(&item.patch_id),
                    json_quote(item.verdict.as_str()),
                    item.total_deltas,
                    item.findings_count,
                    item.approval_notes_count,
                    json_str_array(&item.violations),
                );
            }
            let _ = writeln!(out, "  ]");
            out.push('}');
            out
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "    action: \"audit\",");
            let _ = writeln!(out, "    store_dir: {},", ron_quote(&report.store_dir));
            let _ = writeln!(out, "    ok: {},", report.ok);
            let _ = writeln!(out, "    audited_snapshots: {},", report.audited_snapshots);
            let _ = writeln!(out, "    violation_count: {},", report.violation_count);
            let _ = writeln!(out, "    violations: {},", ron_str_list(&report.violations));
            out.push(')');
            out
        }
    }
}

fn render_prune_report(
    report: &NarrativeDialogueDeltaPatchStorePruneReport,
    format: NarrativeDialogueDeltaPatchStoreOutputFormat,
) -> String {
    match format {
        NarrativeDialogueDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(out, "command: narrative-dialogue-delta-patch-store");
            let _ = writeln!(out, "action: prune");
            let _ = writeln!(out, "store_dir: {}", report.store_dir);
            let _ = writeln!(out, "applied: {}", report.applied);
            let _ = writeln!(
                out,
                "pruned_history_count: {}",
                report.pruned_history_files.len()
            );
            let _ = writeln!(
                out,
                "pruned_quarantine_count: {}",
                report.pruned_quarantine_files.len()
            );
            let _ = writeln!(out, "pruned_temp_count: {}", report.pruned_temp_files.len());
            let _ = writeln!(
                out,
                "pruned_backup_count: {}",
                report.pruned_backup_files.len()
            );
            let _ = writeln!(out, "kept_history_count: {}", report.kept_history_count);
            let _ = writeln!(
                out,
                "kept_quarantine_count: {}",
                report.kept_quarantine_count
            );
            out.trim_end().to_owned()
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Json => {
            let mut out = String::new();
            let _ = writeln!(out, "{{");
            let _ = writeln!(
                out,
                "  \"schema_version\": {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "  \"command\": \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "  \"action\": \"prune\",");
            let _ = writeln!(out, "  \"store_dir\": {},", json_quote(&report.store_dir));
            let _ = writeln!(out, "  \"applied\": {},", report.applied);
            let _ = writeln!(
                out,
                "  \"pruned_history_files\": {},",
                json_str_array(&report.pruned_history_files)
            );
            let _ = writeln!(
                out,
                "  \"pruned_quarantine_files\": {},",
                json_str_array(&report.pruned_quarantine_files)
            );
            let _ = writeln!(
                out,
                "  \"pruned_temp_files\": {},",
                json_str_array(&report.pruned_temp_files)
            );
            let _ = writeln!(
                out,
                "  \"pruned_backup_files\": {},",
                json_str_array(&report.pruned_backup_files)
            );
            let _ = writeln!(
                out,
                "  \"kept_history_count\": {},",
                report.kept_history_count
            );
            let _ = writeln!(
                out,
                "  \"kept_quarantine_count\": {}",
                report.kept_quarantine_count
            );
            out.push('}');
            out
        }
        NarrativeDialogueDeltaPatchStoreOutputFormat::Ron => {
            let mut out = String::new();
            let _ = writeln!(out, "(");
            let _ = writeln!(
                out,
                "    schema_version: {NARRATIVE_DIALOGUE_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},"
            );
            let _ = writeln!(
                out,
                "    command: \"narrative-dialogue-delta-patch-store\","
            );
            let _ = writeln!(out, "    action: \"prune\",");
            let _ = writeln!(out, "    store_dir: {},", ron_quote(&report.store_dir));
            let _ = writeln!(out, "    applied: {},", report.applied);
            let _ = writeln!(
                out,
                "    pruned_history_files: {},",
                ron_str_list(&report.pruned_history_files)
            );
            let _ = writeln!(
                out,
                "    pruned_quarantine_files: {},",
                ron_str_list(&report.pruned_quarantine_files)
            );
            let _ = writeln!(
                out,
                "    pruned_temp_files: {},",
                ron_str_list(&report.pruned_temp_files)
            );
            let _ = writeln!(
                out,
                "    pruned_backup_files: {},",
                ron_str_list(&report.pruned_backup_files)
            );
            let _ = writeln!(
                out,
                "    kept_history_count: {},",
                report.kept_history_count
            );
            let _ = writeln!(
                out,
                "    kept_quarantine_count: {},",
                report.kept_quarantine_count
            );
            out.push(')');
            out
        }
    }
}

// ============================================================================
// 规范 RON 序列化与手写严格 RON 解析器（零外部依赖）
// ============================================================================

/// 将叙事对话增量补丁快照序列化为规范 LF 换行 RON 文本。
#[must_use]
pub fn serialize_narrative_dialogue_snapshot_to_canonical_ron(
    snap: &NarrativeDialogueDeltaPatchSnapshot,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "(");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    let _ = writeln!(out, "    patch_id: {},", ron_quote(&snap.patch_id));
    let _ = writeln!(out, "    sequence: {},", snap.sequence);
    let _ = writeln!(out, "    workspace_id: {},", ron_quote(&snap.workspace_id));
    let _ = writeln!(out, "    base_revision: {},", snap.base_revision);
    let _ = writeln!(out, "    target_revision: {},", snap.target_revision);
    let _ = writeln!(
        out,
        "    base_snapshot_blake3_hex: {},",
        ron_quote(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    target_snapshot_blake3_hex: {},",
        ron_quote(&snap.target_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    previous_snapshot_blake3_hex: {},",
        ron_opt_str(snap.previous_snapshot_blake3_hex.as_deref())
    );
    let _ = writeln!(out, "    author: {},", ron_quote(&snap.author));
    let _ = writeln!(out, "    reason: {},", ron_quote(&snap.reason));
    let _ = writeln!(
        out,
        "    default_locale_delta: {},",
        ron_opt_string_change(snap.default_locale_delta.as_ref())
    );
    let _ = writeln!(
        out,
        "    default_graph_delta: {},",
        ron_opt_string_change(snap.default_graph_delta.as_ref())
    );
    let _ = writeln!(
        out,
        "    active_graph_delta: {},",
        ron_opt_string_change(snap.active_graph_delta.as_ref())
    );

    // graph_deltas
    let _ = writeln!(out, "    graph_deltas: {{");
    for (graph_id, change) in &snap.graph_deltas {
        let _ = writeln!(out, "        {}: (", ron_quote(graph_id));
        let _ = writeln!(
            out,
            "            graph_id: {},",
            ron_quote(&change.graph_id)
        );
        let _ = writeln!(out, "            op: {},", change.op.as_str());
        let _ = writeln!(
            out,
            "            before_protection: {},",
            change
                .before_protection
                .map_or_else(|| String::from("None"), |p| format!("Some({})", p.as_str()))
        );
        match &change.after {
            Some(graph) => {
                let _ = writeln!(out, "            after: Some(");
                write_graph_record_ron(&mut out, graph, 16);
                let _ = writeln!(out, "            ),");
            }
            None => {
                let _ = writeln!(out, "            after: None,");
            }
        }
        let _ = writeln!(
            out,
            "            removed_protected_node_ids: {},",
            ron_str_set(&change.removed_protected_node_ids)
        );
        let _ = writeln!(out, "        ),");
    }
    let _ = writeln!(out, "    }},");

    // protected_mainline_graph_deltas
    let _ = writeln!(out, "    protected_mainline_graph_deltas: {{");
    for (graph_id, op) in &snap.protected_mainline_graph_deltas {
        let _ = writeln!(out, "        {}: {},", ron_quote(graph_id), op.as_str());
    }
    let _ = writeln!(out, "    }},");

    // approval_notes
    let _ = writeln!(
        out,
        "    approval_notes: {},",
        ron_str_map(&snap.approval_notes)
    );

    // stats
    let _ = writeln!(out, "    stats: (");
    let _ = writeln!(out, "        added_graphs: {},", snap.stats.added_graphs);
    let _ = writeln!(
        out,
        "        updated_graphs: {},",
        snap.stats.updated_graphs
    );
    let _ = writeln!(
        out,
        "        removed_graphs: {},",
        snap.stats.removed_graphs
    );
    let _ = writeln!(
        out,
        "        added_protected_mainline_graphs: {},",
        snap.stats.added_protected_mainline_graphs
    );
    let _ = writeln!(
        out,
        "        removed_protected_mainline_graphs: {},",
        snap.stats.removed_protected_mainline_graphs
    );
    let _ = writeln!(
        out,
        "        total_nodes_in_delta: {},",
        snap.stats.total_nodes_in_delta
    );
    let _ = writeln!(out, "    ),");

    // preflight_audit
    let _ = writeln!(out, "    preflight_audit: (");
    let _ = writeln!(
        out,
        "        verdict: {},",
        snap.preflight_audit.verdict.as_str()
    );
    let _ = writeln!(
        out,
        "        requires_locked_graph_approval: {},",
        snap.preflight_audit.requires_locked_graph_approval
    );
    let _ = writeln!(
        out,
        "        requires_protected_node_approval: {},",
        snap.preflight_audit.requires_protected_node_approval
    );
    let _ = writeln!(
        out,
        "        requires_mainline_policy_approval: {},",
        snap.preflight_audit.requires_mainline_policy_approval
    );
    let _ = writeln!(
        out,
        "        affected_locked_graph_ids: {},",
        ron_str_set(&snap.preflight_audit.affected_locked_graph_ids)
    );
    let _ = writeln!(
        out,
        "        affected_protected_node_refs: {},",
        ron_str_set(&snap.preflight_audit.affected_protected_node_refs)
    );
    let _ = writeln!(out, "        findings: [");
    for f in &snap.preflight_audit.findings {
        let _ = writeln!(out, "            (");
        let _ = writeln!(out, "                code: {},", ron_quote(&f.code));
        let _ = writeln!(out, "                severity: {},", f.severity.as_str());
        let _ = writeln!(out, "                target: {},", ron_quote(&f.target));
        let _ = writeln!(out, "                message: {},", ron_quote(&f.message));
        let _ = writeln!(out, "            ),");
    }
    let _ = writeln!(out, "        ],");
    let _ = writeln!(out, "    ),");

    let _ = writeln!(
        out,
        "    payload_blake3_hex: {},",
        ron_quote(&snap.payload_blake3_hex)
    );
    let _ = writeln!(
        out,
        "    content_blake3_hex: {},",
        ron_quote(&snap.content_blake3_hex)
    );
    let _ = writeln!(out, ")");
    out
}

fn write_graph_record_ron(
    out: &mut String,
    graph: &NarrativeDialogueDeltaGraphRecord,
    indent: usize,
) {
    let pad = " ".repeat(indent);
    let inner = " ".repeat(indent + 4);
    let _ = writeln!(out, "{pad}(");
    let _ = writeln!(out, "{inner}graph_id: {},", ron_quote(&graph.graph_id));
    let _ = writeln!(
        out,
        "{inner}display_name: {},",
        ron_quote(&graph.display_name)
    );
    let _ = writeln!(
        out,
        "{inner}description: {},",
        ron_quote(&graph.description)
    );
    let _ = writeln!(out, "{inner}protection: {},", graph.protection.as_str());
    let _ = writeln!(
        out,
        "{inner}entry_node_id: {},",
        ron_quote(&graph.entry_node_id)
    );
    let _ = writeln!(
        out,
        "{inner}protected_node_ids: {},",
        ron_str_set(&graph.protected_node_ids)
    );
    let _ = writeln!(out, "{inner}tags: {},", ron_str_set(&graph.tags));
    let _ = writeln!(out, "{inner}metadata: {},", ron_str_map(&graph.metadata));
    let _ = writeln!(out, "{inner}nodes: {{");
    let node_pad = " ".repeat(indent + 8);
    let node_inner = " ".repeat(indent + 12);
    for (node_id, node) in &graph.nodes {
        let _ = writeln!(out, "{node_pad}{}: (", ron_quote(node_id));
        let _ = writeln!(out, "{node_inner}node_id: {},", ron_quote(&node.node_id));
        let _ = writeln!(out, "{node_inner}kind: {},", node.kind.as_str());
        let _ = writeln!(
            out,
            "{node_inner}speaker_id: {},",
            ron_opt_str(node.speaker_id.as_deref())
        );
        let _ = writeln!(
            out,
            "{node_inner}text_loc_key: {},",
            ron_quote(&node.text_loc_key)
        );
        let _ = writeln!(
            out,
            "{node_inner}next_node_id: {},",
            ron_opt_str(node.next_node_id.as_deref())
        );
        let _ = writeln!(out, "{node_inner}choices: [");
        let ch_pad = " ".repeat(indent + 16);
        let ch_inner = " ".repeat(indent + 20);
        for choice in &node.choices {
            let _ = writeln!(out, "{ch_pad}(");
            let _ = writeln!(
                out,
                "{ch_inner}choice_id: {},",
                ron_quote(&choice.choice_id)
            );
            let _ = writeln!(
                out,
                "{ch_inner}label_loc_key: {},",
                ron_quote(&choice.label_loc_key)
            );
            let _ = writeln!(
                out,
                "{ch_inner}target_node_id: {},",
                ron_quote(&choice.target_node_id)
            );
            let _ = writeln!(out, "{ch_inner}priority: {},", choice.priority);
            let _ = writeln!(
                out,
                "{ch_inner}required_flags: {},",
                ron_str_set(&choice.required_flags)
            );
            let _ = writeln!(
                out,
                "{ch_inner}forbidden_flags: {},",
                ron_str_set(&choice.forbidden_flags)
            );
            let _ = writeln!(
                out,
                "{ch_inner}set_flags: {},",
                ron_str_set(&choice.set_flags)
            );
            let _ = writeln!(
                out,
                "{ch_inner}clear_flags: {},",
                ron_str_set(&choice.clear_flags)
            );
            let _ = writeln!(out, "{ch_pad}),");
        }
        let _ = writeln!(out, "{node_inner}],");
        let _ = writeln!(
            out,
            "{node_inner}required_flags: {},",
            ron_str_set(&node.required_flags)
        );
        let _ = writeln!(
            out,
            "{node_inner}forbidden_flags: {},",
            ron_str_set(&node.forbidden_flags)
        );
        let _ = writeln!(
            out,
            "{node_inner}set_flags: {},",
            ron_str_set(&node.set_flags)
        );
        let _ = writeln!(
            out,
            "{node_inner}clear_flags: {},",
            ron_str_set(&node.clear_flags)
        );
        let _ = writeln!(
            out,
            "{node_inner}protected_mainline: {},",
            node.protected_mainline
        );
        let _ = writeln!(out, "{node_inner}tags: {},", ron_str_set(&node.tags));
        let _ = writeln!(
            out,
            "{node_inner}metadata: {},",
            ron_str_map(&node.metadata)
        );
        let _ = writeln!(out, "{node_pad}),");
    }
    let _ = writeln!(out, "{inner}}},");
    let _ = writeln!(out, "{pad})");
}

/// 将叙事对话增量补丁快照序列化为确定性规范 JSON 文本。
#[must_use]
pub fn serialize_narrative_dialogue_snapshot_to_canonical_json(
    snap: &NarrativeDialogueDeltaPatchSnapshot,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": {},", snap.schema_version);
    let _ = writeln!(out, "  \"patch_id\": {},", json_quote(&snap.patch_id));
    let _ = writeln!(out, "  \"sequence\": {},", snap.sequence);
    let _ = writeln!(
        out,
        "  \"workspace_id\": {},",
        json_quote(&snap.workspace_id)
    );
    let _ = writeln!(out, "  \"base_revision\": {},", snap.base_revision);
    let _ = writeln!(out, "  \"target_revision\": {},", snap.target_revision);
    let _ = writeln!(
        out,
        "  \"base_snapshot_blake3_hex\": {},",
        json_quote(&snap.base_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "  \"target_snapshot_blake3_hex\": {},",
        json_quote(&snap.target_snapshot_blake3_hex)
    );
    let _ = writeln!(
        out,
        "  \"previous_snapshot_blake3_hex\": {},",
        json_opt_str(snap.previous_snapshot_blake3_hex.as_deref())
    );
    let _ = writeln!(out, "  \"author\": {},", json_quote(&snap.author));
    let _ = writeln!(out, "  \"reason\": {},", json_quote(&snap.reason));
    let _ = writeln!(
        out,
        "  \"default_locale_delta\": {},",
        json_opt_string_change(snap.default_locale_delta.as_ref())
    );
    let _ = writeln!(
        out,
        "  \"default_graph_delta\": {},",
        json_opt_string_change(snap.default_graph_delta.as_ref())
    );
    let _ = writeln!(
        out,
        "  \"active_graph_delta\": {},",
        json_opt_string_change(snap.active_graph_delta.as_ref())
    );

    // graph_deltas
    let _ = writeln!(out, "  \"graph_deltas\": {{");
    for (idx, (graph_id, change)) in snap.graph_deltas.iter().enumerate() {
        let comma = if idx + 1 == snap.graph_deltas.len() {
            ""
        } else {
            ","
        };
        let _ = writeln!(out, "    {}: {{", json_quote(graph_id));
        let _ = writeln!(out, "      \"graph_id\": {},", json_quote(&change.graph_id));
        let _ = writeln!(out, "      \"op\": {},", json_quote(change.op.as_str()));
        let _ = writeln!(
            out,
            "      \"before_protection\": {},",
            json_opt_str(
                change
                    .before_protection
                    .map(NarrativeDialogueDeltaProtectionPolicy::as_str)
            )
        );
        match &change.after {
            Some(graph) => {
                let _ = write!(out, "      \"after\": ");
                write_graph_record_json(&mut out, graph);
                let _ = writeln!(out, ",");
            }
            None => {
                let _ = writeln!(out, "      \"after\": null,");
            }
        }
        let _ = writeln!(
            out,
            "      \"removed_protected_node_ids\": {}",
            json_str_set(&change.removed_protected_node_ids)
        );
        let _ = writeln!(out, "    }}{comma}");
    }
    let _ = writeln!(out, "  }},");

    // protected_mainline_graph_deltas
    let _ = write!(out, "  \"protected_mainline_graph_deltas\": {{");
    for (idx, (k, v)) in snap.protected_mainline_graph_deltas.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}: {}", json_quote(k), json_quote(v.as_str()));
    }
    let _ = writeln!(out, "}},");

    let _ = writeln!(
        out,
        "  \"approval_notes\": {},",
        json_str_map(&snap.approval_notes)
    );
    let _ = writeln!(
        out,
        "  \"stats\": {{\"added_graphs\": {}, \"updated_graphs\": {}, \"removed_graphs\": {}, \"added_protected_mainline_graphs\": {}, \"removed_protected_mainline_graphs\": {}, \"total_nodes_in_delta\": {}}},",
        snap.stats.added_graphs,
        snap.stats.updated_graphs,
        snap.stats.removed_graphs,
        snap.stats.added_protected_mainline_graphs,
        snap.stats.removed_protected_mainline_graphs,
        snap.stats.total_nodes_in_delta,
    );

    let _ = writeln!(out, "  \"preflight_audit\": {{");
    let _ = writeln!(
        out,
        "    \"verdict\": {},",
        json_quote(snap.preflight_audit.verdict.as_str())
    );
    let _ = writeln!(
        out,
        "    \"requires_locked_graph_approval\": {},",
        snap.preflight_audit.requires_locked_graph_approval
    );
    let _ = writeln!(
        out,
        "    \"requires_protected_node_approval\": {},",
        snap.preflight_audit.requires_protected_node_approval
    );
    let _ = writeln!(
        out,
        "    \"requires_mainline_policy_approval\": {},",
        snap.preflight_audit.requires_mainline_policy_approval
    );
    let _ = writeln!(
        out,
        "    \"affected_locked_graph_ids\": {},",
        json_str_set(&snap.preflight_audit.affected_locked_graph_ids)
    );
    let _ = writeln!(
        out,
        "    \"affected_protected_node_refs\": {},",
        json_str_set(&snap.preflight_audit.affected_protected_node_refs)
    );
    let _ = write!(out, "    \"findings\": [");
    for (idx, f) in snap.preflight_audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "{{\"code\": {}, \"severity\": {}, \"target\": {}, \"message\": {}}}",
            json_quote(&f.code),
            json_quote(f.severity.as_str()),
            json_quote(&f.target),
            json_quote(&f.message)
        );
    }
    let _ = writeln!(out, "]");
    let _ = writeln!(out, "  }},");

    let _ = writeln!(
        out,
        "  \"payload_blake3_hex\": {},",
        json_quote(&snap.payload_blake3_hex)
    );
    let _ = writeln!(
        out,
        "  \"content_blake3_hex\": {}",
        json_quote(&snap.content_blake3_hex)
    );
    out.push('}');
    out
}

fn write_graph_record_json(out: &mut String, graph: &NarrativeDialogueDeltaGraphRecord) {
    let _ = write!(
        out,
        "{{\"graph_id\": {}, \"display_name\": {}, \"description\": {}, \"protection\": {}, \"entry_node_id\": {}, \"protected_node_ids\": {}, \"tags\": {}, \"metadata\": {}, \"nodes\": {{",
        json_quote(&graph.graph_id),
        json_quote(&graph.display_name),
        json_quote(&graph.description),
        json_quote(graph.protection.as_str()),
        json_quote(&graph.entry_node_id),
        json_str_set(&graph.protected_node_ids),
        json_str_set(&graph.tags),
        json_str_map(&graph.metadata),
    );
    for (idx, (node_id, node)) in graph.nodes.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(
            out,
            "{}: {{\"node_id\": {}, \"kind\": {}, \"speaker_id\": {}, \"text_loc_key\": {}, \"next_node_id\": {}, \"choices\": [",
            json_quote(node_id),
            json_quote(&node.node_id),
            json_quote(node.kind.as_str()),
            json_opt_str(node.speaker_id.as_deref()),
            json_quote(&node.text_loc_key),
            json_opt_str(node.next_node_id.as_deref()),
        );
        for (cidx, ch) in node.choices.iter().enumerate() {
            if cidx > 0 {
                out.push_str(", ");
            }
            let _ = write!(
                out,
                "{{\"choice_id\": {}, \"label_loc_key\": {}, \"target_node_id\": {}, \"priority\": {}, \"required_flags\": {}, \"forbidden_flags\": {}, \"set_flags\": {}, \"clear_flags\": {}}}",
                json_quote(&ch.choice_id),
                json_quote(&ch.label_loc_key),
                json_quote(&ch.target_node_id),
                ch.priority,
                json_str_set(&ch.required_flags),
                json_str_set(&ch.forbidden_flags),
                json_str_set(&ch.set_flags),
                json_str_set(&ch.clear_flags),
            );
        }
        let _ = write!(
            out,
            "], \"required_flags\": {}, \"forbidden_flags\": {}, \"set_flags\": {}, \"clear_flags\": {}, \"protected_mainline\": {}, \"tags\": {}, \"metadata\": {}}}",
            json_str_set(&node.required_flags),
            json_str_set(&node.forbidden_flags),
            json_str_set(&node.set_flags),
            json_str_set(&node.clear_flags),
            node.protected_mainline,
            json_str_set(&node.tags),
            json_str_map(&node.metadata),
        );
    }
    out.push_str("}}");
}

// ============================================================================
// 纯 Rust RON 值解析器（支持 Persist 的 canonical RON 输出，拒绝超深嵌套/未知字段）
// ============================================================================

#[derive(Debug, Clone)]
enum RonValue {
    Bool(bool),
    U64(u64),
    Str(String),
    Ident(String),
    Option(Option<Box<Self>>),
    List(Vec<Self>),
    Map(Vec<(Self, Self)>),
    Struct(BTreeMap<String, Self>),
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

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting exceeds max depth {MAX_RON_NESTING_DEPTH}"
            ));
        }
        let res = match self.peek() {
            Some(b'"') => self.parse_string().map(RonValue::Str),
            Some(b'(') => self.parse_struct(),
            Some(b'[') => self.parse_list(),
            Some(b'{') => self.parse_map(),
            Some(b) if b.is_ascii_digit() => self.parse_u64().map(RonValue::U64),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => self.parse_ident_or_struct(),
            Some(b) => Err(format!(
                "unexpected byte '{}' at offset {}",
                char::from(b),
                self.pos
            )),
            None => Err(String::from("unexpected EOF while parsing RON value")),
        };
        self.depth -= 1;
        res
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_alphanumeric() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|err| format!("invalid UTF-8 identifier: {err}"))
    }

    fn parse_ident_or_struct(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        match ident.as_str() {
            "true" => Ok(RonValue::Bool(true)),
            "false" => Ok(RonValue::Bool(false)),
            "None" => Ok(RonValue::Option(None)),
            "Some" => {
                if self.peek() != Some(b'(') {
                    return Err(format!("expected '(' after Some at offset {}", self.pos));
                }
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                if self.peek() != Some(b')') {
                    return Err(format!("expected ')' closing Some at offset {}", self.pos));
                }
                self.pos += 1;
                Ok(RonValue::Option(Some(Box::new(inner))))
            }
            _ => {
                if self.peek() == Some(b'(') {
                    self.parse_struct()
                } else {
                    Ok(RonValue::Ident(ident))
                }
            }
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.src.len()
            && (self.src[self.pos].is_ascii_digit() || self.src[self.pos] == b'_')
        {
            self.pos += 1;
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|err| format!("invalid integer UTF-8: {err}"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|err| format!("invalid u64 '{raw}': {err}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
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
                    return Err(String::from("unterminated string escape"));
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
                        if self.peek() != Some(b'{') {
                            return Err(String::from("expected '{' in \\u{...} escape"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while self.pos < self.src.len() && self.src[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated \\u{...} escape"));
                        }
                        let hex = std::str::from_utf8(&self.src[hex_start..self.pos])
                            .map_err(|err| format!("invalid unicode escape: {err}"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|err| format!("invalid unicode hex '{hex}': {err}"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{code:X}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported RON escape '\\{}'", char::from(other)));
                    }
                }
            } else if b < 0x80 {
                out.push(char::from(b));
            } else {
                let start = self.pos - 1;
                let s = std::str::from_utf8(&self.src[start..])
                    .map_err(|err| format!("invalid UTF-8 in RON string: {err}"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in UTF-8 char"))?;
                self.pos = start + ch.len_utf8();
                out.push(ch);
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {}
                _ => {
                    return Err(format!(
                        "expected ',' or ']' in list at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '{'
        let mut pairs = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(pairs));
            }
            let key = self.parse_value()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' in map at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            pairs.push((key, val));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {}
                _ => {
                    return Err(format!(
                        "expected ',' or '}}' in map at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '('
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
                return Err(format!(
                    "expected ':' after struct field '{key}' at offset {}",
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
                Some(b',') => self.pos += 1,
                Some(b')') => {}
                _ => {
                    return Err(format!(
                        "expected ',' or ')' in struct at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

/// 从 RON 文本解析并严格校验叙事对话增量补丁快照。
pub fn parse_narrative_dialogue_snapshot_from_ron(
    input: &str,
) -> Result<NarrativeDialogueDeltaPatchSnapshot, String> {
    if input.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload {} exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let normalized = input.replace("\r\n", "\n");
    let mut parser = RonParser::new(&normalized);
    let root = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.src.len() {
        return Err(format!("trailing RON content at offset {}", parser.pos));
    }
    let snap = decode_snapshot_ron(root)?;
    snap.validate()?;
    Ok(snap)
}

fn ron_expect_struct(val: RonValue, ctx: &str) -> Result<BTreeMap<String, RonValue>, String> {
    match val {
        RonValue::Struct(m) => Ok(m),
        _ => Err(format!("{ctx}: expected RON struct")),
    }
}

fn ron_take(
    map: &mut BTreeMap<String, RonValue>,
    key: &str,
    ctx: &str,
) -> Result<RonValue, String> {
    map.remove(key)
        .ok_or_else(|| format!("{ctx}: missing required field '{key}'"))
}

fn ron_ensure_empty(map: &BTreeMap<String, RonValue>, ctx: &str) -> Result<(), String> {
    if let Some(extra) = map.keys().next() {
        return Err(format!("{ctx}: unknown field '{extra}'"));
    }
    Ok(())
}

fn ron_as_str(val: RonValue, ctx: &str) -> Result<String, String> {
    match val {
        RonValue::Str(s) => Ok(s),
        _ => Err(format!("{ctx}: expected string")),
    }
}

fn ron_as_ident_or_str(val: RonValue, ctx: &str) -> Result<String, String> {
    match val {
        RonValue::Ident(s) | RonValue::Str(s) => Ok(s),
        _ => Err(format!("{ctx}: expected enum variant")),
    }
}

fn ron_as_u64(val: RonValue, ctx: &str) -> Result<u64, String> {
    match val {
        RonValue::U64(v) => Ok(v),
        _ => Err(format!("{ctx}: expected u64")),
    }
}

fn ron_as_u32(val: RonValue, ctx: &str) -> Result<u32, String> {
    let v = ron_as_u64(val, ctx)?;
    u32::try_from(v).map_err(|_| format!("{ctx}: integer {v} exceeds u32::MAX"))
}

fn ron_as_bool(val: RonValue, ctx: &str) -> Result<bool, String> {
    match val {
        RonValue::Bool(b) => Ok(b),
        _ => Err(format!("{ctx}: expected bool")),
    }
}

fn ron_as_opt<T, F>(val: RonValue, _ctx: &str, decode: F) -> Result<Option<T>, String>
where
    F: FnOnce(RonValue) -> Result<T, String>,
{
    match val {
        RonValue::Option(None) => Ok(None),
        RonValue::Option(Some(inner)) => decode(*inner).map(Some),
        other => decode(other).map(Some),
    }
}

fn ron_as_str_set(val: RonValue, ctx: &str) -> Result<BTreeSet<String>, String> {
    let RonValue::List(items) = val else {
        return Err(format!("{ctx}: expected list"));
    };
    let mut out = BTreeSet::new();
    for item in items {
        let s = ron_as_str(item, ctx)?;
        if !out.insert(s.clone()) {
            return Err(format!("{ctx}: duplicate set element '{s}'"));
        }
    }
    Ok(out)
}

fn ron_as_str_map(val: RonValue, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let RonValue::Map(pairs) = val else {
        return Err(format!("{ctx}: expected map"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in pairs {
        let ks = ron_as_str(k, ctx)?;
        let vs = ron_as_str(v, ctx)?;
        if out.insert(ks.clone(), vs).is_some() {
            return Err(format!("{ctx}: duplicate map key '{ks}'"));
        }
    }
    Ok(out)
}

fn decode_string_change_ron(
    val: RonValue,
    ctx: &str,
) -> Result<NarrativeDialogueDeltaStringChange, String> {
    let mut m = ron_expect_struct(val, ctx)?;
    let before = ron_as_str(ron_take(&mut m, "before", ctx)?, "before")?;
    let after = ron_as_str(ron_take(&mut m, "after", ctx)?, "after")?;
    ron_ensure_empty(&m, ctx)?;
    Ok(NarrativeDialogueDeltaStringChange { before, after })
}

fn decode_choice_ron(val: RonValue) -> Result<NarrativeDialogueDeltaChoice, String> {
    let ctx = "choice";
    let mut m = ron_expect_struct(val, ctx)?;
    let choice_id = ron_as_str(ron_take(&mut m, "choice_id", ctx)?, "choice_id")?;
    let label_loc_key = ron_as_str(ron_take(&mut m, "label_loc_key", ctx)?, "label_loc_key")?;
    let target_node_id = ron_as_str(ron_take(&mut m, "target_node_id", ctx)?, "target_node_id")?;
    let priority = ron_as_u32(ron_take(&mut m, "priority", ctx)?, "priority")?;
    let required_flags =
        ron_as_str_set(ron_take(&mut m, "required_flags", ctx)?, "required_flags")?;
    let forbidden_flags =
        ron_as_str_set(ron_take(&mut m, "forbidden_flags", ctx)?, "forbidden_flags")?;
    let set_flags = ron_as_str_set(ron_take(&mut m, "set_flags", ctx)?, "set_flags")?;
    let clear_flags = ron_as_str_set(ron_take(&mut m, "clear_flags", ctx)?, "clear_flags")?;
    ron_ensure_empty(&m, ctx)?;
    Ok(NarrativeDialogueDeltaChoice {
        choice_id,
        label_loc_key,
        target_node_id,
        priority,
        required_flags,
        forbidden_flags,
        set_flags,
        clear_flags,
    })
}

fn decode_node_ron(val: RonValue) -> Result<NarrativeDialogueDeltaNode, String> {
    let ctx = "node";
    let mut m = ron_expect_struct(val, ctx)?;
    let node_id = ron_as_str(ron_take(&mut m, "node_id", ctx)?, "node_id")?;
    let kind = NarrativeDialogueDeltaNodeKind::parse(&ron_as_ident_or_str(
        ron_take(&mut m, "kind", ctx)?,
        "kind",
    )?)?;
    let speaker_id = ron_as_opt(ron_take(&mut m, "speaker_id", ctx)?, "speaker_id", |v| {
        ron_as_str(v, "speaker_id")
    })?;
    let text_loc_key = ron_as_str(ron_take(&mut m, "text_loc_key", ctx)?, "text_loc_key")?;
    let next_node_id = ron_as_opt(
        ron_take(&mut m, "next_node_id", ctx)?,
        "next_node_id",
        |v| ron_as_str(v, "next_node_id"),
    )?;
    let RonValue::List(raw_choices) = ron_take(&mut m, "choices", ctx)? else {
        return Err(String::from("node.choices: expected list"));
    };
    let mut choices = Vec::with_capacity(raw_choices.len());
    for item in raw_choices {
        choices.push(decode_choice_ron(item)?);
    }
    let required_flags =
        ron_as_str_set(ron_take(&mut m, "required_flags", ctx)?, "required_flags")?;
    let forbidden_flags =
        ron_as_str_set(ron_take(&mut m, "forbidden_flags", ctx)?, "forbidden_flags")?;
    let set_flags = ron_as_str_set(ron_take(&mut m, "set_flags", ctx)?, "set_flags")?;
    let clear_flags = ron_as_str_set(ron_take(&mut m, "clear_flags", ctx)?, "clear_flags")?;
    let protected_mainline = ron_as_bool(
        ron_take(&mut m, "protected_mainline", ctx)?,
        "protected_mainline",
    )?;
    let tags = ron_as_str_set(ron_take(&mut m, "tags", ctx)?, "tags")?;
    let metadata = ron_as_str_map(ron_take(&mut m, "metadata", ctx)?, "metadata")?;
    ron_ensure_empty(&m, ctx)?;
    Ok(NarrativeDialogueDeltaNode {
        node_id,
        kind,
        speaker_id,
        text_loc_key,
        next_node_id,
        choices,
        required_flags,
        forbidden_flags,
        set_flags,
        clear_flags,
        protected_mainline,
        tags,
        metadata,
    })
}

fn decode_graph_record_ron(val: RonValue) -> Result<NarrativeDialogueDeltaGraphRecord, String> {
    let ctx = "graph_record";
    let mut m = ron_expect_struct(val, ctx)?;
    let graph_id = ron_as_str(ron_take(&mut m, "graph_id", ctx)?, "graph_id")?;
    let display_name = ron_as_str(ron_take(&mut m, "display_name", ctx)?, "display_name")?;
    let description = ron_as_str(ron_take(&mut m, "description", ctx)?, "description")?;
    let protection = NarrativeDialogueDeltaProtectionPolicy::parse(&ron_as_ident_or_str(
        ron_take(&mut m, "protection", ctx)?,
        "protection",
    )?)?;
    let entry_node_id = ron_as_str(ron_take(&mut m, "entry_node_id", ctx)?, "entry_node_id")?;
    let protected_node_ids = ron_as_str_set(
        ron_take(&mut m, "protected_node_ids", ctx)?,
        "protected_node_ids",
    )?;
    let tags = ron_as_str_set(ron_take(&mut m, "tags", ctx)?, "tags")?;
    let metadata = ron_as_str_map(ron_take(&mut m, "metadata", ctx)?, "metadata")?;
    let RonValue::Map(raw_nodes) = ron_take(&mut m, "nodes", ctx)? else {
        return Err(String::from("graph_record.nodes: expected map"));
    };
    let mut nodes = BTreeMap::new();
    for (k, v) in raw_nodes {
        let ks = ron_as_str(k, "graph_record.nodes.key")?;
        let node = decode_node_ron(v)?;
        if nodes.insert(ks.clone(), node).is_some() {
            return Err(format!("graph_record.nodes: duplicate key '{ks}'"));
        }
    }
    ron_ensure_empty(&m, ctx)?;
    Ok(NarrativeDialogueDeltaGraphRecord {
        graph_id,
        display_name,
        description,
        protection,
        entry_node_id,
        protected_node_ids,
        tags,
        metadata,
        nodes,
    })
}

fn decode_snapshot_ron(val: RonValue) -> Result<NarrativeDialogueDeltaPatchSnapshot, String> {
    let ctx = "snapshot";
    let mut m = ron_expect_struct(val, ctx)?;
    let schema_version = ron_as_u32(ron_take(&mut m, "schema_version", ctx)?, "schema_version")?;
    let patch_id = ron_as_str(ron_take(&mut m, "patch_id", ctx)?, "patch_id")?;
    let sequence = ron_as_u64(ron_take(&mut m, "sequence", ctx)?, "sequence")?;
    let workspace_id = ron_as_str(ron_take(&mut m, "workspace_id", ctx)?, "workspace_id")?;
    let base_revision = ron_as_u64(ron_take(&mut m, "base_revision", ctx)?, "base_revision")?;
    let target_revision = ron_as_u64(ron_take(&mut m, "target_revision", ctx)?, "target_revision")?;
    let base_snapshot_blake3_hex = ron_as_str(
        ron_take(&mut m, "base_snapshot_blake3_hex", ctx)?,
        "base_snapshot_blake3_hex",
    )?;
    let target_snapshot_blake3_hex = ron_as_str(
        ron_take(&mut m, "target_snapshot_blake3_hex", ctx)?,
        "target_snapshot_blake3_hex",
    )?;
    let previous_snapshot_blake3_hex = ron_as_opt(
        ron_take(&mut m, "previous_snapshot_blake3_hex", ctx)?,
        "previous_snapshot_blake3_hex",
        |v| ron_as_str(v, "previous_snapshot_blake3_hex"),
    )?;
    let author = ron_as_str(ron_take(&mut m, "author", ctx)?, "author")?;
    let reason = ron_as_str(ron_take(&mut m, "reason", ctx)?, "reason")?;
    let default_locale_delta = ron_as_opt(
        ron_take(&mut m, "default_locale_delta", ctx)?,
        "default_locale_delta",
        |v| decode_string_change_ron(v, "default_locale_delta"),
    )?;
    let default_graph_delta = ron_as_opt(
        ron_take(&mut m, "default_graph_delta", ctx)?,
        "default_graph_delta",
        |v| decode_string_change_ron(v, "default_graph_delta"),
    )?;
    let active_graph_delta = ron_as_opt(
        ron_take(&mut m, "active_graph_delta", ctx)?,
        "active_graph_delta",
        |v| decode_string_change_ron(v, "active_graph_delta"),
    )?;

    let RonValue::Map(raw_gd) = ron_take(&mut m, "graph_deltas", ctx)? else {
        return Err(String::from("snapshot.graph_deltas: expected map"));
    };
    let mut graph_deltas = BTreeMap::new();
    for (k, v) in raw_gd {
        let ks = ron_as_str(k, "graph_deltas.key")?;
        let mut gm = ron_expect_struct(v, "graph_change")?;
        let graph_id = ron_as_str(ron_take(&mut gm, "graph_id", "graph_change")?, "graph_id")?;
        let op = NarrativeDialogueDeltaOpKind::parse(&ron_as_ident_or_str(
            ron_take(&mut gm, "op", "graph_change")?,
            "op",
        )?)?;
        let before_protection = ron_as_opt(
            ron_take(&mut gm, "before_protection", "graph_change")?,
            "before_protection",
            |pv| {
                NarrativeDialogueDeltaProtectionPolicy::parse(&ron_as_ident_or_str(
                    pv,
                    "before_protection",
                )?)
            },
        )?;
        let after = ron_as_opt(
            ron_take(&mut gm, "after", "graph_change")?,
            "after",
            decode_graph_record_ron,
        )?;
        let removed_protected_node_ids = ron_as_str_set(
            ron_take(&mut gm, "removed_protected_node_ids", "graph_change")?,
            "removed_protected_node_ids",
        )?;
        ron_ensure_empty(&gm, "graph_change")?;
        if graph_deltas
            .insert(
                ks.clone(),
                NarrativeDialogueDeltaGraphChange {
                    graph_id,
                    op,
                    before_protection,
                    after,
                    removed_protected_node_ids,
                },
            )
            .is_some()
        {
            return Err(format!("graph_deltas: duplicate key '{ks}'"));
        }
    }

    let RonValue::Map(raw_pm) = ron_take(&mut m, "protected_mainline_graph_deltas", ctx)? else {
        return Err(String::from(
            "snapshot.protected_mainline_graph_deltas: expected map",
        ));
    };
    let mut protected_mainline_graph_deltas = BTreeMap::new();
    for (k, v) in raw_pm {
        let ks = ron_as_str(k, "protected_mainline_graph_deltas.key")?;
        let op = NarrativeDialogueProtectedGraphDeltaOp::parse(&ron_as_ident_or_str(
            v,
            "protected_mainline_graph_deltas.val",
        )?)?;
        if protected_mainline_graph_deltas
            .insert(ks.clone(), op)
            .is_some()
        {
            return Err(format!(
                "protected_mainline_graph_deltas: duplicate key '{ks}'"
            ));
        }
    }

    let approval_notes =
        ron_as_str_map(ron_take(&mut m, "approval_notes", ctx)?, "approval_notes")?;

    let mut sm = ron_expect_struct(ron_take(&mut m, "stats", ctx)?, "stats")?;
    let stats = NarrativeDialogueDeltaPatchStats {
        added_graphs: ron_as_u32(ron_take(&mut sm, "added_graphs", "stats")?, "added_graphs")?,
        updated_graphs: ron_as_u32(
            ron_take(&mut sm, "updated_graphs", "stats")?,
            "updated_graphs",
        )?,
        removed_graphs: ron_as_u32(
            ron_take(&mut sm, "removed_graphs", "stats")?,
            "removed_graphs",
        )?,
        added_protected_mainline_graphs: ron_as_u32(
            ron_take(&mut sm, "added_protected_mainline_graphs", "stats")?,
            "added_protected_mainline_graphs",
        )?,
        removed_protected_mainline_graphs: ron_as_u32(
            ron_take(&mut sm, "removed_protected_mainline_graphs", "stats")?,
            "removed_protected_mainline_graphs",
        )?,
        total_nodes_in_delta: ron_as_u32(
            ron_take(&mut sm, "total_nodes_in_delta", "stats")?,
            "total_nodes_in_delta",
        )?,
    };
    ron_ensure_empty(&sm, "stats")?;

    let mut am = ron_expect_struct(ron_take(&mut m, "preflight_audit", ctx)?, "preflight_audit")?;
    let verdict = NarrativeDialogueDeltaPreflightVerdict::parse(&ron_as_ident_or_str(
        ron_take(&mut am, "verdict", "preflight_audit")?,
        "verdict",
    )?)?;
    let requires_locked_graph_approval = ron_as_bool(
        ron_take(&mut am, "requires_locked_graph_approval", "preflight_audit")?,
        "requires_locked_graph_approval",
    )?;
    let requires_protected_node_approval = ron_as_bool(
        ron_take(
            &mut am,
            "requires_protected_node_approval",
            "preflight_audit",
        )?,
        "requires_protected_node_approval",
    )?;
    let requires_mainline_policy_approval = ron_as_bool(
        ron_take(
            &mut am,
            "requires_mainline_policy_approval",
            "preflight_audit",
        )?,
        "requires_mainline_policy_approval",
    )?;
    let affected_locked_graph_ids = ron_as_str_set(
        ron_take(&mut am, "affected_locked_graph_ids", "preflight_audit")?,
        "affected_locked_graph_ids",
    )?;
    let affected_protected_node_refs = ron_as_str_set(
        ron_take(&mut am, "affected_protected_node_refs", "preflight_audit")?,
        "affected_protected_node_refs",
    )?;
    let RonValue::List(raw_findings) = ron_take(&mut am, "findings", "preflight_audit")? else {
        return Err(String::from("preflight_audit.findings: expected list"));
    };
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let mut fm = ron_expect_struct(item, "finding")?;
        let code = ron_as_str(ron_take(&mut fm, "code", "finding")?, "code")?;
        let severity = NarrativeDialogueDeltaAuditSeverity::parse(&ron_as_ident_or_str(
            ron_take(&mut fm, "severity", "finding")?,
            "severity",
        )?)?;
        let target = ron_as_str(ron_take(&mut fm, "target", "finding")?, "target")?;
        let message = ron_as_str(ron_take(&mut fm, "message", "finding")?, "message")?;
        ron_ensure_empty(&fm, "finding")?;
        findings.push(NarrativeDialogueDeltaAuditFinding {
            code,
            severity,
            target,
            message,
        });
    }
    ron_ensure_empty(&am, "preflight_audit")?;

    let payload_blake3_hex = ron_as_str(
        ron_take(&mut m, "payload_blake3_hex", ctx)?,
        "payload_blake3_hex",
    )?;
    let content_blake3_hex = ron_as_str(
        ron_take(&mut m, "content_blake3_hex", ctx)?,
        "content_blake3_hex",
    )?;
    ron_ensure_empty(&m, ctx)?;

    Ok(NarrativeDialogueDeltaPatchSnapshot {
        schema_version,
        patch_id,
        sequence,
        workspace_id,
        base_revision,
        target_revision,
        base_snapshot_blake3_hex,
        target_snapshot_blake3_hex,
        previous_snapshot_blake3_hex,
        author,
        reason,
        default_locale_delta,
        default_graph_delta,
        active_graph_delta,
        graph_deltas,
        protected_mainline_graph_deltas,
        approval_notes,
        stats,
        preflight_audit: NarrativeDialogueDeltaPreflightAudit {
            verdict,
            requires_locked_graph_approval,
            requires_protected_node_approval,
            requires_mainline_policy_approval,
            affected_locked_graph_ids,
            affected_protected_node_refs,
            findings,
        },
        payload_blake3_hex,
        content_blake3_hex,
    })
}

// ============================================================================
// 严格 JSON 解析器（基于 crate::json::ParsedJson）
// ============================================================================

/// 从 JSON 文本解析并严格校验叙事对话增量补丁快照。
pub fn parse_narrative_dialogue_snapshot_from_json(
    input: &str,
) -> Result<NarrativeDialogueDeltaPatchSnapshot, String> {
    if input.len() > NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "JSON payload {} exceeds max {NARRATIVE_DIALOGUE_DELTA_PATCH_MAX_PAYLOAD_BYTES}",
            input.len()
        ));
    }
    let root = ParsedJson::parse(input).map_err(|err| format!("JSON parse error: {err}"))?;
    let snap = decode_snapshot_json(&root)?;
    snap.validate()?;
    Ok(snap)
}

fn json_req<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(key)
        .ok_or_else(|| format!("{ctx}: missing required JSON field '{key}'"))
}

fn json_check_keys(
    obj: &BTreeMap<String, ParsedJson>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown JSON field '{key}'"));
        }
    }
    Ok(())
}

fn json_u32(val: &ParsedJson, ctx: &str) -> Result<u32, String> {
    let v = val.as_u64().map_err(|err| format!("{ctx}: {err}"))?;
    u32::try_from(v).map_err(|_| format!("{ctx}: integer {v} exceeds u32::MAX"))
}

fn json_opt_string(val: &ParsedJson, ctx: &str) -> Result<Option<String>, String> {
    if matches!(val, ParsedJson::Null) {
        return Ok(None);
    }
    val.as_str()
        .map(|s| Some(s.to_owned()))
        .map_err(|err| format!("{ctx}: {err}"))
}

fn json_str_set_parse(val: &ParsedJson, ctx: &str) -> Result<BTreeSet<String>, String> {
    let arr = val.as_array().map_err(|err| format!("{ctx}: {err}"))?;
    let mut out = BTreeSet::new();
    for item in arr {
        let s = item.as_str().map_err(|err| format!("{ctx}: {err}"))?;
        if !out.insert(s.to_owned()) {
            return Err(format!("{ctx}: duplicate element '{s}'"));
        }
    }
    Ok(out)
}

fn json_str_map_parse(val: &ParsedJson, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let obj = val.as_object().map_err(|err| format!("{ctx}: {err}"))?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let vs = v.as_str().map_err(|err| format!("{ctx}.{k}: {err}"))?;
        out.insert(k.clone(), vs.to_owned());
    }
    Ok(out)
}

fn decode_string_change_json(
    val: &ParsedJson,
    ctx: &str,
) -> Result<Option<NarrativeDialogueDeltaStringChange>, String> {
    if matches!(val, ParsedJson::Null) {
        return Ok(None);
    }
    let obj = val.as_object().map_err(|err| format!("{ctx}: {err}"))?;
    json_check_keys(obj, &["before", "after"], ctx)?;
    Ok(Some(NarrativeDialogueDeltaStringChange {
        before: json_req(obj, "before", ctx)?
            .as_str()
            .map_err(|err| format!("{ctx}.before: {err}"))?
            .to_owned(),
        after: json_req(obj, "after", ctx)?
            .as_str()
            .map_err(|err| format!("{ctx}.after: {err}"))?
            .to_owned(),
    }))
}

fn decode_choice_json(val: &ParsedJson) -> Result<NarrativeDialogueDeltaChoice, String> {
    let ctx = "choice";
    let obj = val.as_object().map_err(|err| format!("{ctx}: {err}"))?;
    json_check_keys(
        obj,
        &[
            "choice_id",
            "label_loc_key",
            "target_node_id",
            "priority",
            "required_flags",
            "forbidden_flags",
            "set_flags",
            "clear_flags",
        ],
        ctx,
    )?;
    Ok(NarrativeDialogueDeltaChoice {
        choice_id: json_req(obj, "choice_id", ctx)?.as_str()?.to_owned(),
        label_loc_key: json_req(obj, "label_loc_key", ctx)?.as_str()?.to_owned(),
        target_node_id: json_req(obj, "target_node_id", ctx)?.as_str()?.to_owned(),
        priority: json_u32(json_req(obj, "priority", ctx)?, "priority")?,
        required_flags: json_str_set_parse(
            json_req(obj, "required_flags", ctx)?,
            "required_flags",
        )?,
        forbidden_flags: json_str_set_parse(
            json_req(obj, "forbidden_flags", ctx)?,
            "forbidden_flags",
        )?,
        set_flags: json_str_set_parse(json_req(obj, "set_flags", ctx)?, "set_flags")?,
        clear_flags: json_str_set_parse(json_req(obj, "clear_flags", ctx)?, "clear_flags")?,
    })
}

fn decode_node_json(val: &ParsedJson) -> Result<NarrativeDialogueDeltaNode, String> {
    let ctx = "node";
    let obj = val.as_object().map_err(|err| format!("{ctx}: {err}"))?;
    json_check_keys(
        obj,
        &[
            "node_id",
            "kind",
            "speaker_id",
            "text_loc_key",
            "next_node_id",
            "choices",
            "required_flags",
            "forbidden_flags",
            "set_flags",
            "clear_flags",
            "protected_mainline",
            "tags",
            "metadata",
        ],
        ctx,
    )?;
    let raw_choices = json_req(obj, "choices", ctx)?.as_array()?;
    let mut choices = Vec::with_capacity(raw_choices.len());
    for item in raw_choices {
        choices.push(decode_choice_json(item)?);
    }
    Ok(NarrativeDialogueDeltaNode {
        node_id: json_req(obj, "node_id", ctx)?.as_str()?.to_owned(),
        kind: NarrativeDialogueDeltaNodeKind::parse(json_req(obj, "kind", ctx)?.as_str()?)?,
        speaker_id: json_opt_string(json_req(obj, "speaker_id", ctx)?, "speaker_id")?,
        text_loc_key: json_req(obj, "text_loc_key", ctx)?.as_str()?.to_owned(),
        next_node_id: json_opt_string(json_req(obj, "next_node_id", ctx)?, "next_node_id")?,
        choices,
        required_flags: json_str_set_parse(
            json_req(obj, "required_flags", ctx)?,
            "required_flags",
        )?,
        forbidden_flags: json_str_set_parse(
            json_req(obj, "forbidden_flags", ctx)?,
            "forbidden_flags",
        )?,
        set_flags: json_str_set_parse(json_req(obj, "set_flags", ctx)?, "set_flags")?,
        clear_flags: json_str_set_parse(json_req(obj, "clear_flags", ctx)?, "clear_flags")?,
        protected_mainline: json_req(obj, "protected_mainline", ctx)?.as_bool()?,
        tags: json_str_set_parse(json_req(obj, "tags", ctx)?, "tags")?,
        metadata: json_str_map_parse(json_req(obj, "metadata", ctx)?, "metadata")?,
    })
}

fn decode_graph_record_json(val: &ParsedJson) -> Result<NarrativeDialogueDeltaGraphRecord, String> {
    let ctx = "graph_record";
    let obj = val.as_object().map_err(|err| format!("{ctx}: {err}"))?;
    json_check_keys(
        obj,
        &[
            "graph_id",
            "display_name",
            "description",
            "protection",
            "entry_node_id",
            "protected_node_ids",
            "tags",
            "metadata",
            "nodes",
        ],
        ctx,
    )?;
    let raw_nodes = json_req(obj, "nodes", ctx)?.as_object()?;
    let mut nodes = BTreeMap::new();
    for (k, v) in raw_nodes {
        nodes.insert(k.clone(), decode_node_json(v)?);
    }
    Ok(NarrativeDialogueDeltaGraphRecord {
        graph_id: json_req(obj, "graph_id", ctx)?.as_str()?.to_owned(),
        display_name: json_req(obj, "display_name", ctx)?.as_str()?.to_owned(),
        description: json_req(obj, "description", ctx)?.as_str()?.to_owned(),
        protection: NarrativeDialogueDeltaProtectionPolicy::parse(
            json_req(obj, "protection", ctx)?.as_str()?,
        )?,
        entry_node_id: json_req(obj, "entry_node_id", ctx)?.as_str()?.to_owned(),
        protected_node_ids: json_str_set_parse(
            json_req(obj, "protected_node_ids", ctx)?,
            "protected_node_ids",
        )?,
        tags: json_str_set_parse(json_req(obj, "tags", ctx)?, "tags")?,
        metadata: json_str_map_parse(json_req(obj, "metadata", ctx)?, "metadata")?,
        nodes,
    })
}

fn decode_snapshot_json(val: &ParsedJson) -> Result<NarrativeDialogueDeltaPatchSnapshot, String> {
    let ctx = "snapshot";
    let obj = val.as_object().map_err(|err| format!("{ctx}: {err}"))?;
    json_check_keys(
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
            "default_graph_delta",
            "active_graph_delta",
            "graph_deltas",
            "protected_mainline_graph_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        ctx,
    )?;

    let raw_gd = json_req(obj, "graph_deltas", ctx)?.as_object()?;
    let mut graph_deltas = BTreeMap::new();
    for (k, v) in raw_gd {
        let gm = v
            .as_object()
            .map_err(|err| format!("graph_deltas.{k}: {err}"))?;
        json_check_keys(
            gm,
            &[
                "graph_id",
                "op",
                "before_protection",
                "after",
                "removed_protected_node_ids",
            ],
            "graph_change",
        )?;
        let before_protection = match json_req(gm, "before_protection", "graph_change")? {
            ParsedJson::Null => None,
            other => Some(NarrativeDialogueDeltaProtectionPolicy::parse(
                other.as_str()?,
            )?),
        };
        let after = match json_req(gm, "after", "graph_change")? {
            ParsedJson::Null => None,
            other => Some(decode_graph_record_json(other)?),
        };
        graph_deltas.insert(
            k.clone(),
            NarrativeDialogueDeltaGraphChange {
                graph_id: json_req(gm, "graph_id", "graph_change")?
                    .as_str()?
                    .to_owned(),
                op: NarrativeDialogueDeltaOpKind::parse(
                    json_req(gm, "op", "graph_change")?.as_str()?,
                )?,
                before_protection,
                after,
                removed_protected_node_ids: json_str_set_parse(
                    json_req(gm, "removed_protected_node_ids", "graph_change")?,
                    "removed_protected_node_ids",
                )?,
            },
        );
    }

    let raw_pm = json_req(obj, "protected_mainline_graph_deltas", ctx)?.as_object()?;
    let mut protected_mainline_graph_deltas = BTreeMap::new();
    for (k, v) in raw_pm {
        let op = NarrativeDialogueProtectedGraphDeltaOp::parse(v.as_str()?)?;
        protected_mainline_graph_deltas.insert(k.clone(), op);
    }

    let sm = json_req(obj, "stats", ctx)?.as_object()?;
    json_check_keys(
        sm,
        &[
            "added_graphs",
            "updated_graphs",
            "removed_graphs",
            "added_protected_mainline_graphs",
            "removed_protected_mainline_graphs",
            "total_nodes_in_delta",
        ],
        "stats",
    )?;
    let stats = NarrativeDialogueDeltaPatchStats {
        added_graphs: json_u32(json_req(sm, "added_graphs", "stats")?, "added_graphs")?,
        updated_graphs: json_u32(json_req(sm, "updated_graphs", "stats")?, "updated_graphs")?,
        removed_graphs: json_u32(json_req(sm, "removed_graphs", "stats")?, "removed_graphs")?,
        added_protected_mainline_graphs: json_u32(
            json_req(sm, "added_protected_mainline_graphs", "stats")?,
            "added_protected_mainline_graphs",
        )?,
        removed_protected_mainline_graphs: json_u32(
            json_req(sm, "removed_protected_mainline_graphs", "stats")?,
            "removed_protected_mainline_graphs",
        )?,
        total_nodes_in_delta: json_u32(
            json_req(sm, "total_nodes_in_delta", "stats")?,
            "total_nodes_in_delta",
        )?,
    };

    let am = json_req(obj, "preflight_audit", ctx)?.as_object()?;
    json_check_keys(
        am,
        &[
            "verdict",
            "requires_locked_graph_approval",
            "requires_protected_node_approval",
            "requires_mainline_policy_approval",
            "affected_locked_graph_ids",
            "affected_protected_node_refs",
            "findings",
        ],
        "preflight_audit",
    )?;
    let raw_findings = json_req(am, "findings", "preflight_audit")?.as_array()?;
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let fm = item.as_object()?;
        json_check_keys(fm, &["code", "severity", "target", "message"], "finding")?;
        findings.push(NarrativeDialogueDeltaAuditFinding {
            code: json_req(fm, "code", "finding")?.as_str()?.to_owned(),
            severity: NarrativeDialogueDeltaAuditSeverity::parse(
                json_req(fm, "severity", "finding")?.as_str()?,
            )?,
            target: json_req(fm, "target", "finding")?.as_str()?.to_owned(),
            message: json_req(fm, "message", "finding")?.as_str()?.to_owned(),
        });
    }

    Ok(NarrativeDialogueDeltaPatchSnapshot {
        schema_version: json_u32(json_req(obj, "schema_version", ctx)?, "schema_version")?,
        patch_id: json_req(obj, "patch_id", ctx)?.as_str()?.to_owned(),
        sequence: json_req(obj, "sequence", ctx)?.as_u64()?,
        workspace_id: json_req(obj, "workspace_id", ctx)?.as_str()?.to_owned(),
        base_revision: json_req(obj, "base_revision", ctx)?.as_u64()?,
        target_revision: json_req(obj, "target_revision", ctx)?.as_u64()?,
        base_snapshot_blake3_hex: json_req(obj, "base_snapshot_blake3_hex", ctx)?
            .as_str()?
            .to_owned(),
        target_snapshot_blake3_hex: json_req(obj, "target_snapshot_blake3_hex", ctx)?
            .as_str()?
            .to_owned(),
        previous_snapshot_blake3_hex: json_opt_string(
            json_req(obj, "previous_snapshot_blake3_hex", ctx)?,
            "previous_snapshot_blake3_hex",
        )?,
        author: json_req(obj, "author", ctx)?.as_str()?.to_owned(),
        reason: json_req(obj, "reason", ctx)?.as_str()?.to_owned(),
        default_locale_delta: decode_string_change_json(
            json_req(obj, "default_locale_delta", ctx)?,
            "default_locale_delta",
        )?,
        default_graph_delta: decode_string_change_json(
            json_req(obj, "default_graph_delta", ctx)?,
            "default_graph_delta",
        )?,
        active_graph_delta: decode_string_change_json(
            json_req(obj, "active_graph_delta", ctx)?,
            "active_graph_delta",
        )?,
        graph_deltas,
        protected_mainline_graph_deltas,
        approval_notes: json_str_map_parse(
            json_req(obj, "approval_notes", ctx)?,
            "approval_notes",
        )?,
        stats,
        preflight_audit: NarrativeDialogueDeltaPreflightAudit {
            verdict: NarrativeDialogueDeltaPreflightVerdict::parse(
                json_req(am, "verdict", "preflight_audit")?.as_str()?,
            )?,
            requires_locked_graph_approval: json_req(
                am,
                "requires_locked_graph_approval",
                "preflight_audit",
            )?
            .as_bool()?,
            requires_protected_node_approval: json_req(
                am,
                "requires_protected_node_approval",
                "preflight_audit",
            )?
            .as_bool()?,
            requires_mainline_policy_approval: json_req(
                am,
                "requires_mainline_policy_approval",
                "preflight_audit",
            )?
            .as_bool()?,
            affected_locked_graph_ids: json_str_set_parse(
                json_req(am, "affected_locked_graph_ids", "preflight_audit")?,
                "affected_locked_graph_ids",
            )?,
            affected_protected_node_refs: json_str_set_parse(
                json_req(am, "affected_protected_node_refs", "preflight_audit")?,
                "affected_protected_node_refs",
            )?,
            findings,
        },
        payload_blake3_hex: json_req(obj, "payload_blake3_hex", ctx)?
            .as_str()?
            .to_owned(),
        content_blake3_hex: json_req(obj, "content_blake3_hex", ctx)?
            .as_str()?
            .to_owned(),
    })
}

// ============================================================================
// JSON / RON 字符串转义与集合格式化辅助
// ============================================================================

fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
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
    out
}

fn json_opt_str(opt: Option<&str>) -> String {
    opt.map_or_else(|| String::from("null"), json_quote)
}

fn json_opt_string_change(opt: Option<&NarrativeDialogueDeltaStringChange>) -> String {
    match opt {
        Some(sc) => format!(
            "{{\"before\": {}, \"after\": {}}}",
            json_quote(&sc.before),
            json_quote(&sc.after)
        ),
        None => String::from("null"),
    }
}

fn json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_quote(item));
    }
    out.push(']');
    out
}

fn json_str_set(set: &BTreeSet<String>) -> String {
    let mut out = String::from("[");
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&json_quote(item));
    }
    out.push(']');
    out
}

fn json_str_map(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "{}: {}", json_quote(k), json_quote(v));
    }
    out.push('}');
    out
}

fn ron_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn ron_opt_str(opt: Option<&str>) -> String {
    opt.map_or_else(
        || String::from("None"),
        |v| format!("Some({})", ron_quote(v)),
    )
}

fn ron_opt_string_change(opt: Option<&NarrativeDialogueDeltaStringChange>) -> String {
    match opt {
        Some(sc) => format!(
            "Some((before: {}, after: {}))",
            ron_quote(&sc.before),
            ron_quote(&sc.after)
        ),
        None => String::from("None"),
    }
}

fn ron_str_list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&ron_quote(item));
    }
    out.push(']');
    out
}

fn ron_str_set(set: &BTreeSet<String>) -> String {
    let mut out = String::from("[");
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(&ron_quote(item));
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
        let _ = write!(out, "{}: {}", ron_quote(k), ron_quote(v));
    }
    out.push('}');
    out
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

    fn sample_graph(
        graph_id: &str,
        protection: NarrativeDialogueDeltaProtectionPolicy,
    ) -> NarrativeDialogueDeltaGraphRecord {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            String::from("n_intro"),
            NarrativeDialogueDeltaNode {
                node_id: String::from("n_intro"),
                kind: NarrativeDialogueDeltaNodeKind::Line,
                speaker_id: Some(String::from("npc.guide")),
                text_loc_key: String::from("dialogue.intro.hello"),
                next_node_id: Some(String::from("n_choice")),
                choices: Vec::new(),
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::from([String::from("met_guide")]),
                clear_flags: BTreeSet::new(),
                protected_mainline: protection.is_protected(),
                tags: BTreeSet::from([String::from("opening")]),
                metadata: BTreeMap::from([(String::from("mood"), String::from("calm"))]),
            },
        );
        nodes.insert(
            String::from("n_choice"),
            NarrativeDialogueDeltaNode {
                node_id: String::from("n_choice"),
                kind: NarrativeDialogueDeltaNodeKind::Choice,
                speaker_id: None,
                text_loc_key: String::from("dialogue.intro.prompt"),
                next_node_id: None,
                choices: vec![NarrativeDialogueDeltaChoice {
                    choice_id: String::from("c_accept"),
                    label_loc_key: String::from("dialogue.intro.accept"),
                    target_node_id: String::from("n_end"),
                    priority: 10,
                    required_flags: BTreeSet::from([String::from("met_guide")]),
                    forbidden_flags: BTreeSet::new(),
                    set_flags: BTreeSet::from([String::from("quest_started")]),
                    clear_flags: BTreeSet::new(),
                }],
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                protected_mainline: false,
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            },
        );
        nodes.insert(
            String::from("n_end"),
            NarrativeDialogueDeltaNode {
                node_id: String::from("n_end"),
                kind: NarrativeDialogueDeltaNodeKind::End,
                speaker_id: None,
                text_loc_key: String::from("dialogue.intro.bye"),
                next_node_id: None,
                choices: Vec::new(),
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                protected_mainline: false,
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            },
        );

        let mut protected_node_ids = BTreeSet::new();
        if protection.is_protected() {
            protected_node_ids.insert(String::from("n_intro"));
        }

        NarrativeDialogueDeltaGraphRecord {
            graph_id: graph_id.to_owned(),
            display_name: format!("Dialogue {graph_id}"),
            description: String::from("unit test narrative dialogue graph"),
            protection,
            entry_node_id: String::from("n_intro"),
            protected_node_ids,
            tags: BTreeSet::from([String::from("chapter1")]),
            metadata: BTreeMap::from([(String::from("writer"), String::from("qa"))]),
            nodes,
        }
    }

    fn sample_snapshot(seq: u64, prev: Option<String>) -> NarrativeDialogueDeltaPatchSnapshot {
        let graph_id = format!("dlg.chapter{seq}");
        let mut graph_deltas = BTreeMap::new();
        graph_deltas.insert(
            graph_id.clone(),
            NarrativeDialogueDeltaGraphChange {
                graph_id: graph_id.clone(),
                op: NarrativeDialogueDeltaOpKind::Add,
                before_protection: None,
                after: Some(sample_graph(
                    &graph_id,
                    NarrativeDialogueDeltaProtectionPolicy::Standard,
                )),
                removed_protected_node_ids: BTreeSet::new(),
            },
        );

        NarrativeDialogueDeltaPatchSnapshot::build(NarrativeDialogueDeltaPatchBuildParams {
            patch_id: format!("patch-dlg-{seq:03}"),
            sequence: seq,
            workspace_id: String::from("ws-narrative"),
            base_revision: seq,
            target_revision: seq + 1,
            base_snapshot_blake3_hex: hex64('a'),
            target_snapshot_blake3_hex: hex64('b'),
            previous_snapshot_blake3_hex: prev,
            author: String::from("narrative-ci"),
            reason: format!("add chapter {seq} dialogue"),
            default_locale_delta: None,
            default_graph_delta: None,
            active_graph_delta: None,
            graph_deltas,
            protected_mainline_graph_deltas: BTreeMap::new(),
            approval_notes: BTreeMap::from([(String::from("reviewer"), String::from("lead"))]),
            preflight_audit: NarrativeDialogueDeltaPreflightAudit {
                verdict: NarrativeDialogueDeltaPreflightVerdict::Approved,
                requires_locked_graph_approval: false,
                requires_protected_node_approval: false,
                requires_mainline_policy_approval: false,
                affected_locked_graph_ids: BTreeSet::new(),
                affected_protected_node_refs: BTreeSet::new(),
                findings: Vec::new(),
            },
        })
        .expect("build valid snapshot")
    }

    #[test]
    fn ron_and_json_roundtrip_preserve_dual_blake3_digests() {
        let snap = sample_snapshot(1, None);
        let ron = serialize_narrative_dialogue_snapshot_to_canonical_ron(&snap);
        let parsed_ron = parse_narrative_dialogue_snapshot_from_ron(&ron).expect("parse ron");
        assert_eq!(parsed_ron, snap);

        let json = serialize_narrative_dialogue_snapshot_to_canonical_json(&snap);
        let parsed_json = parse_narrative_dialogue_snapshot_from_json(&json).expect("parse json");
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn graph_validation_rejects_orphan_node_and_trapped_loop() {
        let mut graph = sample_graph(
            "dlg.orphan",
            NarrativeDialogueDeltaProtectionPolicy::Standard,
        );
        graph.nodes.insert(
            String::from("n_orphan"),
            NarrativeDialogueDeltaNode {
                node_id: String::from("n_orphan"),
                kind: NarrativeDialogueDeltaNodeKind::End,
                speaker_id: None,
                text_loc_key: String::from("dialogue.orphan"),
                next_node_id: None,
                choices: Vec::new(),
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                protected_mainline: false,
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            },
        );
        let err = graph.validate().expect_err("must reject orphan node");
        assert!(err.contains("orphan"));

        // Trapped loop: n_a <-> n_b, reachable from n_intro, never reaches n_end
        let mut loop_graph =
            sample_graph("dlg.loop", NarrativeDialogueDeltaProtectionPolicy::Standard);
        loop_graph.nodes.insert(
            String::from("n_a"),
            NarrativeDialogueDeltaNode {
                node_id: String::from("n_a"),
                kind: NarrativeDialogueDeltaNodeKind::Jump,
                speaker_id: None,
                text_loc_key: String::from("dialogue.loop.a"),
                next_node_id: Some(String::from("n_b")),
                choices: Vec::new(),
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                protected_mainline: false,
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            },
        );
        loop_graph.nodes.insert(
            String::from("n_b"),
            NarrativeDialogueDeltaNode {
                node_id: String::from("n_b"),
                kind: NarrativeDialogueDeltaNodeKind::Jump,
                speaker_id: None,
                text_loc_key: String::from("dialogue.loop.b"),
                next_node_id: Some(String::from("n_a")),
                choices: Vec::new(),
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                protected_mainline: false,
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            },
        );
        loop_graph
            .nodes
            .get_mut("n_choice")
            .expect("n_choice")
            .choices
            .push(NarrativeDialogueDeltaChoice {
                choice_id: String::from("c_loop"),
                label_loc_key: String::from("dialogue.loop.enter"),
                target_node_id: String::from("n_a"),
                priority: 20,
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
            });
        let err = loop_graph.validate().expect_err("must reject trapped loop");
        assert!(err.contains("trapped loop"));
    }

    #[test]
    fn history_file_name_roundtrip_and_diff_determinism() {
        let name = narrative_dialogue_delta_patch_history_file_name(42);
        assert_eq!(name, "seq_00000000000000000042.ron");
        assert_eq!(
            parse_narrative_dialogue_delta_patch_history_sequence(&name),
            Some(42)
        );
        assert_eq!(
            parse_narrative_dialogue_delta_patch_history_sequence("seq_00000000000000000000.ron"),
            None
        );

        let s1 = sample_snapshot(1, None);
        let s2 = sample_snapshot(2, Some(s1.content_blake3_hex.clone()));
        let (entries_a, digest_a) = compute_narrative_dialogue_delta_patch_diff(&s1, &s2);
        let (entries_b, digest_b) = compute_narrative_dialogue_delta_patch_diff(&s1, &s2);
        assert_eq!(entries_a, entries_b);
        assert_eq!(digest_a, digest_b);
        assert_eq!(digest_a.len(), 64);
        assert_eq!(entries_a.len(), 2);
    }
}
