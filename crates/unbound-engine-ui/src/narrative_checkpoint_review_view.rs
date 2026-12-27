//! 确定性 UI 层叙事与本地化热重载事务检查点与回滚审阅视图模型。
//!
//! 面向 Spec #297（数据驱动对话树/任务状态机图与本地化管线）的非渲染视图状态层，与
//! `unbound-engine-persist` 和 `unbound-engine-inspector` 保持零额外依赖的松耦合契约，
//! 提供纯无头、零墙钟、零浮点、跨平台确定性的检查点时间线投影、版本差异对比、
//! 回滚影响范围预览、安全回滚审阅确认状态机与规范化编解码：
//! - 时间线与多维筛选排序（[`NarrativeCheckpointReviewView`]）：支持检查点时间线列表、
//!   事务状态筛选（待确认/已提交/已回滚/异常）、语言标签与风险分级过滤及 6 种确定性排序；
//! - 版本差异对比与回滚影响范围预览（[`NarrativeCheckpointVersionDiffView`] /
//!   [`NarrativeCheckpointRollbackImpactView`]）：对比两版检查点的活动锚点增删改、
//!   语言包与孤立策略变化，并评估回滚风险等级、阻断原因与受影响锚点清单；
//! - 安全回滚审阅确认状态机（[`NarrativeRollbackReviewPhase`] /
//!   [`NarrativeCheckpointReviewAction`] / [`NarrativeCheckpointReviewIntent`]）：
//!   强制遵循 `Idle -> ImpactPreviewed -> AwaitingConfirmation -> Confirmed` 审阅闭环，
//!   对当前活跃版本、异常事务与摘要校验失败检查点强制拦截，并校验确定性确认令牌；
//! - 域隔离 BLAKE3 指纹与规范化 LF 结尾 RON / JSON 往返编解码及只读摘要导出
//!   （含 `*_into(&mut String)` 逐字节一致缓冲复用版本），严格拒绝未知字段、重复字段、
//!   缺失字段、schema 版本不匹配与指纹篡改。

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

use crate::i18n_locale_switch_view::normalize_locale_tag_canonical;

/// 叙事与本地化热重载事务检查点审阅视图快照的模式版本号。
pub const NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION: u32 = 1;

/// [`NarrativeCheckpointReviewViewModel`] 内部状态哈希的 BLAKE3 域隔离前缀。
pub const NARRATIVE_CHECKPOINT_REVIEW_STATE_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-checkpoint-review-state.v1";

/// [`NarrativeCheckpointReviewView`] 视图快照指纹的 BLAKE3 域隔离前缀。
pub const NARRATIVE_CHECKPOINT_REVIEW_VIEW_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-checkpoint-review-view.v1";

/// [`NarrativeCheckpointTimelineItemView`] 单条检查点指纹的 BLAKE3 域隔离前缀。
pub const NARRATIVE_CHECKPOINT_REVIEW_ITEM_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-checkpoint-review-item.v1";

/// [`NarrativeCheckpointVersionDiffView`] 两版差异指纹的 BLAKE3 域隔离前缀。
pub const NARRATIVE_CHECKPOINT_REVIEW_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-checkpoint-review-diff.v1";

/// [`NarrativeCheckpointRollbackImpactView`] 回滚影响范围指纹的 BLAKE3 域隔离前缀。
pub const NARRATIVE_CHECKPOINT_REVIEW_IMPACT_DIGEST_DOMAIN: &str =
    "unbound-engine-ui.narrative-checkpoint-review-impact.v1";

/// 安全回滚二次确认令牌的 BLAKE3 域隔离前缀。
pub const NARRATIVE_CHECKPOINT_REVIEW_TOKEN_DOMAIN: &str =
    "unbound-engine-ui.narrative-checkpoint-review-confirm-token.v1";

/// 叙事与本地化热重载检查点的事务状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeCheckpointTxStatus {
    /// 待确认（已写入检查点但尚未完成事务提交确认）。
    PendingConfirmation,
    /// 已提交（通过完整性与安全点校验的正式检查点）。
    Committed,
    /// 已回滚（由回滚事务生成的历史安全点记录）。
    RolledBack,
    /// 异常（摘要篡改、损坏隔离或存在阻断性事务故障）。
    Anomalous,
}

impl NarrativeCheckpointTxStatus {
    /// 按规范顺序排列的全部事务状态。
    pub const ALL: [Self; 4] = [
        Self::PendingConfirmation,
        Self::Committed,
        Self::RolledBack,
        Self::Anomalous,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingConfirmation => "pending_confirmation",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
            Self::Anomalous => "anomalous",
        }
    }

    /// 严格从规范小写蛇形标识符解析事务状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "pending_confirmation" => Some(Self::PendingConfirmation),
            "committed" => Some(Self::Committed),
            "rolled_back" => Some(Self::RolledBack),
            "anomalous" => Some(Self::Anomalous),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::PendingConfirmation => 1,
            Self::Committed => 2,
            Self::RolledBack => 3,
            Self::Anomalous => 4,
        }
    }

    /// 若该事务状态强制拦截回滚，返回 `true`。
    #[must_use]
    pub const fn is_rollback_blocked(self) -> bool {
        matches!(self, Self::Anomalous)
    }
}

/// 叙事热重载时孤立活动锚点的重锚定策略视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeCheckpointOrphanPolicy {
    /// 回退至最近已知安全节点。
    #[default]
    FallbackToLastSafe,
    /// 回退至图入口节点。
    FallbackToEntry,
    /// 严格阻断并报错。
    FailHard,
}

impl NarrativeCheckpointOrphanPolicy {
    /// 按规范顺序排列的全部孤立锚点策略。
    pub const ALL: [Self; 3] = [
        Self::FallbackToLastSafe,
        Self::FallbackToEntry,
        Self::FailHard,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FallbackToLastSafe => "fallback_to_last_safe",
            Self::FallbackToEntry => "fallback_to_entry",
            Self::FailHard => "fail_hard",
        }
    }

    /// 严格从规范小写蛇形标识符解析孤立锚点策略。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "fallback_to_last_safe" => Some(Self::FallbackToLastSafe),
            "fallback_to_entry" => Some(Self::FallbackToEntry),
            "fail_hard" => Some(Self::FailHard),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::FallbackToLastSafe => 1,
            Self::FallbackToEntry => 2,
            Self::FailHard => 3,
        }
    }
}

/// 两版检查点之间单条活动叙事锚点的变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeCheckpointAnchorChangeKind {
    /// 目标检查点相对基线新增的锚点。
    Added,
    /// 目标检查点相对基线移除的锚点。
    Removed,
    /// 目标检查点相对基线存在图 ID、节点 ID 或访问计数变更的锚点。
    Modified,
}

impl NarrativeCheckpointAnchorChangeKind {
    /// 按规范顺序排列的全部锚点变更类型。
    pub const ALL: [Self; 3] = [Self::Added, Self::Removed, Self::Modified];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    /// 严格从规范小写蛇形标识符解析锚点变更类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "added" => Some(Self::Added),
            "removed" => Some(Self::Removed),
            "modified" => Some(Self::Modified),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 检查点回滚影响范围的风险分级（按 `Low < Medium < High < Blocked` 递增）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeCheckpointImpactRisk {
    /// 低风险（校验通过、无锚点丢失且无未解决孤立锚点）。
    Low,
    /// 中风险（存在少量锚点偏移、语言切换或仿真刻回退）。
    Medium,
    /// 高风险（存在锚点移除、批量锚点偏移、待确认事务或未解决孤立锚点）。
    High,
    /// 阻断（当前活跃版本无需回滚，或检查点处于异常/摘要未校验状态）。
    Blocked,
}

impl NarrativeCheckpointImpactRisk {
    /// 按规范顺序排列的全部风险分级。
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Blocked];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Blocked => "blocked",
        }
    }

    /// 严格从规范小写蛇形标识符解析风险分级。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希与排序的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Blocked => 4,
        }
    }
}

/// 检查点时间线列表的确定性稳定排序规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeCheckpointReviewSortOrder {
    /// 默认：世代号降序 -> 检查点 ID 升序。
    #[default]
    GenerationDescThenIdAsc,
    /// 世代号升序 -> 检查点 ID 升序。
    GenerationAscThenIdAsc,
    /// 仿真逻辑刻降序 -> 世代号降序 -> 检查点 ID 升序。
    SimTickDescThenGenerationDesc,
    /// 事务状态升序 -> 世代号降序 -> 检查点 ID 升序。
    TxStatusAscThenGenerationDesc,
    /// 回滚风险降序 -> 世代号降序 -> 检查点 ID 升序。
    RiskDescThenGenerationDesc,
    /// 锚点总数降序 -> 世代号降序 -> 检查点 ID 升序。
    AnchorCountDescThenGenerationDesc,
}

impl NarrativeCheckpointReviewSortOrder {
    /// 按规范顺序排列的全部排序规则。
    pub const ALL: [Self; 6] = [
        Self::GenerationDescThenIdAsc,
        Self::GenerationAscThenIdAsc,
        Self::SimTickDescThenGenerationDesc,
        Self::TxStatusAscThenGenerationDesc,
        Self::RiskDescThenGenerationDesc,
        Self::AnchorCountDescThenGenerationDesc,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenerationDescThenIdAsc => "generation_desc_then_id_asc",
            Self::GenerationAscThenIdAsc => "generation_asc_then_id_asc",
            Self::SimTickDescThenGenerationDesc => "sim_tick_desc_then_generation_desc",
            Self::TxStatusAscThenGenerationDesc => "tx_status_asc_then_generation_desc",
            Self::RiskDescThenGenerationDesc => "risk_desc_then_generation_desc",
            Self::AnchorCountDescThenGenerationDesc => "anchor_count_desc_then_generation_desc",
        }
    }

    /// 严格从规范小写蛇形标识符解析排序规则。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "generation_desc_then_id_asc" => Some(Self::GenerationDescThenIdAsc),
            "generation_asc_then_id_asc" => Some(Self::GenerationAscThenIdAsc),
            "sim_tick_desc_then_generation_desc" => Some(Self::SimTickDescThenGenerationDesc),
            "tx_status_asc_then_generation_desc" => Some(Self::TxStatusAscThenGenerationDesc),
            "risk_desc_then_generation_desc" => Some(Self::RiskDescThenGenerationDesc),
            "anchor_count_desc_then_generation_desc" => {
                Some(Self::AnchorCountDescThenGenerationDesc)
            }
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::GenerationDescThenIdAsc => 1,
            Self::GenerationAscThenIdAsc => 2,
            Self::SimTickDescThenGenerationDesc => 3,
            Self::TxStatusAscThenGenerationDesc => 4,
            Self::RiskDescThenGenerationDesc => 5,
            Self::AnchorCountDescThenGenerationDesc => 6,
        }
    }
}

/// 安全回滚审阅确认状态机的阶段枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeRollbackReviewPhase {
    /// 空闲态，尚未发起回滚影响预览。
    #[default]
    Idle,
    /// 已生成目标检查点的回滚影响范围预览。
    ImpactPreviewed,
    /// 已通过安全预检并签发确认令牌，等待审阅人最终确认。
    AwaitingConfirmation,
    /// 已核验确认令牌并签发安全回滚执行意图。
    Confirmed,
    /// 审阅人已主动取消本次回滚审阅。
    Cancelled,
}

impl NarrativeRollbackReviewPhase {
    /// 按规范顺序排列的全部状态机阶段。
    pub const ALL: [Self; 5] = [
        Self::Idle,
        Self::ImpactPreviewed,
        Self::AwaitingConfirmation,
        Self::Confirmed,
        Self::Cancelled,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::ImpactPreviewed => "impact_previewed",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Confirmed => "confirmed",
            Self::Cancelled => "cancelled",
        }
    }

    /// 严格从规范小写蛇形标识符解析状态机阶段。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(Self::Idle),
            "impact_previewed" => Some(Self::ImpactPreviewed),
            "awaiting_confirmation" => Some(Self::AwaitingConfirmation),
            "confirmed" => Some(Self::Confirmed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Idle => 1,
            Self::ImpactPreviewed => 2,
            Self::AwaitingConfirmation => 3,
            Self::Confirmed => 4,
            Self::Cancelled => 5,
        }
    }
}

/// 检查点审阅视图的全局汇总结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeCheckpointReviewVerdict {
    /// 全部检查点健康且无异常或待确认积压。
    #[default]
    Healthy,
    /// 存在待确认事务或进行中的回滚审阅。
    PendingReview,
    /// 存在异常或摘要校验失败检查点需优先处置。
    AnomalyAttentionRequired,
    /// 已完成安全回滚审阅确认并产出执行意图。
    RollbackConfirmed,
}

impl NarrativeCheckpointReviewVerdict {
    /// 按规范顺序排列的全部汇总结论。
    pub const ALL: [Self; 4] = [
        Self::Healthy,
        Self::PendingReview,
        Self::AnomalyAttentionRequired,
        Self::RollbackConfirmed,
    ];

    /// 返回用于规范化 RON/JSON 导出的小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::PendingReview => "pending_review",
            Self::AnomalyAttentionRequired => "anomaly_attention_required",
            Self::RollbackConfirmed => "rollback_confirmed",
        }
    }

    /// 严格从规范小写蛇形标识符解析汇总结论。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "healthy" => Some(Self::Healthy),
            "pending_review" => Some(Self::PendingReview),
            "anomaly_attention_required" => Some(Self::AnomalyAttentionRequired),
            "rollback_confirmed" => Some(Self::RollbackConfirmed),
            _ => None,
        }
    }

    /// 返回用于 BLAKE3 哈希的稳定整数判别值。
    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Healthy => 1,
            Self::PendingReview => 2,
            Self::AnomalyAttentionRequired => 3,
            Self::RollbackConfirmed => 4,
        }
    }
}

/// 单条活动对话/任务叙事锚点的输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointAnchorInput {
    /// 锚点稳定逻辑键（如 `main_quest`）。
    pub anchor_key: String,
    /// 对话或任务图稳定 ID。
    pub graph_id: String,
    /// 当前停留节点稳定 ID。
    pub node_id: String,
    /// 确定性节点访问次数。
    pub visit_count: u64,
}

impl NarrativeCheckpointAnchorInput {
    /// 创建一条叙事锚点输入描述。
    #[must_use]
    pub fn new(
        anchor_key: impl Into<String>,
        graph_id: impl Into<String>,
        node_id: impl Into<String>,
        visit_count: u64,
    ) -> Self {
        Self {
            anchor_key: anchor_key.into(),
            graph_id: graph_id.into(),
            node_id: node_id.into(),
            visit_count,
        }
    }
}

/// 单条孤立锚点重锚定诊断审计记录的输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointOrphanAuditInput {
    /// 触发孤立锚点处理的逻辑键。
    pub anchor_key: String,
    /// 热重载前所属图 ID。
    pub previous_graph_id: String,
    /// 热重载前已失效的节点 ID。
    pub previous_node_id: String,
    /// 重锚定后的目标节点 ID（`None` 表示未解决）。
    pub resolved_node_id: Option<String>,
    /// 本次生效的孤立锚点策略。
    pub policy_applied: NarrativeCheckpointOrphanPolicy,
    /// 结构化诊断说明。
    pub reason: String,
}

impl NarrativeCheckpointOrphanAuditInput {
    /// 创建一条孤立锚点审计输入记录。
    #[must_use]
    pub fn new(
        anchor_key: impl Into<String>,
        previous_graph_id: impl Into<String>,
        previous_node_id: impl Into<String>,
        resolved_node_id: Option<String>,
        policy_applied: NarrativeCheckpointOrphanPolicy,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            anchor_key: anchor_key.into(),
            previous_graph_id: previous_graph_id.into(),
            previous_node_id: previous_node_id.into(),
            resolved_node_id,
            policy_applied,
            reason: reason.into(),
        }
    }
}

/// 单条叙事与本地化热重载事务检查点的输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointEntryInput {
    /// 检查点唯一逻辑 ID（如 `cp.gen_0001`）。
    pub checkpoint_id: String,
    /// 单调递增逻辑世代号（必须大于 0）。
    pub generation: u64,
    /// 对应仿真逻辑刻（零墙钟）。
    pub sim_tick: u64,
    /// 检查点事务状态。
    pub tx_status: NarrativeCheckpointTxStatus,
    /// 是否为当前运行中的活跃检查点（全量中最多 1 条）。
    pub is_active: bool,
    /// 当前生效的 BCP-47 语言标签（构建时规范化）。
    pub active_locale: String,
    /// 本地化语言包内容 BLAKE3 十六进制摘要。
    pub locale_bundle_blake3_hex: String,
    /// 孤立锚点重锚定策略。
    pub orphan_policy: NarrativeCheckpointOrphanPolicy,
    /// 检查点内容完整性 BLAKE3 十六进制摘要。
    pub content_blake3_hex: String,
    /// 底层存储是否通过摘要一致性校验。
    pub digest_verified: bool,
    /// 若由回滚生成，记录源安全点世代号。
    pub restored_from_generation: Option<u64>,
    /// 审阅展示标签或热重载触发原因。
    pub label: String,
    /// 活动叙事锚点列表。
    pub anchors: Vec<NarrativeCheckpointAnchorInput>,
    /// 孤立锚点诊断审计列表。
    pub orphan_audits: Vec<NarrativeCheckpointOrphanAuditInput>,
    /// 分类标签集合。
    pub tags: Vec<String>,
}

impl NarrativeCheckpointEntryInput {
    /// 创建一条叙事与本地化热重载事务检查点输入。
    #[must_use]
    pub fn new(
        checkpoint_id: impl Into<String>,
        generation: u64,
        sim_tick: u64,
        tx_status: NarrativeCheckpointTxStatus,
        active_locale: impl Into<String>,
        locale_bundle_blake3_hex: impl Into<String>,
    ) -> Self {
        Self {
            checkpoint_id: checkpoint_id.into(),
            generation,
            sim_tick,
            tx_status,
            is_active: false,
            active_locale: active_locale.into(),
            locale_bundle_blake3_hex: locale_bundle_blake3_hex.into(),
            orphan_policy: NarrativeCheckpointOrphanPolicy::default(),
            content_blake3_hex: String::new(),
            digest_verified: true,
            restored_from_generation: None,
            label: String::new(),
            anchors: Vec::new(),
            orphan_audits: Vec::new(),
            tags: Vec::new(),
        }
    }

    /// 标记是否为当前活跃检查点。
    #[must_use]
    pub const fn with_active(mut self, is_active: bool) -> Self {
        self.is_active = is_active;
        self
    }

    /// 设置孤立锚点重锚定策略。
    #[must_use]
    pub const fn with_orphan_policy(mut self, policy: NarrativeCheckpointOrphanPolicy) -> Self {
        self.orphan_policy = policy;
        self
    }

    /// 设置检查点内容 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn with_content_blake3_hex(mut self, hex: impl Into<String>) -> Self {
        self.content_blake3_hex = hex.into();
        self
    }

    /// 设置摘要校验结果。
    #[must_use]
    pub const fn with_digest_verified(mut self, verified: bool) -> Self {
        self.digest_verified = verified;
        self
    }

    /// 设置回滚源世代号。
    #[must_use]
    pub const fn with_restored_from_generation(mut self, generation: Option<u64>) -> Self {
        self.restored_from_generation = generation;
        self
    }

    /// 设置展示标签。
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// 追加单条活动锚点。
    #[must_use]
    pub fn with_anchor(mut self, anchor: NarrativeCheckpointAnchorInput) -> Self {
        self.anchors.push(anchor);
        self
    }

    /// 批量追加活动锚点。
    #[must_use]
    pub fn with_anchors(
        mut self,
        anchors: impl IntoIterator<Item = NarrativeCheckpointAnchorInput>,
    ) -> Self {
        self.anchors.extend(anchors);
        self
    }

    /// 追加单条孤立锚点审计记录。
    #[must_use]
    pub fn with_orphan_audit(mut self, audit: NarrativeCheckpointOrphanAuditInput) -> Self {
        self.orphan_audits.push(audit);
        self
    }

    /// 批量追加孤立锚点审计记录。
    #[must_use]
    pub fn with_orphan_audits(
        mut self,
        audits: impl IntoIterator<Item = NarrativeCheckpointOrphanAuditInput>,
    ) -> Self {
        self.orphan_audits.extend(audits);
        self
    }

    /// 设置分类标签列表。
    #[must_use]
    pub fn with_tags(mut self, tags: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }
}

/// 单条活动叙事锚点的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointAnchorView {
    /// 锚点逻辑键。
    pub anchor_key: String,
    /// 所属图 ID。
    pub graph_id: String,
    /// 当前节点 ID。
    pub node_id: String,
    /// 确定性访问次数。
    pub visit_count: u64,
}

/// 单条孤立锚点审计记录的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointOrphanAuditView {
    /// 锚点逻辑键。
    pub anchor_key: String,
    /// 原图 ID。
    pub previous_graph_id: String,
    /// 原失效节点 ID。
    pub previous_node_id: String,
    /// 重锚定目标节点 ID（`None` 表示未解决）。
    pub resolved_node_id: Option<String>,
    /// 生效的孤立锚点策略。
    pub policy_applied: NarrativeCheckpointOrphanPolicy,
    /// 结构化诊断说明。
    pub reason: String,
}

/// 检查点时间线单行条目的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointTimelineItemView {
    /// 检查点唯一 ID。
    pub checkpoint_id: String,
    /// 逻辑世代号。
    pub generation: u64,
    /// 仿真逻辑刻。
    pub sim_tick: u64,
    /// 事务状态。
    pub tx_status: NarrativeCheckpointTxStatus,
    /// 是否为当前活跃检查点。
    pub is_active: bool,
    /// 是否为当前选中审阅条目。
    pub is_selected: bool,
    /// 是否为当前差异对比基线。
    pub is_baseline: bool,
    /// 规范化 BCP-47 语言标签。
    pub active_locale: String,
    /// 本地化语言包 BLAKE3 摘要。
    pub locale_bundle_blake3_hex: String,
    /// 孤立锚点重锚定策略。
    pub orphan_policy: NarrativeCheckpointOrphanPolicy,
    /// 检查点内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 摘要是否校验通过。
    pub digest_verified: bool,
    /// 若由回滚生成，记录源世代号。
    pub restored_from_generation: Option<u64>,
    /// 展示标签。
    pub label: String,
    /// 规范去重有序标签列表。
    pub tags: Vec<String>,
    /// 活动锚点总数。
    pub anchor_count: u32,
    /// 全部锚点访问次数总和。
    pub total_visit_count: u64,
    /// 孤立锚点审计总条数。
    pub orphan_audit_count: u32,
    /// 未解决的孤立锚点条数。
    pub unresolved_orphan_count: u32,
    /// 回滚风险分级。
    pub rollback_risk: NarrativeCheckpointImpactRisk,
    /// 是否满足安全回滚前置条件。
    pub rollback_eligible: bool,
    /// 规范有序的活动锚点列表。
    pub anchors: Vec<NarrativeCheckpointAnchorView>,
    /// 规范有序的孤立锚点审计列表。
    pub orphan_audits: Vec<NarrativeCheckpointOrphanAuditView>,
    /// 单条检查点视图的域隔离 BLAKE3 指纹。
    pub item_digest_blake3: [u8; 32],
}

impl NarrativeCheckpointTimelineItemView {
    /// 返回 64 位小写十六进制单条目指纹。
    #[must_use]
    pub fn item_digest_hex(&self) -> String {
        hash_to_hex(&self.item_digest_blake3)
    }

    /// 重新计算单条检查点视图的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_item_digest_blake3(&self) -> [u8; 32] {
        compute_item_view_digest(self)
    }
}

/// 两版检查点之间单条活动锚点的差异投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointAnchorDiffView {
    /// 锚点逻辑键。
    pub anchor_key: String,
    /// 变更类型（新增/移除/修改）。
    pub change_kind: NarrativeCheckpointAnchorChangeKind,
    /// 基线版本图 ID。
    pub baseline_graph_id: Option<String>,
    /// 目标版本图 ID。
    pub target_graph_id: Option<String>,
    /// 基线版本节点 ID。
    pub baseline_node_id: Option<String>,
    /// 目标版本节点 ID。
    pub target_node_id: Option<String>,
    /// 基线版本访问计数。
    pub baseline_visit_count: Option<u64>,
    /// 目标版本访问计数。
    pub target_visit_count: Option<u64>,
}

/// 两版检查点之间的确定性版本差异对比视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointVersionDiffView {
    /// 基线检查点 ID。
    pub baseline_checkpoint_id: String,
    /// 目标检查点 ID。
    pub target_checkpoint_id: String,
    /// 基线世代号。
    pub baseline_generation: u64,
    /// 目标世代号。
    pub target_generation: u64,
    /// 仿真逻辑刻差值（`target_sim_tick - baseline_sim_tick`）。
    pub sim_tick_delta: i64,
    /// 生效语言标签是否变化。
    pub locale_changed: bool,
    /// 基线语言标签。
    pub baseline_locale: String,
    /// 目标语言标签。
    pub target_locale: String,
    /// 本地化语言包摘要是否变化。
    pub locale_bundle_changed: bool,
    /// 孤立锚点策略是否变化。
    pub policy_changed: bool,
    /// 新增锚点数量。
    pub added_anchor_count: u32,
    /// 移除锚点数量。
    pub removed_anchor_count: u32,
    /// 修改锚点数量。
    pub modified_anchor_count: u32,
    /// 未变化锚点数量。
    pub unchanged_anchor_count: u32,
    /// 相对基线新增的标签。
    pub added_tags: Vec<String>,
    /// 相对基线移除的标签。
    pub removed_tags: Vec<String>,
    /// 规范有序的锚点差异明细列表。
    pub anchor_diffs: Vec<NarrativeCheckpointAnchorDiffView>,
    /// 差异视图的域隔离 BLAKE3 指纹。
    pub diff_digest_blake3: [u8; 32],
}

impl NarrativeCheckpointVersionDiffView {
    /// 返回 64 位小写十六进制差异指纹。
    #[must_use]
    pub fn diff_digest_hex(&self) -> String {
        hash_to_hex(&self.diff_digest_blake3)
    }

    /// 重新计算差异视图的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_diff_digest_blake3(&self) -> [u8; 32] {
        compute_diff_view_digest(self)
    }
}

/// 回滚至指定检查点的影响范围预览视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointRollbackImpactView {
    /// 目标回滚检查点 ID。
    pub target_checkpoint_id: String,
    /// 目标回滚世代号。
    pub target_generation: u64,
    /// 当前活跃检查点 ID（如有）。
    pub from_active_checkpoint_id: Option<String>,
    /// 当前活跃世代号（如有）。
    pub from_active_generation: Option<u64>,
    /// 回滚风险分级。
    pub risk: NarrativeCheckpointImpactRisk,
    /// 是否允许进入安全确认并执行回滚。
    pub is_executable: bool,
    /// 回滚后仿真逻辑刻是否倒退。
    pub sim_tick_regresses: bool,
    /// 回滚后仿真逻辑刻变化量（`target - active`）。
    pub sim_tick_delta: i64,
    /// 回滚是否会切换当前语言标签。
    pub locale_will_change: bool,
    /// 回滚是否会切换本地化语言包内容。
    pub locale_bundle_will_change: bool,
    /// 回滚是否会变更孤立锚点策略。
    pub policy_will_change: bool,
    /// 受影响锚点总数（新增 + 移除 + 修改）。
    pub affected_anchor_count: u32,
    /// 回滚后将移除的活动锚点数。
    pub removed_anchor_count: u32,
    /// 回滚后将重定位或变更访问计数的活动锚点数。
    pub modified_anchor_count: u32,
    /// 回滚后将恢复的新增活动锚点数。
    pub added_anchor_count: u32,
    /// 规范有序的受影响锚点键清单。
    pub affected_anchor_keys: Vec<String>,
    /// 强制阻断原因列表（非空时禁止执行回滚）。
    pub blocking_reasons: Vec<String>,
    /// 非阻断风险告警列表。
    pub warnings: Vec<String>,
    /// 影响范围预览的域隔离 BLAKE3 指纹。
    pub impact_digest_blake3: [u8; 32],
}

impl NarrativeCheckpointRollbackImpactView {
    /// 返回 64 位小写十六进制影响范围指纹。
    #[must_use]
    pub fn impact_digest_hex(&self) -> String {
        hash_to_hex(&self.impact_digest_blake3)
    }

    /// 重新计算影响范围预览的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_impact_digest_blake3(&self) -> [u8; 32] {
        compute_impact_view_digest(self)
    }
}

/// 安全回滚审阅确认状态机的只读视图投影。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeRollbackReviewStateView {
    /// 当前审阅确认状态机阶段。
    pub phase: NarrativeRollbackReviewPhase,
    /// 当前锁定的回滚目标检查点 ID。
    pub target_checkpoint_id: Option<String>,
    /// 当前锁定的回滚目标世代号。
    pub target_generation: Option<u64>,
    /// 处于待确认/已确认态时签发的确定性确认令牌。
    pub confirmation_token_hex: Option<String>,
    /// 审阅人提交的结构化原因码。
    pub review_reason_code: Option<String>,
    /// 绑定的回滚影响范围预览摘要十六进制字符串。
    pub impact_digest_hex: Option<String>,
}

/// 检查点时间线与审阅视图的多维确定性过滤条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeCheckpointReviewFilter {
    /// 按事务状态过滤（`None` 表示不限）。
    pub tx_status: Option<NarrativeCheckpointTxStatus>,
    /// 按规范化 BCP-47 语言标签过滤（`None` 表示不限）。
    pub locale_tag: Option<String>,
    /// 按回滚风险分级过滤（`None` 表示不限）。
    pub rollback_risk: Option<NarrativeCheckpointImpactRisk>,
    /// 仅保留满足安全回滚前置条件的检查点。
    pub only_rollback_eligible: bool,
    /// 仅保留异常事务或摘要校验未通过的检查点。
    pub only_anomalous_or_unverified: bool,
    /// 关键词检索（ASCII 大小写不敏感匹配检查点 ID、标签、语言、锚点键与标签集合）。
    pub keyword: String,
}

impl NarrativeCheckpointReviewFilter {
    /// 创建默认空过滤器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 按事务状态过滤。
    #[must_use]
    pub const fn with_tx_status(mut self, status: NarrativeCheckpointTxStatus) -> Self {
        self.tx_status = Some(status);
        self
    }

    /// 按语言标签过滤。
    #[must_use]
    pub fn with_locale_tag(mut self, locale_tag: impl Into<String>) -> Self {
        self.locale_tag = Some(locale_tag.into());
        self
    }

    /// 按回滚风险分级过滤。
    #[must_use]
    pub const fn with_rollback_risk(mut self, risk: NarrativeCheckpointImpactRisk) -> Self {
        self.rollback_risk = Some(risk);
        self
    }

    /// 仅保留满足安全回滚条件的检查点。
    #[must_use]
    pub const fn with_only_rollback_eligible(mut self, only_eligible: bool) -> Self {
        self.only_rollback_eligible = only_eligible;
        self
    }

    /// 仅保留异常或未通过摘要校验的检查点。
    #[must_use]
    pub const fn with_only_anomalous_or_unverified(mut self, only_anomalous: bool) -> Self {
        self.only_anomalous_or_unverified = only_anomalous;
        self
    }

    /// 设置关键词过滤。
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = keyword.into();
        self
    }
}

/// 叙事与本地化热重载事务检查点审阅的确定性汇总统计摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeCheckpointReviewSummary {
    /// 检查点总数（过滤前）。
    pub total_checkpoints: u32,
    /// 当前筛选后可见检查点数。
    pub visible_checkpoints: u32,
    /// 当前活跃检查点 ID。
    pub active_checkpoint_id: Option<String>,
    /// 当前活跃检查点世代号。
    pub active_generation: Option<u64>,
    /// 待确认事务检查点数（全量口径）。
    pub pending_confirmation_count: u32,
    /// 已提交事务检查点数（全量口径）。
    pub committed_count: u32,
    /// 已回滚事务检查点数（全量口径）。
    pub rolled_back_count: u32,
    /// 异常事务检查点数（全量口径）。
    pub anomalous_count: u32,
    /// 摘要校验通过的检查点数（全量口径）。
    pub verified_digest_count: u32,
    /// 摘要校验未通过的检查点数（全量口径）。
    pub unverified_digest_count: u32,
    /// 满足安全回滚条件的检查点数（全量口径）。
    pub rollback_eligible_count: u32,
    /// 按事务状态分组的检查点计数（有序 `BTreeMap`）。
    pub counts_by_status: BTreeMap<NarrativeCheckpointTxStatus, u32>,
    /// 按回滚风险分级分组的检查点计数（有序 `BTreeMap`）。
    pub counts_by_risk: BTreeMap<NarrativeCheckpointImpactRisk, u32>,
    /// 全局汇总结论。
    pub overall_verdict: NarrativeCheckpointReviewVerdict,
}

/// 叙事与本地化热重载事务检查点与回滚审阅的不可变确定性视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointReviewView {
    /// 视图导出模式版本号。
    pub schema_version: u32,
    /// 视图修订号（每次状态迁移单调递增）。
    pub view_revision: u64,
    /// 当前活跃检查点 ID。
    pub active_checkpoint_id: Option<String>,
    /// 当前选中检查点 ID。
    pub selected_checkpoint_id: Option<String>,
    /// 当前用于两版差异对比的基线检查点 ID。
    pub baseline_checkpoint_id: Option<String>,
    /// 当前激活的多维过滤条件。
    pub filter: NarrativeCheckpointReviewFilter,
    /// 当前激活的确定性排序规则。
    pub sort_order: NarrativeCheckpointReviewSortOrder,
    /// 全局汇总统计与审阅结论。
    pub summary: NarrativeCheckpointReviewSummary,
    /// 过滤并确定性排序后的检查点时间线列表。
    pub timeline: Vec<NarrativeCheckpointTimelineItemView>,
    /// 基线检查点与选中检查点之间的两版差异对比视图。
    pub version_diff: Option<NarrativeCheckpointVersionDiffView>,
    /// 当前目标检查点的回滚影响范围预览视图。
    pub rollback_impact: Option<NarrativeCheckpointRollbackImpactView>,
    /// 安全回滚审阅确认状态机投影。
    pub rollback_review: NarrativeRollbackReviewStateView,
    /// 视图级域隔离 BLAKE3 指纹。
    pub digest_blake3: [u8; 32],
}

impl NarrativeCheckpointReviewView {
    /// 返回 64 位小写十六进制视图指纹。
    #[must_use]
    pub fn digest_hex(&self) -> String {
        hash_to_hex(&self.digest_blake3)
    }

    /// 复用缓冲区 `out` 写入 64 位小写十六进制视图指纹。
    pub fn digest_hex_into(&self, out: &mut String) {
        write_hex_32_into(out, &self.digest_blake3);
    }

    /// 重新计算视图级域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        compute_view_digest(self)
    }

    /// 校验内嵌 BLAKE3 指纹是否与视图内容一致。
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.digest_blake3 == self.compute_digest_blake3()
    }

    /// 导出确定性 LF 换行规范 JSON 字符串。
    #[must_use]
    pub fn to_json(&self) -> String {
        format_narrative_checkpoint_review_view_json(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 JSON。
    pub fn to_json_into(&self, out: &mut String) {
        format_narrative_checkpoint_review_view_json_into(self, out);
    }

    /// 导出确定性 LF 换行规范 RON 字符串。
    #[must_use]
    pub fn to_ron(&self) -> String {
        format_narrative_checkpoint_review_view_ron(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行规范 RON。
    pub fn to_ron_into(&self, out: &mut String) {
        format_narrative_checkpoint_review_view_ron_into(self, out);
    }

    /// 导出确定性 LF 换行只读诊断摘要文本。
    #[must_use]
    pub fn to_readonly_summary(&self) -> String {
        format_narrative_checkpoint_review_summary(self)
    }

    /// 复用缓冲区 `out` 导出确定性 LF 换行只读诊断摘要文本。
    pub fn to_readonly_summary_into(&self, out: &mut String) {
        format_narrative_checkpoint_review_summary_into(self, out);
    }
}

/// 面向 UI 与编辑器的受控交互与安全回滚审阅动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeCheckpointReviewAction {
    /// 选中指定检查点。
    SelectCheckpoint {
        /// 目标检查点 ID。
        checkpoint_id: String,
    },
    /// 清空当前选中检查点。
    ClearSelection,
    /// 设置或清空差异对比基线检查点。
    SetComparisonBaseline {
        /// 基线检查点 ID（`None` 表示关闭对比）。
        checkpoint_id: Option<String>,
    },
    /// 更新多维过滤条件（语言标签自动规范化）。
    SetFilter {
        /// 新过滤条件。
        filter: NarrativeCheckpointReviewFilter,
    },
    /// 切换确定性排序规则。
    SetSortOrder {
        /// 新排序规则。
        sort_order: NarrativeCheckpointReviewSortOrder,
    },
    /// 发起目标检查点的回滚影响范围预览（状态机迁入 `ImpactPreviewed`）。
    PreviewRollbackImpact {
        /// 目标回滚检查点 ID。
        target_checkpoint_id: String,
    },
    /// 在完成影响范围预览后锁定待确认态并签发确认令牌（`ImpactPreviewed -> AwaitingConfirmation`）。
    ArmRollbackConfirmation {
        /// 目标回滚检查点 ID（必须与当前预览目标一致）。
        target_checkpoint_id: String,
        /// 非空结构化审阅原因码。
        reason_code: String,
    },
    /// 提交确认令牌完成安全回滚最终确认（`AwaitingConfirmation -> Confirmed`）。
    ConfirmRollback {
        /// 目标回滚检查点 ID。
        target_checkpoint_id: String,
        /// 与待确认态匹配的确定性确认令牌。
        confirmation_token_hex: String,
    },
    /// 取消当前进行中的回滚审阅（迁入 `Cancelled`）。
    CancelRollbackReview,
    /// 重置回滚审阅状态机回 `Idle`。
    ResetRollbackReview,
    /// 确认一条待确认（`PendingConfirmation`）事务检查点并迁为 `Committed`。
    ConfirmPendingTransaction {
        /// 待确认检查点 ID。
        checkpoint_id: String,
    },
}

/// 受控交互与审阅状态机执行后产出的显式意图（供宿主持久化运行时消费）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeCheckpointReviewIntent {
    /// 选中检查点已更新。
    CheckpointSelected {
        /// 切换前检查点 ID。
        previous_checkpoint_id: Option<String>,
        /// 切换后检查点 ID。
        current_checkpoint_id: Option<String>,
    },
    /// 对比基线检查点已更新。
    ComparisonBaselineUpdated {
        /// 切换前基线 ID。
        previous_baseline_id: Option<String>,
        /// 切换后基线 ID。
        current_baseline_id: Option<String>,
    },
    /// 多维过滤条件已更新。
    FilterUpdated,
    /// 排序规则已更新。
    SortOrderUpdated {
        /// 最新排序规则。
        sort_order: NarrativeCheckpointReviewSortOrder,
    },
    /// 已生成回滚影响范围预览。
    RollbackImpactPreviewed {
        /// 目标检查点 ID。
        target_checkpoint_id: String,
        /// 目标世代号。
        target_generation: u64,
        /// 评估的风险等级。
        risk: NarrativeCheckpointImpactRisk,
        /// 是否允许继续进入待确认态。
        is_executable: bool,
        /// 影响范围预览指纹。
        impact_digest_blake3: [u8; 32],
    },
    /// 已通过安全预检并签发确认令牌，进入待确认态。
    RollbackConfirmationArmed {
        /// 目标检查点 ID。
        target_checkpoint_id: String,
        /// 目标世代号。
        target_generation: u64,
        /// 签发的确定性确认令牌。
        confirmation_token_hex: String,
        /// 结构化原因码。
        reason_code: String,
        /// 绑定的影响范围预览指纹。
        impact_digest_blake3: [u8; 32],
    },
    /// 已通过确认令牌核验，产出可执行安全回滚意图。
    RollbackConfirmed {
        /// 目标回滚检查点 ID。
        target_checkpoint_id: String,
        /// 目标回滚世代号。
        target_generation: u64,
        /// 回滚前活跃检查点 ID。
        from_active_checkpoint_id: Option<String>,
        /// 目标检查点视图指纹。
        item_digest_blake3: [u8; 32],
        /// 影响范围预览指纹。
        impact_digest_blake3: [u8; 32],
        /// 已核验的确认令牌。
        confirmation_token_hex: String,
        /// 结构化原因码。
        reason_code: String,
    },
    /// 已取消当前回滚审阅。
    RollbackReviewCancelled {
        /// 取消前的目标检查点 ID。
        previous_target_checkpoint_id: Option<String>,
    },
    /// 回滚审阅状态机已重置为空闲态。
    RollbackReviewReset,
    /// 待确认事务检查点已确认为已提交态。
    TransactionConfirmed {
        /// 已确认检查点 ID。
        checkpoint_id: String,
        /// 对应世代号。
        generation: u64,
        /// 检查点视图指纹。
        item_digest_blake3: [u8; 32],
    },
}

/// 交互动作执行后的确定性回报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointReviewActionOutcome {
    /// 产出的显式意图。
    pub intent: NarrativeCheckpointReviewIntent,
    /// 操作后的最新不可变视图快照。
    pub view: NarrativeCheckpointReviewView,
}

/// 视图构建与受控审阅交互过程中的结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeCheckpointReviewError {
    /// 检查点 ID 为空。
    EmptyCheckpointId,
    /// 检查点世代号非法（必须大于 0）。
    InvalidGeneration {
        /// 关联检查点 ID。
        checkpoint_id: String,
    },
    /// 存在重复的检查点 ID。
    DuplicateCheckpointId {
        /// 重复检查点 ID。
        checkpoint_id: String,
    },
    /// 存在重复的检查点世代号。
    DuplicateGeneration {
        /// 重复世代号。
        generation: u64,
        /// 首个检查点 ID。
        first_checkpoint_id: String,
        /// 冲突的第二个检查点 ID。
        second_checkpoint_id: String,
    },
    /// 存在多个被标记为活跃的检查点。
    MultipleActiveCheckpoints {
        /// 首个活跃检查点 ID。
        first_checkpoint_id: String,
        /// 冲突的第二个活跃检查点 ID。
        second_checkpoint_id: String,
    },
    /// 语言标签为空或包含非法字符。
    InvalidLocaleTag {
        /// 非法语言标签值。
        locale_tag: String,
    },
    /// 锚点键、图 ID 或节点 ID 为空。
    InvalidAnchorField {
        /// 所属检查点 ID。
        checkpoint_id: String,
        /// 非法字段名。
        field: &'static str,
    },
    /// 同一检查点内存在重复的活动锚点键。
    DuplicateAnchorKey {
        /// 所属检查点 ID。
        checkpoint_id: String,
        /// 重复锚点键。
        anchor_key: String,
    },
    /// 动作引用的检查点不存在。
    CheckpointNotFound {
        /// 目标检查点 ID。
        checkpoint_id: String,
    },
    /// 审阅原因码为空。
    EmptyReasonCode {
        /// 目标检查点 ID。
        checkpoint_id: String,
    },
    /// 当前活跃检查点不可作为回滚目标。
    RollbackBlockedForActiveCheckpoint {
        /// 活跃检查点 ID。
        checkpoint_id: String,
    },
    /// 检查点因处于异常状态或摘要未通过校验而被强制拦截回滚。
    RollbackBlockedForUnsafeCheckpoint {
        /// 目标检查点 ID。
        checkpoint_id: String,
        /// 事务状态。
        tx_status: NarrativeCheckpointTxStatus,
        /// 摘要是否校验通过。
        digest_verified: bool,
    },
    /// 回滚审阅状态机迁移非法（如未预览直接武装、目标不一致或未武装直接确认）。
    InvalidReviewStateTransition {
        /// 当前状态机阶段。
        current_phase: NarrativeRollbackReviewPhase,
        /// 期望前置阶段描述。
        expected: &'static str,
    },
    /// 提交的确认令牌与待确认态签发的令牌不匹配。
    InvalidConfirmationToken {
        /// 目标检查点 ID。
        checkpoint_id: String,
    },
    /// 尝试确认的检查点不处于待确认态或摘要未通过校验。
    PendingTransactionConfirmBlocked {
        /// 目标检查点 ID。
        checkpoint_id: String,
        /// 当前事务状态。
        tx_status: NarrativeCheckpointTxStatus,
        /// 摘要是否校验通过。
        digest_verified: bool,
    },
}

impl NarrativeCheckpointReviewError {
    /// 返回稳定的机器可读错误诊断码。
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EmptyCheckpointId => "E_UI_NARRATIVE_CP_EMPTY_ID",
            Self::InvalidGeneration { .. } => "E_UI_NARRATIVE_CP_INVALID_GENERATION",
            Self::DuplicateCheckpointId { .. } => "E_UI_NARRATIVE_CP_DUPLICATE_ID",
            Self::DuplicateGeneration { .. } => "E_UI_NARRATIVE_CP_DUPLICATE_GENERATION",
            Self::MultipleActiveCheckpoints { .. } => "E_UI_NARRATIVE_CP_MULTIPLE_ACTIVE",
            Self::InvalidLocaleTag { .. } => "E_UI_NARRATIVE_CP_INVALID_LOCALE",
            Self::InvalidAnchorField { .. } => "E_UI_NARRATIVE_CP_INVALID_ANCHOR_FIELD",
            Self::DuplicateAnchorKey { .. } => "E_UI_NARRATIVE_CP_DUPLICATE_ANCHOR_KEY",
            Self::CheckpointNotFound { .. } => "E_UI_NARRATIVE_CP_NOT_FOUND",
            Self::EmptyReasonCode { .. } => "E_UI_NARRATIVE_CP_EMPTY_REASON_CODE",
            Self::RollbackBlockedForActiveCheckpoint { .. } => "E_UI_NARRATIVE_CP_ROLLBACK_ACTIVE",
            Self::RollbackBlockedForUnsafeCheckpoint { .. } => "E_UI_NARRATIVE_CP_ROLLBACK_UNSAFE",
            Self::InvalidReviewStateTransition { .. } => "E_UI_NARRATIVE_CP_INVALID_TRANSITION",
            Self::InvalidConfirmationToken { .. } => "E_UI_NARRATIVE_CP_INVALID_CONFIRM_TOKEN",
            Self::PendingTransactionConfirmBlocked { .. } => {
                "E_UI_NARRATIVE_CP_PENDING_CONFIRM_BLOCKED"
            }
        }
    }
}

impl fmt::Display for NarrativeCheckpointReviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCheckpointId => f.write_str("E_UI_NARRATIVE_CP_EMPTY_ID"),
            Self::InvalidGeneration { checkpoint_id } => {
                write!(
                    f,
                    "E_UI_NARRATIVE_CP_INVALID_GENERATION(checkpoint_id={checkpoint_id})"
                )
            }
            Self::DuplicateCheckpointId { checkpoint_id } => {
                write!(
                    f,
                    "E_UI_NARRATIVE_CP_DUPLICATE_ID(checkpoint_id={checkpoint_id})"
                )
            }
            Self::DuplicateGeneration {
                generation,
                first_checkpoint_id,
                second_checkpoint_id,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_DUPLICATE_GENERATION(generation={generation}, first={first_checkpoint_id}, second={second_checkpoint_id})"
            ),
            Self::MultipleActiveCheckpoints {
                first_checkpoint_id,
                second_checkpoint_id,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_MULTIPLE_ACTIVE(first={first_checkpoint_id}, second={second_checkpoint_id})"
            ),
            Self::InvalidLocaleTag { locale_tag } => {
                write!(
                    f,
                    "E_UI_NARRATIVE_CP_INVALID_LOCALE(locale_tag={locale_tag})"
                )
            }
            Self::InvalidAnchorField {
                checkpoint_id,
                field,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_INVALID_ANCHOR_FIELD(checkpoint_id={checkpoint_id}, field={field})"
            ),
            Self::DuplicateAnchorKey {
                checkpoint_id,
                anchor_key,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_DUPLICATE_ANCHOR_KEY(checkpoint_id={checkpoint_id}, anchor_key={anchor_key})"
            ),
            Self::CheckpointNotFound { checkpoint_id } => {
                write!(
                    f,
                    "E_UI_NARRATIVE_CP_NOT_FOUND(checkpoint_id={checkpoint_id})"
                )
            }
            Self::EmptyReasonCode { checkpoint_id } => {
                write!(
                    f,
                    "E_UI_NARRATIVE_CP_EMPTY_REASON_CODE(checkpoint_id={checkpoint_id})"
                )
            }
            Self::RollbackBlockedForActiveCheckpoint { checkpoint_id } => write!(
                f,
                "E_UI_NARRATIVE_CP_ROLLBACK_ACTIVE(checkpoint_id={checkpoint_id})"
            ),
            Self::RollbackBlockedForUnsafeCheckpoint {
                checkpoint_id,
                tx_status,
                digest_verified,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_ROLLBACK_UNSAFE(checkpoint_id={checkpoint_id}, tx_status={}, digest_verified={digest_verified})",
                tx_status.as_str()
            ),
            Self::InvalidReviewStateTransition {
                current_phase,
                expected,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_INVALID_TRANSITION(current_phase={}, expected={expected})",
                current_phase.as_str()
            ),
            Self::InvalidConfirmationToken { checkpoint_id } => write!(
                f,
                "E_UI_NARRATIVE_CP_INVALID_CONFIRM_TOKEN(checkpoint_id={checkpoint_id})"
            ),
            Self::PendingTransactionConfirmBlocked {
                checkpoint_id,
                tx_status,
                digest_verified,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_PENDING_CONFIRM_BLOCKED(checkpoint_id={checkpoint_id}, tx_status={}, digest_verified={digest_verified})",
                tx_status.as_str()
            ),
        }
    }
}

impl Error for NarrativeCheckpointReviewError {}

/// 规范化 JSON / RON 严格编解码与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeCheckpointReviewCodecError {
    /// 语法或词法解析失败。
    SyntaxError {
        /// 格式名称（`"json"` 或 `"ron"`）。
        format: &'static str,
        /// 错误字节偏移。
        offset: usize,
        /// 诊断码。
        code: &'static str,
    },
    /// 检测到未知字段。
    UnknownField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 未知字段名。
        field: String,
    },
    /// 检测到重复字段或重复键。
    DuplicateField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 重复字段名。
        field: String,
    },
    /// 缺少必选字段。
    MissingField {
        /// 格式名称。
        format: &'static str,
        /// 结构体上下文名。
        context: &'static str,
        /// 缺失字段名。
        field: &'static str,
    },
    /// 字段值或类型非法。
    InvalidValue {
        /// 格式名称。
        format: &'static str,
        /// 字段名。
        field: &'static str,
        /// 非法值表示。
        value: String,
    },
    /// `schema_version` 不受支持。
    UnsupportedSchemaVersion {
        /// 期望版本号。
        expected: u32,
        /// 实际版本号。
        actual: u32,
    },
    /// BLAKE3 指纹校验失败（视图、条目、差异或影响范围载荷疑似篡改）。
    DigestMismatch {
        /// 上下文标识。
        context: &'static str,
        /// 声明的十六进制摘要。
        declared_hex: String,
        /// 重新计算的十六进制摘要。
        computed_hex: String,
    },
}

impl fmt::Display for NarrativeCheckpointReviewCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyntaxError {
                format,
                offset,
                code,
            } => write!(f, "{code}(format={format}, offset={offset})"),
            Self::UnknownField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_CODEC_UNKNOWN_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::DuplicateField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_CODEC_DUPLICATE_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::MissingField {
                format,
                context,
                field,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_CODEC_MISSING_FIELD(format={format}, context={context}, field={field})"
            ),
            Self::InvalidValue {
                format,
                field,
                value,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_CODEC_INVALID_VALUE(format={format}, field={field}, value={value})"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "E_UI_NARRATIVE_CP_CODEC_SCHEMA_VERSION(expected={expected}, actual={actual})"
            ),
            Self::DigestMismatch {
                context,
                declared_hex,
                computed_hex,
            } => write!(
                f,
                "E_UI_NARRATIVE_CP_CODEC_DIGEST_MISMATCH(context={context}, declared={declared_hex}, computed={computed_hex})"
            ),
        }
    }
}

impl Error for NarrativeCheckpointReviewCodecError {}

/// 计算安全回滚二次确认的确定性域隔离 BLAKE3 令牌（64 位小写十六进制）。
#[must_use]
pub fn compute_narrative_rollback_confirmation_token(
    target_checkpoint_id: &str,
    target_generation: u64,
    from_active_checkpoint_id: Option<&str>,
    item_digest_blake3: &[u8; 32],
    impact_digest_blake3: &[u8; 32],
    reason_code: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    h.write_str(NARRATIVE_CHECKPOINT_REVIEW_TOKEN_DOMAIN);
    h.write_u32(NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION);
    h.write_str(target_checkpoint_id);
    h.write_u64(target_generation);
    write_opt_str_hash(&mut h, from_active_checkpoint_id);
    h.write_bytes(item_digest_blake3);
    h.write_bytes(impact_digest_blake3);
    h.write_str(reason_code);
    hash_to_hex(&h.finalize())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedCheckpoint {
    checkpoint_id: String,
    generation: u64,
    sim_tick: u64,
    tx_status: NarrativeCheckpointTxStatus,
    is_active: bool,
    active_locale: String,
    locale_bundle_blake3_hex: String,
    orphan_policy: NarrativeCheckpointOrphanPolicy,
    content_blake3_hex: String,
    digest_verified: bool,
    restored_from_generation: Option<u64>,
    label: String,
    anchors: BTreeMap<String, NarrativeCheckpointAnchorView>,
    orphan_audits: Vec<NarrativeCheckpointOrphanAuditView>,
    tags: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct RollbackReviewMachine {
    phase: NarrativeRollbackReviewPhase,
    target_checkpoint_id: Option<String>,
    target_generation: Option<u64>,
    confirmation_token_hex: Option<String>,
    review_reason_code: Option<String>,
    impact_digest_blake3: Option<[u8; 32]>,
}

/// UI 层叙事与本地化热重载事务检查点与回滚审阅视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeCheckpointReviewViewModel {
    active_checkpoint_id: Option<String>,
    selected_checkpoint_id: Option<String>,
    baseline_checkpoint_id: Option<String>,
    filter: NarrativeCheckpointReviewFilter,
    sort_order: NarrativeCheckpointReviewSortOrder,
    checkpoints: BTreeMap<String, NormalizedCheckpoint>,
    rollback_review: RollbackReviewMachine,
    view_revision: u64,
    pending_intents: Vec<NarrativeCheckpointReviewIntent>,
}

impl NarrativeCheckpointReviewViewModel {
    /// 创建空的事务检查点审阅视图模型。
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_checkpoint_id: None,
            selected_checkpoint_id: None,
            baseline_checkpoint_id: None,
            filter: NarrativeCheckpointReviewFilter::default(),
            sort_order: NarrativeCheckpointReviewSortOrder::default(),
            checkpoints: BTreeMap::new(),
            rollback_review: RollbackReviewMachine::default(),
            view_revision: 0,
            pending_intents: Vec::new(),
        }
    }

    /// 从一组检查点输入构建确定性视图模型（跨输入顺序逐字节一致）。
    pub fn from_checkpoints(
        inputs: &[NarrativeCheckpointEntryInput],
    ) -> Result<Self, NarrativeCheckpointReviewError> {
        let mut checkpoints = BTreeMap::new();
        let mut seen_generations: BTreeMap<u64, String> = BTreeMap::new();
        let mut active_checkpoint_id: Option<String> = None;

        for raw in inputs {
            let checkpoint_id = raw.checkpoint_id.trim();
            if checkpoint_id.is_empty() {
                return Err(NarrativeCheckpointReviewError::EmptyCheckpointId);
            }
            if raw.generation == 0 {
                return Err(NarrativeCheckpointReviewError::InvalidGeneration {
                    checkpoint_id: checkpoint_id.to_owned(),
                });
            }
            if checkpoints.contains_key(checkpoint_id) {
                return Err(NarrativeCheckpointReviewError::DuplicateCheckpointId {
                    checkpoint_id: checkpoint_id.to_owned(),
                });
            }
            if let Some(existing_id) = seen_generations.get(&raw.generation) {
                let (a, b) = if existing_id.as_str() <= checkpoint_id {
                    (existing_id.clone(), checkpoint_id.to_owned())
                } else {
                    (checkpoint_id.to_owned(), existing_id.clone())
                };
                return Err(NarrativeCheckpointReviewError::DuplicateGeneration {
                    generation: raw.generation,
                    first_checkpoint_id: a,
                    second_checkpoint_id: b,
                });
            }
            seen_generations.insert(raw.generation, checkpoint_id.to_owned());

            if raw.is_active {
                if let Some(first) = &active_checkpoint_id {
                    let (a, b) = if first.as_str() <= checkpoint_id {
                        (first.clone(), checkpoint_id.to_owned())
                    } else {
                        (checkpoint_id.to_owned(), first.clone())
                    };
                    return Err(NarrativeCheckpointReviewError::MultipleActiveCheckpoints {
                        first_checkpoint_id: a,
                        second_checkpoint_id: b,
                    });
                }
                active_checkpoint_id = Some(checkpoint_id.to_owned());
            }

            let active_locale = normalize_required_locale(&raw.active_locale)?;

            let mut anchors = BTreeMap::new();
            for raw_anchor in &raw.anchors {
                let anchor_key = raw_anchor.anchor_key.trim();
                if anchor_key.is_empty() {
                    return Err(NarrativeCheckpointReviewError::InvalidAnchorField {
                        checkpoint_id: checkpoint_id.to_owned(),
                        field: "anchor_key",
                    });
                }
                let graph_id = raw_anchor.graph_id.trim();
                if graph_id.is_empty() {
                    return Err(NarrativeCheckpointReviewError::InvalidAnchorField {
                        checkpoint_id: checkpoint_id.to_owned(),
                        field: "graph_id",
                    });
                }
                let node_id = raw_anchor.node_id.trim();
                if node_id.is_empty() {
                    return Err(NarrativeCheckpointReviewError::InvalidAnchorField {
                        checkpoint_id: checkpoint_id.to_owned(),
                        field: "node_id",
                    });
                }
                if anchors.contains_key(anchor_key) {
                    return Err(NarrativeCheckpointReviewError::DuplicateAnchorKey {
                        checkpoint_id: checkpoint_id.to_owned(),
                        anchor_key: anchor_key.to_owned(),
                    });
                }
                anchors.insert(
                    anchor_key.to_owned(),
                    NarrativeCheckpointAnchorView {
                        anchor_key: anchor_key.to_owned(),
                        graph_id: graph_id.to_owned(),
                        node_id: node_id.to_owned(),
                        visit_count: raw_anchor.visit_count,
                    },
                );
            }

            let mut orphan_audits: Vec<NarrativeCheckpointOrphanAuditView> = raw
                .orphan_audits
                .iter()
                .map(|a| NarrativeCheckpointOrphanAuditView {
                    anchor_key: a.anchor_key.trim().to_owned(),
                    previous_graph_id: a.previous_graph_id.trim().to_owned(),
                    previous_node_id: a.previous_node_id.trim().to_owned(),
                    resolved_node_id: a
                        .resolved_node_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                    policy_applied: a.policy_applied,
                    reason: a.reason.trim().to_owned(),
                })
                .collect();
            orphan_audits.sort_by(|a, b| {
                a.anchor_key
                    .cmp(&b.anchor_key)
                    .then_with(|| a.previous_graph_id.cmp(&b.previous_graph_id))
                    .then_with(|| a.previous_node_id.cmp(&b.previous_node_id))
                    .then_with(|| a.resolved_node_id.cmp(&b.resolved_node_id))
                    .then_with(|| a.reason.cmp(&b.reason))
            });

            let mut tags = BTreeSet::new();
            for tag in &raw.tags {
                let trimmed = tag.trim();
                if !trimmed.is_empty() {
                    tags.insert(trimmed.to_owned());
                }
            }

            checkpoints.insert(
                checkpoint_id.to_owned(),
                NormalizedCheckpoint {
                    checkpoint_id: checkpoint_id.to_owned(),
                    generation: raw.generation,
                    sim_tick: raw.sim_tick,
                    tx_status: raw.tx_status,
                    is_active: raw.is_active,
                    active_locale,
                    locale_bundle_blake3_hex: raw.locale_bundle_blake3_hex.trim().to_owned(),
                    orphan_policy: raw.orphan_policy,
                    content_blake3_hex: raw.content_blake3_hex.trim().to_owned(),
                    digest_verified: raw.digest_verified,
                    restored_from_generation: raw.restored_from_generation,
                    label: raw.label.trim().to_owned(),
                    anchors,
                    orphan_audits,
                    tags,
                },
            );
        }

        let baseline_checkpoint_id = active_checkpoint_id.clone();

        Ok(Self {
            active_checkpoint_id,
            selected_checkpoint_id: None,
            baseline_checkpoint_id,
            filter: NarrativeCheckpointReviewFilter::default(),
            sort_order: NarrativeCheckpointReviewSortOrder::default(),
            checkpoints,
            rollback_review: RollbackReviewMachine::default(),
            view_revision: 0,
            pending_intents: Vec::new(),
        })
    }

    /// 返回已加载检查点总数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.checkpoints.len()
    }

    /// 若未加载任何检查点，返回 `true`。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.checkpoints.is_empty()
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前活跃检查点 ID。
    #[must_use]
    pub fn active_checkpoint_id(&self) -> Option<&str> {
        self.active_checkpoint_id.as_deref()
    }

    /// 返回当前选中检查点 ID。
    #[must_use]
    pub fn selected_checkpoint_id(&self) -> Option<&str> {
        self.selected_checkpoint_id.as_deref()
    }

    /// 返回当前差异对比基线检查点 ID。
    #[must_use]
    pub fn baseline_checkpoint_id(&self) -> Option<&str> {
        self.baseline_checkpoint_id.as_deref()
    }

    /// 返回当前多维过滤条件。
    #[must_use]
    pub const fn filter(&self) -> &NarrativeCheckpointReviewFilter {
        &self.filter
    }

    /// 返回当前确定性排序规则。
    #[must_use]
    pub const fn sort_order(&self) -> NarrativeCheckpointReviewSortOrder {
        self.sort_order
    }

    /// 返回当前回滚审阅状态机阶段。
    #[must_use]
    pub const fn rollback_review_phase(&self) -> NarrativeRollbackReviewPhase {
        self.rollback_review.phase
    }

    /// 返回待宿主消费的显式意图队列切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[NarrativeCheckpointReviewIntent] {
        &self.pending_intents
    }

    /// 取出并清空待宿主消费的显式意图队列。
    pub fn drain_pending_intents(&mut self) -> Vec<NarrativeCheckpointReviewIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 纯值不可变风格执行交互动作：返回迁移后的新实例与回报，不修改原实例。
    pub fn with_action(
        &self,
        action: NarrativeCheckpointReviewAction,
    ) -> Result<(Self, NarrativeCheckpointReviewActionOutcome), NarrativeCheckpointReviewError>
    {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 执行受控交互动作与安全回滚审阅状态机迁移。
    pub fn dispatch(
        &mut self,
        action: NarrativeCheckpointReviewAction,
    ) -> Result<NarrativeCheckpointReviewActionOutcome, NarrativeCheckpointReviewError> {
        let intent = match action {
            NarrativeCheckpointReviewAction::SelectCheckpoint { checkpoint_id } => {
                let trimmed = checkpoint_id.trim();
                if !self.checkpoints.contains_key(trimmed) {
                    return Err(NarrativeCheckpointReviewError::CheckpointNotFound {
                        checkpoint_id: trimmed.to_owned(),
                    });
                }
                let previous_checkpoint_id = self.selected_checkpoint_id.clone();
                if self.selected_checkpoint_id.as_deref() != Some(trimmed) {
                    self.selected_checkpoint_id = Some(trimmed.to_owned());
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                NarrativeCheckpointReviewIntent::CheckpointSelected {
                    previous_checkpoint_id,
                    current_checkpoint_id: self.selected_checkpoint_id.clone(),
                }
            }
            NarrativeCheckpointReviewAction::ClearSelection => {
                let previous_checkpoint_id = self.selected_checkpoint_id.clone();
                if self.selected_checkpoint_id.is_some() {
                    self.selected_checkpoint_id = None;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                NarrativeCheckpointReviewIntent::CheckpointSelected {
                    previous_checkpoint_id,
                    current_checkpoint_id: None,
                }
            }
            NarrativeCheckpointReviewAction::SetComparisonBaseline { checkpoint_id } => {
                let normalized = match checkpoint_id {
                    Some(id) => {
                        let trimmed = id.trim();
                        if !self.checkpoints.contains_key(trimmed) {
                            return Err(NarrativeCheckpointReviewError::CheckpointNotFound {
                                checkpoint_id: trimmed.to_owned(),
                            });
                        }
                        Some(trimmed.to_owned())
                    }
                    None => None,
                };
                let previous_baseline_id = self.baseline_checkpoint_id.clone();
                if self.baseline_checkpoint_id != normalized {
                    self.baseline_checkpoint_id = normalized;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                NarrativeCheckpointReviewIntent::ComparisonBaselineUpdated {
                    previous_baseline_id,
                    current_baseline_id: self.baseline_checkpoint_id.clone(),
                }
            }
            NarrativeCheckpointReviewAction::SetFilter { filter } => {
                let normalized_locale = match &filter.locale_tag {
                    Some(raw) if !raw.trim().is_empty() => Some(normalize_required_locale(raw)?),
                    _ => None,
                };
                let normalized_filter = NarrativeCheckpointReviewFilter {
                    tx_status: filter.tx_status,
                    locale_tag: normalized_locale,
                    rollback_risk: filter.rollback_risk,
                    only_rollback_eligible: filter.only_rollback_eligible,
                    only_anomalous_or_unverified: filter.only_anomalous_or_unverified,
                    keyword: filter.keyword,
                };
                if self.filter != normalized_filter {
                    self.filter = normalized_filter;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                NarrativeCheckpointReviewIntent::FilterUpdated
            }
            NarrativeCheckpointReviewAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                NarrativeCheckpointReviewIntent::SortOrderUpdated { sort_order }
            }
            NarrativeCheckpointReviewAction::PreviewRollbackImpact {
                target_checkpoint_id,
            } => {
                let trimmed = target_checkpoint_id.trim();
                let Some(target) = self.checkpoints.get(trimmed) else {
                    return Err(NarrativeCheckpointReviewError::CheckpointNotFound {
                        checkpoint_id: trimmed.to_owned(),
                    });
                };
                let active_cp = self
                    .active_checkpoint_id
                    .as_deref()
                    .and_then(|id| self.checkpoints.get(id));
                let impact = compute_rollback_impact(target, active_cp);
                let target_generation = target.generation;

                self.selected_checkpoint_id = Some(trimmed.to_owned());
                self.rollback_review = RollbackReviewMachine {
                    phase: NarrativeRollbackReviewPhase::ImpactPreviewed,
                    target_checkpoint_id: Some(trimmed.to_owned()),
                    target_generation: Some(target_generation),
                    confirmation_token_hex: None,
                    review_reason_code: None,
                    impact_digest_blake3: Some(impact.impact_digest_blake3),
                };
                self.view_revision = self.view_revision.saturating_add(1);

                NarrativeCheckpointReviewIntent::RollbackImpactPreviewed {
                    target_checkpoint_id: trimmed.to_owned(),
                    target_generation,
                    risk: impact.risk,
                    is_executable: impact.is_executable,
                    impact_digest_blake3: impact.impact_digest_blake3,
                }
            }
            NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
                target_checkpoint_id,
                reason_code,
            } => {
                let trimmed = target_checkpoint_id.trim();
                let trimmed_reason = reason_code.trim();
                if trimmed_reason.is_empty() {
                    return Err(NarrativeCheckpointReviewError::EmptyReasonCode {
                        checkpoint_id: trimmed.to_owned(),
                    });
                }
                let Some(target) = self.checkpoints.get(trimmed) else {
                    return Err(NarrativeCheckpointReviewError::CheckpointNotFound {
                        checkpoint_id: trimmed.to_owned(),
                    });
                };
                if self.rollback_review.phase != NarrativeRollbackReviewPhase::ImpactPreviewed
                    || self.rollback_review.target_checkpoint_id.as_deref() != Some(trimmed)
                {
                    return Err(
                        NarrativeCheckpointReviewError::InvalidReviewStateTransition {
                            current_phase: self.rollback_review.phase,
                            expected: "impact_previewed_for_same_target",
                        },
                    );
                }
                if target.is_active {
                    return Err(
                        NarrativeCheckpointReviewError::RollbackBlockedForActiveCheckpoint {
                            checkpoint_id: trimmed.to_owned(),
                        },
                    );
                }
                if target.tx_status.is_rollback_blocked() || !target.digest_verified {
                    return Err(
                        NarrativeCheckpointReviewError::RollbackBlockedForUnsafeCheckpoint {
                            checkpoint_id: trimmed.to_owned(),
                            tx_status: target.tx_status,
                            digest_verified: target.digest_verified,
                        },
                    );
                }
                let active_cp = self
                    .active_checkpoint_id
                    .as_deref()
                    .and_then(|id| self.checkpoints.get(id));
                let item_view = project_timeline_item(
                    target,
                    active_cp,
                    self.selected_checkpoint_id.as_deref(),
                    self.baseline_checkpoint_id.as_deref(),
                );
                let impact = compute_rollback_impact(target, active_cp);
                let token = compute_narrative_rollback_confirmation_token(
                    trimmed,
                    target.generation,
                    self.active_checkpoint_id.as_deref(),
                    &item_view.item_digest_blake3,
                    &impact.impact_digest_blake3,
                    trimmed_reason,
                );
                let target_generation = target.generation;

                self.rollback_review = RollbackReviewMachine {
                    phase: NarrativeRollbackReviewPhase::AwaitingConfirmation,
                    target_checkpoint_id: Some(trimmed.to_owned()),
                    target_generation: Some(target_generation),
                    confirmation_token_hex: Some(token.clone()),
                    review_reason_code: Some(trimmed_reason.to_owned()),
                    impact_digest_blake3: Some(impact.impact_digest_blake3),
                };
                self.view_revision = self.view_revision.saturating_add(1);

                NarrativeCheckpointReviewIntent::RollbackConfirmationArmed {
                    target_checkpoint_id: trimmed.to_owned(),
                    target_generation,
                    confirmation_token_hex: token,
                    reason_code: trimmed_reason.to_owned(),
                    impact_digest_blake3: impact.impact_digest_blake3,
                }
            }
            NarrativeCheckpointReviewAction::ConfirmRollback {
                target_checkpoint_id,
                confirmation_token_hex,
            } => {
                let trimmed = target_checkpoint_id.trim();
                let trimmed_token = confirmation_token_hex.trim();
                let Some(target) = self.checkpoints.get(trimmed) else {
                    return Err(NarrativeCheckpointReviewError::CheckpointNotFound {
                        checkpoint_id: trimmed.to_owned(),
                    });
                };
                if self.rollback_review.phase != NarrativeRollbackReviewPhase::AwaitingConfirmation
                    || self.rollback_review.target_checkpoint_id.as_deref() != Some(trimmed)
                {
                    return Err(
                        NarrativeCheckpointReviewError::InvalidReviewStateTransition {
                            current_phase: self.rollback_review.phase,
                            expected: "awaiting_confirmation_for_same_target",
                        },
                    );
                }
                if target.is_active {
                    return Err(
                        NarrativeCheckpointReviewError::RollbackBlockedForActiveCheckpoint {
                            checkpoint_id: trimmed.to_owned(),
                        },
                    );
                }
                if target.tx_status.is_rollback_blocked() || !target.digest_verified {
                    return Err(
                        NarrativeCheckpointReviewError::RollbackBlockedForUnsafeCheckpoint {
                            checkpoint_id: trimmed.to_owned(),
                            tx_status: target.tx_status,
                            digest_verified: target.digest_verified,
                        },
                    );
                }
                let expected_token = self
                    .rollback_review
                    .confirmation_token_hex
                    .as_deref()
                    .unwrap_or("");
                if expected_token.is_empty() || expected_token != trimmed_token {
                    return Err(NarrativeCheckpointReviewError::InvalidConfirmationToken {
                        checkpoint_id: trimmed.to_owned(),
                    });
                }

                let active_cp = self
                    .active_checkpoint_id
                    .as_deref()
                    .and_then(|id| self.checkpoints.get(id));
                let item_view = project_timeline_item(
                    target,
                    active_cp,
                    self.selected_checkpoint_id.as_deref(),
                    self.baseline_checkpoint_id.as_deref(),
                );
                let impact = compute_rollback_impact(target, active_cp);
                let reason_code = self
                    .rollback_review
                    .review_reason_code
                    .clone()
                    .unwrap_or_default();
                let target_generation = target.generation;

                self.rollback_review.phase = NarrativeRollbackReviewPhase::Confirmed;
                self.rollback_review.impact_digest_blake3 = Some(impact.impact_digest_blake3);
                self.view_revision = self.view_revision.saturating_add(1);

                let intent = NarrativeCheckpointReviewIntent::RollbackConfirmed {
                    target_checkpoint_id: trimmed.to_owned(),
                    target_generation,
                    from_active_checkpoint_id: self.active_checkpoint_id.clone(),
                    item_digest_blake3: item_view.item_digest_blake3,
                    impact_digest_blake3: impact.impact_digest_blake3,
                    confirmation_token_hex: trimmed_token.to_owned(),
                    reason_code,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
            NarrativeCheckpointReviewAction::CancelRollbackReview => {
                if self.rollback_review.phase == NarrativeRollbackReviewPhase::Idle {
                    return Err(
                        NarrativeCheckpointReviewError::InvalidReviewStateTransition {
                            current_phase: self.rollback_review.phase,
                            expected: "non_idle_review_session",
                        },
                    );
                }
                let previous_target_checkpoint_id =
                    self.rollback_review.target_checkpoint_id.clone();
                self.rollback_review.phase = NarrativeRollbackReviewPhase::Cancelled;
                self.rollback_review.confirmation_token_hex = None;
                self.view_revision = self.view_revision.saturating_add(1);
                NarrativeCheckpointReviewIntent::RollbackReviewCancelled {
                    previous_target_checkpoint_id,
                }
            }
            NarrativeCheckpointReviewAction::ResetRollbackReview => {
                if self.rollback_review != RollbackReviewMachine::default() {
                    self.rollback_review = RollbackReviewMachine::default();
                    self.view_revision = self.view_revision.saturating_add(1);
                }
                NarrativeCheckpointReviewIntent::RollbackReviewReset
            }
            NarrativeCheckpointReviewAction::ConfirmPendingTransaction { checkpoint_id } => {
                let trimmed = checkpoint_id.trim();
                let (tx_status, digest_verified, generation) = {
                    let Some(cp) = self.checkpoints.get(trimmed) else {
                        return Err(NarrativeCheckpointReviewError::CheckpointNotFound {
                            checkpoint_id: trimmed.to_owned(),
                        });
                    };
                    (cp.tx_status, cp.digest_verified, cp.generation)
                };
                if tx_status != NarrativeCheckpointTxStatus::PendingConfirmation || !digest_verified
                {
                    return Err(
                        NarrativeCheckpointReviewError::PendingTransactionConfirmBlocked {
                            checkpoint_id: trimmed.to_owned(),
                            tx_status,
                            digest_verified,
                        },
                    );
                }
                if let Some(cp) = self.checkpoints.get_mut(trimmed) {
                    cp.tx_status = NarrativeCheckpointTxStatus::Committed;
                }
                let active_cp = self
                    .active_checkpoint_id
                    .as_deref()
                    .and_then(|id| self.checkpoints.get(id));
                let item_digest_blake3 = self.checkpoints.get(trimmed).map_or([0u8; 32], |cp| {
                    project_timeline_item(
                        cp,
                        active_cp,
                        self.selected_checkpoint_id.as_deref(),
                        self.baseline_checkpoint_id.as_deref(),
                    )
                    .item_digest_blake3
                });
                self.view_revision = self.view_revision.saturating_add(1);
                let intent = NarrativeCheckpointReviewIntent::TransactionConfirmed {
                    checkpoint_id: trimmed.to_owned(),
                    generation,
                    item_digest_blake3,
                };
                self.pending_intents.push(intent.clone());
                intent
            }
        };

        let view = self.project_view();
        Ok(NarrativeCheckpointReviewActionOutcome { intent, view })
    }

    /// 投影当前叙事与本地化热重载事务检查点与回滚审阅的不可变确定性视图快照。
    #[must_use]
    pub fn project_view(&self) -> NarrativeCheckpointReviewView {
        let keyword_lower = self.filter.keyword.trim().to_ascii_lowercase();
        let active_cp = self
            .active_checkpoint_id
            .as_deref()
            .and_then(|id| self.checkpoints.get(id));

        let mut summary = NarrativeCheckpointReviewSummary {
            total_checkpoints: u32::try_from(self.checkpoints.len()).unwrap_or(u32::MAX),
            active_checkpoint_id: self.active_checkpoint_id.clone(),
            active_generation: active_cp.map(|c| c.generation),
            ..NarrativeCheckpointReviewSummary::default()
        };

        let mut visible_timeline = Vec::new();
        for cp in self.checkpoints.values() {
            let item = project_timeline_item(
                cp,
                active_cp,
                self.selected_checkpoint_id.as_deref(),
                self.baseline_checkpoint_id.as_deref(),
            );

            match item.tx_status {
                NarrativeCheckpointTxStatus::PendingConfirmation => {
                    summary.pending_confirmation_count += 1;
                }
                NarrativeCheckpointTxStatus::Committed => summary.committed_count += 1,
                NarrativeCheckpointTxStatus::RolledBack => summary.rolled_back_count += 1,
                NarrativeCheckpointTxStatus::Anomalous => summary.anomalous_count += 1,
            }
            if item.digest_verified {
                summary.verified_digest_count += 1;
            } else {
                summary.unverified_digest_count += 1;
            }
            if item.rollback_eligible {
                summary.rollback_eligible_count += 1;
            }
            *summary.counts_by_status.entry(item.tx_status).or_insert(0) += 1;
            *summary
                .counts_by_risk
                .entry(item.rollback_risk)
                .or_insert(0) += 1;

            if item_matches_filter(&item, &self.filter, &keyword_lower) {
                visible_timeline.push(item);
            }
        }

        sort_timeline_items(&mut visible_timeline, self.sort_order);
        summary.visible_checkpoints = u32::try_from(visible_timeline.len()).unwrap_or(u32::MAX);

        summary.overall_verdict =
            if self.rollback_review.phase == NarrativeRollbackReviewPhase::Confirmed {
                NarrativeCheckpointReviewVerdict::RollbackConfirmed
            } else if summary.anomalous_count > 0 || summary.unverified_digest_count > 0 {
                NarrativeCheckpointReviewVerdict::AnomalyAttentionRequired
            } else if summary.pending_confirmation_count > 0
                || matches!(
                    self.rollback_review.phase,
                    NarrativeRollbackReviewPhase::ImpactPreviewed
                        | NarrativeRollbackReviewPhase::AwaitingConfirmation
                )
            {
                NarrativeCheckpointReviewVerdict::PendingReview
            } else {
                NarrativeCheckpointReviewVerdict::Healthy
            };

        let version_diff = match (
            self.baseline_checkpoint_id.as_deref(),
            self.selected_checkpoint_id.as_deref(),
        ) {
            (Some(base_id), Some(target_id)) => {
                match (
                    self.checkpoints.get(base_id),
                    self.checkpoints.get(target_id),
                ) {
                    (Some(base), Some(target)) => Some(compute_version_diff(base, target)),
                    _ => None,
                }
            }
            _ => None,
        };

        let impact_target_id = self
            .rollback_review
            .target_checkpoint_id
            .as_deref()
            .or(self.selected_checkpoint_id.as_deref());
        let rollback_impact = impact_target_id
            .and_then(|id| self.checkpoints.get(id))
            .map(|target| compute_rollback_impact(target, active_cp));

        let rollback_review = NarrativeRollbackReviewStateView {
            phase: self.rollback_review.phase,
            target_checkpoint_id: self.rollback_review.target_checkpoint_id.clone(),
            target_generation: self.rollback_review.target_generation,
            confirmation_token_hex: self.rollback_review.confirmation_token_hex.clone(),
            review_reason_code: self.rollback_review.review_reason_code.clone(),
            impact_digest_hex: self
                .rollback_review
                .impact_digest_blake3
                .as_ref()
                .map(hash_to_hex),
        };

        let mut view = NarrativeCheckpointReviewView {
            schema_version: NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            active_checkpoint_id: self.active_checkpoint_id.clone(),
            selected_checkpoint_id: self.selected_checkpoint_id.clone(),
            baseline_checkpoint_id: self.baseline_checkpoint_id.clone(),
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            summary,
            timeline: visible_timeline,
            version_diff,
            rollback_impact,
            rollback_review,
            digest_blake3: [0u8; 32],
        };
        view.digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 计算视图模型内部状态的域隔离 BLAKE3 指纹。
    #[must_use]
    pub fn state_digest_blake3(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_str(NARRATIVE_CHECKPOINT_REVIEW_STATE_DIGEST_DOMAIN);
        h.write_u32(NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION);
        h.write_u64(self.view_revision);
        write_opt_str_hash(&mut h, self.active_checkpoint_id.as_deref());
        write_opt_str_hash(&mut h, self.selected_checkpoint_id.as_deref());
        write_opt_str_hash(&mut h, self.baseline_checkpoint_id.as_deref());
        write_filter_hash(&mut h, &self.filter);
        h.write_u32(self.sort_order.discriminant());

        h.write_u32(self.rollback_review.phase.discriminant());
        write_opt_str_hash(&mut h, self.rollback_review.target_checkpoint_id.as_deref());
        write_opt_u64_hash(&mut h, self.rollback_review.target_generation);
        write_opt_str_hash(
            &mut h,
            self.rollback_review.confirmation_token_hex.as_deref(),
        );
        write_opt_str_hash(&mut h, self.rollback_review.review_reason_code.as_deref());
        match &self.rollback_review.impact_digest_blake3 {
            Some(digest) => {
                h.write_bool(true);
                h.write_bytes(digest);
            }
            None => h.write_bool(false),
        }

        h.write_u64(self.checkpoints.len() as u64);
        for cp in self.checkpoints.values() {
            h.write_str(&cp.checkpoint_id);
            h.write_u64(cp.generation);
            h.write_u64(cp.sim_tick);
            h.write_u32(cp.tx_status.discriminant());
            h.write_bool(cp.is_active);
            h.write_str(&cp.active_locale);
            h.write_str(&cp.locale_bundle_blake3_hex);
            h.write_u32(cp.orphan_policy.discriminant());
            h.write_str(&cp.content_blake3_hex);
            h.write_bool(cp.digest_verified);
            write_opt_u64_hash(&mut h, cp.restored_from_generation);
            h.write_str(&cp.label);
            h.write_u64(cp.tags.len() as u64);
            for tag in &cp.tags {
                h.write_str(tag);
            }
            h.write_u64(cp.anchors.len() as u64);
            for anchor in cp.anchors.values() {
                write_anchor_hash(&mut h, anchor);
            }
            h.write_u64(cp.orphan_audits.len() as u64);
            for audit in &cp.orphan_audits {
                write_orphan_audit_hash(&mut h, audit);
            }
        }

        h.write_u64(self.pending_intents.len() as u64);
        for intent in &self.pending_intents {
            write_intent_hash(&mut h, intent);
        }
        h.finalize()
    }

    /// 返回内部状态指纹的 64 位小写十六进制字符串。
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3())
    }

    /// 复用缓冲区 `out` 写入内部状态指纹的 64 位小写十六进制字符串。
    pub fn state_digest_hex_into(&self, out: &mut String) {
        let digest = self.state_digest_blake3();
        write_hex_32_into(out, &digest);
    }
}

impl Default for NarrativeCheckpointReviewViewModel {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_required_locale(raw: &str) -> Result<String, NarrativeCheckpointReviewError> {
    let normalized = normalize_locale_tag_canonical(raw);
    if normalized.is_empty()
        || !normalized
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(NarrativeCheckpointReviewError::InvalidLocaleTag {
            locale_tag: raw.to_owned(),
        });
    }
    Ok(normalized)
}

fn signed_tick_delta(from_tick: u64, to_tick: u64) -> i64 {
    if to_tick >= from_tick {
        i64::try_from(to_tick - from_tick).unwrap_or(i64::MAX)
    } else {
        let diff = from_tick - to_tick;
        i64::try_from(diff).map_or(i64::MIN, |v| -v)
    }
}

fn compute_rollback_impact(
    target: &NormalizedCheckpoint,
    active_cp: Option<&NormalizedCheckpoint>,
) -> NarrativeCheckpointRollbackImpactView {
    let mut blocking_reasons = Vec::new();
    let mut warnings = Vec::new();

    if target.is_active {
        blocking_reasons.push(String::from("E_ROLLBACK_TARGET_IS_ACTIVE"));
    }
    if target.tx_status.is_rollback_blocked() {
        blocking_reasons.push(String::from("E_ROLLBACK_TARGET_ANOMALOUS"));
    }
    if !target.digest_verified {
        blocking_reasons.push(String::from("E_ROLLBACK_TARGET_DIGEST_UNVERIFIED"));
    }

    let unresolved_orphans = target
        .orphan_audits
        .iter()
        .filter(|a| a.resolved_node_id.is_none())
        .count();
    if unresolved_orphans > 0 {
        warnings.push(format!(
            "W_TARGET_HAS_UNRESOLVED_ORPHAN_ANCHORS:{unresolved_orphans}"
        ));
    }
    if target.tx_status == NarrativeCheckpointTxStatus::PendingConfirmation {
        warnings.push(String::from("W_TARGET_TX_PENDING_CONFIRMATION"));
    }

    let (
        from_active_checkpoint_id,
        from_active_generation,
        sim_tick_delta,
        sim_tick_regresses,
        locale_will_change,
        locale_bundle_will_change,
        policy_will_change,
        added_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        affected_anchor_keys,
    ) = match active_cp {
        Some(active) => {
            let diff = compute_version_diff(active, target);
            let regresses = target.sim_tick < active.sim_tick;
            if regresses {
                warnings.push(String::from("W_SIM_TICK_REGRESSION"));
            }
            if diff.locale_changed {
                warnings.push(String::from("W_ACTIVE_LOCALE_CHANGE"));
            }
            if diff.locale_bundle_changed {
                warnings.push(String::from("W_LOCALE_BUNDLE_CHANGE"));
            }
            if diff.removed_anchor_count > 0 {
                warnings.push(format!(
                    "W_ACTIVE_ANCHORS_REMOVED:{}",
                    diff.removed_anchor_count
                ));
            }
            let keys: Vec<String> = diff
                .anchor_diffs
                .iter()
                .map(|d| d.anchor_key.clone())
                .collect();
            (
                Some(active.checkpoint_id.clone()),
                Some(active.generation),
                diff.sim_tick_delta,
                regresses,
                diff.locale_changed,
                diff.locale_bundle_changed,
                diff.policy_changed,
                diff.added_anchor_count,
                diff.removed_anchor_count,
                diff.modified_anchor_count,
                keys,
            )
        }
        None => (
            None,
            None,
            0,
            false,
            false,
            false,
            false,
            0,
            0,
            0,
            Vec::new(),
        ),
    };

    let affected_anchor_count = added_anchor_count
        .saturating_add(removed_anchor_count)
        .saturating_add(modified_anchor_count);

    let is_executable = blocking_reasons.is_empty();
    let risk = if !is_executable {
        NarrativeCheckpointImpactRisk::Blocked
    } else if removed_anchor_count > 0
        || modified_anchor_count >= 2
        || unresolved_orphans > 0
        || target.tx_status == NarrativeCheckpointTxStatus::PendingConfirmation
    {
        NarrativeCheckpointImpactRisk::High
    } else if modified_anchor_count > 0
        || added_anchor_count > 0
        || locale_will_change
        || locale_bundle_will_change
        || policy_will_change
        || sim_tick_regresses
    {
        NarrativeCheckpointImpactRisk::Medium
    } else {
        NarrativeCheckpointImpactRisk::Low
    };

    let mut impact = NarrativeCheckpointRollbackImpactView {
        target_checkpoint_id: target.checkpoint_id.clone(),
        target_generation: target.generation,
        from_active_checkpoint_id,
        from_active_generation,
        risk,
        is_executable,
        sim_tick_regresses,
        sim_tick_delta,
        locale_will_change,
        locale_bundle_will_change,
        policy_will_change,
        affected_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        added_anchor_count,
        affected_anchor_keys,
        blocking_reasons,
        warnings,
        impact_digest_blake3: [0u8; 32],
    };
    impact.impact_digest_blake3 = compute_impact_view_digest(&impact);
    impact
}

fn project_timeline_item(
    cp: &NormalizedCheckpoint,
    active_cp: Option<&NormalizedCheckpoint>,
    selected_checkpoint_id: Option<&str>,
    baseline_checkpoint_id: Option<&str>,
) -> NarrativeCheckpointTimelineItemView {
    let is_selected = selected_checkpoint_id == Some(cp.checkpoint_id.as_str());
    let is_baseline = baseline_checkpoint_id == Some(cp.checkpoint_id.as_str());
    let impact = compute_rollback_impact(cp, active_cp);

    let anchors: Vec<NarrativeCheckpointAnchorView> = cp.anchors.values().cloned().collect();
    let anchor_count = u32::try_from(anchors.len()).unwrap_or(u32::MAX);
    let total_visit_count = anchors
        .iter()
        .fold(0u64, |acc, a| acc.saturating_add(a.visit_count));
    let orphan_audit_count = u32::try_from(cp.orphan_audits.len()).unwrap_or(u32::MAX);
    let unresolved_orphan_count = u32::try_from(
        cp.orphan_audits
            .iter()
            .filter(|a| a.resolved_node_id.is_none())
            .count(),
    )
    .unwrap_or(u32::MAX);

    let mut item = NarrativeCheckpointTimelineItemView {
        checkpoint_id: cp.checkpoint_id.clone(),
        generation: cp.generation,
        sim_tick: cp.sim_tick,
        tx_status: cp.tx_status,
        is_active: cp.is_active,
        is_selected,
        is_baseline,
        active_locale: cp.active_locale.clone(),
        locale_bundle_blake3_hex: cp.locale_bundle_blake3_hex.clone(),
        orphan_policy: cp.orphan_policy,
        content_blake3_hex: cp.content_blake3_hex.clone(),
        digest_verified: cp.digest_verified,
        restored_from_generation: cp.restored_from_generation,
        label: cp.label.clone(),
        tags: cp.tags.iter().cloned().collect(),
        anchor_count,
        total_visit_count,
        orphan_audit_count,
        unresolved_orphan_count,
        rollback_risk: impact.risk,
        rollback_eligible: impact.is_executable,
        anchors,
        orphan_audits: cp.orphan_audits.clone(),
        item_digest_blake3: [0u8; 32],
    };
    item.item_digest_blake3 = compute_item_view_digest(&item);
    item
}

fn compute_version_diff(
    baseline: &NormalizedCheckpoint,
    target: &NormalizedCheckpoint,
) -> NarrativeCheckpointVersionDiffView {
    let mut all_keys = BTreeSet::new();
    for key in baseline.anchors.keys() {
        all_keys.insert(key);
    }
    for key in target.anchors.keys() {
        all_keys.insert(key);
    }

    let mut anchor_diffs = Vec::new();
    let mut added_anchor_count = 0u32;
    let mut removed_anchor_count = 0u32;
    let mut modified_anchor_count = 0u32;
    let mut unchanged_anchor_count = 0u32;

    for key in all_keys {
        match (baseline.anchors.get(key), target.anchors.get(key)) {
            (None, Some(t)) => {
                added_anchor_count += 1;
                anchor_diffs.push(NarrativeCheckpointAnchorDiffView {
                    anchor_key: t.anchor_key.clone(),
                    change_kind: NarrativeCheckpointAnchorChangeKind::Added,
                    baseline_graph_id: None,
                    target_graph_id: Some(t.graph_id.clone()),
                    baseline_node_id: None,
                    target_node_id: Some(t.node_id.clone()),
                    baseline_visit_count: None,
                    target_visit_count: Some(t.visit_count),
                });
            }
            (Some(b), None) => {
                removed_anchor_count += 1;
                anchor_diffs.push(NarrativeCheckpointAnchorDiffView {
                    anchor_key: b.anchor_key.clone(),
                    change_kind: NarrativeCheckpointAnchorChangeKind::Removed,
                    baseline_graph_id: Some(b.graph_id.clone()),
                    target_graph_id: None,
                    baseline_node_id: Some(b.node_id.clone()),
                    target_node_id: None,
                    baseline_visit_count: Some(b.visit_count),
                    target_visit_count: None,
                });
            }
            (Some(b), Some(t)) => {
                if b.graph_id != t.graph_id
                    || b.node_id != t.node_id
                    || b.visit_count != t.visit_count
                {
                    modified_anchor_count += 1;
                    anchor_diffs.push(NarrativeCheckpointAnchorDiffView {
                        anchor_key: t.anchor_key.clone(),
                        change_kind: NarrativeCheckpointAnchorChangeKind::Modified,
                        baseline_graph_id: Some(b.graph_id.clone()),
                        target_graph_id: Some(t.graph_id.clone()),
                        baseline_node_id: Some(b.node_id.clone()),
                        target_node_id: Some(t.node_id.clone()),
                        baseline_visit_count: Some(b.visit_count),
                        target_visit_count: Some(t.visit_count),
                    });
                } else {
                    unchanged_anchor_count += 1;
                }
            }
            (None, None) => {}
        }
    }

    let added_tags: Vec<String> = target.tags.difference(&baseline.tags).cloned().collect();
    let removed_tags: Vec<String> = baseline.tags.difference(&target.tags).cloned().collect();

    let mut diff = NarrativeCheckpointVersionDiffView {
        baseline_checkpoint_id: baseline.checkpoint_id.clone(),
        target_checkpoint_id: target.checkpoint_id.clone(),
        baseline_generation: baseline.generation,
        target_generation: target.generation,
        sim_tick_delta: signed_tick_delta(baseline.sim_tick, target.sim_tick),
        locale_changed: baseline.active_locale != target.active_locale,
        baseline_locale: baseline.active_locale.clone(),
        target_locale: target.active_locale.clone(),
        locale_bundle_changed: baseline.locale_bundle_blake3_hex != target.locale_bundle_blake3_hex,
        policy_changed: baseline.orphan_policy != target.orphan_policy,
        added_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        unchanged_anchor_count,
        added_tags,
        removed_tags,
        anchor_diffs,
        diff_digest_blake3: [0u8; 32],
    };
    diff.diff_digest_blake3 = compute_diff_view_digest(&diff);
    diff
}

fn item_matches_filter(
    item: &NarrativeCheckpointTimelineItemView,
    filter: &NarrativeCheckpointReviewFilter,
    keyword_lower: &str,
) -> bool {
    if let Some(status) = filter.tx_status
        && item.tx_status != status
    {
        return false;
    }
    if let Some(ref loc) = filter.locale_tag
        && item.active_locale != *loc
    {
        return false;
    }
    if let Some(risk) = filter.rollback_risk
        && item.rollback_risk != risk
    {
        return false;
    }
    if filter.only_rollback_eligible && !item.rollback_eligible {
        return false;
    }
    if filter.only_anomalous_or_unverified
        && item.tx_status != NarrativeCheckpointTxStatus::Anomalous
        && item.digest_verified
    {
        return false;
    }
    if keyword_lower.is_empty() {
        return true;
    }
    item.checkpoint_id
        .to_ascii_lowercase()
        .contains(keyword_lower)
        || item.label.to_ascii_lowercase().contains(keyword_lower)
        || item
            .active_locale
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || item
            .content_blake3_hex
            .to_ascii_lowercase()
            .contains(keyword_lower)
        || item
            .tags
            .iter()
            .any(|t| t.to_ascii_lowercase().contains(keyword_lower))
        || item.anchors.iter().any(|a| {
            a.anchor_key.to_ascii_lowercase().contains(keyword_lower)
                || a.graph_id.to_ascii_lowercase().contains(keyword_lower)
                || a.node_id.to_ascii_lowercase().contains(keyword_lower)
        })
        || item.orphan_audits.iter().any(|o| {
            o.anchor_key.to_ascii_lowercase().contains(keyword_lower)
                || o.reason.to_ascii_lowercase().contains(keyword_lower)
        })
}

fn sort_timeline_items(
    items: &mut [NarrativeCheckpointTimelineItemView],
    sort_order: NarrativeCheckpointReviewSortOrder,
) {
    items.sort_by(|a, b| match sort_order {
        NarrativeCheckpointReviewSortOrder::GenerationDescThenIdAsc => b
            .generation
            .cmp(&a.generation)
            .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id)),
        NarrativeCheckpointReviewSortOrder::GenerationAscThenIdAsc => a
            .generation
            .cmp(&b.generation)
            .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id)),
        NarrativeCheckpointReviewSortOrder::SimTickDescThenGenerationDesc => b
            .sim_tick
            .cmp(&a.sim_tick)
            .then_with(|| b.generation.cmp(&a.generation))
            .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id)),
        NarrativeCheckpointReviewSortOrder::TxStatusAscThenGenerationDesc => a
            .tx_status
            .cmp(&b.tx_status)
            .then_with(|| b.generation.cmp(&a.generation))
            .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id)),
        NarrativeCheckpointReviewSortOrder::RiskDescThenGenerationDesc => b
            .rollback_risk
            .cmp(&a.rollback_risk)
            .then_with(|| b.generation.cmp(&a.generation))
            .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id)),
        NarrativeCheckpointReviewSortOrder::AnchorCountDescThenGenerationDesc => b
            .anchor_count
            .cmp(&a.anchor_count)
            .then_with(|| b.generation.cmp(&a.generation))
            .then_with(|| a.checkpoint_id.cmp(&b.checkpoint_id)),
    });
}

fn write_opt_str_hash(h: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            h.write_bool(true);
            h.write_str(text);
        }
        None => h.write_bool(false),
    }
}

fn write_opt_u32_hash(h: &mut Blake3Hasher, value: Option<u32>) {
    match value {
        Some(num) => {
            h.write_bool(true);
            h.write_u32(num);
        }
        None => h.write_bool(false),
    }
}

fn write_opt_u64_hash(h: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(num) => {
            h.write_bool(true);
            h.write_u64(num);
        }
        None => h.write_bool(false),
    }
}

fn write_i64_hash(h: &mut Blake3Hasher, value: i64) {
    h.write_bytes(&value.to_le_bytes());
}

fn write_filter_hash(h: &mut Blake3Hasher, filter: &NarrativeCheckpointReviewFilter) {
    write_opt_u32_hash(
        h,
        filter
            .tx_status
            .map(NarrativeCheckpointTxStatus::discriminant),
    );
    write_opt_str_hash(h, filter.locale_tag.as_deref());
    write_opt_u32_hash(
        h,
        filter
            .rollback_risk
            .map(NarrativeCheckpointImpactRisk::discriminant),
    );
    h.write_bool(filter.only_rollback_eligible);
    h.write_bool(filter.only_anomalous_or_unverified);
    h.write_str(&filter.keyword);
}

fn write_anchor_hash(h: &mut Blake3Hasher, anchor: &NarrativeCheckpointAnchorView) {
    h.write_str(&anchor.anchor_key);
    h.write_str(&anchor.graph_id);
    h.write_str(&anchor.node_id);
    h.write_u64(anchor.visit_count);
}

fn write_orphan_audit_hash(h: &mut Blake3Hasher, audit: &NarrativeCheckpointOrphanAuditView) {
    h.write_str(&audit.anchor_key);
    h.write_str(&audit.previous_graph_id);
    h.write_str(&audit.previous_node_id);
    write_opt_str_hash(h, audit.resolved_node_id.as_deref());
    h.write_u32(audit.policy_applied.discriminant());
    h.write_str(&audit.reason);
}

fn compute_item_view_digest(item: &NarrativeCheckpointTimelineItemView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(NARRATIVE_CHECKPOINT_REVIEW_ITEM_DIGEST_DOMAIN);
    h.write_u32(NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION);
    h.write_str(&item.checkpoint_id);
    h.write_u64(item.generation);
    h.write_u64(item.sim_tick);
    h.write_u32(item.tx_status.discriminant());
    h.write_bool(item.is_active);
    h.write_bool(item.is_selected);
    h.write_bool(item.is_baseline);
    h.write_str(&item.active_locale);
    h.write_str(&item.locale_bundle_blake3_hex);
    h.write_u32(item.orphan_policy.discriminant());
    h.write_str(&item.content_blake3_hex);
    h.write_bool(item.digest_verified);
    write_opt_u64_hash(&mut h, item.restored_from_generation);
    h.write_str(&item.label);
    h.write_u64(item.tags.len() as u64);
    for tag in &item.tags {
        h.write_str(tag);
    }
    h.write_u32(item.anchor_count);
    h.write_u64(item.total_visit_count);
    h.write_u32(item.orphan_audit_count);
    h.write_u32(item.unresolved_orphan_count);
    h.write_u32(item.rollback_risk.discriminant());
    h.write_bool(item.rollback_eligible);
    h.write_u64(item.anchors.len() as u64);
    for anchor in &item.anchors {
        write_anchor_hash(&mut h, anchor);
    }
    h.write_u64(item.orphan_audits.len() as u64);
    for audit in &item.orphan_audits {
        write_orphan_audit_hash(&mut h, audit);
    }
    h.finalize()
}

fn compute_diff_view_digest(diff: &NarrativeCheckpointVersionDiffView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(NARRATIVE_CHECKPOINT_REVIEW_DIFF_DIGEST_DOMAIN);
    h.write_u32(NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION);
    h.write_str(&diff.baseline_checkpoint_id);
    h.write_str(&diff.target_checkpoint_id);
    h.write_u64(diff.baseline_generation);
    h.write_u64(diff.target_generation);
    write_i64_hash(&mut h, diff.sim_tick_delta);
    h.write_bool(diff.locale_changed);
    h.write_str(&diff.baseline_locale);
    h.write_str(&diff.target_locale);
    h.write_bool(diff.locale_bundle_changed);
    h.write_bool(diff.policy_changed);
    h.write_u32(diff.added_anchor_count);
    h.write_u32(diff.removed_anchor_count);
    h.write_u32(diff.modified_anchor_count);
    h.write_u32(diff.unchanged_anchor_count);
    h.write_u64(diff.added_tags.len() as u64);
    for tag in &diff.added_tags {
        h.write_str(tag);
    }
    h.write_u64(diff.removed_tags.len() as u64);
    for tag in &diff.removed_tags {
        h.write_str(tag);
    }
    h.write_u64(diff.anchor_diffs.len() as u64);
    for entry in &diff.anchor_diffs {
        h.write_str(&entry.anchor_key);
        h.write_u32(entry.change_kind.discriminant());
        write_opt_str_hash(&mut h, entry.baseline_graph_id.as_deref());
        write_opt_str_hash(&mut h, entry.target_graph_id.as_deref());
        write_opt_str_hash(&mut h, entry.baseline_node_id.as_deref());
        write_opt_str_hash(&mut h, entry.target_node_id.as_deref());
        write_opt_u64_hash(&mut h, entry.baseline_visit_count);
        write_opt_u64_hash(&mut h, entry.target_visit_count);
    }
    h.finalize()
}

fn compute_impact_view_digest(impact: &NarrativeCheckpointRollbackImpactView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(NARRATIVE_CHECKPOINT_REVIEW_IMPACT_DIGEST_DOMAIN);
    h.write_u32(NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION);
    h.write_str(&impact.target_checkpoint_id);
    h.write_u64(impact.target_generation);
    write_opt_str_hash(&mut h, impact.from_active_checkpoint_id.as_deref());
    write_opt_u64_hash(&mut h, impact.from_active_generation);
    h.write_u32(impact.risk.discriminant());
    h.write_bool(impact.is_executable);
    h.write_bool(impact.sim_tick_regresses);
    write_i64_hash(&mut h, impact.sim_tick_delta);
    h.write_bool(impact.locale_will_change);
    h.write_bool(impact.locale_bundle_will_change);
    h.write_bool(impact.policy_will_change);
    h.write_u32(impact.affected_anchor_count);
    h.write_u32(impact.removed_anchor_count);
    h.write_u32(impact.modified_anchor_count);
    h.write_u32(impact.added_anchor_count);
    h.write_u64(impact.affected_anchor_keys.len() as u64);
    for key in &impact.affected_anchor_keys {
        h.write_str(key);
    }
    h.write_u64(impact.blocking_reasons.len() as u64);
    for reason in &impact.blocking_reasons {
        h.write_str(reason);
    }
    h.write_u64(impact.warnings.len() as u64);
    for warn in &impact.warnings {
        h.write_str(warn);
    }
    h.finalize()
}

fn compute_view_digest(view: &NarrativeCheckpointReviewView) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.write_str(NARRATIVE_CHECKPOINT_REVIEW_VIEW_DIGEST_DOMAIN);
    h.write_u32(view.schema_version);
    h.write_u64(view.view_revision);
    write_opt_str_hash(&mut h, view.active_checkpoint_id.as_deref());
    write_opt_str_hash(&mut h, view.selected_checkpoint_id.as_deref());
    write_opt_str_hash(&mut h, view.baseline_checkpoint_id.as_deref());
    write_filter_hash(&mut h, &view.filter);
    h.write_u32(view.sort_order.discriminant());

    h.write_u32(view.summary.total_checkpoints);
    h.write_u32(view.summary.visible_checkpoints);
    write_opt_str_hash(&mut h, view.summary.active_checkpoint_id.as_deref());
    write_opt_u64_hash(&mut h, view.summary.active_generation);
    h.write_u32(view.summary.pending_confirmation_count);
    h.write_u32(view.summary.committed_count);
    h.write_u32(view.summary.rolled_back_count);
    h.write_u32(view.summary.anomalous_count);
    h.write_u32(view.summary.verified_digest_count);
    h.write_u32(view.summary.unverified_digest_count);
    h.write_u32(view.summary.rollback_eligible_count);
    h.write_u64(view.summary.counts_by_status.len() as u64);
    for (&status, &count) in &view.summary.counts_by_status {
        h.write_u32(status.discriminant());
        h.write_u32(count);
    }
    h.write_u64(view.summary.counts_by_risk.len() as u64);
    for (&risk, &count) in &view.summary.counts_by_risk {
        h.write_u32(risk.discriminant());
        h.write_u32(count);
    }
    h.write_u32(view.summary.overall_verdict.discriminant());

    h.write_u64(view.timeline.len() as u64);
    for item in &view.timeline {
        h.write_bytes(&item.item_digest_blake3);
    }

    match &view.version_diff {
        Some(diff) => {
            h.write_bool(true);
            h.write_bytes(&diff.diff_digest_blake3);
        }
        None => h.write_bool(false),
    }

    match &view.rollback_impact {
        Some(impact) => {
            h.write_bool(true);
            h.write_bytes(&impact.impact_digest_blake3);
        }
        None => h.write_bool(false),
    }

    h.write_u32(view.rollback_review.phase.discriminant());
    write_opt_str_hash(&mut h, view.rollback_review.target_checkpoint_id.as_deref());
    write_opt_u64_hash(&mut h, view.rollback_review.target_generation);
    write_opt_str_hash(
        &mut h,
        view.rollback_review.confirmation_token_hex.as_deref(),
    );
    write_opt_str_hash(&mut h, view.rollback_review.review_reason_code.as_deref());
    write_opt_str_hash(&mut h, view.rollback_review.impact_digest_hex.as_deref());

    h.finalize()
}

fn write_intent_hash(h: &mut Blake3Hasher, intent: &NarrativeCheckpointReviewIntent) {
    match intent {
        NarrativeCheckpointReviewIntent::CheckpointSelected {
            previous_checkpoint_id,
            current_checkpoint_id,
        } => {
            h.write_u32(1);
            write_opt_str_hash(h, previous_checkpoint_id.as_deref());
            write_opt_str_hash(h, current_checkpoint_id.as_deref());
        }
        NarrativeCheckpointReviewIntent::ComparisonBaselineUpdated {
            previous_baseline_id,
            current_baseline_id,
        } => {
            h.write_u32(2);
            write_opt_str_hash(h, previous_baseline_id.as_deref());
            write_opt_str_hash(h, current_baseline_id.as_deref());
        }
        NarrativeCheckpointReviewIntent::FilterUpdated => {
            h.write_u32(3);
        }
        NarrativeCheckpointReviewIntent::SortOrderUpdated { sort_order } => {
            h.write_u32(4);
            h.write_u32(sort_order.discriminant());
        }
        NarrativeCheckpointReviewIntent::RollbackImpactPreviewed {
            target_checkpoint_id,
            target_generation,
            risk,
            is_executable,
            impact_digest_blake3,
        } => {
            h.write_u32(5);
            h.write_str(target_checkpoint_id);
            h.write_u64(*target_generation);
            h.write_u32(risk.discriminant());
            h.write_bool(*is_executable);
            h.write_bytes(impact_digest_blake3);
        }
        NarrativeCheckpointReviewIntent::RollbackConfirmationArmed {
            target_checkpoint_id,
            target_generation,
            confirmation_token_hex,
            reason_code,
            impact_digest_blake3,
        } => {
            h.write_u32(6);
            h.write_str(target_checkpoint_id);
            h.write_u64(*target_generation);
            h.write_str(confirmation_token_hex);
            h.write_str(reason_code);
            h.write_bytes(impact_digest_blake3);
        }
        NarrativeCheckpointReviewIntent::RollbackConfirmed {
            target_checkpoint_id,
            target_generation,
            from_active_checkpoint_id,
            item_digest_blake3,
            impact_digest_blake3,
            confirmation_token_hex,
            reason_code,
        } => {
            h.write_u32(7);
            h.write_str(target_checkpoint_id);
            h.write_u64(*target_generation);
            write_opt_str_hash(h, from_active_checkpoint_id.as_deref());
            h.write_bytes(item_digest_blake3);
            h.write_bytes(impact_digest_blake3);
            h.write_str(confirmation_token_hex);
            h.write_str(reason_code);
        }
        NarrativeCheckpointReviewIntent::RollbackReviewCancelled {
            previous_target_checkpoint_id,
        } => {
            h.write_u32(8);
            write_opt_str_hash(h, previous_target_checkpoint_id.as_deref());
        }
        NarrativeCheckpointReviewIntent::RollbackReviewReset => {
            h.write_u32(9);
        }
        NarrativeCheckpointReviewIntent::TransactionConfirmed {
            checkpoint_id,
            generation,
            item_digest_blake3,
        } => {
            h.write_u32(10);
            h.write_str(checkpoint_id);
            h.write_u64(*generation);
            h.write_bytes(item_digest_blake3);
        }
    }
}

/// 将 [`NarrativeCheckpointReviewView`] 格式化为只读确定性 LF 换行诊断摘要文本。
#[must_use]
pub fn format_narrative_checkpoint_review_summary(view: &NarrativeCheckpointReviewView) -> String {
    let mut out = String::new();
    format_narrative_checkpoint_review_summary_into(view, &mut out);
    out
}

/// 将 [`NarrativeCheckpointReviewView`] 写入复用缓冲区 `out`（清空后输出只读确定性 LF 摘要）。
pub fn format_narrative_checkpoint_review_summary_into(
    view: &NarrativeCheckpointReviewView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "Narrative Checkpoint Review Summary (schema_v{}, rev={})",
        view.schema_version, view.view_revision
    );
    let _ = writeln!(
        out,
        "verdict={} total={} visible={} active={} active_gen={}",
        view.summary.overall_verdict.as_str(),
        view.summary.total_checkpoints,
        view.summary.visible_checkpoints,
        view.summary
            .active_checkpoint_id
            .as_deref()
            .unwrap_or("none"),
        view.summary
            .active_generation
            .map_or_else(|| String::from("none"), |g| g.to_string())
    );
    let _ = writeln!(
        out,
        "status: pending={} committed={} rolled_back={} anomalous={} verified={} unverified={} rollback_eligible={}",
        view.summary.pending_confirmation_count,
        view.summary.committed_count,
        view.summary.rolled_back_count,
        view.summary.anomalous_count,
        view.summary.verified_digest_count,
        view.summary.unverified_digest_count,
        view.summary.rollback_eligible_count
    );
    let _ = writeln!(
        out,
        "review_state: phase={} target={} reason={}",
        view.rollback_review.phase.as_str(),
        view.rollback_review
            .target_checkpoint_id
            .as_deref()
            .unwrap_or("none"),
        view.rollback_review
            .review_reason_code
            .as_deref()
            .unwrap_or("none")
    );
    if let Some(ref impact) = view.rollback_impact {
        let _ = writeln!(
            out,
            "rollback_impact: target={} gen={} risk={} executable={} affected_anchors={} tick_delta={}",
            impact.target_checkpoint_id,
            impact.target_generation,
            impact.risk.as_str(),
            impact.is_executable,
            impact.affected_anchor_count,
            impact.sim_tick_delta
        );
    }
    let _ = writeln!(out, "digest_blake3={}", view.digest_hex());
}

/// 将 [`NarrativeCheckpointReviewView`] 格式化为确定性 LF 换行规范 JSON 字符串。
#[must_use]
pub fn format_narrative_checkpoint_review_view_json(
    view: &NarrativeCheckpointReviewView,
) -> String {
    let mut out = String::new();
    format_narrative_checkpoint_review_view_json_into(view, &mut out);
    out
}

/// 将 [`NarrativeCheckpointReviewView`] 写入复用缓冲区 `out`（清空后输出确定性 LF JSON）。
pub fn format_narrative_checkpoint_review_view_json_into(
    view: &NarrativeCheckpointReviewView,
    out: &mut String,
) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("  \"view_revision\": ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("  \"active_checkpoint_id\": ");
    push_json_opt_str(out, view.active_checkpoint_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"selected_checkpoint_id\": ");
    push_json_opt_str(out, view.selected_checkpoint_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"baseline_checkpoint_id\": ");
    push_json_opt_str(out, view.baseline_checkpoint_id.as_deref());
    out.push_str(",\n");

    out.push_str("  \"sort_order\": ");
    push_json_str(out, view.sort_order.as_str());
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("  \"filter\": {\n");
    out.push_str("    \"tx_status\": ");
    push_json_opt_str(
        out,
        view.filter
            .tx_status
            .map(NarrativeCheckpointTxStatus::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"locale_tag\": ");
    push_json_opt_str(out, view.filter.locale_tag.as_deref());
    out.push_str(",\n");
    out.push_str("    \"rollback_risk\": ");
    push_json_opt_str(
        out,
        view.filter
            .rollback_risk
            .map(NarrativeCheckpointImpactRisk::as_str),
    );
    out.push_str(",\n");
    out.push_str("    \"only_rollback_eligible\": ");
    push_bool_into(out, view.filter.only_rollback_eligible);
    out.push_str(",\n");
    out.push_str("    \"only_anomalous_or_unverified\": ");
    push_bool_into(out, view.filter.only_anomalous_or_unverified);
    out.push_str(",\n");
    out.push_str("    \"keyword\": ");
    push_json_str(out, &view.filter.keyword);
    out.push_str("\n  },\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"total_checkpoints\": ");
    push_u32_into(out, view.summary.total_checkpoints);
    out.push_str(",\n");
    out.push_str("    \"visible_checkpoints\": ");
    push_u32_into(out, view.summary.visible_checkpoints);
    out.push_str(",\n");
    out.push_str("    \"active_checkpoint_id\": ");
    push_json_opt_str(out, view.summary.active_checkpoint_id.as_deref());
    out.push_str(",\n");
    out.push_str("    \"active_generation\": ");
    push_json_opt_u64(out, view.summary.active_generation);
    out.push_str(",\n");
    out.push_str("    \"pending_confirmation_count\": ");
    push_u32_into(out, view.summary.pending_confirmation_count);
    out.push_str(",\n");
    out.push_str("    \"committed_count\": ");
    push_u32_into(out, view.summary.committed_count);
    out.push_str(",\n");
    out.push_str("    \"rolled_back_count\": ");
    push_u32_into(out, view.summary.rolled_back_count);
    out.push_str(",\n");
    out.push_str("    \"anomalous_count\": ");
    push_u32_into(out, view.summary.anomalous_count);
    out.push_str(",\n");
    out.push_str("    \"verified_digest_count\": ");
    push_u32_into(out, view.summary.verified_digest_count);
    out.push_str(",\n");
    out.push_str("    \"unverified_digest_count\": ");
    push_u32_into(out, view.summary.unverified_digest_count);
    out.push_str(",\n");
    out.push_str("    \"rollback_eligible_count\": ");
    push_u32_into(out, view.summary.rollback_eligible_count);
    out.push_str(",\n");
    out.push_str("    \"counts_by_status\": ");
    push_status_counts_json(out, &view.summary.counts_by_status);
    out.push_str(",\n");
    out.push_str("    \"counts_by_risk\": ");
    push_risk_counts_json(out, &view.summary.counts_by_risk);
    out.push_str(",\n");
    out.push_str("    \"overall_verdict\": ");
    push_json_str(out, view.summary.overall_verdict.as_str());
    out.push_str("\n  },\n");

    out.push_str("  \"timeline\": [");
    if !view.timeline.is_empty() {
        out.push('\n');
        for (idx, item) in view.timeline.iter().enumerate() {
            push_json_timeline_item(out, item);
            if idx + 1 < view.timeline.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"version_diff\": ");
    match &view.version_diff {
        None => out.push_str("null,\n"),
        Some(diff) => {
            push_json_diff(out, diff);
            out.push_str(",\n");
        }
    }

    out.push_str("  \"rollback_impact\": ");
    match &view.rollback_impact {
        None => out.push_str("null,\n"),
        Some(impact) => {
            push_json_impact(out, impact);
            out.push_str(",\n");
        }
    }

    out.push_str("  \"rollback_review\": {\n");
    out.push_str("    \"phase\": ");
    push_json_str(out, view.rollback_review.phase.as_str());
    out.push_str(",\n");
    out.push_str("    \"target_checkpoint_id\": ");
    push_json_opt_str(out, view.rollback_review.target_checkpoint_id.as_deref());
    out.push_str(",\n");
    out.push_str("    \"target_generation\": ");
    push_json_opt_u64(out, view.rollback_review.target_generation);
    out.push_str(",\n");
    out.push_str("    \"confirmation_token_hex\": ");
    push_json_opt_str(out, view.rollback_review.confirmation_token_hex.as_deref());
    out.push_str(",\n");
    out.push_str("    \"review_reason_code\": ");
    push_json_opt_str(out, view.rollback_review.review_reason_code.as_deref());
    out.push_str(",\n");
    out.push_str("    \"impact_digest_hex\": ");
    push_json_opt_str(out, view.rollback_review.impact_digest_hex.as_deref());
    out.push_str("\n  }\n}\n");
}

fn push_json_timeline_item(out: &mut String, item: &NarrativeCheckpointTimelineItemView) {
    out.push_str("    {\n");
    out.push_str("      \"checkpoint_id\": ");
    push_json_str(out, &item.checkpoint_id);
    out.push_str(",\n");
    out.push_str("      \"generation\": ");
    push_u64_into(out, item.generation);
    out.push_str(",\n");
    out.push_str("      \"sim_tick\": ");
    push_u64_into(out, item.sim_tick);
    out.push_str(",\n");
    out.push_str("      \"tx_status\": ");
    push_json_str(out, item.tx_status.as_str());
    out.push_str(",\n");
    out.push_str("      \"is_active\": ");
    push_bool_into(out, item.is_active);
    out.push_str(",\n");
    out.push_str("      \"is_selected\": ");
    push_bool_into(out, item.is_selected);
    out.push_str(",\n");
    out.push_str("      \"is_baseline\": ");
    push_bool_into(out, item.is_baseline);
    out.push_str(",\n");
    out.push_str("      \"active_locale\": ");
    push_json_str(out, &item.active_locale);
    out.push_str(",\n");
    out.push_str("      \"locale_bundle_blake3_hex\": ");
    push_json_str(out, &item.locale_bundle_blake3_hex);
    out.push_str(",\n");
    out.push_str("      \"orphan_policy\": ");
    push_json_str(out, item.orphan_policy.as_str());
    out.push_str(",\n");
    out.push_str("      \"content_blake3_hex\": ");
    push_json_str(out, &item.content_blake3_hex);
    out.push_str(",\n");
    out.push_str("      \"digest_verified\": ");
    push_bool_into(out, item.digest_verified);
    out.push_str(",\n");
    out.push_str("      \"restored_from_generation\": ");
    push_json_opt_u64(out, item.restored_from_generation);
    out.push_str(",\n");
    out.push_str("      \"label\": ");
    push_json_str(out, &item.label);
    out.push_str(",\n");
    out.push_str("      \"tags\": ");
    push_json_str_list(out, &item.tags);
    out.push_str(",\n");
    out.push_str("      \"anchor_count\": ");
    push_u32_into(out, item.anchor_count);
    out.push_str(",\n");
    out.push_str("      \"total_visit_count\": ");
    push_u64_into(out, item.total_visit_count);
    out.push_str(",\n");
    out.push_str("      \"orphan_audit_count\": ");
    push_u32_into(out, item.orphan_audit_count);
    out.push_str(",\n");
    out.push_str("      \"unresolved_orphan_count\": ");
    push_u32_into(out, item.unresolved_orphan_count);
    out.push_str(",\n");
    out.push_str("      \"rollback_risk\": ");
    push_json_str(out, item.rollback_risk.as_str());
    out.push_str(",\n");
    out.push_str("      \"rollback_eligible\": ");
    push_bool_into(out, item.rollback_eligible);
    out.push_str(",\n");
    out.push_str("      \"item_digest_blake3\": ");
    push_json_str(out, &item.item_digest_hex());
    out.push_str(",\n");

    out.push_str("      \"anchors\": [");
    if !item.anchors.is_empty() {
        out.push('\n');
        for (a_idx, anchor) in item.anchors.iter().enumerate() {
            out.push_str("        {\n");
            out.push_str("          \"anchor_key\": ");
            push_json_str(out, &anchor.anchor_key);
            out.push_str(",\n");
            out.push_str("          \"graph_id\": ");
            push_json_str(out, &anchor.graph_id);
            out.push_str(",\n");
            out.push_str("          \"node_id\": ");
            push_json_str(out, &anchor.node_id);
            out.push_str(",\n");
            out.push_str("          \"visit_count\": ");
            push_u64_into(out, anchor.visit_count);
            out.push_str("\n        }");
            if a_idx + 1 < item.anchors.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("      ");
    }
    out.push_str("],\n");

    out.push_str("      \"orphan_audits\": [");
    if !item.orphan_audits.is_empty() {
        out.push('\n');
        for (o_idx, audit) in item.orphan_audits.iter().enumerate() {
            out.push_str("        {\n");
            out.push_str("          \"anchor_key\": ");
            push_json_str(out, &audit.anchor_key);
            out.push_str(",\n");
            out.push_str("          \"previous_graph_id\": ");
            push_json_str(out, &audit.previous_graph_id);
            out.push_str(",\n");
            out.push_str("          \"previous_node_id\": ");
            push_json_str(out, &audit.previous_node_id);
            out.push_str(",\n");
            out.push_str("          \"resolved_node_id\": ");
            push_json_opt_str(out, audit.resolved_node_id.as_deref());
            out.push_str(",\n");
            out.push_str("          \"policy_applied\": ");
            push_json_str(out, audit.policy_applied.as_str());
            out.push_str(",\n");
            out.push_str("          \"reason\": ");
            push_json_str(out, &audit.reason);
            out.push_str("\n        }");
            if o_idx + 1 < item.orphan_audits.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("      ");
    }
    out.push_str("]\n    }");
}

fn push_json_diff(out: &mut String, diff: &NarrativeCheckpointVersionDiffView) {
    out.push_str("{\n");
    out.push_str("    \"baseline_checkpoint_id\": ");
    push_json_str(out, &diff.baseline_checkpoint_id);
    out.push_str(",\n");
    out.push_str("    \"target_checkpoint_id\": ");
    push_json_str(out, &diff.target_checkpoint_id);
    out.push_str(",\n");
    out.push_str("    \"baseline_generation\": ");
    push_u64_into(out, diff.baseline_generation);
    out.push_str(",\n");
    out.push_str("    \"target_generation\": ");
    push_u64_into(out, diff.target_generation);
    out.push_str(",\n");
    out.push_str("    \"sim_tick_delta\": ");
    push_i64_into(out, diff.sim_tick_delta);
    out.push_str(",\n");
    out.push_str("    \"locale_changed\": ");
    push_bool_into(out, diff.locale_changed);
    out.push_str(",\n");
    out.push_str("    \"baseline_locale\": ");
    push_json_str(out, &diff.baseline_locale);
    out.push_str(",\n");
    out.push_str("    \"target_locale\": ");
    push_json_str(out, &diff.target_locale);
    out.push_str(",\n");
    out.push_str("    \"locale_bundle_changed\": ");
    push_bool_into(out, diff.locale_bundle_changed);
    out.push_str(",\n");
    out.push_str("    \"policy_changed\": ");
    push_bool_into(out, diff.policy_changed);
    out.push_str(",\n");
    out.push_str("    \"added_anchor_count\": ");
    push_u32_into(out, diff.added_anchor_count);
    out.push_str(",\n");
    out.push_str("    \"removed_anchor_count\": ");
    push_u32_into(out, diff.removed_anchor_count);
    out.push_str(",\n");
    out.push_str("    \"modified_anchor_count\": ");
    push_u32_into(out, diff.modified_anchor_count);
    out.push_str(",\n");
    out.push_str("    \"unchanged_anchor_count\": ");
    push_u32_into(out, diff.unchanged_anchor_count);
    out.push_str(",\n");
    out.push_str("    \"added_tags\": ");
    push_json_str_list(out, &diff.added_tags);
    out.push_str(",\n");
    out.push_str("    \"removed_tags\": ");
    push_json_str_list(out, &diff.removed_tags);
    out.push_str(",\n");
    out.push_str("    \"diff_digest_blake3\": ");
    push_json_str(out, &diff.diff_digest_hex());
    out.push_str(",\n");
    out.push_str("    \"anchor_diffs\": [");
    if !diff.anchor_diffs.is_empty() {
        out.push('\n');
        for (idx, entry) in diff.anchor_diffs.iter().enumerate() {
            out.push_str("      {\n");
            out.push_str("        \"anchor_key\": ");
            push_json_str(out, &entry.anchor_key);
            out.push_str(",\n");
            out.push_str("        \"change_kind\": ");
            push_json_str(out, entry.change_kind.as_str());
            out.push_str(",\n");
            out.push_str("        \"baseline_graph_id\": ");
            push_json_opt_str(out, entry.baseline_graph_id.as_deref());
            out.push_str(",\n");
            out.push_str("        \"target_graph_id\": ");
            push_json_opt_str(out, entry.target_graph_id.as_deref());
            out.push_str(",\n");
            out.push_str("        \"baseline_node_id\": ");
            push_json_opt_str(out, entry.baseline_node_id.as_deref());
            out.push_str(",\n");
            out.push_str("        \"target_node_id\": ");
            push_json_opt_str(out, entry.target_node_id.as_deref());
            out.push_str(",\n");
            out.push_str("        \"baseline_visit_count\": ");
            push_json_opt_u64(out, entry.baseline_visit_count);
            out.push_str(",\n");
            out.push_str("        \"target_visit_count\": ");
            push_json_opt_u64(out, entry.target_visit_count);
            out.push_str("\n      }");
            if idx + 1 < diff.anchor_diffs.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("    ");
    }
    out.push_str("]\n  }");
}

fn push_json_impact(out: &mut String, impact: &NarrativeCheckpointRollbackImpactView) {
    out.push_str("{\n");
    out.push_str("    \"target_checkpoint_id\": ");
    push_json_str(out, &impact.target_checkpoint_id);
    out.push_str(",\n");
    out.push_str("    \"target_generation\": ");
    push_u64_into(out, impact.target_generation);
    out.push_str(",\n");
    out.push_str("    \"from_active_checkpoint_id\": ");
    push_json_opt_str(out, impact.from_active_checkpoint_id.as_deref());
    out.push_str(",\n");
    out.push_str("    \"from_active_generation\": ");
    push_json_opt_u64(out, impact.from_active_generation);
    out.push_str(",\n");
    out.push_str("    \"risk\": ");
    push_json_str(out, impact.risk.as_str());
    out.push_str(",\n");
    out.push_str("    \"is_executable\": ");
    push_bool_into(out, impact.is_executable);
    out.push_str(",\n");
    out.push_str("    \"sim_tick_regresses\": ");
    push_bool_into(out, impact.sim_tick_regresses);
    out.push_str(",\n");
    out.push_str("    \"sim_tick_delta\": ");
    push_i64_into(out, impact.sim_tick_delta);
    out.push_str(",\n");
    out.push_str("    \"locale_will_change\": ");
    push_bool_into(out, impact.locale_will_change);
    out.push_str(",\n");
    out.push_str("    \"locale_bundle_will_change\": ");
    push_bool_into(out, impact.locale_bundle_will_change);
    out.push_str(",\n");
    out.push_str("    \"policy_will_change\": ");
    push_bool_into(out, impact.policy_will_change);
    out.push_str(",\n");
    out.push_str("    \"affected_anchor_count\": ");
    push_u32_into(out, impact.affected_anchor_count);
    out.push_str(",\n");
    out.push_str("    \"removed_anchor_count\": ");
    push_u32_into(out, impact.removed_anchor_count);
    out.push_str(",\n");
    out.push_str("    \"modified_anchor_count\": ");
    push_u32_into(out, impact.modified_anchor_count);
    out.push_str(",\n");
    out.push_str("    \"added_anchor_count\": ");
    push_u32_into(out, impact.added_anchor_count);
    out.push_str(",\n");
    out.push_str("    \"affected_anchor_keys\": ");
    push_json_str_list(out, &impact.affected_anchor_keys);
    out.push_str(",\n");
    out.push_str("    \"blocking_reasons\": ");
    push_json_str_list(out, &impact.blocking_reasons);
    out.push_str(",\n");
    out.push_str("    \"warnings\": ");
    push_json_str_list(out, &impact.warnings);
    out.push_str(",\n");
    out.push_str("    \"impact_digest_blake3\": ");
    push_json_str(out, &impact.impact_digest_hex());
    out.push_str("\n  }");
}

/// 将 [`NarrativeCheckpointReviewView`] 格式化为确定性 LF 换行规范 RON 字符串。
#[must_use]
pub fn format_narrative_checkpoint_review_view_ron(view: &NarrativeCheckpointReviewView) -> String {
    let mut out = String::new();
    format_narrative_checkpoint_review_view_ron_into(view, &mut out);
    out
}

/// 将 [`NarrativeCheckpointReviewView`] 写入复用缓冲区 `out`（清空后输出确定性 LF RON）。
pub fn format_narrative_checkpoint_review_view_ron_into(
    view: &NarrativeCheckpointReviewView,
    out: &mut String,
) {
    out.clear();
    out.push_str("NarrativeCheckpointReviewView(\n");

    out.push_str("    schema_version: ");
    push_u32_into(out, view.schema_version);
    out.push_str(",\n");

    out.push_str("    view_revision: ");
    push_u64_into(out, view.view_revision);
    out.push_str(",\n");

    out.push_str("    active_checkpoint_id: ");
    push_ron_opt_str(out, view.active_checkpoint_id.as_deref());
    out.push_str(",\n");

    out.push_str("    selected_checkpoint_id: ");
    push_ron_opt_str(out, view.selected_checkpoint_id.as_deref());
    out.push_str(",\n");

    out.push_str("    baseline_checkpoint_id: ");
    push_ron_opt_str(out, view.baseline_checkpoint_id.as_deref());
    out.push_str(",\n");

    out.push_str("    sort_order: ");
    push_ron_str(out, view.sort_order.as_str());
    out.push_str(",\n");

    out.push_str("    digest_blake3: ");
    push_ron_str(out, &view.digest_hex());
    out.push_str(",\n");

    out.push_str("    filter: NarrativeCheckpointReviewFilter(\n");
    out.push_str("        tx_status: ");
    push_ron_opt_str(
        out,
        view.filter
            .tx_status
            .map(NarrativeCheckpointTxStatus::as_str),
    );
    out.push_str(",\n");
    out.push_str("        locale_tag: ");
    push_ron_opt_str(out, view.filter.locale_tag.as_deref());
    out.push_str(",\n");
    out.push_str("        rollback_risk: ");
    push_ron_opt_str(
        out,
        view.filter
            .rollback_risk
            .map(NarrativeCheckpointImpactRisk::as_str),
    );
    out.push_str(",\n");
    out.push_str("        only_rollback_eligible: ");
    push_bool_into(out, view.filter.only_rollback_eligible);
    out.push_str(",\n");
    out.push_str("        only_anomalous_or_unverified: ");
    push_bool_into(out, view.filter.only_anomalous_or_unverified);
    out.push_str(",\n");
    out.push_str("        keyword: ");
    push_ron_str(out, &view.filter.keyword);
    out.push_str(",\n    ),\n");

    out.push_str("    summary: NarrativeCheckpointReviewSummary(\n");
    out.push_str("        total_checkpoints: ");
    push_u32_into(out, view.summary.total_checkpoints);
    out.push_str(",\n");
    out.push_str("        visible_checkpoints: ");
    push_u32_into(out, view.summary.visible_checkpoints);
    out.push_str(",\n");
    out.push_str("        active_checkpoint_id: ");
    push_ron_opt_str(out, view.summary.active_checkpoint_id.as_deref());
    out.push_str(",\n");
    out.push_str("        active_generation: ");
    push_ron_opt_u64(out, view.summary.active_generation);
    out.push_str(",\n");
    out.push_str("        pending_confirmation_count: ");
    push_u32_into(out, view.summary.pending_confirmation_count);
    out.push_str(",\n");
    out.push_str("        committed_count: ");
    push_u32_into(out, view.summary.committed_count);
    out.push_str(",\n");
    out.push_str("        rolled_back_count: ");
    push_u32_into(out, view.summary.rolled_back_count);
    out.push_str(",\n");
    out.push_str("        anomalous_count: ");
    push_u32_into(out, view.summary.anomalous_count);
    out.push_str(",\n");
    out.push_str("        verified_digest_count: ");
    push_u32_into(out, view.summary.verified_digest_count);
    out.push_str(",\n");
    out.push_str("        unverified_digest_count: ");
    push_u32_into(out, view.summary.unverified_digest_count);
    out.push_str(",\n");
    out.push_str("        rollback_eligible_count: ");
    push_u32_into(out, view.summary.rollback_eligible_count);
    out.push_str(",\n");
    out.push_str("        counts_by_status: ");
    push_status_counts_ron(out, &view.summary.counts_by_status);
    out.push_str(",\n");
    out.push_str("        counts_by_risk: ");
    push_risk_counts_ron(out, &view.summary.counts_by_risk);
    out.push_str(",\n");
    out.push_str("        overall_verdict: ");
    push_ron_str(out, view.summary.overall_verdict.as_str());
    out.push_str(",\n    ),\n");

    out.push_str("    timeline: [");
    if !view.timeline.is_empty() {
        out.push('\n');
        for item in &view.timeline {
            push_ron_timeline_item(out, item);
            out.push_str(",\n");
        }
        out.push_str("    ");
    }
    out.push_str("],\n");

    out.push_str("    version_diff: ");
    match &view.version_diff {
        None => out.push_str("None,\n"),
        Some(diff) => {
            out.push_str("Some(");
            push_ron_diff(out, diff);
            out.push_str("),\n");
        }
    }

    out.push_str("    rollback_impact: ");
    match &view.rollback_impact {
        None => out.push_str("None,\n"),
        Some(impact) => {
            out.push_str("Some(");
            push_ron_impact(out, impact);
            out.push_str("),\n");
        }
    }

    out.push_str("    rollback_review: NarrativeRollbackReviewStateView(\n");
    out.push_str("        phase: ");
    push_ron_str(out, view.rollback_review.phase.as_str());
    out.push_str(",\n");
    out.push_str("        target_checkpoint_id: ");
    push_ron_opt_str(out, view.rollback_review.target_checkpoint_id.as_deref());
    out.push_str(",\n");
    out.push_str("        target_generation: ");
    push_ron_opt_u64(out, view.rollback_review.target_generation);
    out.push_str(",\n");
    out.push_str("        confirmation_token_hex: ");
    push_ron_opt_str(out, view.rollback_review.confirmation_token_hex.as_deref());
    out.push_str(",\n");
    out.push_str("        review_reason_code: ");
    push_ron_opt_str(out, view.rollback_review.review_reason_code.as_deref());
    out.push_str(",\n");
    out.push_str("        impact_digest_hex: ");
    push_ron_opt_str(out, view.rollback_review.impact_digest_hex.as_deref());
    out.push_str(",\n    ),\n)\n");
}

fn push_ron_timeline_item(out: &mut String, item: &NarrativeCheckpointTimelineItemView) {
    out.push_str("        NarrativeCheckpointTimelineItemView(\n");
    out.push_str("            checkpoint_id: ");
    push_ron_str(out, &item.checkpoint_id);
    out.push_str(",\n");
    out.push_str("            generation: ");
    push_u64_into(out, item.generation);
    out.push_str(",\n");
    out.push_str("            sim_tick: ");
    push_u64_into(out, item.sim_tick);
    out.push_str(",\n");
    out.push_str("            tx_status: ");
    push_ron_str(out, item.tx_status.as_str());
    out.push_str(",\n");
    out.push_str("            is_active: ");
    push_bool_into(out, item.is_active);
    out.push_str(",\n");
    out.push_str("            is_selected: ");
    push_bool_into(out, item.is_selected);
    out.push_str(",\n");
    out.push_str("            is_baseline: ");
    push_bool_into(out, item.is_baseline);
    out.push_str(",\n");
    out.push_str("            active_locale: ");
    push_ron_str(out, &item.active_locale);
    out.push_str(",\n");
    out.push_str("            locale_bundle_blake3_hex: ");
    push_ron_str(out, &item.locale_bundle_blake3_hex);
    out.push_str(",\n");
    out.push_str("            orphan_policy: ");
    push_ron_str(out, item.orphan_policy.as_str());
    out.push_str(",\n");
    out.push_str("            content_blake3_hex: ");
    push_ron_str(out, &item.content_blake3_hex);
    out.push_str(",\n");
    out.push_str("            digest_verified: ");
    push_bool_into(out, item.digest_verified);
    out.push_str(",\n");
    out.push_str("            restored_from_generation: ");
    push_ron_opt_u64(out, item.restored_from_generation);
    out.push_str(",\n");
    out.push_str("            label: ");
    push_ron_str(out, &item.label);
    out.push_str(",\n");
    out.push_str("            tags: ");
    push_ron_str_list(out, &item.tags);
    out.push_str(",\n");
    out.push_str("            anchor_count: ");
    push_u32_into(out, item.anchor_count);
    out.push_str(",\n");
    out.push_str("            total_visit_count: ");
    push_u64_into(out, item.total_visit_count);
    out.push_str(",\n");
    out.push_str("            orphan_audit_count: ");
    push_u32_into(out, item.orphan_audit_count);
    out.push_str(",\n");
    out.push_str("            unresolved_orphan_count: ");
    push_u32_into(out, item.unresolved_orphan_count);
    out.push_str(",\n");
    out.push_str("            rollback_risk: ");
    push_ron_str(out, item.rollback_risk.as_str());
    out.push_str(",\n");
    out.push_str("            rollback_eligible: ");
    push_bool_into(out, item.rollback_eligible);
    out.push_str(",\n");
    out.push_str("            item_digest_blake3: ");
    push_ron_str(out, &item.item_digest_hex());
    out.push_str(",\n");

    out.push_str("            anchors: [");
    if !item.anchors.is_empty() {
        out.push('\n');
        for anchor in &item.anchors {
            out.push_str("                NarrativeCheckpointAnchorView(\n");
            out.push_str("                    anchor_key: ");
            push_ron_str(out, &anchor.anchor_key);
            out.push_str(",\n");
            out.push_str("                    graph_id: ");
            push_ron_str(out, &anchor.graph_id);
            out.push_str(",\n");
            out.push_str("                    node_id: ");
            push_ron_str(out, &anchor.node_id);
            out.push_str(",\n");
            out.push_str("                    visit_count: ");
            push_u64_into(out, anchor.visit_count);
            out.push_str(",\n                ),\n");
        }
        out.push_str("            ");
    }
    out.push_str("],\n");

    out.push_str("            orphan_audits: [");
    if !item.orphan_audits.is_empty() {
        out.push('\n');
        for audit in &item.orphan_audits {
            out.push_str("                NarrativeCheckpointOrphanAuditView(\n");
            out.push_str("                    anchor_key: ");
            push_ron_str(out, &audit.anchor_key);
            out.push_str(",\n");
            out.push_str("                    previous_graph_id: ");
            push_ron_str(out, &audit.previous_graph_id);
            out.push_str(",\n");
            out.push_str("                    previous_node_id: ");
            push_ron_str(out, &audit.previous_node_id);
            out.push_str(",\n");
            out.push_str("                    resolved_node_id: ");
            push_ron_opt_str(out, audit.resolved_node_id.as_deref());
            out.push_str(",\n");
            out.push_str("                    policy_applied: ");
            push_ron_str(out, audit.policy_applied.as_str());
            out.push_str(",\n");
            out.push_str("                    reason: ");
            push_ron_str(out, &audit.reason);
            out.push_str(",\n                ),\n");
        }
        out.push_str("            ");
    }
    out.push_str("],\n        )");
}

fn push_ron_diff(out: &mut String, diff: &NarrativeCheckpointVersionDiffView) {
    out.push_str("NarrativeCheckpointVersionDiffView(\n");
    out.push_str("        baseline_checkpoint_id: ");
    push_ron_str(out, &diff.baseline_checkpoint_id);
    out.push_str(",\n");
    out.push_str("        target_checkpoint_id: ");
    push_ron_str(out, &diff.target_checkpoint_id);
    out.push_str(",\n");
    out.push_str("        baseline_generation: ");
    push_u64_into(out, diff.baseline_generation);
    out.push_str(",\n");
    out.push_str("        target_generation: ");
    push_u64_into(out, diff.target_generation);
    out.push_str(",\n");
    out.push_str("        sim_tick_delta: ");
    push_i64_into(out, diff.sim_tick_delta);
    out.push_str(",\n");
    out.push_str("        locale_changed: ");
    push_bool_into(out, diff.locale_changed);
    out.push_str(",\n");
    out.push_str("        baseline_locale: ");
    push_ron_str(out, &diff.baseline_locale);
    out.push_str(",\n");
    out.push_str("        target_locale: ");
    push_ron_str(out, &diff.target_locale);
    out.push_str(",\n");
    out.push_str("        locale_bundle_changed: ");
    push_bool_into(out, diff.locale_bundle_changed);
    out.push_str(",\n");
    out.push_str("        policy_changed: ");
    push_bool_into(out, diff.policy_changed);
    out.push_str(",\n");
    out.push_str("        added_anchor_count: ");
    push_u32_into(out, diff.added_anchor_count);
    out.push_str(",\n");
    out.push_str("        removed_anchor_count: ");
    push_u32_into(out, diff.removed_anchor_count);
    out.push_str(",\n");
    out.push_str("        modified_anchor_count: ");
    push_u32_into(out, diff.modified_anchor_count);
    out.push_str(",\n");
    out.push_str("        unchanged_anchor_count: ");
    push_u32_into(out, diff.unchanged_anchor_count);
    out.push_str(",\n");
    out.push_str("        added_tags: ");
    push_ron_str_list(out, &diff.added_tags);
    out.push_str(",\n");
    out.push_str("        removed_tags: ");
    push_ron_str_list(out, &diff.removed_tags);
    out.push_str(",\n");
    out.push_str("        diff_digest_blake3: ");
    push_ron_str(out, &diff.diff_digest_hex());
    out.push_str(",\n");
    out.push_str("        anchor_diffs: [");
    if !diff.anchor_diffs.is_empty() {
        out.push('\n');
        for entry in &diff.anchor_diffs {
            out.push_str("            NarrativeCheckpointAnchorDiffView(\n");
            out.push_str("                anchor_key: ");
            push_ron_str(out, &entry.anchor_key);
            out.push_str(",\n");
            out.push_str("                change_kind: ");
            push_ron_str(out, entry.change_kind.as_str());
            out.push_str(",\n");
            out.push_str("                baseline_graph_id: ");
            push_ron_opt_str(out, entry.baseline_graph_id.as_deref());
            out.push_str(",\n");
            out.push_str("                target_graph_id: ");
            push_ron_opt_str(out, entry.target_graph_id.as_deref());
            out.push_str(",\n");
            out.push_str("                baseline_node_id: ");
            push_ron_opt_str(out, entry.baseline_node_id.as_deref());
            out.push_str(",\n");
            out.push_str("                target_node_id: ");
            push_ron_opt_str(out, entry.target_node_id.as_deref());
            out.push_str(",\n");
            out.push_str("                baseline_visit_count: ");
            push_ron_opt_u64(out, entry.baseline_visit_count);
            out.push_str(",\n");
            out.push_str("                target_visit_count: ");
            push_ron_opt_u64(out, entry.target_visit_count);
            out.push_str(",\n            ),\n");
        }
        out.push_str("        ");
    }
    out.push_str("],\n    )");
}

fn push_ron_impact(out: &mut String, impact: &NarrativeCheckpointRollbackImpactView) {
    out.push_str("NarrativeCheckpointRollbackImpactView(\n");
    out.push_str("        target_checkpoint_id: ");
    push_ron_str(out, &impact.target_checkpoint_id);
    out.push_str(",\n");
    out.push_str("        target_generation: ");
    push_u64_into(out, impact.target_generation);
    out.push_str(",\n");
    out.push_str("        from_active_checkpoint_id: ");
    push_ron_opt_str(out, impact.from_active_checkpoint_id.as_deref());
    out.push_str(",\n");
    out.push_str("        from_active_generation: ");
    push_ron_opt_u64(out, impact.from_active_generation);
    out.push_str(",\n");
    out.push_str("        risk: ");
    push_ron_str(out, impact.risk.as_str());
    out.push_str(",\n");
    out.push_str("        is_executable: ");
    push_bool_into(out, impact.is_executable);
    out.push_str(",\n");
    out.push_str("        sim_tick_regresses: ");
    push_bool_into(out, impact.sim_tick_regresses);
    out.push_str(",\n");
    out.push_str("        sim_tick_delta: ");
    push_i64_into(out, impact.sim_tick_delta);
    out.push_str(",\n");
    out.push_str("        locale_will_change: ");
    push_bool_into(out, impact.locale_will_change);
    out.push_str(",\n");
    out.push_str("        locale_bundle_will_change: ");
    push_bool_into(out, impact.locale_bundle_will_change);
    out.push_str(",\n");
    out.push_str("        policy_will_change: ");
    push_bool_into(out, impact.policy_will_change);
    out.push_str(",\n");
    out.push_str("        affected_anchor_count: ");
    push_u32_into(out, impact.affected_anchor_count);
    out.push_str(",\n");
    out.push_str("        removed_anchor_count: ");
    push_u32_into(out, impact.removed_anchor_count);
    out.push_str(",\n");
    out.push_str("        modified_anchor_count: ");
    push_u32_into(out, impact.modified_anchor_count);
    out.push_str(",\n");
    out.push_str("        added_anchor_count: ");
    push_u32_into(out, impact.added_anchor_count);
    out.push_str(",\n");
    out.push_str("        affected_anchor_keys: ");
    push_ron_str_list(out, &impact.affected_anchor_keys);
    out.push_str(",\n");
    out.push_str("        blocking_reasons: ");
    push_ron_str_list(out, &impact.blocking_reasons);
    out.push_str(",\n");
    out.push_str("        warnings: ");
    push_ron_str_list(out, &impact.warnings);
    out.push_str(",\n");
    out.push_str("        impact_digest_blake3: ");
    push_ron_str(out, &impact.impact_digest_hex());
    out.push_str(",\n    )");
}

/// 严格解析规范 JSON 为 [`NarrativeCheckpointReviewView`] 并校验模式版本、未知/重复/缺漏字段与 BLAKE3 指纹。
pub fn parse_narrative_checkpoint_review_view_json_strict(
    source: &str,
) -> Result<NarrativeCheckpointReviewView, NarrativeCheckpointReviewCodecError> {
    let mut parser = JsonParser::new(source);
    let root = parser.parse_value("NarrativeCheckpointReviewView")?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
            format: "json",
            offset: parser.pos,
            code: "E_UI_NARRATIVE_CP_JSON_TRAILING_TOKENS",
        });
    }
    decode_view_value("json", root)
}

/// 严格解析规范 RON 为 [`NarrativeCheckpointReviewView`] 并校验模式版本、未知/重复/缺漏字段与 BLAKE3 指纹。
pub fn parse_narrative_checkpoint_review_view_ron_strict(
    source: &str,
) -> Result<NarrativeCheckpointReviewView, NarrativeCheckpointReviewCodecError> {
    let mut parser = RonParser::new(source);
    let root = parser.parse_value("NarrativeCheckpointReviewView")?;
    parser.skip_ws_and_comments();
    if !parser.is_eof() {
        return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
            format: "ron",
            offset: parser.pos,
            code: "E_UI_NARRATIVE_CP_RON_TRAILING_TOKENS",
        });
    }
    decode_view_value("ron", root)
}

#[derive(Debug)]
enum WireValue {
    Null,
    Bool(bool),
    UInt(u64),
    Int(i64),
    Str(String),
    List(Vec<WireValue>),
    Map(BTreeMap<String, WireValue>),
}

fn decode_view_value(
    format: &'static str,
    root: WireValue,
) -> Result<NarrativeCheckpointReviewView, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointReviewView";
    let mut fields = expect_map(format, CTX, root)?;

    let schema_version = take_u32(format, CTX, &mut fields, "schema_version")?;
    if schema_version != NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION {
        return Err(
            NarrativeCheckpointReviewCodecError::UnsupportedSchemaVersion {
                expected: NARRATIVE_CHECKPOINT_REVIEW_VIEW_SCHEMA_VERSION,
                actual: schema_version,
            },
        );
    }

    let view_revision = take_u64(format, CTX, &mut fields, "view_revision")?;
    let active_checkpoint_id = take_opt_str(format, CTX, &mut fields, "active_checkpoint_id")?;
    let selected_checkpoint_id = take_opt_str(format, CTX, &mut fields, "selected_checkpoint_id")?;
    let baseline_checkpoint_id = take_opt_str(format, CTX, &mut fields, "baseline_checkpoint_id")?;

    let sort_raw = take_str(format, CTX, &mut fields, "sort_order")?;
    let sort_order = NarrativeCheckpointReviewSortOrder::from_str_strict(&sort_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "sort_order",
            value: sort_raw,
        },
    )?;

    let digest_hex = take_str(format, CTX, &mut fields, "digest_blake3")?;
    let digest_blake3 =
        hex_to_hash(&digest_hex).ok_or(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "digest_blake3",
            value: digest_hex,
        })?;

    let filter = decode_filter(format, take_field(format, CTX, &mut fields, "filter")?)?;
    let summary = decode_summary(format, take_field(format, CTX, &mut fields, "summary")?)?;

    let timeline_raw = expect_list(
        format,
        "timeline",
        take_field(format, CTX, &mut fields, "timeline")?,
    )?;
    let mut timeline = Vec::with_capacity(timeline_raw.len());
    for item in timeline_raw {
        timeline.push(decode_timeline_item(format, item)?);
    }

    let version_diff = match take_field(format, CTX, &mut fields, "version_diff")? {
        WireValue::Null => None,
        other => Some(decode_diff(format, other)?),
    };

    let rollback_impact = match take_field(format, CTX, &mut fields, "rollback_impact")? {
        WireValue::Null => None,
        other => Some(decode_impact(format, other)?),
    };

    let rollback_review = decode_rollback_review(
        format,
        take_field(format, CTX, &mut fields, "rollback_review")?,
    )?;

    reject_unknown_fields(format, CTX, &fields)?;

    let view = NarrativeCheckpointReviewView {
        schema_version,
        view_revision,
        active_checkpoint_id,
        selected_checkpoint_id,
        baseline_checkpoint_id,
        filter,
        sort_order,
        summary,
        timeline,
        version_diff,
        rollback_impact,
        rollback_review,
        digest_blake3,
    };

    let computed = view.compute_digest_blake3();
    if computed != view.digest_blake3 {
        return Err(NarrativeCheckpointReviewCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&view.digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(view)
}

fn decode_filter(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeCheckpointReviewFilter, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointReviewFilter";
    let mut fields = expect_map(format, CTX, val)?;
    let tx_status = match take_opt_str(format, CTX, &mut fields, "tx_status")? {
        Some(raw) => Some(NarrativeCheckpointTxStatus::from_str_strict(&raw).ok_or(
            NarrativeCheckpointReviewCodecError::InvalidValue {
                format,
                field: "tx_status",
                value: raw,
            },
        )?),
        None => None,
    };
    let locale_tag = take_opt_str(format, CTX, &mut fields, "locale_tag")?;
    let rollback_risk = match take_opt_str(format, CTX, &mut fields, "rollback_risk")? {
        Some(raw) => Some(NarrativeCheckpointImpactRisk::from_str_strict(&raw).ok_or(
            NarrativeCheckpointReviewCodecError::InvalidValue {
                format,
                field: "rollback_risk",
                value: raw,
            },
        )?),
        None => None,
    };
    let only_rollback_eligible = take_bool(format, CTX, &mut fields, "only_rollback_eligible")?;
    let only_anomalous_or_unverified =
        take_bool(format, CTX, &mut fields, "only_anomalous_or_unverified")?;
    let keyword = take_str(format, CTX, &mut fields, "keyword")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(NarrativeCheckpointReviewFilter {
        tx_status,
        locale_tag,
        rollback_risk,
        only_rollback_eligible,
        only_anomalous_or_unverified,
        keyword,
    })
}

fn decode_summary(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeCheckpointReviewSummary, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointReviewSummary";
    let mut fields = expect_map(format, CTX, val)?;
    let total_checkpoints = take_u32(format, CTX, &mut fields, "total_checkpoints")?;
    let visible_checkpoints = take_u32(format, CTX, &mut fields, "visible_checkpoints")?;
    let active_checkpoint_id = take_opt_str(format, CTX, &mut fields, "active_checkpoint_id")?;
    let active_generation = take_opt_u64(format, CTX, &mut fields, "active_generation")?;
    let pending_confirmation_count =
        take_u32(format, CTX, &mut fields, "pending_confirmation_count")?;
    let committed_count = take_u32(format, CTX, &mut fields, "committed_count")?;
    let rolled_back_count = take_u32(format, CTX, &mut fields, "rolled_back_count")?;
    let anomalous_count = take_u32(format, CTX, &mut fields, "anomalous_count")?;
    let verified_digest_count = take_u32(format, CTX, &mut fields, "verified_digest_count")?;
    let unverified_digest_count = take_u32(format, CTX, &mut fields, "unverified_digest_count")?;
    let rollback_eligible_count = take_u32(format, CTX, &mut fields, "rollback_eligible_count")?;

    let status_map = expect_map(
        format,
        "counts_by_status",
        take_field(format, CTX, &mut fields, "counts_by_status")?,
    )?;
    let mut counts_by_status = BTreeMap::new();
    for (k, v) in status_map {
        let status = NarrativeCheckpointTxStatus::from_str_strict(&k).ok_or(
            NarrativeCheckpointReviewCodecError::InvalidValue {
                format,
                field: "counts_by_status",
                value: k,
            },
        )?;
        let count = expect_u32(format, "counts_by_status", v)?;
        counts_by_status.insert(status, count);
    }

    let risk_map = expect_map(
        format,
        "counts_by_risk",
        take_field(format, CTX, &mut fields, "counts_by_risk")?,
    )?;
    let mut counts_by_risk = BTreeMap::new();
    for (k, v) in risk_map {
        let risk = NarrativeCheckpointImpactRisk::from_str_strict(&k).ok_or(
            NarrativeCheckpointReviewCodecError::InvalidValue {
                format,
                field: "counts_by_risk",
                value: k,
            },
        )?;
        let count = expect_u32(format, "counts_by_risk", v)?;
        counts_by_risk.insert(risk, count);
    }

    let verdict_raw = take_str(format, CTX, &mut fields, "overall_verdict")?;
    let overall_verdict = NarrativeCheckpointReviewVerdict::from_str_strict(&verdict_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "overall_verdict",
            value: verdict_raw,
        },
    )?;

    reject_unknown_fields(format, CTX, &fields)?;
    Ok(NarrativeCheckpointReviewSummary {
        total_checkpoints,
        visible_checkpoints,
        active_checkpoint_id,
        active_generation,
        pending_confirmation_count,
        committed_count,
        rolled_back_count,
        anomalous_count,
        verified_digest_count,
        unverified_digest_count,
        rollback_eligible_count,
        counts_by_status,
        counts_by_risk,
        overall_verdict,
    })
}

fn decode_timeline_item(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeCheckpointTimelineItemView, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointTimelineItemView";
    let mut fields = expect_map(format, CTX, val)?;
    let checkpoint_id = take_str(format, CTX, &mut fields, "checkpoint_id")?;
    let generation = take_u64(format, CTX, &mut fields, "generation")?;
    let sim_tick = take_u64(format, CTX, &mut fields, "sim_tick")?;

    let status_raw = take_str(format, CTX, &mut fields, "tx_status")?;
    let tx_status = NarrativeCheckpointTxStatus::from_str_strict(&status_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "tx_status",
            value: status_raw,
        },
    )?;

    let is_active = take_bool(format, CTX, &mut fields, "is_active")?;
    let is_selected = take_bool(format, CTX, &mut fields, "is_selected")?;
    let is_baseline = take_bool(format, CTX, &mut fields, "is_baseline")?;
    let active_locale = take_str(format, CTX, &mut fields, "active_locale")?;
    let locale_bundle_blake3_hex = take_str(format, CTX, &mut fields, "locale_bundle_blake3_hex")?;

    let policy_raw = take_str(format, CTX, &mut fields, "orphan_policy")?;
    let orphan_policy = NarrativeCheckpointOrphanPolicy::from_str_strict(&policy_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "orphan_policy",
            value: policy_raw,
        },
    )?;

    let content_blake3_hex = take_str(format, CTX, &mut fields, "content_blake3_hex")?;
    let digest_verified = take_bool(format, CTX, &mut fields, "digest_verified")?;
    let restored_from_generation =
        take_opt_u64(format, CTX, &mut fields, "restored_from_generation")?;
    let label = take_str(format, CTX, &mut fields, "label")?;
    let tags = take_str_list(format, CTX, &mut fields, "tags")?;
    let anchor_count = take_u32(format, CTX, &mut fields, "anchor_count")?;
    let total_visit_count = take_u64(format, CTX, &mut fields, "total_visit_count")?;
    let orphan_audit_count = take_u32(format, CTX, &mut fields, "orphan_audit_count")?;
    let unresolved_orphan_count = take_u32(format, CTX, &mut fields, "unresolved_orphan_count")?;

    let risk_raw = take_str(format, CTX, &mut fields, "rollback_risk")?;
    let rollback_risk = NarrativeCheckpointImpactRisk::from_str_strict(&risk_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "rollback_risk",
            value: risk_raw,
        },
    )?;
    let rollback_eligible = take_bool(format, CTX, &mut fields, "rollback_eligible")?;

    let digest_hex = take_str(format, CTX, &mut fields, "item_digest_blake3")?;
    let item_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "item_digest_blake3",
            value: digest_hex,
        })?;

    let anchors_raw = expect_list(
        format,
        "anchors",
        take_field(format, CTX, &mut fields, "anchors")?,
    )?;
    let mut anchors = Vec::with_capacity(anchors_raw.len());
    for a in anchors_raw {
        anchors.push(decode_anchor(format, a)?);
    }

    let audits_raw = expect_list(
        format,
        "orphan_audits",
        take_field(format, CTX, &mut fields, "orphan_audits")?,
    )?;
    let mut orphan_audits = Vec::with_capacity(audits_raw.len());
    for o in audits_raw {
        orphan_audits.push(decode_orphan_audit(format, o)?);
    }

    reject_unknown_fields(format, CTX, &fields)?;

    let item = NarrativeCheckpointTimelineItemView {
        checkpoint_id,
        generation,
        sim_tick,
        tx_status,
        is_active,
        is_selected,
        is_baseline,
        active_locale,
        locale_bundle_blake3_hex,
        orphan_policy,
        content_blake3_hex,
        digest_verified,
        restored_from_generation,
        label,
        tags,
        anchor_count,
        total_visit_count,
        orphan_audit_count,
        unresolved_orphan_count,
        rollback_risk,
        rollback_eligible,
        anchors,
        orphan_audits,
        item_digest_blake3,
    };

    let computed = item.compute_item_digest_blake3();
    if computed != item.item_digest_blake3 {
        return Err(NarrativeCheckpointReviewCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&item.item_digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(item)
}

fn decode_anchor(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeCheckpointAnchorView, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointAnchorView";
    let mut fields = expect_map(format, CTX, val)?;
    let anchor_key = take_str(format, CTX, &mut fields, "anchor_key")?;
    let graph_id = take_str(format, CTX, &mut fields, "graph_id")?;
    let node_id = take_str(format, CTX, &mut fields, "node_id")?;
    let visit_count = take_u64(format, CTX, &mut fields, "visit_count")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(NarrativeCheckpointAnchorView {
        anchor_key,
        graph_id,
        node_id,
        visit_count,
    })
}

fn decode_orphan_audit(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeCheckpointOrphanAuditView, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointOrphanAuditView";
    let mut fields = expect_map(format, CTX, val)?;
    let anchor_key = take_str(format, CTX, &mut fields, "anchor_key")?;
    let previous_graph_id = take_str(format, CTX, &mut fields, "previous_graph_id")?;
    let previous_node_id = take_str(format, CTX, &mut fields, "previous_node_id")?;
    let resolved_node_id = take_opt_str(format, CTX, &mut fields, "resolved_node_id")?;
    let policy_raw = take_str(format, CTX, &mut fields, "policy_applied")?;
    let policy_applied = NarrativeCheckpointOrphanPolicy::from_str_strict(&policy_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "policy_applied",
            value: policy_raw,
        },
    )?;
    let reason = take_str(format, CTX, &mut fields, "reason")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(NarrativeCheckpointOrphanAuditView {
        anchor_key,
        previous_graph_id,
        previous_node_id,
        resolved_node_id,
        policy_applied,
        reason,
    })
}

fn decode_diff(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeCheckpointVersionDiffView, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointVersionDiffView";
    let mut fields = expect_map(format, CTX, val)?;
    let baseline_checkpoint_id = take_str(format, CTX, &mut fields, "baseline_checkpoint_id")?;
    let target_checkpoint_id = take_str(format, CTX, &mut fields, "target_checkpoint_id")?;
    let baseline_generation = take_u64(format, CTX, &mut fields, "baseline_generation")?;
    let target_generation = take_u64(format, CTX, &mut fields, "target_generation")?;
    let sim_tick_delta = take_i64(format, CTX, &mut fields, "sim_tick_delta")?;
    let locale_changed = take_bool(format, CTX, &mut fields, "locale_changed")?;
    let baseline_locale = take_str(format, CTX, &mut fields, "baseline_locale")?;
    let target_locale = take_str(format, CTX, &mut fields, "target_locale")?;
    let locale_bundle_changed = take_bool(format, CTX, &mut fields, "locale_bundle_changed")?;
    let policy_changed = take_bool(format, CTX, &mut fields, "policy_changed")?;
    let added_anchor_count = take_u32(format, CTX, &mut fields, "added_anchor_count")?;
    let removed_anchor_count = take_u32(format, CTX, &mut fields, "removed_anchor_count")?;
    let modified_anchor_count = take_u32(format, CTX, &mut fields, "modified_anchor_count")?;
    let unchanged_anchor_count = take_u32(format, CTX, &mut fields, "unchanged_anchor_count")?;
    let added_tags = take_str_list(format, CTX, &mut fields, "added_tags")?;
    let removed_tags = take_str_list(format, CTX, &mut fields, "removed_tags")?;

    let digest_hex = take_str(format, CTX, &mut fields, "diff_digest_blake3")?;
    let diff_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "diff_digest_blake3",
            value: digest_hex,
        })?;

    let diffs_raw = expect_list(
        format,
        "anchor_diffs",
        take_field(format, CTX, &mut fields, "anchor_diffs")?,
    )?;
    let mut anchor_diffs = Vec::with_capacity(diffs_raw.len());
    for item in diffs_raw {
        anchor_diffs.push(decode_anchor_diff(format, item)?);
    }

    reject_unknown_fields(format, CTX, &fields)?;

    let diff = NarrativeCheckpointVersionDiffView {
        baseline_checkpoint_id,
        target_checkpoint_id,
        baseline_generation,
        target_generation,
        sim_tick_delta,
        locale_changed,
        baseline_locale,
        target_locale,
        locale_bundle_changed,
        policy_changed,
        added_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        unchanged_anchor_count,
        added_tags,
        removed_tags,
        anchor_diffs,
        diff_digest_blake3,
    };

    let computed = diff.compute_diff_digest_blake3();
    if computed != diff.diff_digest_blake3 {
        return Err(NarrativeCheckpointReviewCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&diff.diff_digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(diff)
}

fn decode_anchor_diff(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeCheckpointAnchorDiffView, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointAnchorDiffView";
    let mut fields = expect_map(format, CTX, val)?;
    let anchor_key = take_str(format, CTX, &mut fields, "anchor_key")?;
    let kind_raw = take_str(format, CTX, &mut fields, "change_kind")?;
    let change_kind = NarrativeCheckpointAnchorChangeKind::from_str_strict(&kind_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "change_kind",
            value: kind_raw,
        },
    )?;
    let baseline_graph_id = take_opt_str(format, CTX, &mut fields, "baseline_graph_id")?;
    let target_graph_id = take_opt_str(format, CTX, &mut fields, "target_graph_id")?;
    let baseline_node_id = take_opt_str(format, CTX, &mut fields, "baseline_node_id")?;
    let target_node_id = take_opt_str(format, CTX, &mut fields, "target_node_id")?;
    let baseline_visit_count = take_opt_u64(format, CTX, &mut fields, "baseline_visit_count")?;
    let target_visit_count = take_opt_u64(format, CTX, &mut fields, "target_visit_count")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(NarrativeCheckpointAnchorDiffView {
        anchor_key,
        change_kind,
        baseline_graph_id,
        target_graph_id,
        baseline_node_id,
        target_node_id,
        baseline_visit_count,
        target_visit_count,
    })
}

fn decode_impact(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeCheckpointRollbackImpactView, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeCheckpointRollbackImpactView";
    let mut fields = expect_map(format, CTX, val)?;
    let target_checkpoint_id = take_str(format, CTX, &mut fields, "target_checkpoint_id")?;
    let target_generation = take_u64(format, CTX, &mut fields, "target_generation")?;
    let from_active_checkpoint_id =
        take_opt_str(format, CTX, &mut fields, "from_active_checkpoint_id")?;
    let from_active_generation = take_opt_u64(format, CTX, &mut fields, "from_active_generation")?;
    let risk_raw = take_str(format, CTX, &mut fields, "risk")?;
    let risk = NarrativeCheckpointImpactRisk::from_str_strict(&risk_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "risk",
            value: risk_raw,
        },
    )?;
    let is_executable = take_bool(format, CTX, &mut fields, "is_executable")?;
    let sim_tick_regresses = take_bool(format, CTX, &mut fields, "sim_tick_regresses")?;
    let sim_tick_delta = take_i64(format, CTX, &mut fields, "sim_tick_delta")?;
    let locale_will_change = take_bool(format, CTX, &mut fields, "locale_will_change")?;
    let locale_bundle_will_change =
        take_bool(format, CTX, &mut fields, "locale_bundle_will_change")?;
    let policy_will_change = take_bool(format, CTX, &mut fields, "policy_will_change")?;
    let affected_anchor_count = take_u32(format, CTX, &mut fields, "affected_anchor_count")?;
    let removed_anchor_count = take_u32(format, CTX, &mut fields, "removed_anchor_count")?;
    let modified_anchor_count = take_u32(format, CTX, &mut fields, "modified_anchor_count")?;
    let added_anchor_count = take_u32(format, CTX, &mut fields, "added_anchor_count")?;
    let affected_anchor_keys = take_str_list(format, CTX, &mut fields, "affected_anchor_keys")?;
    let blocking_reasons = take_str_list(format, CTX, &mut fields, "blocking_reasons")?;
    let warnings = take_str_list(format, CTX, &mut fields, "warnings")?;

    let digest_hex = take_str(format, CTX, &mut fields, "impact_digest_blake3")?;
    let impact_digest_blake3 =
        hex_to_hash(&digest_hex).ok_or(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "impact_digest_blake3",
            value: digest_hex,
        })?;

    reject_unknown_fields(format, CTX, &fields)?;

    let impact = NarrativeCheckpointRollbackImpactView {
        target_checkpoint_id,
        target_generation,
        from_active_checkpoint_id,
        from_active_generation,
        risk,
        is_executable,
        sim_tick_regresses,
        sim_tick_delta,
        locale_will_change,
        locale_bundle_will_change,
        policy_will_change,
        affected_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        added_anchor_count,
        affected_anchor_keys,
        blocking_reasons,
        warnings,
        impact_digest_blake3,
    };

    let computed = impact.compute_impact_digest_blake3();
    if computed != impact.impact_digest_blake3 {
        return Err(NarrativeCheckpointReviewCodecError::DigestMismatch {
            context: CTX,
            declared_hex: hash_to_hex(&impact.impact_digest_blake3),
            computed_hex: hash_to_hex(&computed),
        });
    }

    Ok(impact)
}

fn decode_rollback_review(
    format: &'static str,
    val: WireValue,
) -> Result<NarrativeRollbackReviewStateView, NarrativeCheckpointReviewCodecError> {
    const CTX: &str = "NarrativeRollbackReviewStateView";
    let mut fields = expect_map(format, CTX, val)?;
    let phase_raw = take_str(format, CTX, &mut fields, "phase")?;
    let phase = NarrativeRollbackReviewPhase::from_str_strict(&phase_raw).ok_or(
        NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: "phase",
            value: phase_raw,
        },
    )?;
    let target_checkpoint_id = take_opt_str(format, CTX, &mut fields, "target_checkpoint_id")?;
    let target_generation = take_opt_u64(format, CTX, &mut fields, "target_generation")?;
    let confirmation_token_hex = take_opt_str(format, CTX, &mut fields, "confirmation_token_hex")?;
    let review_reason_code = take_opt_str(format, CTX, &mut fields, "review_reason_code")?;
    let impact_digest_hex = take_opt_str(format, CTX, &mut fields, "impact_digest_hex")?;
    reject_unknown_fields(format, CTX, &fields)?;
    Ok(NarrativeRollbackReviewStateView {
        phase,
        target_checkpoint_id,
        target_generation,
        confirmation_token_hex,
        review_reason_code,
        impact_digest_hex,
    })
}

fn reject_unknown_fields(
    format: &'static str,
    context: &'static str,
    fields: &BTreeMap<String, WireValue>,
) -> Result<(), NarrativeCheckpointReviewCodecError> {
    if let Some(extra) = fields.keys().next() {
        return Err(NarrativeCheckpointReviewCodecError::UnknownField {
            format,
            context,
            field: extra.clone(),
        });
    }
    Ok(())
}

fn take_field(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
    fields
        .remove(name)
        .ok_or(NarrativeCheckpointReviewCodecError::MissingField {
            format,
            context,
            field: name,
        })
}

fn expect_map(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<BTreeMap<String, WireValue>, NarrativeCheckpointReviewCodecError> {
    match val {
        WireValue::Map(map) => Ok(map),
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_list(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<Vec<WireValue>, NarrativeCheckpointReviewCodecError> {
    match val {
        WireValue::List(list) => Ok(list),
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_str(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<String, NarrativeCheckpointReviewCodecError> {
    match val {
        WireValue::Str(text) => Ok(text),
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn expect_u32(
    format: &'static str,
    field: &'static str,
    val: WireValue,
) -> Result<u32, NarrativeCheckpointReviewCodecError> {
    match val {
        WireValue::UInt(num) => {
            u32::try_from(num).map_err(|_| NarrativeCheckpointReviewCodecError::InvalidValue {
                format,
                field,
                value: num.to_string(),
            })
        }
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field,
            value: format!("{other:?}"),
        }),
    }
}

fn take_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<String, NarrativeCheckpointReviewCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_str(format, name, val)
}

fn take_opt_str(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<String>, NarrativeCheckpointReviewCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        WireValue::Str(text) => Ok(Some(text)),
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_str_list(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Vec<String>, NarrativeCheckpointReviewCodecError> {
    let items = expect_list(format, name, take_field(format, context, fields, name)?)?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(expect_str(format, name, item)?);
    }
    Ok(out)
}

fn take_u32(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u32, NarrativeCheckpointReviewCodecError> {
    let val = take_field(format, context, fields, name)?;
    expect_u32(format, name, val)
}

fn take_u64(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<u64, NarrativeCheckpointReviewCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::UInt(num) => Ok(num),
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_opt_u64(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<Option<u64>, NarrativeCheckpointReviewCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Null => Ok(None),
        WireValue::UInt(num) => Ok(Some(num)),
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_i64(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<i64, NarrativeCheckpointReviewCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Int(num) => Ok(num),
        WireValue::UInt(num) => {
            i64::try_from(num).map_err(|_| NarrativeCheckpointReviewCodecError::InvalidValue {
                format,
                field: name,
                value: num.to_string(),
            })
        }
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

fn take_bool(
    format: &'static str,
    context: &'static str,
    fields: &mut BTreeMap<String, WireValue>,
    name: &'static str,
) -> Result<bool, NarrativeCheckpointReviewCodecError> {
    match take_field(format, context, fields, name)? {
        WireValue::Bool(flag) => Ok(flag),
        other => Err(NarrativeCheckpointReviewCodecError::InvalidValue {
            format,
            field: name,
            value: format!("{other:?}"),
        }),
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_JSON_UNEXPECTED_EOF",
            });
        };
        match ch {
            b'{' => self.parse_object(context),
            b'[' => self.parse_array(context),
            b'"' => self.parse_string().map(WireValue::Str),
            b't' => self.parse_literal(b"true", WireValue::Bool(true)),
            b'f' => self.parse_literal(b"false", WireValue::Bool(false)),
            b'n' => self.parse_literal(b"null", WireValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_JSON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: WireValue,
    ) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_JSON_INVALID_LITERAL",
            })
        }
    }

    fn parse_number(&mut self) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        let start = self.pos;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_NARRATIVE_CP_JSON_INVALID_NUMBER",
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "json",
                offset: start,
                code: "E_UI_NARRATIVE_CP_JSON_INVALID_NUMBER",
            }
        })?;
        if negative {
            slice.parse::<i64>().map(WireValue::Int).map_err(|_| {
                NarrativeCheckpointReviewCodecError::SyntaxError {
                    format: "json",
                    offset: start,
                    code: "E_UI_NARRATIVE_CP_JSON_NUMBER_OVERFLOW",
                }
            })
        } else {
            slice.parse::<u64>().map(WireValue::UInt).map_err(|_| {
                NarrativeCheckpointReviewCodecError::SyntaxError {
                    format: "json",
                    offset: start,
                    code: "E_UI_NARRATIVE_CP_JSON_NUMBER_OVERFLOW",
                }
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, NarrativeCheckpointReviewCodecError> {
        if self.peek() != Some(b'"') {
            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_JSON_EXPECTED_STRING",
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.is_eof() {
                        return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                            format: "json",
                            offset: self.pos,
                            code: "E_UI_NARRATIVE_CP_JSON_UNTERMINATED_ESCAPE",
                        });
                    }
                    let esc = self.bytes[self.pos];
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
                            let code_unit = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code_unit)).ok_or(
                                NarrativeCheckpointReviewCodecError::SyntaxError {
                                    format: "json",
                                    offset: self.pos,
                                    code: "E_UI_NARRATIVE_CP_JSON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                                format: "json",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_CP_JSON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_CP_JSON_UNESCAPED_CONTROL",
                    });
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        NarrativeCheckpointReviewCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_NARRATIVE_CP_JSON_INVALID_UTF8",
                        }
                    })?;
                    let ch = rest.chars().next().ok_or(
                        NarrativeCheckpointReviewCodecError::SyntaxError {
                            format: "json",
                            offset: start,
                            code: "E_UI_NARRATIVE_CP_JSON_INVALID_UTF8",
                        },
                    )?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(NarrativeCheckpointReviewCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_NARRATIVE_CP_JSON_UNTERMINATED_STRING",
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, NarrativeCheckpointReviewCodecError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_JSON_SHORT_UNICODE",
            });
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| {
            NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "json",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_JSON_INVALID_UNICODE",
            }
        })?;
        self.pos += 4;
        u16::from_str_radix(hex, 16).map_err(|_| NarrativeCheckpointReviewCodecError::SyntaxError {
            format: "json",
            offset: self.pos,
            code: "E_UI_NARRATIVE_CP_JSON_INVALID_UNICODE",
        })
    }

    fn parse_array(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::List(items));
        }
        loop {
            items.push(self.parse_value(context)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::List(items));
                }
                _ => {
                    return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_CP_JSON_EXPECTED_ARRAY_DELIM",
                    });
                }
            }
        }
    }

    fn parse_object(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(WireValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                    format: "json",
                    offset: self.pos,
                    code: "E_UI_NARRATIVE_CP_JSON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(NarrativeCheckpointReviewCodecError::DuplicateField {
                    format: "json",
                    context,
                    field: key,
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                        format: "json",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_CP_JSON_EXPECTED_OBJECT_DELIM",
                    });
                }
            }
        }
    }
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    const fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes[self.pos..].starts_with(b"//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn parse_value(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        self.skip_ws_and_comments();
        let Some(ch) = self.peek() else {
            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_RON_UNEXPECTED_EOF",
            });
        };
        match ch {
            b'(' => self.parse_struct_body(context),
            b'[' => self.parse_list(context),
            b'{' => self.parse_map(context),
            b'"' => self.parse_string().map(WireValue::Str),
            b'-' | b'0'..=b'9' => self.parse_number(),
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments();
                match ident.as_str() {
                    "true" => Ok(WireValue::Bool(true)),
                    "false" => Ok(WireValue::Bool(false)),
                    "None" => Ok(WireValue::Null),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_CP_RON_EXPECTED_SOME_LPAREN",
                            });
                        }
                        self.pos += 1;
                        let inner = self.parse_value(context)?;
                        self.skip_ws_and_comments();
                        if self.peek() != Some(b')') {
                            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_CP_RON_EXPECTED_SOME_RPAREN",
                            });
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body(context)
                        } else {
                            Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_CP_RON_UNEXPECTED_IDENT",
                            })
                        }
                    }
                }
            }
            _ => Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_RON_UNEXPECTED_TOKEN",
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, NarrativeCheckpointReviewCodecError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_NARRATIVE_CP_RON_EXPECTED_IDENT",
            });
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_NARRATIVE_CP_RON_INVALID_UTF8",
            })
    }

    fn parse_number(&mut self) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        let start = self.pos;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_NARRATIVE_CP_RON_INVALID_NUMBER",
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "ron",
                offset: start,
                code: "E_UI_NARRATIVE_CP_RON_INVALID_NUMBER",
            }
        })?;
        if negative {
            slice.parse::<i64>().map(WireValue::Int).map_err(|_| {
                NarrativeCheckpointReviewCodecError::SyntaxError {
                    format: "ron",
                    offset: start,
                    code: "E_UI_NARRATIVE_CP_RON_NUMBER_OVERFLOW",
                }
            })
        } else {
            slice.parse::<u64>().map(WireValue::UInt).map_err(|_| {
                NarrativeCheckpointReviewCodecError::SyntaxError {
                    format: "ron",
                    offset: start,
                    code: "E_UI_NARRATIVE_CP_RON_NUMBER_OVERFLOW",
                }
            })
        }
    }

    fn parse_string(&mut self) -> Result<String, NarrativeCheckpointReviewCodecError> {
        if self.peek() != Some(b'"') {
            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                format: "ron",
                offset: self.pos,
                code: "E_UI_NARRATIVE_CP_RON_EXPECTED_STRING",
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.is_eof() {
                        return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                            format: "ron",
                            offset: self.pos,
                            code: "E_UI_NARRATIVE_CP_RON_UNTERMINATED_ESCAPE",
                        });
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.peek() != Some(b'{') {
                                return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_NARRATIVE_CP_RON_INVALID_UNICODE",
                                });
                            }
                            self.pos += 1;
                            let hex_start = self.pos;
                            while let Some(hb) = self.peek() {
                                if hb == b'}' {
                                    break;
                                }
                                self.pos += 1;
                            }
                            if self.peek() != Some(b'}') {
                                return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: self.pos,
                                    code: "E_UI_NARRATIVE_CP_RON_INVALID_UNICODE",
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                                .map_err(|_| NarrativeCheckpointReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_NARRATIVE_CP_RON_INVALID_UNICODE",
                                })?;
                            self.pos += 1;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                NarrativeCheckpointReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_NARRATIVE_CP_RON_INVALID_UNICODE",
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or(
                                NarrativeCheckpointReviewCodecError::SyntaxError {
                                    format: "ron",
                                    offset: hex_start,
                                    code: "E_UI_NARRATIVE_CP_RON_INVALID_UNICODE",
                                },
                            )?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                                format: "ron",
                                offset: self.pos,
                                code: "E_UI_NARRATIVE_CP_RON_INVALID_ESCAPE",
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        NarrativeCheckpointReviewCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_NARRATIVE_CP_RON_INVALID_UTF8",
                        }
                    })?;
                    let ch = rest.chars().next().ok_or(
                        NarrativeCheckpointReviewCodecError::SyntaxError {
                            format: "ron",
                            offset: start,
                            code: "E_UI_NARRATIVE_CP_RON_INVALID_UTF8",
                        },
                    )?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(NarrativeCheckpointReviewCodecError::SyntaxError {
            format: "ron",
            offset: self.pos,
            code: "E_UI_NARRATIVE_CP_RON_UNTERMINATED_STRING",
        })
    }

    fn parse_list(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(WireValue::List(items));
            }
            items.push(self.parse_value(context)?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::List(items));
                }
                _ => {
                    return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_CP_RON_EXPECTED_LIST_DELIM",
                    });
                }
            }
        }
    }

    fn parse_map(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(WireValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_NARRATIVE_CP_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(NarrativeCheckpointReviewCodecError::DuplicateField {
                    format: "ron",
                    context,
                    field: key,
                });
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_CP_RON_EXPECTED_MAP_DELIM",
                    });
                }
            }
        }
    }

    fn parse_struct_body(
        &mut self,
        context: &'static str,
    ) -> Result<WireValue, NarrativeCheckpointReviewCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(WireValue::Map(map));
            }
            let field = self.parse_ident()?;
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                    format: "ron",
                    offset: self.pos,
                    code: "E_UI_NARRATIVE_CP_RON_EXPECTED_COLON",
                });
            }
            self.pos += 1;
            let value = self.parse_value(context)?;
            if map.insert(field.clone(), value).is_some() {
                return Err(NarrativeCheckpointReviewCodecError::DuplicateField {
                    format: "ron",
                    context,
                    field,
                });
            }
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    return Ok(WireValue::Map(map));
                }
                _ => {
                    return Err(NarrativeCheckpointReviewCodecError::SyntaxError {
                        format: "ron",
                        offset: self.pos,
                        code: "E_UI_NARRATIVE_CP_RON_EXPECTED_STRUCT_DELIM",
                    });
                }
            }
        }
    }
}

fn write_hex_32_into(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
}

fn push_u32_into(out: &mut String, value: u32) {
    let _ = write!(out, "{value}");
}

fn push_u64_into(out: &mut String, value: u64) {
    let _ = write!(out, "{value}");
}

fn push_i64_into(out: &mut String, value: i64) {
    let _ = write!(out, "{value}");
}

fn push_bool_into(out: &mut String, value: bool) {
    out.push_str(if value { "true" } else { "false" });
}

fn push_json_str(out: &mut String, value: &str) {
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

fn push_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => push_json_str(out, text),
        None => out.push_str("null"),
    }
}

fn push_json_opt_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(num) => push_u64_into(out, num),
        None => out.push_str("null"),
    }
}

fn push_json_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, item);
    }
    out.push(']');
}

fn push_status_counts_json(out: &mut String, counts: &BTreeMap<NarrativeCheckpointTxStatus, u32>) {
    out.push('{');
    for (idx, (status, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, status.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_risk_counts_json(out: &mut String, counts: &BTreeMap<NarrativeCheckpointImpactRisk, u32>) {
    out.push('{');
    for (idx, (risk, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, risk.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_ron_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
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
}

fn push_ron_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push_str("Some(");
            push_ron_str(out, text);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn push_ron_opt_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(num) => {
            out.push_str("Some(");
            push_u64_into(out, num);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn push_ron_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, item);
    }
    out.push(']');
}

fn push_status_counts_ron(out: &mut String, counts: &BTreeMap<NarrativeCheckpointTxStatus, u32>) {
    out.push('{');
    for (idx, (status, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, status.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

fn push_risk_counts_ron(out: &mut String, counts: &BTreeMap<NarrativeCheckpointImpactRisk, u32>) {
    out.push('{');
    for (idx, (risk, count)) in counts.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_ron_str(out, risk.as_str());
        out.push_str(": ");
        push_u32_into(out, *count);
    }
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_checkpoints() -> Vec<NarrativeCheckpointEntryInput> {
        vec![
            NarrativeCheckpointEntryInput::new(
                "cp.gen_1",
                1,
                120,
                NarrativeCheckpointTxStatus::Committed,
                "en-US",
                "bundle_en_v1",
            )
            .with_content_blake3_hex("cp_digest_1")
            .with_label("initial_boot")
            .with_tags(["baseline", "ch1"])
            .with_anchor(NarrativeCheckpointAnchorInput::new(
                "main_quest",
                "chapter_1",
                "camp_entry",
                2,
            ))
            .with_anchor(NarrativeCheckpointAnchorInput::new(
                "smith_side",
                "blacksmith",
                "forge_greet",
                1,
            )),
            NarrativeCheckpointEntryInput::new(
                "cp.gen_2",
                2,
                260,
                NarrativeCheckpointTxStatus::Committed,
                "zh-CN",
                "bundle_zh_v2",
            )
            .with_active(true)
            .with_content_blake3_hex("cp_digest_2")
            .with_label("hot_reload_locale_switch")
            .with_tags(["hot-reload", "ch1"])
            .with_anchor(NarrativeCheckpointAnchorInput::new(
                "main_quest",
                "chapter_1",
                "forest_gate",
                5,
            ))
            .with_anchor(NarrativeCheckpointAnchorInput::new(
                "smith_side",
                "blacksmith",
                "forge_greet",
                1,
            ))
            .with_anchor(NarrativeCheckpointAnchorInput::new(
                "tavern_rumor",
                "tavern",
                "bartender_hint",
                1,
            )),
            NarrativeCheckpointEntryInput::new(
                "cp.gen_3_bad",
                3,
                320,
                NarrativeCheckpointTxStatus::Anomalous,
                "ja-JP",
                "bundle_ja_v3",
            )
            .with_content_blake3_hex("cp_digest_3_tampered")
            .with_digest_verified(false)
            .with_orphan_policy(NarrativeCheckpointOrphanPolicy::FailHard)
            .with_label("tampered_candidate"),
        ]
    }

    #[test]
    fn rollback_review_state_machine_and_roundtrip_work() {
        let mut vm = NarrativeCheckpointReviewViewModel::from_checkpoints(&sample_checkpoints())
            .expect("build review model");

        let preview = vm
            .dispatch(NarrativeCheckpointReviewAction::PreviewRollbackImpact {
                target_checkpoint_id: "cp.gen_1".to_owned(),
            })
            .expect("preview gen_1");
        assert_eq!(
            preview.view.rollback_review.phase,
            NarrativeRollbackReviewPhase::ImpactPreviewed
        );
        let impact = preview
            .view
            .rollback_impact
            .as_ref()
            .expect("rollback impact");
        assert!(impact.is_executable);
        assert!(impact.sim_tick_regresses);
        assert_eq!(impact.sim_tick_delta, -140);
        assert_eq!(impact.removed_anchor_count, 1);
        assert_eq!(impact.modified_anchor_count, 1);

        let armed = vm
            .dispatch(NarrativeCheckpointReviewAction::ArmRollbackConfirmation {
                target_checkpoint_id: "cp.gen_1".to_owned(),
                reason_code: "R_ROLLBACK_LOCALE_REGRESSION".to_owned(),
            })
            .expect("arm rollback");
        let token = armed
            .view
            .rollback_review
            .confirmation_token_hex
            .clone()
            .expect("confirmation token");

        let bad_token = vm
            .dispatch(NarrativeCheckpointReviewAction::ConfirmRollback {
                target_checkpoint_id: "cp.gen_1".to_owned(),
                confirmation_token_hex: "0000".to_owned(),
            })
            .expect_err("wrong token must fail");
        assert!(matches!(
            bad_token,
            NarrativeCheckpointReviewError::InvalidConfirmationToken { .. }
        ));

        let confirmed = vm
            .dispatch(NarrativeCheckpointReviewAction::ConfirmRollback {
                target_checkpoint_id: "cp.gen_1".to_owned(),
                confirmation_token_hex: token,
            })
            .expect("confirm rollback");
        assert_eq!(
            confirmed.view.rollback_review.phase,
            NarrativeRollbackReviewPhase::Confirmed
        );
        assert!(matches!(
            confirmed.intent,
            NarrativeCheckpointReviewIntent::RollbackConfirmed { .. }
        ));

        let json = confirmed.view.to_json();
        let ron = confirmed.view.to_ron();
        assert_eq!(
            parse_narrative_checkpoint_review_view_json_strict(&json).expect("json roundtrip"),
            confirmed.view
        );
        assert_eq!(
            parse_narrative_checkpoint_review_view_ron_strict(&ron).expect("ron roundtrip"),
            confirmed.view
        );
    }
}
