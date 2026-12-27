//! 叙事多语言媒体增量补丁审阅与变更批准无头视图模型。
//!
//! 面向 Spec #297（国际化本地化与叙事资产管线），与持久化层
//! `narrative_media_delta_patch_store.rs`（PR #534）及资产层 `narrative_media_delta_patch.rs`
//! 配对，提供纯确定性、无渲染后端依赖的无头审阅与变更批准状态机：
//!
//! - **零非确定性**：全程采用 `BTreeMap`/`BTreeSet`、整数运算与逻辑刻度，无 `HashMap`/`HashSet`、
//!   无浮点、无墙上时钟、无新增 crate 依赖。
//! - **批次与条目双层视图**：支持补丁批次摘要列表、补丁条目列表、多维筛选与搜索
//!   （批次/语种/轨道类型/操作类型/风险与冲突/审阅状态/可回滚/关键字）、确定性排序与分页快照输出。
//! - **补丁差异摘要与自动风险检测**：汇总语音/字幕/口型/资源变体/台词规格变更与净字节/时长变化，
//!   自动检测前置条件漂移、BLAKE3 指纹缺失或非法、保留或越界虚拟路径、时长漂移、载荷突增、
//!   基础层移除、音字轨失配与缺失回滚计划，并支持审阅批注维护与风险逐项解决。
//! - **两阶段变更决策与批量确认**：支持单条与批量 `Approve` / `Reject` / `Rollback` / `Defer`
//!   两阶段确认（`Preview -> RequestConfirmation -> Confirm`），使用域隔离 BLAKE3 确认令牌，
//!   存在未解决 `Blocking` 风险时强制阻断 `Approve`，未应用或无回滚计划时阻断 `Rollback`。
//! - **规范 LF JSON/RON 导出与严格往返解析**：提供 `*_into(&mut String)` 缓冲复用写入接口，
//!   严格拒绝未知字段、重复字段、缺失字段、不支持的 Schema 版本、浮点数与摘要篡改。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::i18n_locale_switch_view::normalize_locale_tag_canonical;

/// 叙事媒体增量补丁审阅视图 Schema 版本号。
pub const NARRATIVE_MEDIA_DELTA_VIEW_SCHEMA_VERSION: u32 = 1;
/// 默认每页展示条目数量。
pub const NARRATIVE_MEDIA_DELTA_DEFAULT_PAGE_SIZE: usize = 20;
/// 允许配置的最大每页展示条目数量。
pub const NARRATIVE_MEDIA_DELTA_MAX_PAGE_SIZE: usize = 200;
/// 默认音轨/字幕时长漂移告警阈值（毫秒）。
pub const NARRATIVE_MEDIA_DELTA_DEFAULT_DURATION_DRIFT_WARN_MS: u64 = 1_500;
/// 默认单条目字节变化告警阈值（2 MiB）。
pub const NARRATIVE_MEDIA_DELTA_DEFAULT_BYTE_DELTA_WARN_BYTES: u64 = 2 * 1024 * 1024;

/// 视图模型内部状态域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.narrative_media_delta_patch.state.v1";
/// 视图快照域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.narrative_media_delta_patch.view.v1";
/// 单个补丁条目域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.narrative_media_delta_patch.item.v1";
/// 单个补丁批次摘要域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.narrative_media_delta_patch.batch.v1";
/// 补丁差异摘要域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.narrative_media_delta_patch.diff.v1";
/// 单条决策确认令牌域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.narrative_media_delta_patch.decision_token.v1";
/// 批量决策确认令牌域隔离 BLAKE3 前缀。
pub const NARRATIVE_MEDIA_DELTA_BATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.narrative_media_delta_patch.batch_token.v1";

const DIGEST_HEX_LEN: usize = 64;
const MAX_PARSE_DEPTH: usize = 64;
const RESERVED_VIRTUAL_PATH_PREFIXES: &[&str] = &[
    "engine/",
    "system/",
    "internal/",
    ".git/",
    "__unbound_internal__/",
];

/// 叙事媒体增量补丁所属轨道或资产类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaTrackKind {
    /// 配音语音轨道。
    Voiceover,
    /// 多语言字幕轨道。
    Subtitle,
    /// 口型同步关键帧轨道。
    LipSync,
    /// 立绘、过场动画或 CG 等媒体资源变体。
    AssetVariant,
    /// 台词规格与多语种绑定元数据。
    LineSpec,
}

impl NarrativeMediaDeltaTrackKind {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Voiceover => "Voiceover",
            Self::Subtitle => "Subtitle",
            Self::LipSync => "LipSync",
            Self::AssetVariant => "AssetVariant",
            Self::LineSpec => "LineSpec",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "Voiceover" => Some(Self::Voiceover),
            "Subtitle" => Some(Self::Subtitle),
            "LipSync" => Some(Self::LipSync),
            "AssetVariant" => Some(Self::AssetVariant),
            "LineSpec" => Some(Self::LineSpec),
            _ => None,
        }
    }
}

/// 叙事媒体增量补丁操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaOpKind {
    /// 新增条目。
    Add,
    /// 修改已有条目。
    Modify,
    /// 移除已有条目。
    Remove,
}

impl NarrativeMediaDeltaOpKind {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Modify" => Some(Self::Modify),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 叙事媒体资源挂载层级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaLayerTier {
    /// 基础游戏包层。
    Base,
    /// 官方增量补丁层。
    Patch,
    /// 第三方 Mod 覆盖层。
    Mod,
}

impl NarrativeMediaDeltaLayerTier {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Patch => "Patch",
            Self::Mod => "Mod",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "Base" => Some(Self::Base),
            "Patch" => Some(Self::Patch),
            "Mod" => Some(Self::Mod),
            _ => None,
        }
    }
}

/// 补丁风险与冲突严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaRiskSeverity {
    /// 提示性信息，不阻断变更批准。
    Info,
    /// 非阻断性风险告警，审阅确认后可批准。
    Warning,
    /// 阻断性冲突或完整性错误，未解决前禁止批准。
    Blocking,
}

impl NarrativeMediaDeltaRiskSeverity {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }

    /// 返回用于排序的严重级别数值权重（越大越严重）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Blocking => 3,
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 补丁风险与冲突分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaRiskKind {
    /// 基准清单前置条件发生漂移。
    PreconditionDrift,
    /// 内容 BLAKE3 摘要缺失、格式非法或不匹配。
    DigestMismatch,
    /// 虚拟路径包含保留前缀、越界遍历段或非法字符。
    InvalidVirtualPath,
    /// 音频或字幕时长变化超出告警阈值。
    DurationDrift,
    /// 单条目字节体积变化超出告警阈值。
    PayloadSpike,
    /// 缺少可用回滚计划，应用后难以自动回退。
    MissingRollbackPlan,
    /// 语音轨发生显著时长变更但同批次缺少配对字幕轨更新。
    TrackPairMismatch,
    /// 涉及基础包层的破坏性移除操作。
    DestructiveRemoval,
    /// 语种回退链可能触发缺字或默认语种回退。
    LocaleFallbackRisk,
    /// 外部审计器或人工标记的自定义冲突。
    CustomConflict,
}

impl NarrativeMediaDeltaRiskKind {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreconditionDrift => "PreconditionDrift",
            Self::DigestMismatch => "DigestMismatch",
            Self::InvalidVirtualPath => "InvalidVirtualPath",
            Self::DurationDrift => "DurationDrift",
            Self::PayloadSpike => "PayloadSpike",
            Self::MissingRollbackPlan => "MissingRollbackPlan",
            Self::TrackPairMismatch => "TrackPairMismatch",
            Self::DestructiveRemoval => "DestructiveRemoval",
            Self::LocaleFallbackRisk => "LocaleFallbackRisk",
            Self::CustomConflict => "CustomConflict",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "PreconditionDrift" => Some(Self::PreconditionDrift),
            "DigestMismatch" => Some(Self::DigestMismatch),
            "InvalidVirtualPath" => Some(Self::InvalidVirtualPath),
            "DurationDrift" => Some(Self::DurationDrift),
            "PayloadSpike" => Some(Self::PayloadSpike),
            "MissingRollbackPlan" => Some(Self::MissingRollbackPlan),
            "TrackPairMismatch" => Some(Self::TrackPairMismatch),
            "DestructiveRemoval" => Some(Self::DestructiveRemoval),
            "LocaleFallbackRisk" => Some(Self::LocaleFallbackRisk),
            "CustomConflict" => Some(Self::CustomConflict),
            _ => None,
        }
    }
}

/// 单个补丁条目的审阅生命周期状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeMediaDeltaReviewStatus {
    /// 待审阅。
    #[default]
    Pending,
    /// 正在审阅中。
    InReview,
    /// 已批准应用。
    Approved,
    /// 已驳回退回修改。
    Rejected,
    /// 已执行变更回滚。
    RolledBack,
    /// 已暂缓至后续批次处理。
    Deferred,
}

impl NarrativeMediaDeltaReviewStatus {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::InReview => "InReview",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::RolledBack => "RolledBack",
            Self::Deferred => "Deferred",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "Pending" => Some(Self::Pending),
            "InReview" => Some(Self::InReview),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "RolledBack" => Some(Self::RolledBack),
            "Deferred" => Some(Self::Deferred),
            _ => None,
        }
    }
}

/// 条目、批次或全局审阅准入结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaReviewVerdict {
    /// 零阻断且零告警，可直接批准。
    Ready,
    /// 存在非阻断告警，审阅确认后可批准。
    ReadyWithWarnings,
    /// 存在未解决阻断项，禁止批准。
    Blocked,
}

impl NarrativeMediaDeltaReviewVerdict {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::ReadyWithWarnings => "ReadyWithWarnings",
            Self::Blocked => "Blocked",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "Ready" => Some(Self::Ready),
            "ReadyWithWarnings" => Some(Self::ReadyWithWarnings),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 审阅变更决策目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaDecisionTarget {
    /// 批准变更并允许应用。
    Approve,
    /// 驳回变更并退回修复。
    Reject,
    /// 回滚已应用的补丁变更。
    Rollback,
    /// 暂缓至后续批次再审阅。
    Defer,
}

impl NarrativeMediaDeltaDecisionTarget {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Reject => "Reject",
            Self::Rollback => "Rollback",
            Self::Defer => "Defer",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "Approve" => Some(Self::Approve),
            "Reject" => Some(Self::Reject),
            "Rollback" => Some(Self::Rollback),
            "Defer" => Some(Self::Defer),
            _ => None,
        }
    }
}

/// 两阶段变更决策状态机所处阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeMediaDeltaReviewPhase {
    /// 空闲态，无进行中的决策流程。
    #[default]
    Idle,
    /// 已生成决策预览，等待签发确定性确认令牌。
    Previewed,
    /// 已签发 BLAKE3 确认令牌，等待显式二次确认。
    AwaitingConfirmation,
    /// 已确认批准。
    Approved,
    /// 已确认驳回。
    Rejected,
    /// 已确认回滚。
    RolledBack,
    /// 已确认暂缓。
    Deferred,
    /// 已取消当前决策流程。
    Cancelled,
}

impl NarrativeMediaDeltaReviewPhase {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Previewed => "Previewed",
            Self::AwaitingConfirmation => "AwaitingConfirmation",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::RolledBack => "RolledBack",
            Self::Deferred => "Deferred",
            Self::Cancelled => "Cancelled",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "Idle" => Some(Self::Idle),
            "Previewed" => Some(Self::Previewed),
            "AwaitingConfirmation" => Some(Self::AwaitingConfirmation),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "RolledBack" => Some(Self::RolledBack),
            "Deferred" => Some(Self::Deferred),
            "Cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 补丁条目列表的确定性排序规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeMediaDeltaSortOrder {
    /// 按未解决阻断数与告警数降序，其次按条目 ID 升序。
    #[default]
    RiskSeverityDescThenIdAsc,
    /// 按条目 ID 字典序升序。
    IdAsc,
    /// 按规范化语种标签升序，其次按条目 ID 升序。
    LocaleAscThenIdAsc,
    /// 按字节变化绝对值降序，其次按条目 ID 升序。
    ByteDeltaAbsDescThenIdAsc,
    /// 按审阅状态枚举顺序升序，其次按条目 ID 升序。
    ReviewStatusAscThenIdAsc,
    /// 按所属批次序号升序，其次按条目 ID 升序。
    BatchSeqAscThenIdAsc,
}

impl NarrativeMediaDeltaSortOrder {
    /// 返回稳定机器可读名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskSeverityDescThenIdAsc => "RiskSeverityDescThenIdAsc",
            Self::IdAsc => "IdAsc",
            Self::LocaleAscThenIdAsc => "LocaleAscThenIdAsc",
            Self::ByteDeltaAbsDescThenIdAsc => "ByteDeltaAbsDescThenIdAsc",
            Self::ReviewStatusAscThenIdAsc => "ReviewStatusAscThenIdAsc",
            Self::BatchSeqAscThenIdAsc => "BatchSeqAscThenIdAsc",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "RiskSeverityDescThenIdAsc" => Some(Self::RiskSeverityDescThenIdAsc),
            "IdAsc" => Some(Self::IdAsc),
            "LocaleAscThenIdAsc" => Some(Self::LocaleAscThenIdAsc),
            "ByteDeltaAbsDescThenIdAsc" => Some(Self::ByteDeltaAbsDescThenIdAsc),
            "ReviewStatusAscThenIdAsc" => Some(Self::ReviewStatusAscThenIdAsc),
            "BatchSeqAscThenIdAsc" => Some(Self::BatchSeqAscThenIdAsc),
            _ => None,
        }
    }
}

/// 外部注入的叙事媒体增量补丁批次输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaBatchInput {
    /// 补丁批次唯一标识（对应存储层 `patch_id`）。
    pub batch_id: String,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 持久化快照单调序号。
    pub snapshot_seq: u64,
    /// 基准清单默认语种（自动规范化为 BCP-47）。
    pub base_default_locale: String,
    /// 目标清单默认语种（自动规范化为 BCP-47）。
    pub target_default_locale: String,
    /// 基准叙事媒体清单 BLAKE3 十六进制摘要。
    pub base_manifest_digest_blake3: String,
    /// 目标叙事媒体清单 BLAKE3 十六进制摘要。
    pub target_manifest_digest_blake3: String,
    /// 补丁自身 BLAKE3 十六进制摘要。
    pub patch_digest_blake3: String,
    /// 是否存在经过校验的逆向回滚计划。
    pub rollback_plan_available: bool,
    /// 可选的回滚计划 BLAKE3 十六进制摘要。
    pub rollback_digest_blake3: Option<String>,
    /// 该批次当前是否已应用至激活清单。
    pub applied_to_active: bool,
    /// 批次标签集合。
    pub tags: BTreeSet<String>,
    /// 批次审阅说明或发布备注。
    pub notes: String,
}

/// 外部注入的自定义风险或冲突标记输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaRiskInput {
    /// 条目内唯一风险标识。
    pub risk_id: String,
    /// 风险分类。
    pub kind: NarrativeMediaDeltaRiskKind,
    /// 严重级别。
    pub severity: NarrativeMediaDeltaRiskSeverity,
    /// 稳定机器可读诊断码。
    pub code: String,
    /// 风险详细说明。
    pub detail: String,
    /// 是否已标记解决。
    pub resolved: bool,
}

/// 审阅批注输入记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaAnnotationInput {
    /// 条目内唯一批注标识。
    pub annotation_id: String,
    /// 批注作者标识。
    pub author: String,
    /// 确定性逻辑刻度（非墙上时钟）。
    pub logical_tick: u64,
    /// 批注正文内容。
    pub body: String,
    /// 可选关联的风险诊断码。
    pub linked_risk_code: Option<String>,
}

/// 外部注入的单个叙事媒体增量补丁条目输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaEntryInput {
    /// 补丁条目全局唯一标识。
    pub entry_id: String,
    /// 所属补丁批次标识。
    pub batch_id: String,
    /// 受影响的台词键或媒体变体标识。
    pub line_or_variant_id: String,
    /// BCP-47 语种标识（自动规范化）。
    pub locale_tag: String,
    /// 轨道或资产类型。
    pub track_kind: NarrativeMediaDeltaTrackKind,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKind,
    /// 资源所属层级。
    pub layer_tier: NarrativeMediaDeltaLayerTier,
    /// 变更前虚拟路径或字幕键（`Add` 时为 `None`）。
    pub previous_path: Option<String>,
    /// 变更后虚拟路径或字幕键（`Remove` 时为 `None`）。
    pub next_path: Option<String>,
    /// 变更前内容 BLAKE3 十六进制摘要。
    pub previous_digest_blake3: Option<String>,
    /// 变更后内容 BLAKE3 十六进制摘要。
    pub next_digest_blake3: Option<String>,
    /// 变更前资源字节大小。
    pub previous_byte_len: u64,
    /// 变更后资源字节大小。
    pub next_byte_len: u64,
    /// 变更前时长（毫秒）。
    pub previous_duration_ms: u64,
    /// 变更后时长（毫秒）。
    pub next_duration_ms: u64,
    /// 变更前字幕分片数或口型关键帧数。
    pub previous_cue_count: u32,
    /// 变更后字幕分片数或口型关键帧数。
    pub next_cue_count: u32,
    /// 基准清单前置条件校验是否通过。
    pub precondition_matched: bool,
    /// 该条目是否具备确定性回滚能力。
    pub rollback_supported: bool,
    /// 该条目当前是否已应用至激活状态。
    pub applied_to_active: bool,
    /// 初始审阅状态。
    pub initial_review_status: NarrativeMediaDeltaReviewStatus,
    /// 外部附加的风险或冲突标记列表。
    pub extra_risks: Vec<NarrativeMediaDeltaRiskInput>,
    /// 初始审阅批注列表。
    pub initial_annotations: Vec<NarrativeMediaDeltaAnnotationInput>,
}

/// 补丁条目多维筛选与搜索条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeMediaDeltaFilter {
    /// 按所属批次 ID 精确筛选。
    pub batch_id: Option<String>,
    /// 按 BCP-47 语种标签筛选（自动规范化）。
    pub locale_tag: Option<String>,
    /// 按轨道或资产类型筛选。
    pub track_kind: Option<NarrativeMediaDeltaTrackKind>,
    /// 按增量操作类型筛选。
    pub op_kind: Option<NarrativeMediaDeltaOpKind>,
    /// 按审阅状态筛选。
    pub review_status: Option<NarrativeMediaDeltaReviewStatus>,
    /// 按最低未解决风险严重级别筛选。
    pub min_risk_severity: Option<NarrativeMediaDeltaRiskSeverity>,
    /// 仅显示存在未解决风险或冲突的条目。
    pub conflicts_only: bool,
    /// 仅显示当前可执行回滚的条目。
    pub rollback_capable_only: bool,
    /// 关键字搜索（不区分 ASCII 大小写，匹配条目 ID、批次 ID、台词/变体 ID、路径与批注正文）。
    pub keyword: String,
}

impl NarrativeMediaDeltaFilter {
    fn normalized(&self) -> Self {
        Self {
            batch_id: self
                .batch_id
                .as_ref()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            locale_tag: self
                .locale_tag
                .as_ref()
                .map(|s| normalize_locale_tag_canonical(s))
                .filter(|s| !s.is_empty()),
            track_kind: self.track_kind,
            op_kind: self.op_kind,
            review_status: self.review_status,
            min_risk_severity: self.min_risk_severity,
            conflicts_only: self.conflicts_only,
            rollback_capable_only: self.rollback_capable_only,
            keyword: self.keyword.trim().to_owned(),
        }
    }
}

/// 确定性分页元信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPagination {
    /// 当前页码（从 0 开始，自动钳制在有效页范围内）。
    pub page_index: usize,
    /// 每页条目上限（`1..=200`）。
    pub page_size: usize,
    /// 满足当前筛选条件的总条目数。
    pub total_matching_items: usize,
    /// 总页数（当无匹配条目时为 0）。
    pub total_pages: usize,
    /// 是否存在上一页。
    pub has_prev_page: bool,
    /// 是否存在下一页。
    pub has_next_page: bool,
}

/// 单个风险或冲突标记的只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaRiskFlagView {
    /// 条目内唯一风险标识。
    pub risk_id: String,
    /// 风险分类。
    pub kind: NarrativeMediaDeltaRiskKind,
    /// 严重级别。
    pub severity: NarrativeMediaDeltaRiskSeverity,
    /// 稳定机器可读诊断码。
    pub code: String,
    /// 人类可读详细说明。
    pub detail: String,
    /// 是否已标记解决。
    pub resolved: bool,
}

/// 审阅批注只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaAnnotationView {
    /// 条目内唯一批注标识。
    pub annotation_id: String,
    /// 批注作者标识。
    pub author: String,
    /// 确定性逻辑刻度。
    pub logical_tick: u64,
    /// 批注正文。
    pub body: String,
    /// 可选关联的风险诊断码。
    pub linked_risk_code: Option<String>,
}

/// 单个叙事媒体增量补丁条目的投影视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchItemView {
    /// 补丁条目全局唯一标识。
    pub entry_id: String,
    /// 所属补丁批次标识。
    pub batch_id: String,
    /// 台词键或媒体变体标识。
    pub line_or_variant_id: String,
    /// 规范化 BCP-47 语种标识。
    pub locale_tag: String,
    /// 轨道或资产类型。
    pub track_kind: NarrativeMediaDeltaTrackKind,
    /// 增量操作类型。
    pub op_kind: NarrativeMediaDeltaOpKind,
    /// 资源所属层级。
    pub layer_tier: NarrativeMediaDeltaLayerTier,
    /// 变更前虚拟路径或字幕键。
    pub previous_path: Option<String>,
    /// 变更后虚拟路径或字幕键。
    pub next_path: Option<String>,
    /// 变更前内容 BLAKE3 摘要。
    pub previous_digest_blake3: Option<String>,
    /// 变更后内容 BLAKE3 摘要。
    pub next_digest_blake3: Option<String>,
    /// 变更前字节大小。
    pub previous_byte_len: u64,
    /// 变更后字节大小。
    pub next_byte_len: u64,
    /// 净字节变化量（`next - previous`）。
    pub net_byte_delta: i64,
    /// 变更前时长（毫秒）。
    pub previous_duration_ms: u64,
    /// 变更后时长（毫秒）。
    pub next_duration_ms: u64,
    /// 净时长变化量（毫秒，`next - previous`）。
    pub net_duration_delta_ms: i64,
    /// 变更前分片/关键帧数。
    pub previous_cue_count: u32,
    /// 变更后分片/关键帧数。
    pub next_cue_count: u32,
    /// 基准前置条件是否匹配。
    pub precondition_matched: bool,
    /// 是否具备回滚支持。
    pub rollback_supported: bool,
    /// 当前是否已应用至激活清单。
    pub applied_to_active: bool,
    /// 当前审阅状态。
    pub review_status: NarrativeMediaDeltaReviewStatus,
    /// 自动推导的审阅准入结论。
    pub verdict: NarrativeMediaDeltaReviewVerdict,
    /// 当前是否允许执行 `Approve`。
    pub approve_allowed: bool,
    /// 当前是否允许执行 `Rollback`。
    pub rollback_allowed: bool,
    /// 未解决的 `Blocking` 风险计数。
    pub unresolved_blocking_count: usize,
    /// 未解决的 `Warning` 风险计数。
    pub unresolved_warning_count: usize,
    /// 未解决的 `Info` 提示计数。
    pub unresolved_info_count: usize,
    /// 确定性排序的风险与冲突标记列表。
    pub risk_flags: Vec<NarrativeMediaDeltaRiskFlagView>,
    /// 确定性排序的审阅批注列表。
    pub annotations: Vec<NarrativeMediaDeltaAnnotationView>,
    /// 条目级域隔离 BLAKE3 十六进制摘要。
    pub item_digest_blake3: String,
}

/// 单个补丁批次的聚合摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaBatchSummaryView {
    /// 补丁批次唯一标识。
    pub batch_id: String,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 持久化快照单调序号。
    pub snapshot_seq: u64,
    /// 基准清单默认语种。
    pub base_default_locale: String,
    /// 目标清单默认语种。
    pub target_default_locale: String,
    /// 基准清单 BLAKE3 摘要。
    pub base_manifest_digest_blake3: String,
    /// 目标清单 BLAKE3 摘要。
    pub target_manifest_digest_blake3: String,
    /// 补丁自身 BLAKE3 摘要。
    pub patch_digest_blake3: String,
    /// 是否具备逆向回滚计划。
    pub rollback_plan_available: bool,
    /// 可选回滚计划 BLAKE3 摘要。
    pub rollback_digest_blake3: Option<String>,
    /// 是否已应用至激活清单。
    pub applied_to_active: bool,
    /// 批次包含的补丁条目总数。
    pub total_entries: usize,
    /// 待审阅或审阅中的条目数。
    pub pending_entries: usize,
    /// 已批准的条目数。
    pub approved_entries: usize,
    /// 已驳回的条目数。
    pub rejected_entries: usize,
    /// 已回滚的条目数。
    pub rolled_back_entries: usize,
    /// 已暂缓的条目数。
    pub deferred_entries: usize,
    /// 未解决阻断风险总数。
    pub unresolved_blocking_count: usize,
    /// 未解决告警风险总数。
    pub unresolved_warning_count: usize,
    /// 批次净字节变化总计。
    pub net_byte_delta: i64,
    /// 批次净时长变化总计（毫秒）。
    pub net_duration_delta_ms: i64,
    /// 受影响的规范化语种列表（字典序升序）。
    pub affected_locales: Vec<String>,
    /// 批次标签列表（字典序升序）。
    pub tags: Vec<String>,
    /// 批次备注说明。
    pub notes: String,
    /// 批次级审阅准入结论。
    pub verdict: NarrativeMediaDeltaReviewVerdict,
    /// 批次级域隔离 BLAKE3 十六进制摘要。
    pub batch_digest_blake3: String,
}

/// 当前筛选范围下的补丁差异聚合摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaDiffSummaryView {
    /// 参与汇总的匹配条目总数。
    pub total_entries: usize,
    /// 新增操作条目数。
    pub added_count: usize,
    /// 修改操作条目数。
    pub modified_count: usize,
    /// 移除操作条目数。
    pub removed_count: usize,
    /// 语音轨条目数。
    pub voiceover_count: usize,
    /// 字幕轨条目数。
    pub subtitle_count: usize,
    /// 口型轨条目数。
    pub lip_sync_count: usize,
    /// 媒体变体条目数。
    pub asset_variant_count: usize,
    /// 台词规格条目数。
    pub line_spec_count: usize,
    /// 净字节变化总计。
    pub net_byte_delta: i64,
    /// 净时长变化总计（毫秒）。
    pub net_duration_delta_ms: i64,
    /// 受影响的规范化语种列表（字典序升序）。
    pub affected_locales: Vec<String>,
    /// 未解决阻断风险总数。
    pub unresolved_blocking_count: usize,
    /// 未解决告警风险总数。
    pub unresolved_warning_count: usize,
    /// 当前满足回滚条件的条目数。
    pub rollback_ready_count: usize,
    /// 差异摘要域隔离 BLAKE3 十六进制摘要。
    pub diff_digest_blake3: String,
}

/// 单条两阶段决策状态机投影视图。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeMediaDeltaDecisionStateView {
    /// 当前决策阶段。
    pub phase: NarrativeMediaDeltaReviewPhase,
    /// 目标条目 ID。
    pub target_entry_id: Option<String>,
    /// 目标决策动作。
    pub target_decision: Option<NarrativeMediaDeltaDecisionTarget>,
    /// 决策理由说明。
    pub reason: Option<String>,
    /// 仅在 `AwaitingConfirmation` 阶段存在的确定性 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
}

/// 批量两阶段决策状态机投影视图。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeMediaDeltaBatchDecisionStateView {
    /// 当前批量决策阶段。
    pub phase: NarrativeMediaDeltaReviewPhase,
    /// 规范去重并升序排列的目标条目 ID 列表。
    pub target_entry_ids: Vec<String>,
    /// 批量决策目标动作。
    pub target_decision: Option<NarrativeMediaDeltaDecisionTarget>,
    /// 批量决策理由说明。
    pub reason: Option<String>,
    /// 仅在 `AwaitingConfirmation` 阶段存在的确定性批量 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
}

/// 全局统计与审阅状态汇总。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchSummary {
    /// 补丁批次总数。
    pub total_batches: usize,
    /// 补丁条目总数。
    pub total_entries: usize,
    /// 满足当前筛选条件的条目数。
    pub matching_entries: usize,
    /// 当前分页返回展示的条目数。
    pub page_entries: usize,
    /// 准入结论为 `Ready` 的条目数。
    pub verdict_ready_count: usize,
    /// 准入结论为 `ReadyWithWarnings` 的条目数。
    pub verdict_warning_count: usize,
    /// 准入结论为 `Blocked` 的条目数。
    pub verdict_blocked_count: usize,
    /// 状态为 `Pending` 的条目数。
    pub pending_count: usize,
    /// 状态为 `InReview` 的条目数。
    pub in_review_count: usize,
    /// 状态为 `Approved` 的条目数。
    pub approved_count: usize,
    /// 状态为 `Rejected` 的条目数。
    pub rejected_count: usize,
    /// 状态为 `RolledBack` 的条目数。
    pub rolled_back_count: usize,
    /// 状态为 `Deferred` 的条目数。
    pub deferred_count: usize,
    /// 全部条目未解决阻断项总数。
    pub unresolved_blocking_total: usize,
    /// 全部条目未解决告警项总数。
    pub unresolved_warning_total: usize,
    /// 全局审阅准入结论。
    pub overall_verdict: NarrativeMediaDeltaReviewVerdict,
}

/// 叙事多语言媒体增量补丁审阅无头视图完整快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchView {
    /// 快照 Schema 版本号。
    pub schema_version: u32,
    /// 视图模型单调递增修订号。
    pub view_revision: u64,
    /// 内部状态域隔离 BLAKE3 十六进制摘要。
    pub state_digest_blake3: String,
    /// 本快照整体域隔离 BLAKE3 十六进制摘要。
    pub view_digest_blake3: String,
    /// 当前生效的筛选条件。
    pub filter: NarrativeMediaDeltaFilter,
    /// 当前生效的确定性排序规则。
    pub sort_order: NarrativeMediaDeltaSortOrder,
    /// 当前分页元信息。
    pub pagination: NarrativeMediaDeltaPagination,
    /// 当前选中的批次 ID。
    pub selected_batch_id: Option<String>,
    /// 当前选中的条目 ID。
    pub selected_entry_id: Option<String>,
    /// 全局汇总统计。
    pub summary: NarrativeMediaDeltaPatchSummary,
    /// 当前筛选集合下的补丁差异与风险汇总。
    pub diff_summary: NarrativeMediaDeltaDiffSummaryView,
    /// 全部补丁批次摘要列表（按 `(snapshot_seq, batch_id)` 升序）。
    pub batches: Vec<NarrativeMediaDeltaBatchSummaryView>,
    /// 当前分页窗口内的补丁条目视图列表。
    pub items: Vec<NarrativeMediaDeltaPatchItemView>,
    /// 当前选中条目的完整详情视图。
    pub selected_detail: Option<NarrativeMediaDeltaPatchItemView>,
    /// 单条变更决策状态机快照。
    pub decision_state: NarrativeMediaDeltaDecisionStateView,
    /// 批量变更决策状态机快照。
    pub batch_decision_state: NarrativeMediaDeltaBatchDecisionStateView,
}

/// 驱动无头视图模型的用户或自动化操作指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaDeltaPatchAction {
    /// 选中或取消选中补丁批次。
    SelectBatch {
        /// 目标批次 ID，`None` 表示清除选中。
        batch_id: Option<String>,
    },
    /// 选中或取消选中补丁条目。
    SelectEntry {
        /// 目标条目 ID，`None` 表示清除选中。
        entry_id: Option<String>,
    },
    /// 更新多维筛选与搜索条件（自动复位页码至第 0 页）。
    SetFilter {
        /// 新的筛选条件。
        filter: NarrativeMediaDeltaFilter,
    },
    /// 重置全部筛选条件并复位页码至第 0 页。
    ResetFilter,
    /// 切换条目列表的确定性排序规则。
    SetSortOrder {
        /// 目标排序规则。
        sort_order: NarrativeMediaDeltaSortOrder,
    },
    /// 设置分页页码与每页条目上限。
    SetPagination {
        /// 目标页码（从 0 开始）。
        page_index: usize,
        /// 每页条目数（`1..=200`）。
        page_size: usize,
    },
    /// 标记指定条目的风险/冲突为已解决或重新打开。
    SetRiskResolved {
        /// 目标条目 ID。
        entry_id: String,
        /// 目标风险 ID。
        risk_id: String,
        /// 是否已解决。
        resolved: bool,
    },
    /// 新增或更新指定条目的审阅批注。
    UpsertAnnotation {
        /// 目标条目 ID。
        entry_id: String,
        /// 批注内容输入。
        annotation: NarrativeMediaDeltaAnnotationInput,
    },
    /// 移除指定条目的审阅批注。
    RemoveAnnotation {
        /// 目标条目 ID。
        entry_id: String,
        /// 待移除批注 ID。
        annotation_id: String,
    },
    /// 更新指定批次的审阅备注说明。
    SetBatchNotes {
        /// 目标批次 ID。
        batch_id: String,
        /// 新的备注文本。
        notes: String,
    },
    /// 将指定条目标记为审阅中（`InReview`）。
    MarkInReview {
        /// 目标条目 ID。
        entry_id: String,
    },
    /// 阶段 1：预览单条变更决策（检查阻断门禁与回滚可用性）。
    PreviewDecision {
        /// 目标条目 ID。
        entry_id: String,
        /// 目标决策类型。
        target: NarrativeMediaDeltaDecisionTarget,
        /// 可选决策说明。
        reason: Option<String>,
    },
    /// 阶段 2：为已预览的单条决策签发确定性 BLAKE3 确认令牌。
    RequestConfirmation,
    /// 阶段 3：携带确认令牌提交单条变更决策并发出持久化 Intent。
    ConfirmDecision {
        /// 必须与状态机当前令牌完全一致的 64 位小写十六进制字符串。
        confirmation_token: String,
    },
    /// 取消当前单条决策流程。
    CancelDecision,
    /// 将单条决策状态机复位至 `Idle`。
    ResetDecision,
    /// 批量阶段 1：对显式指定的条目 ID 集合预览批量决策。
    PreviewBatchDecision {
        /// 目标条目 ID 列表（内部自动去重并按字典序升序排列）。
        entry_ids: Vec<String>,
        /// 目标决策类型。
        target: NarrativeMediaDeltaDecisionTarget,
        /// 可选批量决策说明。
        reason: Option<String>,
    },
    /// 批量阶段 1：对当前筛选匹配的全部条目预览批量决策。
    PreviewFilteredBatchDecision {
        /// 目标决策类型。
        target: NarrativeMediaDeltaDecisionTarget,
        /// 可选批量决策说明。
        reason: Option<String>,
    },
    /// 批量阶段 2：为已预览的批量决策签发确定性 BLAKE3 确认令牌。
    RequestBatchConfirmation,
    /// 批量阶段 3：携带批量确认令牌原子提交批量决策并发出持久化 Intent。
    ConfirmBatchDecision {
        /// 必须与批量状态机当前令牌完全一致的 64 位小写十六进制字符串。
        confirmation_token: String,
    },
    /// 取消当前批量决策流程。
    CancelBatchDecision,
    /// 将批量决策状态机复位至 `Idle`。
    ResetBatchDecision,
}

/// 视图模型向外发出的外部执行意图（供持久化层或资产应用层消费）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaDeltaPatchIntent {
    /// 提交单个补丁条目的批准、驳回、回滚或暂缓决策。
    CommitDecision {
        /// 目标条目 ID。
        entry_id: String,
        /// 所属批次 ID。
        batch_id: String,
        /// 已确认的决策类型。
        decision: NarrativeMediaDeltaDecisionTarget,
        /// 条目级 BLAKE3 摘要。
        item_digest_blake3: String,
        /// 验证通过的 BLAKE3 确认令牌。
        confirmation_token: String,
        /// 可选决策理由。
        reason: Option<String>,
    },
    /// 原子提交一组补丁条目的批量决策。
    CommitBatchDecision {
        /// 规范升序排列的目标条目 ID 列表。
        entry_ids: Vec<String>,
        /// 已确认的批量决策类型。
        decision: NarrativeMediaDeltaDecisionTarget,
        /// 签发令牌时的状态 BLAKE3 摘要。
        state_digest_blake3: String,
        /// 验证通过的批量 BLAKE3 确认令牌。
        confirmation_token: String,
        /// 可选批量决策理由。
        reason: Option<String>,
    },
}

/// 单次动作分发结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchActionOutcome {
    /// 执行后的视图模型修订号。
    pub view_revision: u64,
    /// 执行后的状态域隔离 BLAKE3 摘要。
    pub state_digest_blake3: String,
    /// 执行后的单条决策阶段。
    pub phase: NarrativeMediaDeltaReviewPhase,
    /// 执行后的批量决策阶段。
    pub batch_phase: NarrativeMediaDeltaReviewPhase,
    /// 若本次动作处于单条待确认阶段，返回对应令牌。
    pub confirmation_token: Option<String>,
    /// 若本次动作处于批量待确认阶段，返回对应令牌。
    pub batch_confirmation_token: Option<String>,
    /// 若本次动作触发外部持久化意图，返回该意图。
    pub emitted_intent: Option<NarrativeMediaDeltaPatchIntent>,
}

/// 视图模型操作错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaDeltaPatchError {
    /// 指定的批次 ID 不存在。
    BatchNotFound {
        /// 缺失的批次 ID。
        batch_id: String,
    },
    /// 指定的条目 ID 不存在。
    EntryNotFound {
        /// 缺失的条目 ID。
        entry_id: String,
    },
    /// 指定的风险 ID 不存在。
    RiskNotFound {
        /// 条目 ID。
        entry_id: String,
        /// 缺失的风险 ID。
        risk_id: String,
    },
    /// 指定的批注 ID 不存在。
    AnnotationNotFound {
        /// 条目 ID。
        entry_id: String,
        /// 缺失的批注 ID。
        annotation_id: String,
    },
    /// 批注字段不合法。
    InvalidAnnotation {
        /// 具体原因。
        reason: String,
    },
    /// 分页参数非法。
    InvalidPagination {
        /// 非法的每页大小。
        page_size: usize,
    },
    /// 批量决策目标条目集合为空。
    EmptyBatchSelection,
    /// 存在未解决的 `Blocking` 风险，阻断 `Approve` 操作。
    ApproveBlocked {
        /// 被阻断的条目 ID。
        entry_id: String,
        /// 未解决阻断风险数。
        unresolved_blocking_count: usize,
    },
    /// 条目不满足回滚前提条件，阻断 `Rollback` 操作。
    RollbackNotAvailable {
        /// 目标条目 ID。
        entry_id: String,
        /// 不可回滚原因。
        reason: String,
    },
    /// 当前决策阶段不允许执行该状态迁移。
    InvalidPhaseTransition {
        /// 当前阶段。
        current: NarrativeMediaDeltaReviewPhase,
        /// 尝试执行的动作名。
        action: &'static str,
    },
    /// 确认令牌不匹配。
    InvalidConfirmationToken {
        /// 期望的确定性令牌。
        expected: String,
        /// 调用方提供的令牌。
        provided: String,
    },
}

impl fmt::Display for NarrativeMediaDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BatchNotFound { batch_id } => {
                write!(f, "narrative media delta batch '{batch_id}' not found")
            }
            Self::EntryNotFound { entry_id } => {
                write!(f, "narrative media delta entry '{entry_id}' not found")
            }
            Self::RiskNotFound { entry_id, risk_id } => {
                write!(
                    f,
                    "risk flag '{risk_id}' not found on delta entry '{entry_id}'"
                )
            }
            Self::AnnotationNotFound {
                entry_id,
                annotation_id,
            } => write!(
                f,
                "annotation '{annotation_id}' not found on delta entry '{entry_id}'"
            ),
            Self::InvalidAnnotation { reason } => write!(f, "invalid annotation: {reason}"),
            Self::InvalidPagination { page_size } => write!(
                f,
                "invalid page_size {page_size}: must be in 1..={NARRATIVE_MEDIA_DELTA_MAX_PAGE_SIZE}"
            ),
            Self::EmptyBatchSelection => {
                write!(f, "batch decision requires at least one target entry")
            }
            Self::ApproveBlocked {
                entry_id,
                unresolved_blocking_count,
            } => write!(
                f,
                "cannot approve delta entry '{entry_id}': {unresolved_blocking_count} unresolved blocking risk(s)"
            ),
            Self::RollbackNotAvailable { entry_id, reason } => {
                write!(f, "cannot rollback delta entry '{entry_id}': {reason}")
            }
            Self::InvalidPhaseTransition { current, action } => write!(
                f,
                "invalid review phase transition: action '{action}' is not allowed in phase '{}'",
                current.as_str()
            ),
            Self::InvalidConfirmationToken { expected, provided } => write!(
                f,
                "confirmation token mismatch: expected '{expected}', got '{provided}'"
            ),
        }
    }
}

impl std::error::Error for NarrativeMediaDeltaPatchError {}

/// 快照 JSON/RON 严格编解码错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaDeltaPatchCodecError {
    /// 语法格式错误。
    InvalidSyntax {
        /// 格式名称（`json` 或 `ron`）。
        format: &'static str,
        /// 详细原因。
        detail: String,
    },
    /// 遇到未在 Schema 中声明的未知字段。
    UnknownField {
        /// 格式名称。
        format: &'static str,
        /// 所属结构体名称。
        container: &'static str,
        /// 未知字段名。
        field: String,
    },
    /// 同一容器内出现重复字段。
    DuplicateField {
        /// 格式名称。
        format: &'static str,
        /// 所属结构体名称。
        container: &'static str,
        /// 重复字段名。
        field: String,
    },
    /// 缺少必填字段。
    MissingField {
        /// 格式名称。
        format: &'static str,
        /// 所属结构体名称。
        container: &'static str,
        /// 缺失字段名。
        field: &'static str,
    },
    /// 字段值类型或枚举名非法。
    InvalidValue {
        /// 格式名称。
        format: &'static str,
        /// 字段名。
        field: &'static str,
        /// 详细说明。
        detail: String,
    },
    /// 快照 Schema 版本不受支持。
    UnsupportedSchemaVersion {
        /// 实际版本号。
        found: u32,
        /// 期望版本号。
        expected: u32,
    },
    /// 快照完整性 BLAKE3 摘要校验失败。
    DigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
}

impl fmt::Display for NarrativeMediaDeltaPatchCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSyntax { format, detail } => {
                write!(f, "invalid {format} syntax: {detail}")
            }
            Self::UnknownField {
                format,
                container,
                field,
            } => write!(f, "unknown {format} field '{field}' in {container}"),
            Self::DuplicateField {
                format,
                container,
                field,
            } => write!(f, "duplicate {format} field '{field}' in {container}"),
            Self::MissingField {
                format,
                container,
                field,
            } => write!(
                f,
                "missing required {format} field '{field}' in {container}"
            ),
            Self::InvalidValue {
                format,
                field,
                detail,
            } => write!(f, "invalid {format} value for '{field}': {detail}"),
            Self::UnsupportedSchemaVersion { found, expected } => write!(
                f,
                "unsupported narrative media delta view schema version {found} (expected {expected})"
            ),
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "narrative media delta view digest mismatch: expected {expected}, got {actual}"
            ),
        }
    }
}

impl std::error::Error for NarrativeMediaDeltaPatchCodecError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InternalBatchRecord {
    batch_id: String,
    logical_patch_version: u64,
    snapshot_seq: u64,
    base_default_locale: String,
    target_default_locale: String,
    base_manifest_digest_blake3: String,
    target_manifest_digest_blake3: String,
    patch_digest_blake3: String,
    rollback_plan_available: bool,
    rollback_digest_blake3: Option<String>,
    applied_to_active: bool,
    tags: BTreeSet<String>,
    notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InternalEntryRecord {
    entry_id: String,
    batch_id: String,
    line_or_variant_id: String,
    locale_tag: String,
    track_kind: NarrativeMediaDeltaTrackKind,
    op_kind: NarrativeMediaDeltaOpKind,
    layer_tier: NarrativeMediaDeltaLayerTier,
    previous_path: Option<String>,
    next_path: Option<String>,
    previous_digest_blake3: Option<String>,
    next_digest_blake3: Option<String>,
    previous_byte_len: u64,
    next_byte_len: u64,
    previous_duration_ms: u64,
    next_duration_ms: u64,
    previous_cue_count: u32,
    next_cue_count: u32,
    precondition_matched: bool,
    rollback_supported: bool,
    applied_to_active: bool,
    review_status: NarrativeMediaDeltaReviewStatus,
    extra_risks: BTreeMap<String, NarrativeMediaDeltaRiskFlagView>,
    resolved_overrides: BTreeMap<String, bool>,
    annotations: BTreeMap<String, NarrativeMediaDeltaAnnotationView>,
}

/// 叙事多语言媒体增量补丁审阅与变更批准无头视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaPatchViewModel {
    batches: BTreeMap<String, InternalBatchRecord>,
    entries: BTreeMap<String, InternalEntryRecord>,
    duration_drift_warn_ms: u64,
    byte_delta_warn_bytes: u64,
    filter: NarrativeMediaDeltaFilter,
    sort_order: NarrativeMediaDeltaSortOrder,
    page_index: usize,
    page_size: usize,
    selected_batch_id: Option<String>,
    selected_entry_id: Option<String>,
    decision_state: NarrativeMediaDeltaDecisionStateView,
    batch_decision_state: NarrativeMediaDeltaBatchDecisionStateView,
    view_revision: u64,
    pending_intents: Vec<NarrativeMediaDeltaPatchIntent>,
}

impl NarrativeMediaDeltaPatchViewModel {
    /// 使用默认风险告警阈值构建无头视图模型（输入顺序无关）。
    #[must_use]
    pub fn new(
        batches: Vec<NarrativeMediaDeltaBatchInput>,
        entries: Vec<NarrativeMediaDeltaEntryInput>,
    ) -> Self {
        Self::with_thresholds(
            batches,
            entries,
            NARRATIVE_MEDIA_DELTA_DEFAULT_DURATION_DRIFT_WARN_MS,
            NARRATIVE_MEDIA_DELTA_DEFAULT_BYTE_DELTA_WARN_BYTES,
        )
    }

    /// 使用自定义时长漂移与字节增量告警阈值构建无头视图模型。
    #[must_use]
    pub fn with_thresholds(
        batches: Vec<NarrativeMediaDeltaBatchInput>,
        entries: Vec<NarrativeMediaDeltaEntryInput>,
        duration_drift_warn_ms: u64,
        byte_delta_warn_bytes: u64,
    ) -> Self {
        let mut batch_map = BTreeMap::new();
        for batch in batches {
            let batch_id = batch.batch_id.trim().to_owned();
            if batch_id.is_empty() {
                continue;
            }
            let record = InternalBatchRecord {
                batch_id: batch_id.clone(),
                logical_patch_version: batch.logical_patch_version,
                snapshot_seq: batch.snapshot_seq,
                base_default_locale: normalize_locale_tag_canonical(&batch.base_default_locale),
                target_default_locale: normalize_locale_tag_canonical(&batch.target_default_locale),
                base_manifest_digest_blake3: batch
                    .base_manifest_digest_blake3
                    .trim()
                    .to_ascii_lowercase(),
                target_manifest_digest_blake3: batch
                    .target_manifest_digest_blake3
                    .trim()
                    .to_ascii_lowercase(),
                patch_digest_blake3: batch.patch_digest_blake3.trim().to_ascii_lowercase(),
                rollback_plan_available: batch.rollback_plan_available,
                rollback_digest_blake3: batch
                    .rollback_digest_blake3
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                applied_to_active: batch.applied_to_active,
                tags: batch
                    .tags
                    .into_iter()
                    .map(|t| t.trim().to_owned())
                    .filter(|t| !t.is_empty())
                    .collect(),
                notes: batch.notes.trim().to_owned(),
            };
            batch_map.insert(batch_id, record);
        }

        let mut entry_map = BTreeMap::new();
        for entry in entries {
            let entry_id = entry.entry_id.trim().to_owned();
            if entry_id.is_empty() {
                continue;
            }
            let mut extra_risks = BTreeMap::new();
            for risk in entry.extra_risks {
                let risk_id = risk.risk_id.trim().to_owned();
                if risk_id.is_empty() {
                    continue;
                }
                extra_risks.insert(
                    risk_id.clone(),
                    NarrativeMediaDeltaRiskFlagView {
                        risk_id,
                        kind: risk.kind,
                        severity: risk.severity,
                        code: risk.code.trim().to_owned(),
                        detail: risk.detail.trim().to_owned(),
                        resolved: risk.resolved,
                    },
                );
            }
            let mut annotations = BTreeMap::new();
            for ann in entry.initial_annotations {
                let ann_id = ann.annotation_id.trim().to_owned();
                if ann_id.is_empty() || ann.author.trim().is_empty() || ann.body.trim().is_empty() {
                    continue;
                }
                annotations.insert(
                    ann_id.clone(),
                    NarrativeMediaDeltaAnnotationView {
                        annotation_id: ann_id,
                        author: ann.author.trim().to_owned(),
                        logical_tick: ann.logical_tick,
                        body: ann.body.trim().to_owned(),
                        linked_risk_code: ann
                            .linked_risk_code
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty()),
                    },
                );
            }
            let record = InternalEntryRecord {
                entry_id: entry_id.clone(),
                batch_id: entry.batch_id.trim().to_owned(),
                line_or_variant_id: entry.line_or_variant_id.trim().to_owned(),
                locale_tag: normalize_locale_tag_canonical(&entry.locale_tag),
                track_kind: entry.track_kind,
                op_kind: entry.op_kind,
                layer_tier: entry.layer_tier,
                previous_path: entry
                    .previous_path
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                next_path: entry
                    .next_path
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                previous_digest_blake3: entry
                    .previous_digest_blake3
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                next_digest_blake3: entry
                    .next_digest_blake3
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                previous_byte_len: entry.previous_byte_len,
                next_byte_len: entry.next_byte_len,
                previous_duration_ms: entry.previous_duration_ms,
                next_duration_ms: entry.next_duration_ms,
                previous_cue_count: entry.previous_cue_count,
                next_cue_count: entry.next_cue_count,
                precondition_matched: entry.precondition_matched,
                rollback_supported: entry.rollback_supported,
                applied_to_active: entry.applied_to_active,
                review_status: entry.initial_review_status,
                extra_risks,
                resolved_overrides: BTreeMap::new(),
                annotations,
            };
            entry_map.insert(entry_id, record);
        }

        let selected_batch_id = batch_map
            .values()
            .min_by(|a, b| (a.snapshot_seq, &a.batch_id).cmp(&(b.snapshot_seq, &b.batch_id)))
            .map(|b| b.batch_id.clone());
        let selected_entry_id = entry_map.keys().next().cloned();

        Self {
            batches: batch_map,
            entries: entry_map,
            duration_drift_warn_ms,
            byte_delta_warn_bytes,
            filter: NarrativeMediaDeltaFilter::default(),
            sort_order: NarrativeMediaDeltaSortOrder::default(),
            page_index: 0,
            page_size: NARRATIVE_MEDIA_DELTA_DEFAULT_PAGE_SIZE,
            selected_batch_id,
            selected_entry_id,
            decision_state: NarrativeMediaDeltaDecisionStateView::default(),
            batch_decision_state: NarrativeMediaDeltaBatchDecisionStateView::default(),
            view_revision: 0,
            pending_intents: Vec::new(),
        }
    }

    /// 返回当前视图模型修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回尚未被宿主消费的外部 Intent 列表。
    #[must_use]
    pub fn pending_intents(&self) -> &[NarrativeMediaDeltaPatchIntent] {
        &self.pending_intents
    }

    /// 取出并清空当前全部待消费外部 Intent。
    #[must_use]
    pub fn drain_pending_intents(&mut self) -> Vec<NarrativeMediaDeltaPatchIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 计算当前内部业务状态的域隔离 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_MEDIA_DELTA_STATE_DIGEST_DOMAIN);
        hasher.write_bytes(&[0x00]);
        hash_u32(&mut hasher, NARRATIVE_MEDIA_DELTA_VIEW_SCHEMA_VERSION);
        hash_u64(&mut hasher, self.duration_drift_warn_ms);
        hash_u64(&mut hasher, self.byte_delta_warn_bytes);

        hash_u64(&mut hasher, self.batches.len() as u64);
        for batch in self.batches.values() {
            hash_str(&mut hasher, &batch.batch_id);
            hash_u64(&mut hasher, batch.logical_patch_version);
            hash_u64(&mut hasher, batch.snapshot_seq);
            hash_str(&mut hasher, &batch.base_default_locale);
            hash_str(&mut hasher, &batch.target_default_locale);
            hash_str(&mut hasher, &batch.base_manifest_digest_blake3);
            hash_str(&mut hasher, &batch.target_manifest_digest_blake3);
            hash_str(&mut hasher, &batch.patch_digest_blake3);
            hash_bool(&mut hasher, batch.rollback_plan_available);
            hash_opt_str(&mut hasher, batch.rollback_digest_blake3.as_deref());
            hash_bool(&mut hasher, batch.applied_to_active);
            hash_u64(&mut hasher, batch.tags.len() as u64);
            for tag in &batch.tags {
                hash_str(&mut hasher, tag);
            }
            hash_str(&mut hasher, &batch.notes);
        }

        let projected = self.project_all_items();
        hash_u64(&mut hasher, projected.len() as u64);
        for item in projected.values() {
            hash_str(&mut hasher, &item.entry_id);
            hash_str(&mut hasher, &item.item_digest_blake3);
        }

        hash_to_hex(&hasher.finalize())
    }

    /// 纯函数式分发动作，返回新状态与动作结果，不修改原实例。
    pub fn with_action(
        &self,
        action: NarrativeMediaDeltaPatchAction,
    ) -> Result<(Self, NarrativeMediaDeltaPatchActionOutcome), NarrativeMediaDeltaPatchError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 就地分发动作并更新内部状态机。
    pub fn dispatch(
        &mut self,
        action: NarrativeMediaDeltaPatchAction,
    ) -> Result<NarrativeMediaDeltaPatchActionOutcome, NarrativeMediaDeltaPatchError> {
        let mut emitted_intent = None;

        match action {
            NarrativeMediaDeltaPatchAction::SelectBatch { batch_id } => {
                if let Some(id) = batch_id {
                    let trimmed = id.trim();
                    if !self.batches.contains_key(trimmed) {
                        return Err(NarrativeMediaDeltaPatchError::BatchNotFound {
                            batch_id: trimmed.to_owned(),
                        });
                    }
                    self.selected_batch_id = Some(trimmed.to_owned());
                } else {
                    self.selected_batch_id = None;
                }
            }
            NarrativeMediaDeltaPatchAction::SelectEntry { entry_id } => {
                if let Some(id) = entry_id {
                    let trimmed = id.trim();
                    if !self.entries.contains_key(trimmed) {
                        return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                            entry_id: trimmed.to_owned(),
                        });
                    }
                    self.selected_entry_id = Some(trimmed.to_owned());
                } else {
                    self.selected_entry_id = None;
                }
            }
            NarrativeMediaDeltaPatchAction::SetFilter { filter } => {
                self.filter = filter.normalized();
                self.page_index = 0;
            }
            NarrativeMediaDeltaPatchAction::ResetFilter => {
                self.filter = NarrativeMediaDeltaFilter::default();
                self.page_index = 0;
            }
            NarrativeMediaDeltaPatchAction::SetSortOrder { sort_order } => {
                self.sort_order = sort_order;
            }
            NarrativeMediaDeltaPatchAction::SetPagination {
                page_index,
                page_size,
            } => {
                if page_size == 0 || page_size > NARRATIVE_MEDIA_DELTA_MAX_PAGE_SIZE {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPagination { page_size });
                }
                self.page_index = page_index;
                self.page_size = page_size;
            }
            NarrativeMediaDeltaPatchAction::SetRiskResolved {
                entry_id,
                risk_id,
                resolved,
            } => {
                let entry_key = entry_id.trim().to_owned();
                let risk_key = risk_id.trim().to_owned();
                let all_items = self.project_all_items();
                let Some(item_view) = all_items.get(&entry_key) else {
                    return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                        entry_id: entry_key,
                    });
                };
                if !item_view.risk_flags.iter().any(|r| r.risk_id == risk_key) {
                    return Err(NarrativeMediaDeltaPatchError::RiskNotFound {
                        entry_id: entry_key,
                        risk_id: risk_key,
                    });
                }
                if let Some(record) = self.entries.get_mut(&entry_key) {
                    if let Some(extra) = record.extra_risks.get_mut(&risk_key) {
                        extra.resolved = resolved;
                    } else {
                        record.resolved_overrides.insert(risk_key, resolved);
                    }
                }
                self.invalidate_pending_confirmations();
            }
            NarrativeMediaDeltaPatchAction::UpsertAnnotation {
                entry_id,
                annotation,
            } => {
                let entry_key = entry_id.trim().to_owned();
                let ann_id = annotation.annotation_id.trim().to_owned();
                let author = annotation.author.trim().to_owned();
                let body = annotation.body.trim().to_owned();
                if ann_id.is_empty() || author.is_empty() || body.is_empty() {
                    return Err(NarrativeMediaDeltaPatchError::InvalidAnnotation {
                        reason: String::from("annotation_id, author, and body must be non-empty"),
                    });
                }
                let Some(record) = self.entries.get_mut(&entry_key) else {
                    return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                        entry_id: entry_key,
                    });
                };
                record.annotations.insert(
                    ann_id.clone(),
                    NarrativeMediaDeltaAnnotationView {
                        annotation_id: ann_id,
                        author,
                        logical_tick: annotation.logical_tick,
                        body,
                        linked_risk_code: annotation
                            .linked_risk_code
                            .map(|s| s.trim().to_owned())
                            .filter(|s| !s.is_empty()),
                    },
                );
                self.invalidate_pending_confirmations();
            }
            NarrativeMediaDeltaPatchAction::RemoveAnnotation {
                entry_id,
                annotation_id,
            } => {
                let entry_key = entry_id.trim().to_owned();
                let ann_key = annotation_id.trim().to_owned();
                let Some(record) = self.entries.get_mut(&entry_key) else {
                    return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                        entry_id: entry_key,
                    });
                };
                if record.annotations.remove(&ann_key).is_none() {
                    return Err(NarrativeMediaDeltaPatchError::AnnotationNotFound {
                        entry_id: entry_key,
                        annotation_id: ann_key,
                    });
                }
                self.invalidate_pending_confirmations();
            }
            NarrativeMediaDeltaPatchAction::SetBatchNotes { batch_id, notes } => {
                let batch_key = batch_id.trim().to_owned();
                let Some(batch) = self.batches.get_mut(&batch_key) else {
                    return Err(NarrativeMediaDeltaPatchError::BatchNotFound {
                        batch_id: batch_key,
                    });
                };
                batch.notes = notes.trim().to_owned();
                self.invalidate_pending_confirmations();
            }
            NarrativeMediaDeltaPatchAction::MarkInReview { entry_id } => {
                let entry_key = entry_id.trim().to_owned();
                let Some(record) = self.entries.get_mut(&entry_key) else {
                    return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                        entry_id: entry_key,
                    });
                };
                record.review_status = NarrativeMediaDeltaReviewStatus::InReview;
                self.selected_entry_id = Some(entry_key);
                self.invalidate_pending_confirmations();
            }
            NarrativeMediaDeltaPatchAction::PreviewDecision {
                entry_id,
                target,
                reason,
            } => {
                let entry_key = entry_id.trim().to_owned();
                let all_items = self.project_all_items();
                let Some(item_view) = all_items.get(&entry_key) else {
                    return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                        entry_id: entry_key,
                    });
                };
                self.validate_decision_gate(item_view, target)?;
                self.selected_entry_id = Some(entry_key.clone());
                self.decision_state = NarrativeMediaDeltaDecisionStateView {
                    phase: NarrativeMediaDeltaReviewPhase::Previewed,
                    target_entry_id: Some(entry_key),
                    target_decision: Some(target),
                    reason: reason
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    confirmation_token: None,
                };
            }
            NarrativeMediaDeltaPatchAction::RequestConfirmation => {
                if self.decision_state.phase != NarrativeMediaDeltaReviewPhase::Previewed {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.decision_state.phase,
                        action: "RequestConfirmation",
                    });
                }
                let Some(entry_key) = self.decision_state.target_entry_id.clone() else {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.decision_state.phase,
                        action: "RequestConfirmation",
                    });
                };
                let Some(target) = self.decision_state.target_decision else {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.decision_state.phase,
                        action: "RequestConfirmation",
                    });
                };
                let all_items = self.project_all_items();
                let Some(item_view) = all_items.get(&entry_key) else {
                    return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                        entry_id: entry_key,
                    });
                };
                self.validate_decision_gate(item_view, target)?;
                let state_digest = self.state_digest_blake3();
                let token = compute_narrative_media_delta_decision_token(
                    &entry_key,
                    &item_view.item_digest_blake3,
                    target,
                    &state_digest,
                );
                self.decision_state.phase = NarrativeMediaDeltaReviewPhase::AwaitingConfirmation;
                self.decision_state.confirmation_token = Some(token);
            }
            NarrativeMediaDeltaPatchAction::ConfirmDecision { confirmation_token } => {
                if self.decision_state.phase != NarrativeMediaDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.decision_state.phase,
                        action: "ConfirmDecision",
                    });
                }
                let expected = self
                    .decision_state
                    .confirmation_token
                    .clone()
                    .unwrap_or_default();
                if confirmation_token != expected {
                    return Err(NarrativeMediaDeltaPatchError::InvalidConfirmationToken {
                        expected,
                        provided: confirmation_token,
                    });
                }
                let Some(entry_key) = self.decision_state.target_entry_id.clone() else {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.decision_state.phase,
                        action: "ConfirmDecision",
                    });
                };
                let Some(target) = self.decision_state.target_decision else {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.decision_state.phase,
                        action: "ConfirmDecision",
                    });
                };
                let all_items = self.project_all_items();
                let Some(item_view) = all_items.get(&entry_key) else {
                    return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                        entry_id: entry_key,
                    });
                };
                self.validate_decision_gate(item_view, target)?;

                if let Some(record) = self.entries.get_mut(&entry_key) {
                    apply_decision_to_record(record, target);
                }

                let intent = NarrativeMediaDeltaPatchIntent::CommitDecision {
                    entry_id: entry_key,
                    batch_id: item_view.batch_id.clone(),
                    decision: target,
                    item_digest_blake3: item_view.item_digest_blake3.clone(),
                    confirmation_token: expected,
                    reason: self.decision_state.reason.clone(),
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);

                self.decision_state.phase = phase_for_decision(target);
                self.decision_state.confirmation_token = None;
                self.invalidate_batch_confirmation_only();
            }
            NarrativeMediaDeltaPatchAction::CancelDecision => {
                if !matches!(
                    self.decision_state.phase,
                    NarrativeMediaDeltaReviewPhase::Previewed
                        | NarrativeMediaDeltaReviewPhase::AwaitingConfirmation
                ) {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.decision_state.phase,
                        action: "CancelDecision",
                    });
                }
                self.decision_state.phase = NarrativeMediaDeltaReviewPhase::Cancelled;
                self.decision_state.confirmation_token = None;
            }
            NarrativeMediaDeltaPatchAction::ResetDecision => {
                self.decision_state = NarrativeMediaDeltaDecisionStateView::default();
            }
            NarrativeMediaDeltaPatchAction::PreviewBatchDecision {
                entry_ids,
                target,
                reason,
            } => {
                let canonical_ids: BTreeSet<String> = entry_ids
                    .into_iter()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
                if canonical_ids.is_empty() {
                    return Err(NarrativeMediaDeltaPatchError::EmptyBatchSelection);
                }
                let all_items = self.project_all_items();
                for id in &canonical_ids {
                    let Some(item_view) = all_items.get(id) else {
                        return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        });
                    };
                    self.validate_decision_gate(item_view, target)?;
                }
                self.batch_decision_state = NarrativeMediaDeltaBatchDecisionStateView {
                    phase: NarrativeMediaDeltaReviewPhase::Previewed,
                    target_entry_ids: canonical_ids.into_iter().collect(),
                    target_decision: Some(target),
                    reason: reason
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    confirmation_token: None,
                };
            }
            NarrativeMediaDeltaPatchAction::PreviewFilteredBatchDecision { target, reason } => {
                let all_items = self.project_all_items();
                let matched_ids: Vec<String> = all_items
                    .values()
                    .filter(|item| self.matches_filter(item))
                    .map(|item| item.entry_id.clone())
                    .collect();
                if matched_ids.is_empty() {
                    return Err(NarrativeMediaDeltaPatchError::EmptyBatchSelection);
                }
                for id in &matched_ids {
                    if let Some(item_view) = all_items.get(id) {
                        self.validate_decision_gate(item_view, target)?;
                    }
                }
                self.batch_decision_state = NarrativeMediaDeltaBatchDecisionStateView {
                    phase: NarrativeMediaDeltaReviewPhase::Previewed,
                    target_entry_ids: matched_ids,
                    target_decision: Some(target),
                    reason: reason
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty()),
                    confirmation_token: None,
                };
            }
            NarrativeMediaDeltaPatchAction::RequestBatchConfirmation => {
                if self.batch_decision_state.phase != NarrativeMediaDeltaReviewPhase::Previewed {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.batch_decision_state.phase,
                        action: "RequestBatchConfirmation",
                    });
                }
                if self.batch_decision_state.target_entry_ids.is_empty() {
                    return Err(NarrativeMediaDeltaPatchError::EmptyBatchSelection);
                }
                let Some(target) = self.batch_decision_state.target_decision else {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.batch_decision_state.phase,
                        action: "RequestBatchConfirmation",
                    });
                };
                let all_items = self.project_all_items();
                for id in &self.batch_decision_state.target_entry_ids {
                    let Some(item_view) = all_items.get(id) else {
                        return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        });
                    };
                    self.validate_decision_gate(item_view, target)?;
                }
                let state_digest = self.state_digest_blake3();
                let token = compute_narrative_media_delta_batch_token(
                    &self.batch_decision_state.target_entry_ids,
                    target,
                    &state_digest,
                );
                self.batch_decision_state.phase =
                    NarrativeMediaDeltaReviewPhase::AwaitingConfirmation;
                self.batch_decision_state.confirmation_token = Some(token);
            }
            NarrativeMediaDeltaPatchAction::ConfirmBatchDecision { confirmation_token } => {
                if self.batch_decision_state.phase
                    != NarrativeMediaDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.batch_decision_state.phase,
                        action: "ConfirmBatchDecision",
                    });
                }
                let expected = self
                    .batch_decision_state
                    .confirmation_token
                    .clone()
                    .unwrap_or_default();
                if confirmation_token != expected {
                    return Err(NarrativeMediaDeltaPatchError::InvalidConfirmationToken {
                        expected,
                        provided: confirmation_token,
                    });
                }
                let Some(target) = self.batch_decision_state.target_decision else {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.batch_decision_state.phase,
                        action: "ConfirmBatchDecision",
                    });
                };
                let all_items = self.project_all_items();
                for id in &self.batch_decision_state.target_entry_ids {
                    let Some(item_view) = all_items.get(id) else {
                        return Err(NarrativeMediaDeltaPatchError::EntryNotFound {
                            entry_id: id.clone(),
                        });
                    };
                    self.validate_decision_gate(item_view, target)?;
                }
                let state_digest_before = self.state_digest_blake3();
                for id in &self.batch_decision_state.target_entry_ids {
                    if let Some(record) = self.entries.get_mut(id) {
                        apply_decision_to_record(record, target);
                    }
                }
                let intent = NarrativeMediaDeltaPatchIntent::CommitBatchDecision {
                    entry_ids: self.batch_decision_state.target_entry_ids.clone(),
                    decision: target,
                    state_digest_blake3: state_digest_before,
                    confirmation_token: expected,
                    reason: self.batch_decision_state.reason.clone(),
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);

                self.batch_decision_state.phase = phase_for_decision(target);
                self.batch_decision_state.confirmation_token = None;
                self.invalidate_single_confirmation_only();
            }
            NarrativeMediaDeltaPatchAction::CancelBatchDecision => {
                if !matches!(
                    self.batch_decision_state.phase,
                    NarrativeMediaDeltaReviewPhase::Previewed
                        | NarrativeMediaDeltaReviewPhase::AwaitingConfirmation
                ) {
                    return Err(NarrativeMediaDeltaPatchError::InvalidPhaseTransition {
                        current: self.batch_decision_state.phase,
                        action: "CancelBatchDecision",
                    });
                }
                self.batch_decision_state.phase = NarrativeMediaDeltaReviewPhase::Cancelled;
                self.batch_decision_state.confirmation_token = None;
            }
            NarrativeMediaDeltaPatchAction::ResetBatchDecision => {
                self.batch_decision_state = NarrativeMediaDeltaBatchDecisionStateView::default();
            }
        }

        self.view_revision = self.view_revision.saturating_add(1);
        Ok(NarrativeMediaDeltaPatchActionOutcome {
            view_revision: self.view_revision,
            state_digest_blake3: self.state_digest_blake3(),
            phase: self.decision_state.phase,
            batch_phase: self.batch_decision_state.phase,
            confirmation_token: self.decision_state.confirmation_token.clone(),
            batch_confirmation_token: self.batch_decision_state.confirmation_token.clone(),
            emitted_intent,
        })
    }

    /// 投影生成当前完整、确定性排序与分页的只读快照。
    #[must_use]
    pub fn snapshot(&self) -> NarrativeMediaDeltaPatchView {
        let all_items = self.project_all_items();
        let batch_seq_map: BTreeMap<&str, u64> = self
            .batches
            .values()
            .map(|b| (b.batch_id.as_str(), b.snapshot_seq))
            .collect();

        let batches = self.project_batches(&all_items);

        let mut matching: Vec<NarrativeMediaDeltaPatchItemView> = all_items
            .values()
            .filter(|item| self.matches_filter(item))
            .cloned()
            .collect();

        matching.sort_by(|a, b| compare_items(a, b, self.sort_order, &batch_seq_map));

        let diff_summary = compute_diff_summary(&matching);

        let total_matching_items = matching.len();
        let page_size = self.page_size.clamp(1, NARRATIVE_MEDIA_DELTA_MAX_PAGE_SIZE);
        let total_pages = if total_matching_items == 0 {
            0
        } else {
            total_matching_items.div_ceil(page_size)
        };
        let clamped_page_index = if total_pages == 0 {
            0
        } else {
            self.page_index.min(total_pages - 1)
        };
        let start = clamped_page_index.saturating_mul(page_size);
        let end = start.saturating_add(page_size).min(total_matching_items);
        let page_items = if start < total_matching_items {
            matching[start..end].to_vec()
        } else {
            Vec::new()
        };

        let pagination = NarrativeMediaDeltaPagination {
            page_index: clamped_page_index,
            page_size,
            total_matching_items,
            total_pages,
            has_prev_page: clamped_page_index > 0,
            has_next_page: total_pages > 0 && clamped_page_index + 1 < total_pages,
        };

        let mut verdict_ready_count = 0usize;
        let mut verdict_warning_count = 0usize;
        let mut verdict_blocked_count = 0usize;
        let mut pending_count = 0usize;
        let mut in_review_count = 0usize;
        let mut approved_count = 0usize;
        let mut rejected_count = 0usize;
        let mut rolled_back_count = 0usize;
        let mut deferred_count = 0usize;
        let mut unresolved_blocking_total = 0usize;
        let mut unresolved_warning_total = 0usize;

        for item in all_items.values() {
            match item.verdict {
                NarrativeMediaDeltaReviewVerdict::Ready => verdict_ready_count += 1,
                NarrativeMediaDeltaReviewVerdict::ReadyWithWarnings => verdict_warning_count += 1,
                NarrativeMediaDeltaReviewVerdict::Blocked => verdict_blocked_count += 1,
            }
            match item.review_status {
                NarrativeMediaDeltaReviewStatus::Pending => pending_count += 1,
                NarrativeMediaDeltaReviewStatus::InReview => in_review_count += 1,
                NarrativeMediaDeltaReviewStatus::Approved => approved_count += 1,
                NarrativeMediaDeltaReviewStatus::Rejected => rejected_count += 1,
                NarrativeMediaDeltaReviewStatus::RolledBack => rolled_back_count += 1,
                NarrativeMediaDeltaReviewStatus::Deferred => deferred_count += 1,
            }
            unresolved_blocking_total += item.unresolved_blocking_count;
            unresolved_warning_total += item.unresolved_warning_count;
        }

        let overall_verdict = if verdict_blocked_count > 0 {
            NarrativeMediaDeltaReviewVerdict::Blocked
        } else if verdict_warning_count > 0 {
            NarrativeMediaDeltaReviewVerdict::ReadyWithWarnings
        } else {
            NarrativeMediaDeltaReviewVerdict::Ready
        };

        let summary = NarrativeMediaDeltaPatchSummary {
            total_batches: batches.len(),
            total_entries: all_items.len(),
            matching_entries: total_matching_items,
            page_entries: page_items.len(),
            verdict_ready_count,
            verdict_warning_count,
            verdict_blocked_count,
            pending_count,
            in_review_count,
            approved_count,
            rejected_count,
            rolled_back_count,
            deferred_count,
            unresolved_blocking_total,
            unresolved_warning_total,
            overall_verdict,
        };

        let selected_detail = self
            .selected_entry_id
            .as_deref()
            .and_then(|id| all_items.get(id).cloned());

        let mut view = NarrativeMediaDeltaPatchView {
            schema_version: NARRATIVE_MEDIA_DELTA_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            state_digest_blake3: self.state_digest_blake3(),
            view_digest_blake3: String::new(),
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            pagination,
            selected_batch_id: self.selected_batch_id.clone(),
            selected_entry_id: self.selected_entry_id.clone(),
            summary,
            diff_summary,
            batches,
            items: page_items,
            selected_detail,
            decision_state: self.decision_state.clone(),
            batch_decision_state: self.batch_decision_state.clone(),
        };
        view.view_digest_blake3 = compute_view_digest_blake3(&view);
        view
    }

    fn invalidate_pending_confirmations(&mut self) {
        self.invalidate_single_confirmation_only();
        self.invalidate_batch_confirmation_only();
    }

    fn invalidate_single_confirmation_only(&mut self) {
        if matches!(
            self.decision_state.phase,
            NarrativeMediaDeltaReviewPhase::Previewed
                | NarrativeMediaDeltaReviewPhase::AwaitingConfirmation
        ) {
            self.decision_state = NarrativeMediaDeltaDecisionStateView::default();
        }
    }

    fn invalidate_batch_confirmation_only(&mut self) {
        if matches!(
            self.batch_decision_state.phase,
            NarrativeMediaDeltaReviewPhase::Previewed
                | NarrativeMediaDeltaReviewPhase::AwaitingConfirmation
        ) {
            self.batch_decision_state = NarrativeMediaDeltaBatchDecisionStateView::default();
        }
    }

    fn validate_decision_gate(
        &self,
        item: &NarrativeMediaDeltaPatchItemView,
        target: NarrativeMediaDeltaDecisionTarget,
    ) -> Result<(), NarrativeMediaDeltaPatchError> {
        match target {
            NarrativeMediaDeltaDecisionTarget::Approve => {
                if !item.approve_allowed {
                    return Err(NarrativeMediaDeltaPatchError::ApproveBlocked {
                        entry_id: item.entry_id.clone(),
                        unresolved_blocking_count: item.unresolved_blocking_count,
                    });
                }
            }
            NarrativeMediaDeltaDecisionTarget::Rollback => {
                if !item.rollback_allowed {
                    let reason = if !item.rollback_supported {
                        String::from("entry or batch does not provide a verified rollback plan")
                    } else {
                        String::from("entry is not currently applied or approved for rollback")
                    };
                    return Err(NarrativeMediaDeltaPatchError::RollbackNotAvailable {
                        entry_id: item.entry_id.clone(),
                        reason,
                    });
                }
            }
            NarrativeMediaDeltaDecisionTarget::Reject
            | NarrativeMediaDeltaDecisionTarget::Defer => {}
        }
        Ok(())
    }

    fn matches_filter(&self, item: &NarrativeMediaDeltaPatchItemView) -> bool {
        if let Some(batch_id) = &self.filter.batch_id
            && &item.batch_id != batch_id
        {
            return false;
        }
        if let Some(locale_tag) = &self.filter.locale_tag
            && &item.locale_tag != locale_tag
        {
            return false;
        }
        if let Some(track_kind) = self.filter.track_kind
            && item.track_kind != track_kind
        {
            return false;
        }
        if let Some(op_kind) = self.filter.op_kind
            && item.op_kind != op_kind
        {
            return false;
        }
        if let Some(review_status) = self.filter.review_status
            && item.review_status != review_status
        {
            return false;
        }
        if let Some(min_sev) = self.filter.min_risk_severity {
            let has_matching_risk = item
                .risk_flags
                .iter()
                .any(|r| !r.resolved && r.severity.rank() >= min_sev.rank());
            if !has_matching_risk {
                return false;
            }
        }
        if self.filter.conflicts_only
            && item.unresolved_blocking_count == 0
            && item.unresolved_warning_count == 0
        {
            return false;
        }
        if self.filter.rollback_capable_only && !item.rollback_allowed {
            return false;
        }
        if !self.filter.keyword.is_empty() {
            let kw = self.filter.keyword.to_ascii_lowercase();
            let hit = item.entry_id.to_ascii_lowercase().contains(&kw)
                || item.batch_id.to_ascii_lowercase().contains(&kw)
                || item.line_or_variant_id.to_ascii_lowercase().contains(&kw)
                || item.locale_tag.to_ascii_lowercase().contains(&kw)
                || item
                    .previous_path
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().contains(&kw))
                || item
                    .next_path
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().contains(&kw))
                || item.risk_flags.iter().any(|r| {
                    r.code.to_ascii_lowercase().contains(&kw)
                        || r.detail.to_ascii_lowercase().contains(&kw)
                })
                || item.annotations.iter().any(|a| {
                    a.body.to_ascii_lowercase().contains(&kw)
                        || a.author.to_ascii_lowercase().contains(&kw)
                });
            if !hit {
                return false;
            }
        }
        true
    }

    fn project_all_items(&self) -> BTreeMap<String, NarrativeMediaDeltaPatchItemView> {
        let subtitle_pairs: BTreeSet<(&str, &str, &str)> = self
            .entries
            .values()
            .filter(|e| e.track_kind == NarrativeMediaDeltaTrackKind::Subtitle)
            .map(|e| {
                (
                    e.batch_id.as_str(),
                    e.line_or_variant_id.as_str(),
                    e.locale_tag.as_str(),
                )
            })
            .collect();

        let mut projected = BTreeMap::new();
        for (entry_id, record) in &self.entries {
            let batch_opt = self.batches.get(&record.batch_id);
            let net_byte_delta = signed_u64_delta(record.previous_byte_len, record.next_byte_len);
            let net_duration_delta_ms =
                signed_u64_delta(record.previous_duration_ms, record.next_duration_ms);

            let effective_rollback_supported =
                record.rollback_supported && batch_opt.is_none_or(|b| b.rollback_plan_available);

            let mut risks = BTreeMap::new();

            if !record.precondition_matched {
                insert_auto_risk(
                    &mut risks,
                    &record.resolved_overrides,
                    "auto:precondition_drift",
                    NarrativeMediaDeltaRiskKind::PreconditionDrift,
                    NarrativeMediaDeltaRiskSeverity::Blocking,
                    "E_DELTA_PRECONDITION_DRIFT",
                    "基准叙事媒体清单前置条件漂移，需重新基线对齐后再批准",
                );
            }

            if !has_valid_op_digests(record) {
                insert_auto_risk(
                    &mut risks,
                    &record.resolved_overrides,
                    "auto:digest_invalid",
                    NarrativeMediaDeltaRiskKind::DigestMismatch,
                    NarrativeMediaDeltaRiskSeverity::Blocking,
                    "E_DELTA_DIGEST_INVALID",
                    "增量条目的 BLAKE3 摘要缺失或不符合 64 位小写十六进制格式",
                );
            }

            if has_invalid_virtual_path(record) {
                insert_auto_risk(
                    &mut risks,
                    &record.resolved_overrides,
                    "auto:invalid_path",
                    NarrativeMediaDeltaRiskKind::InvalidVirtualPath,
                    NarrativeMediaDeltaRiskSeverity::Blocking,
                    "E_DELTA_INVALID_PATH",
                    "虚拟路径包含保留引擎前缀、路径遍历段或非法分隔符",
                );
            }

            if !effective_rollback_supported {
                insert_auto_risk(
                    &mut risks,
                    &record.resolved_overrides,
                    "auto:missing_rollback_plan",
                    NarrativeMediaDeltaRiskKind::MissingRollbackPlan,
                    NarrativeMediaDeltaRiskSeverity::Warning,
                    "W_DELTA_NO_ROLLBACK_PLAN",
                    "当前条目或所属批次缺少已校验的逆向回滚计划",
                );
            }

            if record.op_kind == NarrativeMediaDeltaOpKind::Modify
                && net_duration_delta_ms.unsigned_abs() > self.duration_drift_warn_ms
            {
                insert_auto_risk(
                    &mut risks,
                    &record.resolved_overrides,
                    "auto:duration_drift",
                    NarrativeMediaDeltaRiskKind::DurationDrift,
                    NarrativeMediaDeltaRiskSeverity::Warning,
                    "W_DELTA_DURATION_DRIFT",
                    "音频或字幕时长变化超出告警阈值，建议核对演出同步时间轴",
                );
            }

            if net_byte_delta.unsigned_abs() > self.byte_delta_warn_bytes {
                insert_auto_risk(
                    &mut risks,
                    &record.resolved_overrides,
                    "auto:payload_spike",
                    NarrativeMediaDeltaRiskKind::PayloadSpike,
                    NarrativeMediaDeltaRiskSeverity::Warning,
                    "W_DELTA_PAYLOAD_SPIKE",
                    "单条目媒体载荷体积变化超出阈值，建议核查编码压缩参数",
                );
            }

            if record.op_kind == NarrativeMediaDeltaOpKind::Remove
                && record.layer_tier == NarrativeMediaDeltaLayerTier::Base
            {
                insert_auto_risk(
                    &mut risks,
                    &record.resolved_overrides,
                    "auto:destructive_remove",
                    NarrativeMediaDeltaRiskKind::DestructiveRemoval,
                    NarrativeMediaDeltaRiskSeverity::Warning,
                    "W_DELTA_DESTRUCTIVE_REMOVE",
                    "涉及基础层媒体资源移除，可能影响缺省语种回退链路",
                );
            }

            if record.track_kind == NarrativeMediaDeltaTrackKind::Voiceover
                && record.op_kind != NarrativeMediaDeltaOpKind::Remove
                && net_duration_delta_ms.unsigned_abs() > self.duration_drift_warn_ms
                && !subtitle_pairs.contains(&(
                    record.batch_id.as_str(),
                    record.line_or_variant_id.as_str(),
                    record.locale_tag.as_str(),
                ))
            {
                insert_auto_risk(
                    &mut risks,
                    &record.resolved_overrides,
                    "auto:track_pair_mismatch",
                    NarrativeMediaDeltaRiskKind::TrackPairMismatch,
                    NarrativeMediaDeltaRiskSeverity::Warning,
                    "W_DELTA_TRACK_PAIR_MISMATCH",
                    "语音轨发生显著时长变更但同批次未包含同语种配对字幕轨增量",
                );
            }

            for (risk_id, extra) in &record.extra_risks {
                risks.insert(risk_id.clone(), extra.clone());
            }

            let mut risk_flags: Vec<NarrativeMediaDeltaRiskFlagView> =
                risks.into_values().collect();
            risk_flags.sort_by(|a, b| {
                a.resolved
                    .cmp(&b.resolved)
                    .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
                    .then_with(|| a.risk_id.cmp(&b.risk_id))
            });

            let mut unresolved_blocking_count = 0usize;
            let mut unresolved_warning_count = 0usize;
            let mut unresolved_info_count = 0usize;
            for r in &risk_flags {
                if !r.resolved {
                    match r.severity {
                        NarrativeMediaDeltaRiskSeverity::Blocking => {
                            unresolved_blocking_count += 1;
                        }
                        NarrativeMediaDeltaRiskSeverity::Warning => {
                            unresolved_warning_count += 1;
                        }
                        NarrativeMediaDeltaRiskSeverity::Info => {
                            unresolved_info_count += 1;
                        }
                    }
                }
            }

            let verdict = if unresolved_blocking_count > 0 {
                NarrativeMediaDeltaReviewVerdict::Blocked
            } else if unresolved_warning_count > 0 {
                NarrativeMediaDeltaReviewVerdict::ReadyWithWarnings
            } else {
                NarrativeMediaDeltaReviewVerdict::Ready
            };

            let approve_allowed = unresolved_blocking_count == 0;
            let rollback_allowed = effective_rollback_supported
                && (record.applied_to_active
                    || record.review_status == NarrativeMediaDeltaReviewStatus::Approved)
                && record.review_status != NarrativeMediaDeltaReviewStatus::RolledBack;

            let mut annotations: Vec<NarrativeMediaDeltaAnnotationView> =
                record.annotations.values().cloned().collect();
            annotations.sort_by(|a, b| {
                a.logical_tick
                    .cmp(&b.logical_tick)
                    .then_with(|| a.annotation_id.cmp(&b.annotation_id))
            });

            let mut item = NarrativeMediaDeltaPatchItemView {
                entry_id: record.entry_id.clone(),
                batch_id: record.batch_id.clone(),
                line_or_variant_id: record.line_or_variant_id.clone(),
                locale_tag: record.locale_tag.clone(),
                track_kind: record.track_kind,
                op_kind: record.op_kind,
                layer_tier: record.layer_tier,
                previous_path: record.previous_path.clone(),
                next_path: record.next_path.clone(),
                previous_digest_blake3: record.previous_digest_blake3.clone(),
                next_digest_blake3: record.next_digest_blake3.clone(),
                previous_byte_len: record.previous_byte_len,
                next_byte_len: record.next_byte_len,
                net_byte_delta,
                previous_duration_ms: record.previous_duration_ms,
                next_duration_ms: record.next_duration_ms,
                net_duration_delta_ms,
                previous_cue_count: record.previous_cue_count,
                next_cue_count: record.next_cue_count,
                precondition_matched: record.precondition_matched,
                rollback_supported: effective_rollback_supported,
                applied_to_active: record.applied_to_active,
                review_status: record.review_status,
                verdict,
                approve_allowed,
                rollback_allowed,
                unresolved_blocking_count,
                unresolved_warning_count,
                unresolved_info_count,
                risk_flags,
                annotations,
                item_digest_blake3: String::new(),
            };
            item.item_digest_blake3 = compute_item_digest_blake3(&item);
            projected.insert(entry_id.clone(), item);
        }
        projected
    }

    fn project_batches(
        &self,
        all_items: &BTreeMap<String, NarrativeMediaDeltaPatchItemView>,
    ) -> Vec<NarrativeMediaDeltaBatchSummaryView> {
        let mut by_batch: BTreeMap<&str, Vec<&NarrativeMediaDeltaPatchItemView>> = BTreeMap::new();
        for item in all_items.values() {
            by_batch
                .entry(item.batch_id.as_str())
                .or_default()
                .push(item);
        }

        let mut out = Vec::with_capacity(self.batches.len());
        for batch in self.batches.values() {
            let entries = by_batch
                .get(batch.batch_id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            let mut pending_entries = 0usize;
            let mut approved_entries = 0usize;
            let mut rejected_entries = 0usize;
            let mut rolled_back_entries = 0usize;
            let mut deferred_entries = 0usize;
            let mut unresolved_blocking_count = 0usize;
            let mut unresolved_warning_count = 0usize;
            let mut net_byte_delta = 0i64;
            let mut net_duration_delta_ms = 0i64;
            let mut affected_locales = BTreeSet::new();

            for item in entries {
                match item.review_status {
                    NarrativeMediaDeltaReviewStatus::Pending
                    | NarrativeMediaDeltaReviewStatus::InReview => pending_entries += 1,
                    NarrativeMediaDeltaReviewStatus::Approved => approved_entries += 1,
                    NarrativeMediaDeltaReviewStatus::Rejected => rejected_entries += 1,
                    NarrativeMediaDeltaReviewStatus::RolledBack => rolled_back_entries += 1,
                    NarrativeMediaDeltaReviewStatus::Deferred => deferred_entries += 1,
                }
                unresolved_blocking_count += item.unresolved_blocking_count;
                unresolved_warning_count += item.unresolved_warning_count;
                net_byte_delta = net_byte_delta.saturating_add(item.net_byte_delta);
                net_duration_delta_ms =
                    net_duration_delta_ms.saturating_add(item.net_duration_delta_ms);
                affected_locales.insert(item.locale_tag.clone());
            }

            let verdict = if unresolved_blocking_count > 0 {
                NarrativeMediaDeltaReviewVerdict::Blocked
            } else if unresolved_warning_count > 0 {
                NarrativeMediaDeltaReviewVerdict::ReadyWithWarnings
            } else {
                NarrativeMediaDeltaReviewVerdict::Ready
            };

            let mut view = NarrativeMediaDeltaBatchSummaryView {
                batch_id: batch.batch_id.clone(),
                logical_patch_version: batch.logical_patch_version,
                snapshot_seq: batch.snapshot_seq,
                base_default_locale: batch.base_default_locale.clone(),
                target_default_locale: batch.target_default_locale.clone(),
                base_manifest_digest_blake3: batch.base_manifest_digest_blake3.clone(),
                target_manifest_digest_blake3: batch.target_manifest_digest_blake3.clone(),
                patch_digest_blake3: batch.patch_digest_blake3.clone(),
                rollback_plan_available: batch.rollback_plan_available,
                rollback_digest_blake3: batch.rollback_digest_blake3.clone(),
                applied_to_active: batch.applied_to_active,
                total_entries: entries.len(),
                pending_entries,
                approved_entries,
                rejected_entries,
                rolled_back_entries,
                deferred_entries,
                unresolved_blocking_count,
                unresolved_warning_count,
                net_byte_delta,
                net_duration_delta_ms,
                affected_locales: affected_locales.into_iter().collect(),
                tags: batch.tags.iter().cloned().collect(),
                notes: batch.notes.clone(),
                verdict,
                batch_digest_blake3: String::new(),
            };
            view.batch_digest_blake3 = compute_batch_digest_blake3(&view);
            out.push(view);
        }

        out.sort_by(|a, b| (a.snapshot_seq, &a.batch_id).cmp(&(b.snapshot_seq, &b.batch_id)));
        out
    }
}

/// 计算单条变更决策的确定性域隔离 BLAKE3 确认令牌（64 位小写十六进制）。
#[must_use]
pub fn compute_narrative_media_delta_decision_token(
    entry_id: &str,
    item_digest_blake3: &str,
    target: NarrativeMediaDeltaDecisionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_TOKEN_DOMAIN);
    hasher.write_bytes(&[0x00]);
    hash_str(&mut hasher, entry_id);
    hash_str(&mut hasher, item_digest_blake3);
    hash_str(&mut hasher, target.as_str());
    hash_str(&mut hasher, state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 计算批量变更决策的确定性域隔离 BLAKE3 确认令牌（64 位小写十六进制）。
#[must_use]
pub fn compute_narrative_media_delta_batch_token(
    entry_ids: &[String],
    target: NarrativeMediaDeltaDecisionTarget,
    state_digest_blake3: &str,
) -> String {
    let canonical: BTreeSet<&str> = entry_ids.iter().map(String::as_str).collect();
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_BATCH_TOKEN_DOMAIN);
    hasher.write_bytes(&[0x00]);
    hash_u64(&mut hasher, canonical.len() as u64);
    for id in canonical {
        hash_str(&mut hasher, id);
    }
    hash_str(&mut hasher, target.as_str());
    hash_str(&mut hasher, state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 格式化人类可读的叙事媒体增量补丁审阅摘要文本。
#[must_use]
pub fn format_narrative_media_delta_patch_summary(view: &NarrativeMediaDeltaPatchView) -> String {
    let mut out = String::new();
    format_narrative_media_delta_patch_summary_into(view, &mut out);
    out
}

/// 将人类可读的叙事媒体增量补丁审阅摘要写入复用缓冲区（规范 LF 换行）。
pub fn format_narrative_media_delta_patch_summary_into(
    view: &NarrativeMediaDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "NarrativeMediaDeltaPatchView v{} (rev={}, verdict={})",
        view.schema_version,
        view.view_revision,
        view.summary.overall_verdict.as_str()
    );
    let _ = writeln!(
        out,
        "Batches: {} | Entries: {}/{} (page {}/{}, showing {})",
        view.summary.total_batches,
        view.summary.matching_entries,
        view.summary.total_entries,
        if view.pagination.total_pages == 0 {
            0
        } else {
            view.pagination.page_index + 1
        },
        view.pagination.total_pages,
        view.summary.page_entries
    );
    let _ = writeln!(
        out,
        "Status: pending={} in_review={} approved={} rejected={} rolled_back={} deferred={}",
        view.summary.pending_count,
        view.summary.in_review_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.rolled_back_count,
        view.summary.deferred_count
    );
    let _ = writeln!(
        out,
        "Risks: blocking={} warning={} | Diff: +{} ~{} -{} bytes={} duration_ms={}",
        view.summary.unresolved_blocking_total,
        view.summary.unresolved_warning_total,
        view.diff_summary.added_count,
        view.diff_summary.modified_count,
        view.diff_summary.removed_count,
        view.diff_summary.net_byte_delta,
        view.diff_summary.net_duration_delta_ms
    );
    let _ = writeln!(
        out,
        "Decision: single={} batch={} | Digest: {}",
        view.decision_state.phase.as_str(),
        view.batch_decision_state.phase.as_str(),
        view.view_digest_blake3
    );
}

/// 将快照序列化为规范 LF 换行的确定性 JSON 字符串。
#[must_use]
pub fn format_narrative_media_delta_patch_view_json(view: &NarrativeMediaDeltaPatchView) -> String {
    let mut out = String::new();
    format_narrative_media_delta_patch_view_json_into(view, &mut out);
    out
}

/// 将快照写入复用缓冲区以生成规范 LF 换行的确定性 JSON 文本。
pub fn format_narrative_media_delta_patch_view_json_into(
    view: &NarrativeMediaDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_json(view, out);
    out.push('\n');
}

/// 将快照序列化为规范 LF 换行的确定性 RON 字符串。
#[must_use]
pub fn format_narrative_media_delta_patch_view_ron(view: &NarrativeMediaDeltaPatchView) -> String {
    let mut out = String::new();
    format_narrative_media_delta_patch_view_ron_into(view, &mut out);
    out
}

/// 将快照写入复用缓冲区以生成规范 LF 换行的确定性 RON 文本。
pub fn format_narrative_media_delta_patch_view_ron_into(
    view: &NarrativeMediaDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    write_view_ron(view, out);
    out.push('\n');
}

/// 严格解析确定性 JSON 快照文本（校验 Schema 版本、未知/重复/缺失字段及 BLAKE3 摘要）。
pub fn parse_narrative_media_delta_patch_view_json_strict(
    input: &str,
) -> Result<NarrativeMediaDeltaPatchView, NarrativeMediaDeltaPatchCodecError> {
    let mut parser = StrictValueParser::new(input, true);
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
            format: "json",
            detail: format!("unexpected trailing characters at byte {}", parser.pos),
        });
    }
    decode_view_strict(&root, "json")
}

/// 严格解析确定性 RON 快照文本（校验 Schema 版本、未知/重复/缺失字段及 BLAKE3 摘要）。
pub fn parse_narrative_media_delta_patch_view_ron_strict(
    input: &str,
) -> Result<NarrativeMediaDeltaPatchView, NarrativeMediaDeltaPatchCodecError> {
    let mut parser = StrictValueParser::new(input, false);
    let root = parser.parse_value(0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
            format: "ron",
            detail: format!("unexpected trailing characters at byte {}", parser.pos),
        });
    }
    decode_view_strict(&root, "ron")
}

// ============================================================================
// 内部业务逻辑、风险检测与摘要辅助函数
// ============================================================================

fn apply_decision_to_record(
    record: &mut InternalEntryRecord,
    target: NarrativeMediaDeltaDecisionTarget,
) {
    match target {
        NarrativeMediaDeltaDecisionTarget::Approve => {
            record.review_status = NarrativeMediaDeltaReviewStatus::Approved;
            record.applied_to_active = true;
        }
        NarrativeMediaDeltaDecisionTarget::Reject => {
            record.review_status = NarrativeMediaDeltaReviewStatus::Rejected;
        }
        NarrativeMediaDeltaDecisionTarget::Rollback => {
            record.review_status = NarrativeMediaDeltaReviewStatus::RolledBack;
            record.applied_to_active = false;
        }
        NarrativeMediaDeltaDecisionTarget::Defer => {
            record.review_status = NarrativeMediaDeltaReviewStatus::Deferred;
        }
    }
}

const fn phase_for_decision(
    target: NarrativeMediaDeltaDecisionTarget,
) -> NarrativeMediaDeltaReviewPhase {
    match target {
        NarrativeMediaDeltaDecisionTarget::Approve => NarrativeMediaDeltaReviewPhase::Approved,
        NarrativeMediaDeltaDecisionTarget::Reject => NarrativeMediaDeltaReviewPhase::Rejected,
        NarrativeMediaDeltaDecisionTarget::Rollback => NarrativeMediaDeltaReviewPhase::RolledBack,
        NarrativeMediaDeltaDecisionTarget::Defer => NarrativeMediaDeltaReviewPhase::Deferred,
    }
}

fn signed_u64_delta(prev: u64, next: u64) -> i64 {
    if next >= prev {
        i64::try_from(next - prev).unwrap_or(i64::MAX)
    } else {
        let diff = prev - next;
        i64::try_from(diff).map_or(i64::MIN, |v| -v)
    }
}

fn is_valid_blake3_hex(s: &str) -> bool {
    s.len() == DIGEST_HEX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn has_valid_op_digests(record: &InternalEntryRecord) -> bool {
    match record.op_kind {
        NarrativeMediaDeltaOpKind::Add => record
            .next_digest_blake3
            .as_deref()
            .is_some_and(is_valid_blake3_hex),
        NarrativeMediaDeltaOpKind::Modify => {
            record
                .previous_digest_blake3
                .as_deref()
                .is_some_and(is_valid_blake3_hex)
                && record
                    .next_digest_blake3
                    .as_deref()
                    .is_some_and(is_valid_blake3_hex)
        }
        NarrativeMediaDeltaOpKind::Remove => record
            .previous_digest_blake3
            .as_deref()
            .is_some_and(is_valid_blake3_hex),
    }
}

fn is_valid_virtual_path(path: &str) -> bool {
    if path.is_empty()
        || path.contains('\\')
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains(':')
        || path.contains("//")
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    for prefix in RESERVED_VIRTUAL_PATH_PREFIXES {
        if path.starts_with(prefix) {
            return false;
        }
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

fn has_invalid_virtual_path(record: &InternalEntryRecord) -> bool {
    if record
        .previous_path
        .as_deref()
        .is_some_and(|p| !is_valid_virtual_path(p))
    {
        return true;
    }
    if record
        .next_path
        .as_deref()
        .is_some_and(|p| !is_valid_virtual_path(p))
    {
        return true;
    }
    false
}

fn insert_auto_risk(
    risks: &mut BTreeMap<String, NarrativeMediaDeltaRiskFlagView>,
    overrides: &BTreeMap<String, bool>,
    risk_id: &str,
    kind: NarrativeMediaDeltaRiskKind,
    severity: NarrativeMediaDeltaRiskSeverity,
    code: &str,
    detail: &str,
) {
    let resolved = overrides.get(risk_id).copied().unwrap_or(false);
    risks.insert(
        risk_id.to_owned(),
        NarrativeMediaDeltaRiskFlagView {
            risk_id: risk_id.to_owned(),
            kind,
            severity,
            code: code.to_owned(),
            detail: detail.to_owned(),
            resolved,
        },
    );
}

fn compare_items(
    a: &NarrativeMediaDeltaPatchItemView,
    b: &NarrativeMediaDeltaPatchItemView,
    sort_order: NarrativeMediaDeltaSortOrder,
    batch_seq_map: &BTreeMap<&str, u64>,
) -> Ordering {
    match sort_order {
        NarrativeMediaDeltaSortOrder::RiskSeverityDescThenIdAsc => b
            .unresolved_blocking_count
            .cmp(&a.unresolved_blocking_count)
            .then_with(|| b.unresolved_warning_count.cmp(&a.unresolved_warning_count))
            .then_with(|| b.unresolved_info_count.cmp(&a.unresolved_info_count))
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        NarrativeMediaDeltaSortOrder::IdAsc => a.entry_id.cmp(&b.entry_id),
        NarrativeMediaDeltaSortOrder::LocaleAscThenIdAsc => a
            .locale_tag
            .cmp(&b.locale_tag)
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        NarrativeMediaDeltaSortOrder::ByteDeltaAbsDescThenIdAsc => b
            .net_byte_delta
            .unsigned_abs()
            .cmp(&a.net_byte_delta.unsigned_abs())
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        NarrativeMediaDeltaSortOrder::ReviewStatusAscThenIdAsc => a
            .review_status
            .cmp(&b.review_status)
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        NarrativeMediaDeltaSortOrder::BatchSeqAscThenIdAsc => {
            let seq_a = batch_seq_map
                .get(a.batch_id.as_str())
                .copied()
                .unwrap_or(u64::MAX);
            let seq_b = batch_seq_map
                .get(b.batch_id.as_str())
                .copied()
                .unwrap_or(u64::MAX);
            seq_a
                .cmp(&seq_b)
                .then_with(|| a.batch_id.cmp(&b.batch_id))
                .then_with(|| a.entry_id.cmp(&b.entry_id))
        }
    }
}

fn compute_diff_summary(
    items: &[NarrativeMediaDeltaPatchItemView],
) -> NarrativeMediaDeltaDiffSummaryView {
    let mut added_count = 0usize;
    let mut modified_count = 0usize;
    let mut removed_count = 0usize;
    let mut voiceover_count = 0usize;
    let mut subtitle_count = 0usize;
    let mut lip_sync_count = 0usize;
    let mut asset_variant_count = 0usize;
    let mut line_spec_count = 0usize;
    let mut net_byte_delta = 0i64;
    let mut net_duration_delta_ms = 0i64;
    let mut affected_locales = BTreeSet::new();
    let mut unresolved_blocking_count = 0usize;
    let mut unresolved_warning_count = 0usize;
    let mut rollback_ready_count = 0usize;

    for item in items {
        match item.op_kind {
            NarrativeMediaDeltaOpKind::Add => added_count += 1,
            NarrativeMediaDeltaOpKind::Modify => modified_count += 1,
            NarrativeMediaDeltaOpKind::Remove => removed_count += 1,
        }
        match item.track_kind {
            NarrativeMediaDeltaTrackKind::Voiceover => voiceover_count += 1,
            NarrativeMediaDeltaTrackKind::Subtitle => subtitle_count += 1,
            NarrativeMediaDeltaTrackKind::LipSync => lip_sync_count += 1,
            NarrativeMediaDeltaTrackKind::AssetVariant => asset_variant_count += 1,
            NarrativeMediaDeltaTrackKind::LineSpec => line_spec_count += 1,
        }
        net_byte_delta = net_byte_delta.saturating_add(item.net_byte_delta);
        net_duration_delta_ms = net_duration_delta_ms.saturating_add(item.net_duration_delta_ms);
        affected_locales.insert(item.locale_tag.clone());
        unresolved_blocking_count += item.unresolved_blocking_count;
        unresolved_warning_count += item.unresolved_warning_count;
        if item.rollback_allowed {
            rollback_ready_count += 1;
        }
    }

    let mut summary = NarrativeMediaDeltaDiffSummaryView {
        total_entries: items.len(),
        added_count,
        modified_count,
        removed_count,
        voiceover_count,
        subtitle_count,
        lip_sync_count,
        asset_variant_count,
        line_spec_count,
        net_byte_delta,
        net_duration_delta_ms,
        affected_locales: affected_locales.into_iter().collect(),
        unresolved_blocking_count,
        unresolved_warning_count,
        rollback_ready_count,
        diff_digest_blake3: String::new(),
    };
    summary.diff_digest_blake3 = compute_diff_digest_blake3(&summary);
    summary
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

fn hash_bool(hasher: &mut Blake3Hasher, v: bool) {
    hasher.write_bytes(&[u8::from(v)]);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hash_u64(hasher, s.len() as u64);
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(val) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, val);
        }
        None => hasher.write_bytes(&[0]),
    }
}

fn compute_item_digest_blake3(item: &NarrativeMediaDeltaPatchItemView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_ITEM_DIGEST_DOMAIN);
    hasher.write_bytes(&[0x00]);
    hash_str(&mut hasher, &item.entry_id);
    hash_str(&mut hasher, &item.batch_id);
    hash_str(&mut hasher, &item.line_or_variant_id);
    hash_str(&mut hasher, &item.locale_tag);
    hash_str(&mut hasher, item.track_kind.as_str());
    hash_str(&mut hasher, item.op_kind.as_str());
    hash_str(&mut hasher, item.layer_tier.as_str());
    hash_opt_str(&mut hasher, item.previous_path.as_deref());
    hash_opt_str(&mut hasher, item.next_path.as_deref());
    hash_opt_str(&mut hasher, item.previous_digest_blake3.as_deref());
    hash_opt_str(&mut hasher, item.next_digest_blake3.as_deref());
    hash_u64(&mut hasher, item.previous_byte_len);
    hash_u64(&mut hasher, item.next_byte_len);
    hash_i64(&mut hasher, item.net_byte_delta);
    hash_u64(&mut hasher, item.previous_duration_ms);
    hash_u64(&mut hasher, item.next_duration_ms);
    hash_i64(&mut hasher, item.net_duration_delta_ms);
    hash_u32(&mut hasher, item.previous_cue_count);
    hash_u32(&mut hasher, item.next_cue_count);
    hash_bool(&mut hasher, item.precondition_matched);
    hash_bool(&mut hasher, item.rollback_supported);
    hash_bool(&mut hasher, item.applied_to_active);
    hash_str(&mut hasher, item.review_status.as_str());
    hash_str(&mut hasher, item.verdict.as_str());
    hash_bool(&mut hasher, item.approve_allowed);
    hash_bool(&mut hasher, item.rollback_allowed);
    hash_usize(&mut hasher, item.unresolved_blocking_count);
    hash_usize(&mut hasher, item.unresolved_warning_count);
    hash_usize(&mut hasher, item.unresolved_info_count);
    hash_usize(&mut hasher, item.risk_flags.len());
    for r in &item.risk_flags {
        hash_str(&mut hasher, &r.risk_id);
        hash_str(&mut hasher, r.kind.as_str());
        hash_str(&mut hasher, r.severity.as_str());
        hash_str(&mut hasher, &r.code);
        hash_str(&mut hasher, &r.detail);
        hash_bool(&mut hasher, r.resolved);
    }
    hash_usize(&mut hasher, item.annotations.len());
    for a in &item.annotations {
        hash_str(&mut hasher, &a.annotation_id);
        hash_str(&mut hasher, &a.author);
        hash_u64(&mut hasher, a.logical_tick);
        hash_str(&mut hasher, &a.body);
        hash_opt_str(&mut hasher, a.linked_risk_code.as_deref());
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_batch_digest_blake3(batch: &NarrativeMediaDeltaBatchSummaryView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_BATCH_DIGEST_DOMAIN);
    hasher.write_bytes(&[0x00]);
    hash_str(&mut hasher, &batch.batch_id);
    hash_u64(&mut hasher, batch.logical_patch_version);
    hash_u64(&mut hasher, batch.snapshot_seq);
    hash_str(&mut hasher, &batch.base_default_locale);
    hash_str(&mut hasher, &batch.target_default_locale);
    hash_str(&mut hasher, &batch.base_manifest_digest_blake3);
    hash_str(&mut hasher, &batch.target_manifest_digest_blake3);
    hash_str(&mut hasher, &batch.patch_digest_blake3);
    hash_bool(&mut hasher, batch.rollback_plan_available);
    hash_opt_str(&mut hasher, batch.rollback_digest_blake3.as_deref());
    hash_bool(&mut hasher, batch.applied_to_active);
    hash_usize(&mut hasher, batch.total_entries);
    hash_usize(&mut hasher, batch.pending_entries);
    hash_usize(&mut hasher, batch.approved_entries);
    hash_usize(&mut hasher, batch.rejected_entries);
    hash_usize(&mut hasher, batch.rolled_back_entries);
    hash_usize(&mut hasher, batch.deferred_entries);
    hash_usize(&mut hasher, batch.unresolved_blocking_count);
    hash_usize(&mut hasher, batch.unresolved_warning_count);
    hash_i64(&mut hasher, batch.net_byte_delta);
    hash_i64(&mut hasher, batch.net_duration_delta_ms);
    hash_usize(&mut hasher, batch.affected_locales.len());
    for loc in &batch.affected_locales {
        hash_str(&mut hasher, loc);
    }
    hash_usize(&mut hasher, batch.tags.len());
    for t in &batch.tags {
        hash_str(&mut hasher, t);
    }
    hash_str(&mut hasher, &batch.notes);
    hash_str(&mut hasher, batch.verdict.as_str());
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_digest_blake3(diff: &NarrativeMediaDeltaDiffSummaryView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_DIFF_DIGEST_DOMAIN);
    hasher.write_bytes(&[0x00]);
    hash_usize(&mut hasher, diff.total_entries);
    hash_usize(&mut hasher, diff.added_count);
    hash_usize(&mut hasher, diff.modified_count);
    hash_usize(&mut hasher, diff.removed_count);
    hash_usize(&mut hasher, diff.voiceover_count);
    hash_usize(&mut hasher, diff.subtitle_count);
    hash_usize(&mut hasher, diff.lip_sync_count);
    hash_usize(&mut hasher, diff.asset_variant_count);
    hash_usize(&mut hasher, diff.line_spec_count);
    hash_i64(&mut hasher, diff.net_byte_delta);
    hash_i64(&mut hasher, diff.net_duration_delta_ms);
    hash_usize(&mut hasher, diff.affected_locales.len());
    for loc in &diff.affected_locales {
        hash_str(&mut hasher, loc);
    }
    hash_usize(&mut hasher, diff.unresolved_blocking_count);
    hash_usize(&mut hasher, diff.unresolved_warning_count);
    hash_usize(&mut hasher, diff.rollback_ready_count);
    hash_to_hex(&hasher.finalize())
}

fn compute_view_digest_blake3(view: &NarrativeMediaDeltaPatchView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(NARRATIVE_MEDIA_DELTA_VIEW_DIGEST_DOMAIN);
    hasher.write_bytes(&[0x00]);
    hash_u32(&mut hasher, view.schema_version);
    hash_u64(&mut hasher, view.view_revision);
    hash_str(&mut hasher, &view.state_digest_blake3);

    hash_opt_str(&mut hasher, view.filter.batch_id.as_deref());
    hash_opt_str(&mut hasher, view.filter.locale_tag.as_deref());
    hash_opt_str(
        &mut hasher,
        view.filter
            .track_kind
            .map(NarrativeMediaDeltaTrackKind::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter.op_kind.map(NarrativeMediaDeltaOpKind::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .review_status
            .map(NarrativeMediaDeltaReviewStatus::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter
            .min_risk_severity
            .map(NarrativeMediaDeltaRiskSeverity::as_str),
    );
    hash_bool(&mut hasher, view.filter.conflicts_only);
    hash_bool(&mut hasher, view.filter.rollback_capable_only);
    hash_str(&mut hasher, &view.filter.keyword);

    hash_str(&mut hasher, view.sort_order.as_str());
    hash_usize(&mut hasher, view.pagination.page_index);
    hash_usize(&mut hasher, view.pagination.page_size);
    hash_usize(&mut hasher, view.pagination.total_matching_items);
    hash_usize(&mut hasher, view.pagination.total_pages);
    hash_bool(&mut hasher, view.pagination.has_prev_page);
    hash_bool(&mut hasher, view.pagination.has_next_page);

    hash_opt_str(&mut hasher, view.selected_batch_id.as_deref());
    hash_opt_str(&mut hasher, view.selected_entry_id.as_deref());

    hash_usize(&mut hasher, view.summary.total_batches);
    hash_usize(&mut hasher, view.summary.total_entries);
    hash_usize(&mut hasher, view.summary.matching_entries);
    hash_usize(&mut hasher, view.summary.page_entries);
    hash_usize(&mut hasher, view.summary.verdict_ready_count);
    hash_usize(&mut hasher, view.summary.verdict_warning_count);
    hash_usize(&mut hasher, view.summary.verdict_blocked_count);
    hash_usize(&mut hasher, view.summary.pending_count);
    hash_usize(&mut hasher, view.summary.in_review_count);
    hash_usize(&mut hasher, view.summary.approved_count);
    hash_usize(&mut hasher, view.summary.rejected_count);
    hash_usize(&mut hasher, view.summary.rolled_back_count);
    hash_usize(&mut hasher, view.summary.deferred_count);
    hash_usize(&mut hasher, view.summary.unresolved_blocking_total);
    hash_usize(&mut hasher, view.summary.unresolved_warning_total);
    hash_str(&mut hasher, view.summary.overall_verdict.as_str());

    hash_str(&mut hasher, &view.diff_summary.diff_digest_blake3);

    hash_usize(&mut hasher, view.batches.len());
    for b in &view.batches {
        hash_str(&mut hasher, &b.batch_digest_blake3);
    }

    hash_usize(&mut hasher, view.items.len());
    for item in &view.items {
        hash_str(&mut hasher, &item.item_digest_blake3);
    }

    hash_opt_str(
        &mut hasher,
        view.selected_detail
            .as_ref()
            .map(|d| d.item_digest_blake3.as_str()),
    );

    hash_str(&mut hasher, view.decision_state.phase.as_str());
    hash_opt_str(&mut hasher, view.decision_state.target_entry_id.as_deref());
    hash_opt_str(
        &mut hasher,
        view.decision_state
            .target_decision
            .map(NarrativeMediaDeltaDecisionTarget::as_str),
    );
    hash_opt_str(&mut hasher, view.decision_state.reason.as_deref());
    hash_opt_str(
        &mut hasher,
        view.decision_state.confirmation_token.as_deref(),
    );

    hash_str(&mut hasher, view.batch_decision_state.phase.as_str());
    hash_usize(
        &mut hasher,
        view.batch_decision_state.target_entry_ids.len(),
    );
    for id in &view.batch_decision_state.target_entry_ids {
        hash_str(&mut hasher, id);
    }
    hash_opt_str(
        &mut hasher,
        view.batch_decision_state
            .target_decision
            .map(NarrativeMediaDeltaDecisionTarget::as_str),
    );
    hash_opt_str(&mut hasher, view.batch_decision_state.reason.as_deref());
    hash_opt_str(
        &mut hasher,
        view.batch_decision_state.confirmation_token.as_deref(),
    );

    hash_to_hex(&hasher.finalize())
}

// ============================================================================
// 手写确定性 JSON 与 RON 序列化器（零外部编解码依赖）
// ============================================================================

fn write_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_opt_str_json(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => write_escaped_str(out, s),
        None => out.push_str("null"),
    }
}

fn write_opt_str_ron(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => {
            out.push_str("Some(");
            write_escaped_str(out, s);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_str_slice_json(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(out, item);
    }
    out.push(']');
}

fn write_str_slice_ron(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_escaped_str(out, item);
    }
    out.push(']');
}

fn write_risk_json(r: &NarrativeMediaDeltaRiskFlagView, out: &mut String) {
    out.push('{');
    out.push_str("\"risk_id\":");
    write_escaped_str(out, &r.risk_id);
    out.push_str(",\"kind\":");
    write_escaped_str(out, r.kind.as_str());
    out.push_str(",\"severity\":");
    write_escaped_str(out, r.severity.as_str());
    out.push_str(",\"code\":");
    write_escaped_str(out, &r.code);
    out.push_str(",\"detail\":");
    write_escaped_str(out, &r.detail);
    let _ = write!(out, ",\"resolved\":{}}}", r.resolved);
}

fn write_risk_ron(r: &NarrativeMediaDeltaRiskFlagView, out: &mut String) {
    out.push('(');
    out.push_str("risk_id:");
    write_escaped_str(out, &r.risk_id);
    out.push_str(",kind:");
    write_escaped_str(out, r.kind.as_str());
    out.push_str(",severity:");
    write_escaped_str(out, r.severity.as_str());
    out.push_str(",code:");
    write_escaped_str(out, &r.code);
    out.push_str(",detail:");
    write_escaped_str(out, &r.detail);
    let _ = write!(out, ",resolved:{})", r.resolved);
}

fn write_annotation_json(a: &NarrativeMediaDeltaAnnotationView, out: &mut String) {
    out.push('{');
    out.push_str("\"annotation_id\":");
    write_escaped_str(out, &a.annotation_id);
    out.push_str(",\"author\":");
    write_escaped_str(out, &a.author);
    let _ = write!(out, ",\"logical_tick\":{}", a.logical_tick);
    out.push_str(",\"body\":");
    write_escaped_str(out, &a.body);
    out.push_str(",\"linked_risk_code\":");
    write_opt_str_json(out, a.linked_risk_code.as_deref());
    out.push('}');
}

fn write_annotation_ron(a: &NarrativeMediaDeltaAnnotationView, out: &mut String) {
    out.push('(');
    out.push_str("annotation_id:");
    write_escaped_str(out, &a.annotation_id);
    out.push_str(",author:");
    write_escaped_str(out, &a.author);
    let _ = write!(out, ",logical_tick:{}", a.logical_tick);
    out.push_str(",body:");
    write_escaped_str(out, &a.body);
    out.push_str(",linked_risk_code:");
    write_opt_str_ron(out, a.linked_risk_code.as_deref());
    out.push(')');
}

fn write_item_json(item: &NarrativeMediaDeltaPatchItemView, out: &mut String) {
    out.push('{');
    out.push_str("\"entry_id\":");
    write_escaped_str(out, &item.entry_id);
    out.push_str(",\"batch_id\":");
    write_escaped_str(out, &item.batch_id);
    out.push_str(",\"line_or_variant_id\":");
    write_escaped_str(out, &item.line_or_variant_id);
    out.push_str(",\"locale_tag\":");
    write_escaped_str(out, &item.locale_tag);
    out.push_str(",\"track_kind\":");
    write_escaped_str(out, item.track_kind.as_str());
    out.push_str(",\"op_kind\":");
    write_escaped_str(out, item.op_kind.as_str());
    out.push_str(",\"layer_tier\":");
    write_escaped_str(out, item.layer_tier.as_str());
    out.push_str(",\"previous_path\":");
    write_opt_str_json(out, item.previous_path.as_deref());
    out.push_str(",\"next_path\":");
    write_opt_str_json(out, item.next_path.as_deref());
    out.push_str(",\"previous_digest_blake3\":");
    write_opt_str_json(out, item.previous_digest_blake3.as_deref());
    out.push_str(",\"next_digest_blake3\":");
    write_opt_str_json(out, item.next_digest_blake3.as_deref());
    let _ = write!(
        out,
        ",\"previous_byte_len\":{},\"next_byte_len\":{},\"net_byte_delta\":{},\"previous_duration_ms\":{},\"next_duration_ms\":{},\"net_duration_delta_ms\":{},\"previous_cue_count\":{},\"next_cue_count\":{},\"precondition_matched\":{},\"rollback_supported\":{},\"applied_to_active\":{}",
        item.previous_byte_len,
        item.next_byte_len,
        item.net_byte_delta,
        item.previous_duration_ms,
        item.next_duration_ms,
        item.net_duration_delta_ms,
        item.previous_cue_count,
        item.next_cue_count,
        item.precondition_matched,
        item.rollback_supported,
        item.applied_to_active,
    );
    out.push_str(",\"review_status\":");
    write_escaped_str(out, item.review_status.as_str());
    out.push_str(",\"verdict\":");
    write_escaped_str(out, item.verdict.as_str());
    let _ = write!(
        out,
        ",\"approve_allowed\":{},\"rollback_allowed\":{},\"unresolved_blocking_count\":{},\"unresolved_warning_count\":{},\"unresolved_info_count\":{}",
        item.approve_allowed,
        item.rollback_allowed,
        item.unresolved_blocking_count,
        item.unresolved_warning_count,
        item.unresolved_info_count,
    );
    out.push_str(",\"risk_flags\":[");
    for (idx, r) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_risk_json(r, out);
    }
    out.push_str("],\"annotations\":[");
    for (idx, a) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_annotation_json(a, out);
    }
    out.push_str("],\"item_digest_blake3\":");
    write_escaped_str(out, &item.item_digest_blake3);
    out.push('}');
}

fn write_item_ron(item: &NarrativeMediaDeltaPatchItemView, out: &mut String) {
    out.push('(');
    out.push_str("entry_id:");
    write_escaped_str(out, &item.entry_id);
    out.push_str(",batch_id:");
    write_escaped_str(out, &item.batch_id);
    out.push_str(",line_or_variant_id:");
    write_escaped_str(out, &item.line_or_variant_id);
    out.push_str(",locale_tag:");
    write_escaped_str(out, &item.locale_tag);
    out.push_str(",track_kind:");
    write_escaped_str(out, item.track_kind.as_str());
    out.push_str(",op_kind:");
    write_escaped_str(out, item.op_kind.as_str());
    out.push_str(",layer_tier:");
    write_escaped_str(out, item.layer_tier.as_str());
    out.push_str(",previous_path:");
    write_opt_str_ron(out, item.previous_path.as_deref());
    out.push_str(",next_path:");
    write_opt_str_ron(out, item.next_path.as_deref());
    out.push_str(",previous_digest_blake3:");
    write_opt_str_ron(out, item.previous_digest_blake3.as_deref());
    out.push_str(",next_digest_blake3:");
    write_opt_str_ron(out, item.next_digest_blake3.as_deref());
    let _ = write!(
        out,
        ",previous_byte_len:{},next_byte_len:{},net_byte_delta:{},previous_duration_ms:{},next_duration_ms:{},net_duration_delta_ms:{},previous_cue_count:{},next_cue_count:{},precondition_matched:{},rollback_supported:{},applied_to_active:{}",
        item.previous_byte_len,
        item.next_byte_len,
        item.net_byte_delta,
        item.previous_duration_ms,
        item.next_duration_ms,
        item.net_duration_delta_ms,
        item.previous_cue_count,
        item.next_cue_count,
        item.precondition_matched,
        item.rollback_supported,
        item.applied_to_active,
    );
    out.push_str(",review_status:");
    write_escaped_str(out, item.review_status.as_str());
    out.push_str(",verdict:");
    write_escaped_str(out, item.verdict.as_str());
    let _ = write!(
        out,
        ",approve_allowed:{},rollback_allowed:{},unresolved_blocking_count:{},unresolved_warning_count:{},unresolved_info_count:{}",
        item.approve_allowed,
        item.rollback_allowed,
        item.unresolved_blocking_count,
        item.unresolved_warning_count,
        item.unresolved_info_count,
    );
    out.push_str(",risk_flags:[");
    for (idx, r) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_risk_ron(r, out);
    }
    out.push_str("],annotations:[");
    for (idx, a) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_annotation_ron(a, out);
    }
    out.push_str("],item_digest_blake3:");
    write_escaped_str(out, &item.item_digest_blake3);
    out.push(')');
}

fn write_batch_json(b: &NarrativeMediaDeltaBatchSummaryView, out: &mut String) {
    out.push('{');
    out.push_str("\"batch_id\":");
    write_escaped_str(out, &b.batch_id);
    let _ = write!(
        out,
        ",\"logical_patch_version\":{},\"snapshot_seq\":{}",
        b.logical_patch_version, b.snapshot_seq
    );
    out.push_str(",\"base_default_locale\":");
    write_escaped_str(out, &b.base_default_locale);
    out.push_str(",\"target_default_locale\":");
    write_escaped_str(out, &b.target_default_locale);
    out.push_str(",\"base_manifest_digest_blake3\":");
    write_escaped_str(out, &b.base_manifest_digest_blake3);
    out.push_str(",\"target_manifest_digest_blake3\":");
    write_escaped_str(out, &b.target_manifest_digest_blake3);
    out.push_str(",\"patch_digest_blake3\":");
    write_escaped_str(out, &b.patch_digest_blake3);
    let _ = write!(
        out,
        ",\"rollback_plan_available\":{}",
        b.rollback_plan_available
    );
    out.push_str(",\"rollback_digest_blake3\":");
    write_opt_str_json(out, b.rollback_digest_blake3.as_deref());
    let _ = write!(
        out,
        ",\"applied_to_active\":{},\"total_entries\":{},\"pending_entries\":{},\"approved_entries\":{},\"rejected_entries\":{},\"rolled_back_entries\":{},\"deferred_entries\":{},\"unresolved_blocking_count\":{},\"unresolved_warning_count\":{},\"net_byte_delta\":{},\"net_duration_delta_ms\":{}",
        b.applied_to_active,
        b.total_entries,
        b.pending_entries,
        b.approved_entries,
        b.rejected_entries,
        b.rolled_back_entries,
        b.deferred_entries,
        b.unresolved_blocking_count,
        b.unresolved_warning_count,
        b.net_byte_delta,
        b.net_duration_delta_ms,
    );
    out.push_str(",\"affected_locales\":");
    write_str_slice_json(out, &b.affected_locales);
    out.push_str(",\"tags\":");
    write_str_slice_json(out, &b.tags);
    out.push_str(",\"notes\":");
    write_escaped_str(out, &b.notes);
    out.push_str(",\"verdict\":");
    write_escaped_str(out, b.verdict.as_str());
    out.push_str(",\"batch_digest_blake3\":");
    write_escaped_str(out, &b.batch_digest_blake3);
    out.push('}');
}

fn write_batch_ron(b: &NarrativeMediaDeltaBatchSummaryView, out: &mut String) {
    out.push('(');
    out.push_str("batch_id:");
    write_escaped_str(out, &b.batch_id);
    let _ = write!(
        out,
        ",logical_patch_version:{},snapshot_seq:{}",
        b.logical_patch_version, b.snapshot_seq
    );
    out.push_str(",base_default_locale:");
    write_escaped_str(out, &b.base_default_locale);
    out.push_str(",target_default_locale:");
    write_escaped_str(out, &b.target_default_locale);
    out.push_str(",base_manifest_digest_blake3:");
    write_escaped_str(out, &b.base_manifest_digest_blake3);
    out.push_str(",target_manifest_digest_blake3:");
    write_escaped_str(out, &b.target_manifest_digest_blake3);
    out.push_str(",patch_digest_blake3:");
    write_escaped_str(out, &b.patch_digest_blake3);
    let _ = write!(
        out,
        ",rollback_plan_available:{}",
        b.rollback_plan_available
    );
    out.push_str(",rollback_digest_blake3:");
    write_opt_str_ron(out, b.rollback_digest_blake3.as_deref());
    let _ = write!(
        out,
        ",applied_to_active:{},total_entries:{},pending_entries:{},approved_entries:{},rejected_entries:{},rolled_back_entries:{},deferred_entries:{},unresolved_blocking_count:{},unresolved_warning_count:{},net_byte_delta:{},net_duration_delta_ms:{}",
        b.applied_to_active,
        b.total_entries,
        b.pending_entries,
        b.approved_entries,
        b.rejected_entries,
        b.rolled_back_entries,
        b.deferred_entries,
        b.unresolved_blocking_count,
        b.unresolved_warning_count,
        b.net_byte_delta,
        b.net_duration_delta_ms,
    );
    out.push_str(",affected_locales:");
    write_str_slice_ron(out, &b.affected_locales);
    out.push_str(",tags:");
    write_str_slice_ron(out, &b.tags);
    out.push_str(",notes:");
    write_escaped_str(out, &b.notes);
    out.push_str(",verdict:");
    write_escaped_str(out, b.verdict.as_str());
    out.push_str(",batch_digest_blake3:");
    write_escaped_str(out, &b.batch_digest_blake3);
    out.push(')');
}

fn write_view_json(view: &NarrativeMediaDeltaPatchView, out: &mut String) {
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"view_revision\":{},\"state_digest_blake3\":",
        view.schema_version, view.view_revision
    );
    write_escaped_str(out, &view.state_digest_blake3);
    out.push_str(",\"view_digest_blake3\":");
    write_escaped_str(out, &view.view_digest_blake3);

    out.push_str(",\"filter\":{\"batch_id\":");
    write_opt_str_json(out, view.filter.batch_id.as_deref());
    out.push_str(",\"locale_tag\":");
    write_opt_str_json(out, view.filter.locale_tag.as_deref());
    out.push_str(",\"track_kind\":");
    write_opt_str_json(
        out,
        view.filter
            .track_kind
            .map(NarrativeMediaDeltaTrackKind::as_str),
    );
    out.push_str(",\"op_kind\":");
    write_opt_str_json(
        out,
        view.filter.op_kind.map(NarrativeMediaDeltaOpKind::as_str),
    );
    out.push_str(",\"review_status\":");
    write_opt_str_json(
        out,
        view.filter
            .review_status
            .map(NarrativeMediaDeltaReviewStatus::as_str),
    );
    out.push_str(",\"min_risk_severity\":");
    write_opt_str_json(
        out,
        view.filter
            .min_risk_severity
            .map(NarrativeMediaDeltaRiskSeverity::as_str),
    );
    let _ = write!(
        out,
        ",\"conflicts_only\":{},\"rollback_capable_only\":{},\"keyword\":",
        view.filter.conflicts_only, view.filter.rollback_capable_only
    );
    write_escaped_str(out, &view.filter.keyword);
    out.push('}');

    out.push_str(",\"sort_order\":");
    write_escaped_str(out, view.sort_order.as_str());

    let _ = write!(
        out,
        ",\"pagination\":{{\"page_index\":{},\"page_size\":{},\"total_matching_items\":{},\"total_pages\":{},\"has_prev_page\":{},\"has_next_page\":{}}}",
        view.pagination.page_index,
        view.pagination.page_size,
        view.pagination.total_matching_items,
        view.pagination.total_pages,
        view.pagination.has_prev_page,
        view.pagination.has_next_page,
    );

    out.push_str(",\"selected_batch_id\":");
    write_opt_str_json(out, view.selected_batch_id.as_deref());
    out.push_str(",\"selected_entry_id\":");
    write_opt_str_json(out, view.selected_entry_id.as_deref());

    let _ = write!(
        out,
        ",\"summary\":{{\"total_batches\":{},\"total_entries\":{},\"matching_entries\":{},\"page_entries\":{},\"verdict_ready_count\":{},\"verdict_warning_count\":{},\"verdict_blocked_count\":{},\"pending_count\":{},\"in_review_count\":{},\"approved_count\":{},\"rejected_count\":{},\"rolled_back_count\":{},\"deferred_count\":{},\"unresolved_blocking_total\":{},\"unresolved_warning_total\":{},\"overall_verdict\":",
        view.summary.total_batches,
        view.summary.total_entries,
        view.summary.matching_entries,
        view.summary.page_entries,
        view.summary.verdict_ready_count,
        view.summary.verdict_warning_count,
        view.summary.verdict_blocked_count,
        view.summary.pending_count,
        view.summary.in_review_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.rolled_back_count,
        view.summary.deferred_count,
        view.summary.unresolved_blocking_total,
        view.summary.unresolved_warning_total,
    );
    write_escaped_str(out, view.summary.overall_verdict.as_str());
    out.push('}');

    let _ = write!(
        out,
        ",\"diff_summary\":{{\"total_entries\":{},\"added_count\":{},\"modified_count\":{},\"removed_count\":{},\"voiceover_count\":{},\"subtitle_count\":{},\"lip_sync_count\":{},\"asset_variant_count\":{},\"line_spec_count\":{},\"net_byte_delta\":{},\"net_duration_delta_ms\":{},\"affected_locales\":",
        view.diff_summary.total_entries,
        view.diff_summary.added_count,
        view.diff_summary.modified_count,
        view.diff_summary.removed_count,
        view.diff_summary.voiceover_count,
        view.diff_summary.subtitle_count,
        view.diff_summary.lip_sync_count,
        view.diff_summary.asset_variant_count,
        view.diff_summary.line_spec_count,
        view.diff_summary.net_byte_delta,
        view.diff_summary.net_duration_delta_ms,
    );
    write_str_slice_json(out, &view.diff_summary.affected_locales);
    let _ = write!(
        out,
        ",\"unresolved_blocking_count\":{},\"unresolved_warning_count\":{},\"rollback_ready_count\":{},\"diff_digest_blake3\":",
        view.diff_summary.unresolved_blocking_count,
        view.diff_summary.unresolved_warning_count,
        view.diff_summary.rollback_ready_count,
    );
    write_escaped_str(out, &view.diff_summary.diff_digest_blake3);
    out.push('}');

    out.push_str(",\"batches\":[");
    for (idx, b) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_batch_json(b, out);
    }
    out.push_str("],\"items\":[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_json(item, out);
    }
    out.push_str("],\"selected_detail\":");
    match &view.selected_detail {
        Some(detail) => write_item_json(detail, out),
        None => out.push_str("null"),
    }

    out.push_str(",\"decision_state\":{\"phase\":");
    write_escaped_str(out, view.decision_state.phase.as_str());
    out.push_str(",\"target_entry_id\":");
    write_opt_str_json(out, view.decision_state.target_entry_id.as_deref());
    out.push_str(",\"target_decision\":");
    write_opt_str_json(
        out,
        view.decision_state
            .target_decision
            .map(NarrativeMediaDeltaDecisionTarget::as_str),
    );
    out.push_str(",\"reason\":");
    write_opt_str_json(out, view.decision_state.reason.as_deref());
    out.push_str(",\"confirmation_token\":");
    write_opt_str_json(out, view.decision_state.confirmation_token.as_deref());
    out.push('}');

    out.push_str(",\"batch_decision_state\":{\"phase\":");
    write_escaped_str(out, view.batch_decision_state.phase.as_str());
    out.push_str(",\"target_entry_ids\":");
    write_str_slice_json(out, &view.batch_decision_state.target_entry_ids);
    out.push_str(",\"target_decision\":");
    write_opt_str_json(
        out,
        view.batch_decision_state
            .target_decision
            .map(NarrativeMediaDeltaDecisionTarget::as_str),
    );
    out.push_str(",\"reason\":");
    write_opt_str_json(out, view.batch_decision_state.reason.as_deref());
    out.push_str(",\"confirmation_token\":");
    write_opt_str_json(out, view.batch_decision_state.confirmation_token.as_deref());
    out.push_str("}}");
}

fn write_view_ron(view: &NarrativeMediaDeltaPatchView, out: &mut String) {
    let _ = write!(
        out,
        "(schema_version:{},view_revision:{},state_digest_blake3:",
        view.schema_version, view.view_revision
    );
    write_escaped_str(out, &view.state_digest_blake3);
    out.push_str(",view_digest_blake3:");
    write_escaped_str(out, &view.view_digest_blake3);

    out.push_str(",filter:(batch_id:");
    write_opt_str_ron(out, view.filter.batch_id.as_deref());
    out.push_str(",locale_tag:");
    write_opt_str_ron(out, view.filter.locale_tag.as_deref());
    out.push_str(",track_kind:");
    write_opt_str_ron(
        out,
        view.filter
            .track_kind
            .map(NarrativeMediaDeltaTrackKind::as_str),
    );
    out.push_str(",op_kind:");
    write_opt_str_ron(
        out,
        view.filter.op_kind.map(NarrativeMediaDeltaOpKind::as_str),
    );
    out.push_str(",review_status:");
    write_opt_str_ron(
        out,
        view.filter
            .review_status
            .map(NarrativeMediaDeltaReviewStatus::as_str),
    );
    out.push_str(",min_risk_severity:");
    write_opt_str_ron(
        out,
        view.filter
            .min_risk_severity
            .map(NarrativeMediaDeltaRiskSeverity::as_str),
    );
    let _ = write!(
        out,
        ",conflicts_only:{},rollback_capable_only:{},keyword:",
        view.filter.conflicts_only, view.filter.rollback_capable_only
    );
    write_escaped_str(out, &view.filter.keyword);
    out.push(')');

    out.push_str(",sort_order:");
    write_escaped_str(out, view.sort_order.as_str());

    let _ = write!(
        out,
        ",pagination:(page_index:{},page_size:{},total_matching_items:{},total_pages:{},has_prev_page:{},has_next_page:{})",
        view.pagination.page_index,
        view.pagination.page_size,
        view.pagination.total_matching_items,
        view.pagination.total_pages,
        view.pagination.has_prev_page,
        view.pagination.has_next_page,
    );

    out.push_str(",selected_batch_id:");
    write_opt_str_ron(out, view.selected_batch_id.as_deref());
    out.push_str(",selected_entry_id:");
    write_opt_str_ron(out, view.selected_entry_id.as_deref());

    let _ = write!(
        out,
        ",summary:(total_batches:{},total_entries:{},matching_entries:{},page_entries:{},verdict_ready_count:{},verdict_warning_count:{},verdict_blocked_count:{},pending_count:{},in_review_count:{},approved_count:{},rejected_count:{},rolled_back_count:{},deferred_count:{},unresolved_blocking_total:{},unresolved_warning_total:{},overall_verdict:",
        view.summary.total_batches,
        view.summary.total_entries,
        view.summary.matching_entries,
        view.summary.page_entries,
        view.summary.verdict_ready_count,
        view.summary.verdict_warning_count,
        view.summary.verdict_blocked_count,
        view.summary.pending_count,
        view.summary.in_review_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.rolled_back_count,
        view.summary.deferred_count,
        view.summary.unresolved_blocking_total,
        view.summary.unresolved_warning_total,
    );
    write_escaped_str(out, view.summary.overall_verdict.as_str());
    out.push(')');

    let _ = write!(
        out,
        ",diff_summary:(total_entries:{},added_count:{},modified_count:{},removed_count:{},voiceover_count:{},subtitle_count:{},lip_sync_count:{},asset_variant_count:{},line_spec_count:{},net_byte_delta:{},net_duration_delta_ms:{},affected_locales:",
        view.diff_summary.total_entries,
        view.diff_summary.added_count,
        view.diff_summary.modified_count,
        view.diff_summary.removed_count,
        view.diff_summary.voiceover_count,
        view.diff_summary.subtitle_count,
        view.diff_summary.lip_sync_count,
        view.diff_summary.asset_variant_count,
        view.diff_summary.line_spec_count,
        view.diff_summary.net_byte_delta,
        view.diff_summary.net_duration_delta_ms,
    );
    write_str_slice_ron(out, &view.diff_summary.affected_locales);
    let _ = write!(
        out,
        ",unresolved_blocking_count:{},unresolved_warning_count:{},rollback_ready_count:{},diff_digest_blake3:",
        view.diff_summary.unresolved_blocking_count,
        view.diff_summary.unresolved_warning_count,
        view.diff_summary.rollback_ready_count,
    );
    write_escaped_str(out, &view.diff_summary.diff_digest_blake3);
    out.push(')');

    out.push_str(",batches:[");
    for (idx, b) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_batch_ron(b, out);
    }
    out.push_str("],items:[");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_item_ron(item, out);
    }
    out.push_str("],selected_detail:");
    match &view.selected_detail {
        Some(detail) => {
            out.push_str("Some(");
            write_item_ron(detail, out);
            out.push(')');
        }
        None => out.push_str("None"),
    }

    out.push_str(",decision_state:(phase:");
    write_escaped_str(out, view.decision_state.phase.as_str());
    out.push_str(",target_entry_id:");
    write_opt_str_ron(out, view.decision_state.target_entry_id.as_deref());
    out.push_str(",target_decision:");
    write_opt_str_ron(
        out,
        view.decision_state
            .target_decision
            .map(NarrativeMediaDeltaDecisionTarget::as_str),
    );
    out.push_str(",reason:");
    write_opt_str_ron(out, view.decision_state.reason.as_deref());
    out.push_str(",confirmation_token:");
    write_opt_str_ron(out, view.decision_state.confirmation_token.as_deref());
    out.push(')');

    out.push_str(",batch_decision_state:(phase:");
    write_escaped_str(out, view.batch_decision_state.phase.as_str());
    out.push_str(",target_entry_ids:");
    write_str_slice_ron(out, &view.batch_decision_state.target_entry_ids);
    out.push_str(",target_decision:");
    write_opt_str_ron(
        out,
        view.batch_decision_state
            .target_decision
            .map(NarrativeMediaDeltaDecisionTarget::as_str),
    );
    out.push_str(",reason:");
    write_opt_str_ron(out, view.batch_decision_state.reason.as_deref());
    out.push_str(",confirmation_token:");
    write_opt_str_ron(out, view.batch_decision_state.confirmation_token.as_deref());
    out.push_str("))");
}

// ============================================================================
// 手写严格 JSON / RON 解析器（拒绝未知字段、重复字段、缺失字段、浮点与篡改）
// ============================================================================

#[derive(Debug)]
enum ParsedValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

struct StrictValueParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    is_json: bool,
}

impl<'a> StrictValueParser<'a> {
    fn new(input: &'a str, is_json: bool) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            is_json,
        }
    }

    const fn format_name(&self) -> &'static str {
        if self.is_json { "json" } else { "ron" }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, NarrativeMediaDeltaPatchCodecError> {
        if depth > MAX_PARSE_DEPTH {
            return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: self.format_name(),
                detail: format!("nesting depth exceeds {MAX_PARSE_DEPTH}"),
            });
        }
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: self.format_name(),
                detail: String::from("unexpected EOF"),
            })?;
        if self.is_json {
            match b {
                b'{' => self.parse_map(b'}', depth + 1, "object"),
                b'[' => self.parse_array(depth + 1),
                b'"' => self.parse_string().map(ParsedValue::Str),
                b't' => self.parse_literal(b"true", ParsedValue::Bool(true)),
                b'f' => self.parse_literal(b"false", ParsedValue::Bool(false)),
                b'n' => self.parse_literal(b"null", ParsedValue::Null),
                b'-' | b'0'..=b'9' => self.parse_int(),
                other => Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                    format: "json",
                    detail: format!("unexpected byte 0x{other:02x} at {}", self.pos),
                }),
            }
        } else {
            match b {
                b'(' => self.parse_map(b')', depth + 1, "struct"),
                b'[' => self.parse_array(depth + 1),
                b'"' => self.parse_string().map(ParsedValue::Str),
                b't' => self.parse_literal(b"true", ParsedValue::Bool(true)),
                b'f' => self.parse_literal(b"false", ParsedValue::Bool(false)),
                b'N' => self.parse_literal(b"None", ParsedValue::Null),
                b'S' => {
                    if !self.bytes[self.pos..].starts_with(b"Some(") {
                        return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                            format: "ron",
                            detail: format!("expected Some(...) at {}", self.pos),
                        });
                    }
                    self.pos += 5;
                    let inner = self.parse_value(depth + 1)?;
                    self.skip_ws();
                    if self.peek() != Some(b')') {
                        return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                            format: "ron",
                            detail: format!("expected ')' closing Some at {}", self.pos),
                        });
                    }
                    self.pos += 1;
                    Ok(inner)
                }
                b'-' | b'0'..=b'9' => self.parse_int(),
                other => Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                    format: "ron",
                    detail: format!("unexpected byte 0x{other:02x} at {}", self.pos),
                }),
            }
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: ParsedValue,
    ) -> Result<ParsedValue, NarrativeMediaDeltaPatchCodecError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: self.format_name(),
                detail: format!("invalid literal at {}", self.pos),
            })
        }
    }

    fn parse_int(&mut self) -> Result<ParsedValue, NarrativeMediaDeltaPatchCodecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: self.format_name(),
                detail: format!("expected integer digits at {start}"),
            });
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: self.format_name(),
                detail: format!("floating-point numbers are forbidden at {start}"),
            });
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
            NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: self.format_name(),
                detail: err.to_string(),
            }
        })?;
        let val = text.parse::<i128>().map_err(|err| {
            NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: self.format_name(),
                detail: format!("invalid integer '{text}': {err}"),
            }
        })?;
        Ok(ParsedValue::Int(val))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeMediaDeltaPatchCodecError> {
        if self.peek() != Some(b'"') {
            return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: self.format_name(),
                detail: format!("expected '\"' at {}", self.pos),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.is_eof() {
                    return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                        format: self.format_name(),
                        detail: String::from("unterminated escape sequence"),
                    });
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                                format: self.format_name(),
                                detail: String::from("truncated \\uXXXX escape"),
                            });
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|err| NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                                format: self.format_name(),
                                detail: err.to_string(),
                            })?;
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16).map_err(|err| {
                            NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                                format: self.format_name(),
                                detail: format!("invalid \\u{hex}: {err}"),
                            }
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                                format: self.format_name(),
                                detail: format!("invalid unicode scalar 0x{code:04x}"),
                            }
                        })?;
                        out.push(ch);
                    }
                    other => {
                        return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                            format: self.format_name(),
                            detail: format!("unsupported escape \\{}", other as char),
                        });
                    }
                }
            } else if b < 0x20 {
                return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                    format: self.format_name(),
                    detail: format!("unescaped control byte 0x{b:02x}"),
                });
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len() {
                    let next = self.bytes[self.pos];
                    if next == b'"' || next == b'\\' || next < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|err| {
                    NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                        format: self.format_name(),
                        detail: err.to_string(),
                    }
                })?;
                out.push_str(slice);
            }
        }
        Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
            format: self.format_name(),
            detail: String::from("unterminated string"),
        })
    }

    fn parse_ron_ident(&mut self) -> Result<String, NarrativeMediaDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: "ron",
                detail: format!("expected field identifier at {start}"),
            });
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|err| NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                format: "ron",
                detail: err.to_string(),
            })
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, NarrativeMediaDeltaPatchCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(ParsedValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if !self.is_json && self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(ParsedValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(ParsedValue::Array(items));
                }
                _ => {
                    return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                        format: self.format_name(),
                        detail: format!("expected ',' or ']' at {}", self.pos),
                    });
                }
            }
        }
    }

    fn parse_map(
        &mut self,
        closing: u8,
        depth: usize,
        container: &'static str,
    ) -> Result<ParsedValue, NarrativeMediaDeltaPatchCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(closing) {
            self.pos += 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = if self.is_json {
                self.parse_string()?
            } else {
                self.parse_ron_ident()?
            };
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                    format: self.format_name(),
                    detail: format!("expected ':' after key '{key}' at {}", self.pos),
                });
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(NarrativeMediaDeltaPatchCodecError::DuplicateField {
                    format: self.format_name(),
                    container,
                    field: key,
                });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if !self.is_json && self.peek() == Some(closing) {
                        self.pos += 1;
                        return Ok(ParsedValue::Map(map));
                    }
                }
                Some(b) if b == closing => {
                    self.pos += 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(NarrativeMediaDeltaPatchCodecError::InvalidSyntax {
                        format: self.format_name(),
                        detail: format!("expected ',' or '{}' at {}", closing as char, self.pos),
                    });
                }
            }
        }
    }
}

fn expect_map<'a>(
    v: &'a ParsedValue,
    format: &'static str,
    container: &'static str,
) -> Result<&'a BTreeMap<String, ParsedValue>, NarrativeMediaDeltaPatchCodecError> {
    match v {
        ParsedValue::Map(m) => Ok(m),
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: container,
            detail: String::from("expected object/struct"),
        }),
    }
}

fn ensure_only_fields(
    map: &BTreeMap<String, ParsedValue>,
    allowed: &[&str],
    format: &'static str,
    container: &'static str,
) -> Result<(), NarrativeMediaDeltaPatchCodecError> {
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(NarrativeMediaDeltaPatchCodecError::UnknownField {
                format,
                container,
                field: k.clone(),
            });
        }
    }
    Ok(())
}

fn req_val<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<&'a ParsedValue, NarrativeMediaDeltaPatchCodecError> {
    map.get(field)
        .ok_or(NarrativeMediaDeltaPatchCodecError::MissingField {
            format,
            container,
            field,
        })
}

fn req_str(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<String, NarrativeMediaDeltaPatchCodecError> {
    match req_val(map, field, format, container)? {
        ParsedValue::Str(s) => Ok(s.clone()),
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field,
            detail: String::from("expected string"),
        }),
    }
}

fn req_opt_str(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<Option<String>, NarrativeMediaDeltaPatchCodecError> {
    match req_val(map, field, format, container)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field,
            detail: String::from("expected string or null/None"),
        }),
    }
}

fn req_bool(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<bool, NarrativeMediaDeltaPatchCodecError> {
    match req_val(map, field, format, container)? {
        ParsedValue::Bool(b) => Ok(*b),
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field,
            detail: String::from("expected bool"),
        }),
    }
}

fn req_u32(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<u32, NarrativeMediaDeltaPatchCodecError> {
    match req_val(map, field, format, container)? {
        ParsedValue::Int(n) => {
            u32::try_from(*n).map_err(|_| NarrativeMediaDeltaPatchCodecError::InvalidValue {
                format,
                field,
                detail: String::from("integer out of u32 range"),
            })
        }
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field,
            detail: String::from("expected integer"),
        }),
    }
}

fn req_u64(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<u64, NarrativeMediaDeltaPatchCodecError> {
    match req_val(map, field, format, container)? {
        ParsedValue::Int(n) => {
            u64::try_from(*n).map_err(|_| NarrativeMediaDeltaPatchCodecError::InvalidValue {
                format,
                field,
                detail: String::from("integer out of u64 range"),
            })
        }
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field,
            detail: String::from("expected integer"),
        }),
    }
}

fn req_i64(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<i64, NarrativeMediaDeltaPatchCodecError> {
    match req_val(map, field, format, container)? {
        ParsedValue::Int(n) => {
            i64::try_from(*n).map_err(|_| NarrativeMediaDeltaPatchCodecError::InvalidValue {
                format,
                field,
                detail: String::from("integer out of i64 range"),
            })
        }
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field,
            detail: String::from("expected integer"),
        }),
    }
}

fn req_usize(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<usize, NarrativeMediaDeltaPatchCodecError> {
    match req_val(map, field, format, container)? {
        ParsedValue::Int(n) => {
            usize::try_from(*n).map_err(|_| NarrativeMediaDeltaPatchCodecError::InvalidValue {
                format,
                field,
                detail: String::from("integer out of usize range"),
            })
        }
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field,
            detail: String::from("expected integer"),
        }),
    }
}

fn req_array<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<&'a [ParsedValue], NarrativeMediaDeltaPatchCodecError> {
    match req_val(map, field, format, container)? {
        ParsedValue::Array(arr) => Ok(arr),
        _ => Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field,
            detail: String::from("expected array"),
        }),
    }
}

fn req_str_vec(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
    format: &'static str,
    container: &'static str,
) -> Result<Vec<String>, NarrativeMediaDeltaPatchCodecError> {
    let arr = req_array(map, field, format, container)?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        match v {
            ParsedValue::Str(s) => out.push(s.clone()),
            _ => {
                return Err(NarrativeMediaDeltaPatchCodecError::InvalidValue {
                    format,
                    field,
                    detail: String::from("expected string element in array"),
                });
            }
        }
    }
    Ok(out)
}

fn decode_risk(
    val: &ParsedValue,
    format: &'static str,
) -> Result<NarrativeMediaDeltaRiskFlagView, NarrativeMediaDeltaPatchCodecError> {
    const C: &str = "NarrativeMediaDeltaRiskFlagView";
    let m = expect_map(val, format, C)?;
    ensure_only_fields(
        m,
        &["risk_id", "kind", "severity", "code", "detail", "resolved"],
        format,
        C,
    )?;
    let kind_s = req_str(m, "kind", format, C)?;
    let kind = NarrativeMediaDeltaRiskKind::from_str_strict(&kind_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "kind",
            detail: format!("unknown NarrativeMediaDeltaRiskKind '{kind_s}'"),
        }
    })?;
    let sev_s = req_str(m, "severity", format, C)?;
    let severity = NarrativeMediaDeltaRiskSeverity::from_str_strict(&sev_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "severity",
            detail: format!("unknown NarrativeMediaDeltaRiskSeverity '{sev_s}'"),
        }
    })?;
    Ok(NarrativeMediaDeltaRiskFlagView {
        risk_id: req_str(m, "risk_id", format, C)?,
        kind,
        severity,
        code: req_str(m, "code", format, C)?,
        detail: req_str(m, "detail", format, C)?,
        resolved: req_bool(m, "resolved", format, C)?,
    })
}

fn decode_annotation(
    val: &ParsedValue,
    format: &'static str,
) -> Result<NarrativeMediaDeltaAnnotationView, NarrativeMediaDeltaPatchCodecError> {
    const C: &str = "NarrativeMediaDeltaAnnotationView";
    let m = expect_map(val, format, C)?;
    ensure_only_fields(
        m,
        &[
            "annotation_id",
            "author",
            "logical_tick",
            "body",
            "linked_risk_code",
        ],
        format,
        C,
    )?;
    Ok(NarrativeMediaDeltaAnnotationView {
        annotation_id: req_str(m, "annotation_id", format, C)?,
        author: req_str(m, "author", format, C)?,
        logical_tick: req_u64(m, "logical_tick", format, C)?,
        body: req_str(m, "body", format, C)?,
        linked_risk_code: req_opt_str(m, "linked_risk_code", format, C)?,
    })
}

fn decode_item(
    val: &ParsedValue,
    format: &'static str,
) -> Result<NarrativeMediaDeltaPatchItemView, NarrativeMediaDeltaPatchCodecError> {
    const C: &str = "NarrativeMediaDeltaPatchItemView";
    let m = expect_map(val, format, C)?;
    ensure_only_fields(
        m,
        &[
            "entry_id",
            "batch_id",
            "line_or_variant_id",
            "locale_tag",
            "track_kind",
            "op_kind",
            "layer_tier",
            "previous_path",
            "next_path",
            "previous_digest_blake3",
            "next_digest_blake3",
            "previous_byte_len",
            "next_byte_len",
            "net_byte_delta",
            "previous_duration_ms",
            "next_duration_ms",
            "net_duration_delta_ms",
            "previous_cue_count",
            "next_cue_count",
            "precondition_matched",
            "rollback_supported",
            "applied_to_active",
            "review_status",
            "verdict",
            "approve_allowed",
            "rollback_allowed",
            "unresolved_blocking_count",
            "unresolved_warning_count",
            "unresolved_info_count",
            "risk_flags",
            "annotations",
            "item_digest_blake3",
        ],
        format,
        C,
    )?;
    let tk_s = req_str(m, "track_kind", format, C)?;
    let track_kind = NarrativeMediaDeltaTrackKind::from_str_strict(&tk_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "track_kind",
            detail: format!("unknown track_kind '{tk_s}'"),
        }
    })?;
    let op_s = req_str(m, "op_kind", format, C)?;
    let op_kind = NarrativeMediaDeltaOpKind::from_str_strict(&op_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "op_kind",
            detail: format!("unknown op_kind '{op_s}'"),
        }
    })?;
    let lt_s = req_str(m, "layer_tier", format, C)?;
    let layer_tier = NarrativeMediaDeltaLayerTier::from_str_strict(&lt_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "layer_tier",
            detail: format!("unknown layer_tier '{lt_s}'"),
        }
    })?;
    let rs_s = req_str(m, "review_status", format, C)?;
    let review_status =
        NarrativeMediaDeltaReviewStatus::from_str_strict(&rs_s).ok_or_else(|| {
            NarrativeMediaDeltaPatchCodecError::InvalidValue {
                format,
                field: "review_status",
                detail: format!("unknown review_status '{rs_s}'"),
            }
        })?;
    let vd_s = req_str(m, "verdict", format, C)?;
    let verdict = NarrativeMediaDeltaReviewVerdict::from_str_strict(&vd_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "verdict",
            detail: format!("unknown verdict '{vd_s}'"),
        }
    })?;

    let mut risk_flags = Vec::new();
    for r in req_array(m, "risk_flags", format, C)? {
        risk_flags.push(decode_risk(r, format)?);
    }
    let mut annotations = Vec::new();
    for a in req_array(m, "annotations", format, C)? {
        annotations.push(decode_annotation(a, format)?);
    }

    let item = NarrativeMediaDeltaPatchItemView {
        entry_id: req_str(m, "entry_id", format, C)?,
        batch_id: req_str(m, "batch_id", format, C)?,
        line_or_variant_id: req_str(m, "line_or_variant_id", format, C)?,
        locale_tag: req_str(m, "locale_tag", format, C)?,
        track_kind,
        op_kind,
        layer_tier,
        previous_path: req_opt_str(m, "previous_path", format, C)?,
        next_path: req_opt_str(m, "next_path", format, C)?,
        previous_digest_blake3: req_opt_str(m, "previous_digest_blake3", format, C)?,
        next_digest_blake3: req_opt_str(m, "next_digest_blake3", format, C)?,
        previous_byte_len: req_u64(m, "previous_byte_len", format, C)?,
        next_byte_len: req_u64(m, "next_byte_len", format, C)?,
        net_byte_delta: req_i64(m, "net_byte_delta", format, C)?,
        previous_duration_ms: req_u64(m, "previous_duration_ms", format, C)?,
        next_duration_ms: req_u64(m, "next_duration_ms", format, C)?,
        net_duration_delta_ms: req_i64(m, "net_duration_delta_ms", format, C)?,
        previous_cue_count: req_u32(m, "previous_cue_count", format, C)?,
        next_cue_count: req_u32(m, "next_cue_count", format, C)?,
        precondition_matched: req_bool(m, "precondition_matched", format, C)?,
        rollback_supported: req_bool(m, "rollback_supported", format, C)?,
        applied_to_active: req_bool(m, "applied_to_active", format, C)?,
        review_status,
        verdict,
        approve_allowed: req_bool(m, "approve_allowed", format, C)?,
        rollback_allowed: req_bool(m, "rollback_allowed", format, C)?,
        unresolved_blocking_count: req_usize(m, "unresolved_blocking_count", format, C)?,
        unresolved_warning_count: req_usize(m, "unresolved_warning_count", format, C)?,
        unresolved_info_count: req_usize(m, "unresolved_info_count", format, C)?,
        risk_flags,
        annotations,
        item_digest_blake3: req_str(m, "item_digest_blake3", format, C)?,
    };
    let expected = compute_item_digest_blake3(&item);
    if item.item_digest_blake3 != expected {
        return Err(NarrativeMediaDeltaPatchCodecError::DigestMismatch {
            expected,
            actual: item.item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_batch(
    val: &ParsedValue,
    format: &'static str,
) -> Result<NarrativeMediaDeltaBatchSummaryView, NarrativeMediaDeltaPatchCodecError> {
    const C: &str = "NarrativeMediaDeltaBatchSummaryView";
    let m = expect_map(val, format, C)?;
    ensure_only_fields(
        m,
        &[
            "batch_id",
            "logical_patch_version",
            "snapshot_seq",
            "base_default_locale",
            "target_default_locale",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "patch_digest_blake3",
            "rollback_plan_available",
            "rollback_digest_blake3",
            "applied_to_active",
            "total_entries",
            "pending_entries",
            "approved_entries",
            "rejected_entries",
            "rolled_back_entries",
            "deferred_entries",
            "unresolved_blocking_count",
            "unresolved_warning_count",
            "net_byte_delta",
            "net_duration_delta_ms",
            "affected_locales",
            "tags",
            "notes",
            "verdict",
            "batch_digest_blake3",
        ],
        format,
        C,
    )?;
    let vd_s = req_str(m, "verdict", format, C)?;
    let verdict = NarrativeMediaDeltaReviewVerdict::from_str_strict(&vd_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "verdict",
            detail: format!("unknown verdict '{vd_s}'"),
        }
    })?;
    let batch = NarrativeMediaDeltaBatchSummaryView {
        batch_id: req_str(m, "batch_id", format, C)?,
        logical_patch_version: req_u64(m, "logical_patch_version", format, C)?,
        snapshot_seq: req_u64(m, "snapshot_seq", format, C)?,
        base_default_locale: req_str(m, "base_default_locale", format, C)?,
        target_default_locale: req_str(m, "target_default_locale", format, C)?,
        base_manifest_digest_blake3: req_str(m, "base_manifest_digest_blake3", format, C)?,
        target_manifest_digest_blake3: req_str(m, "target_manifest_digest_blake3", format, C)?,
        patch_digest_blake3: req_str(m, "patch_digest_blake3", format, C)?,
        rollback_plan_available: req_bool(m, "rollback_plan_available", format, C)?,
        rollback_digest_blake3: req_opt_str(m, "rollback_digest_blake3", format, C)?,
        applied_to_active: req_bool(m, "applied_to_active", format, C)?,
        total_entries: req_usize(m, "total_entries", format, C)?,
        pending_entries: req_usize(m, "pending_entries", format, C)?,
        approved_entries: req_usize(m, "approved_entries", format, C)?,
        rejected_entries: req_usize(m, "rejected_entries", format, C)?,
        rolled_back_entries: req_usize(m, "rolled_back_entries", format, C)?,
        deferred_entries: req_usize(m, "deferred_entries", format, C)?,
        unresolved_blocking_count: req_usize(m, "unresolved_blocking_count", format, C)?,
        unresolved_warning_count: req_usize(m, "unresolved_warning_count", format, C)?,
        net_byte_delta: req_i64(m, "net_byte_delta", format, C)?,
        net_duration_delta_ms: req_i64(m, "net_duration_delta_ms", format, C)?,
        affected_locales: req_str_vec(m, "affected_locales", format, C)?,
        tags: req_str_vec(m, "tags", format, C)?,
        notes: req_str(m, "notes", format, C)?,
        verdict,
        batch_digest_blake3: req_str(m, "batch_digest_blake3", format, C)?,
    };
    let expected = compute_batch_digest_blake3(&batch);
    if batch.batch_digest_blake3 != expected {
        return Err(NarrativeMediaDeltaPatchCodecError::DigestMismatch {
            expected,
            actual: batch.batch_digest_blake3,
        });
    }
    Ok(batch)
}

fn decode_view_strict(
    root: &ParsedValue,
    format: &'static str,
) -> Result<NarrativeMediaDeltaPatchView, NarrativeMediaDeltaPatchCodecError> {
    const C: &str = "NarrativeMediaDeltaPatchView";
    let m = expect_map(root, format, C)?;
    ensure_only_fields(
        m,
        &[
            "schema_version",
            "view_revision",
            "state_digest_blake3",
            "view_digest_blake3",
            "filter",
            "sort_order",
            "pagination",
            "selected_batch_id",
            "selected_entry_id",
            "summary",
            "diff_summary",
            "batches",
            "items",
            "selected_detail",
            "decision_state",
            "batch_decision_state",
        ],
        format,
        C,
    )?;

    let schema_version = req_u32(m, "schema_version", format, C)?;
    if schema_version != NARRATIVE_MEDIA_DELTA_VIEW_SCHEMA_VERSION {
        return Err(
            NarrativeMediaDeltaPatchCodecError::UnsupportedSchemaVersion {
                found: schema_version,
                expected: NARRATIVE_MEDIA_DELTA_VIEW_SCHEMA_VERSION,
            },
        );
    }

    let fm = expect_map(
        req_val(m, "filter", format, C)?,
        format,
        "NarrativeMediaDeltaFilter",
    )?;
    ensure_only_fields(
        fm,
        &[
            "batch_id",
            "locale_tag",
            "track_kind",
            "op_kind",
            "review_status",
            "min_risk_severity",
            "conflicts_only",
            "rollback_capable_only",
            "keyword",
        ],
        format,
        "NarrativeMediaDeltaFilter",
    )?;
    let filter = NarrativeMediaDeltaFilter {
        batch_id: req_opt_str(fm, "batch_id", format, "NarrativeMediaDeltaFilter")?,
        locale_tag: req_opt_str(fm, "locale_tag", format, "NarrativeMediaDeltaFilter")?,
        track_kind: match req_opt_str(fm, "track_kind", format, "NarrativeMediaDeltaFilter")? {
            Some(s) => Some(
                NarrativeMediaDeltaTrackKind::from_str_strict(&s).ok_or_else(|| {
                    NarrativeMediaDeltaPatchCodecError::InvalidValue {
                        format,
                        field: "track_kind",
                        detail: format!("unknown track_kind '{s}'"),
                    }
                })?,
            ),
            None => None,
        },
        op_kind: match req_opt_str(fm, "op_kind", format, "NarrativeMediaDeltaFilter")? {
            Some(s) => Some(
                NarrativeMediaDeltaOpKind::from_str_strict(&s).ok_or_else(|| {
                    NarrativeMediaDeltaPatchCodecError::InvalidValue {
                        format,
                        field: "op_kind",
                        detail: format!("unknown op_kind '{s}'"),
                    }
                })?,
            ),
            None => None,
        },
        review_status: match req_opt_str(fm, "review_status", format, "NarrativeMediaDeltaFilter")?
        {
            Some(s) => Some(
                NarrativeMediaDeltaReviewStatus::from_str_strict(&s).ok_or_else(|| {
                    NarrativeMediaDeltaPatchCodecError::InvalidValue {
                        format,
                        field: "review_status",
                        detail: format!("unknown review_status '{s}'"),
                    }
                })?,
            ),
            None => None,
        },
        min_risk_severity: match req_opt_str(
            fm,
            "min_risk_severity",
            format,
            "NarrativeMediaDeltaFilter",
        )? {
            Some(s) => Some(
                NarrativeMediaDeltaRiskSeverity::from_str_strict(&s).ok_or_else(|| {
                    NarrativeMediaDeltaPatchCodecError::InvalidValue {
                        format,
                        field: "min_risk_severity",
                        detail: format!("unknown min_risk_severity '{s}'"),
                    }
                })?,
            ),
            None => None,
        },
        conflicts_only: req_bool(fm, "conflicts_only", format, "NarrativeMediaDeltaFilter")?,
        rollback_capable_only: req_bool(
            fm,
            "rollback_capable_only",
            format,
            "NarrativeMediaDeltaFilter",
        )?,
        keyword: req_str(fm, "keyword", format, "NarrativeMediaDeltaFilter")?,
    };

    let so_s = req_str(m, "sort_order", format, C)?;
    let sort_order = NarrativeMediaDeltaSortOrder::from_str_strict(&so_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "sort_order",
            detail: format!("unknown sort_order '{so_s}'"),
        }
    })?;

    let pm = expect_map(
        req_val(m, "pagination", format, C)?,
        format,
        "NarrativeMediaDeltaPagination",
    )?;
    ensure_only_fields(
        pm,
        &[
            "page_index",
            "page_size",
            "total_matching_items",
            "total_pages",
            "has_prev_page",
            "has_next_page",
        ],
        format,
        "NarrativeMediaDeltaPagination",
    )?;
    let pagination = NarrativeMediaDeltaPagination {
        page_index: req_usize(pm, "page_index", format, "NarrativeMediaDeltaPagination")?,
        page_size: req_usize(pm, "page_size", format, "NarrativeMediaDeltaPagination")?,
        total_matching_items: req_usize(
            pm,
            "total_matching_items",
            format,
            "NarrativeMediaDeltaPagination",
        )?,
        total_pages: req_usize(pm, "total_pages", format, "NarrativeMediaDeltaPagination")?,
        has_prev_page: req_bool(pm, "has_prev_page", format, "NarrativeMediaDeltaPagination")?,
        has_next_page: req_bool(pm, "has_next_page", format, "NarrativeMediaDeltaPagination")?,
    };

    let sm = expect_map(
        req_val(m, "summary", format, C)?,
        format,
        "NarrativeMediaDeltaPatchSummary",
    )?;
    ensure_only_fields(
        sm,
        &[
            "total_batches",
            "total_entries",
            "matching_entries",
            "page_entries",
            "verdict_ready_count",
            "verdict_warning_count",
            "verdict_blocked_count",
            "pending_count",
            "in_review_count",
            "approved_count",
            "rejected_count",
            "rolled_back_count",
            "deferred_count",
            "unresolved_blocking_total",
            "unresolved_warning_total",
            "overall_verdict",
        ],
        format,
        "NarrativeMediaDeltaPatchSummary",
    )?;
    let ov_s = req_str(
        sm,
        "overall_verdict",
        format,
        "NarrativeMediaDeltaPatchSummary",
    )?;
    let overall_verdict =
        NarrativeMediaDeltaReviewVerdict::from_str_strict(&ov_s).ok_or_else(|| {
            NarrativeMediaDeltaPatchCodecError::InvalidValue {
                format,
                field: "overall_verdict",
                detail: format!("unknown overall_verdict '{ov_s}'"),
            }
        })?;
    let summary = NarrativeMediaDeltaPatchSummary {
        total_batches: req_usize(
            sm,
            "total_batches",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        total_entries: req_usize(
            sm,
            "total_entries",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        matching_entries: req_usize(
            sm,
            "matching_entries",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        page_entries: req_usize(
            sm,
            "page_entries",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        verdict_ready_count: req_usize(
            sm,
            "verdict_ready_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        verdict_warning_count: req_usize(
            sm,
            "verdict_warning_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        verdict_blocked_count: req_usize(
            sm,
            "verdict_blocked_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        pending_count: req_usize(
            sm,
            "pending_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        in_review_count: req_usize(
            sm,
            "in_review_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        approved_count: req_usize(
            sm,
            "approved_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        rejected_count: req_usize(
            sm,
            "rejected_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        rolled_back_count: req_usize(
            sm,
            "rolled_back_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        deferred_count: req_usize(
            sm,
            "deferred_count",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        unresolved_blocking_total: req_usize(
            sm,
            "unresolved_blocking_total",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        unresolved_warning_total: req_usize(
            sm,
            "unresolved_warning_total",
            format,
            "NarrativeMediaDeltaPatchSummary",
        )?,
        overall_verdict,
    };

    let dm = expect_map(
        req_val(m, "diff_summary", format, C)?,
        format,
        "NarrativeMediaDeltaDiffSummaryView",
    )?;
    ensure_only_fields(
        dm,
        &[
            "total_entries",
            "added_count",
            "modified_count",
            "removed_count",
            "voiceover_count",
            "subtitle_count",
            "lip_sync_count",
            "asset_variant_count",
            "line_spec_count",
            "net_byte_delta",
            "net_duration_delta_ms",
            "affected_locales",
            "unresolved_blocking_count",
            "unresolved_warning_count",
            "rollback_ready_count",
            "diff_digest_blake3",
        ],
        format,
        "NarrativeMediaDeltaDiffSummaryView",
    )?;
    let diff_summary = NarrativeMediaDeltaDiffSummaryView {
        total_entries: req_usize(
            dm,
            "total_entries",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        added_count: req_usize(
            dm,
            "added_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        modified_count: req_usize(
            dm,
            "modified_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        removed_count: req_usize(
            dm,
            "removed_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        voiceover_count: req_usize(
            dm,
            "voiceover_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        subtitle_count: req_usize(
            dm,
            "subtitle_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        lip_sync_count: req_usize(
            dm,
            "lip_sync_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        asset_variant_count: req_usize(
            dm,
            "asset_variant_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        line_spec_count: req_usize(
            dm,
            "line_spec_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        net_byte_delta: req_i64(
            dm,
            "net_byte_delta",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        net_duration_delta_ms: req_i64(
            dm,
            "net_duration_delta_ms",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        affected_locales: req_str_vec(
            dm,
            "affected_locales",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        unresolved_blocking_count: req_usize(
            dm,
            "unresolved_blocking_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        unresolved_warning_count: req_usize(
            dm,
            "unresolved_warning_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        rollback_ready_count: req_usize(
            dm,
            "rollback_ready_count",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
        diff_digest_blake3: req_str(
            dm,
            "diff_digest_blake3",
            format,
            "NarrativeMediaDeltaDiffSummaryView",
        )?,
    };
    let expected_diff = compute_diff_digest_blake3(&diff_summary);
    if diff_summary.diff_digest_blake3 != expected_diff {
        return Err(NarrativeMediaDeltaPatchCodecError::DigestMismatch {
            expected: expected_diff,
            actual: diff_summary.diff_digest_blake3,
        });
    }

    let mut batches = Vec::new();
    for b in req_array(m, "batches", format, C)? {
        batches.push(decode_batch(b, format)?);
    }

    let mut items = Vec::new();
    for item in req_array(m, "items", format, C)? {
        items.push(decode_item(item, format)?);
    }

    let selected_detail = match req_val(m, "selected_detail", format, C)? {
        ParsedValue::Null => None,
        other => Some(decode_item(other, format)?),
    };

    let dsm = expect_map(
        req_val(m, "decision_state", format, C)?,
        format,
        "NarrativeMediaDeltaDecisionStateView",
    )?;
    ensure_only_fields(
        dsm,
        &[
            "phase",
            "target_entry_id",
            "target_decision",
            "reason",
            "confirmation_token",
        ],
        format,
        "NarrativeMediaDeltaDecisionStateView",
    )?;
    let dp_s = req_str(dsm, "phase", format, "NarrativeMediaDeltaDecisionStateView")?;
    let d_phase = NarrativeMediaDeltaReviewPhase::from_str_strict(&dp_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "phase",
            detail: format!("unknown phase '{dp_s}'"),
        }
    })?;
    let decision_state = NarrativeMediaDeltaDecisionStateView {
        phase: d_phase,
        target_entry_id: req_opt_str(
            dsm,
            "target_entry_id",
            format,
            "NarrativeMediaDeltaDecisionStateView",
        )?,
        target_decision: match req_opt_str(
            dsm,
            "target_decision",
            format,
            "NarrativeMediaDeltaDecisionStateView",
        )? {
            Some(s) => Some(
                NarrativeMediaDeltaDecisionTarget::from_str_strict(&s).ok_or_else(|| {
                    NarrativeMediaDeltaPatchCodecError::InvalidValue {
                        format,
                        field: "target_decision",
                        detail: format!("unknown target_decision '{s}'"),
                    }
                })?,
            ),
            None => None,
        },
        reason: req_opt_str(
            dsm,
            "reason",
            format,
            "NarrativeMediaDeltaDecisionStateView",
        )?,
        confirmation_token: req_opt_str(
            dsm,
            "confirmation_token",
            format,
            "NarrativeMediaDeltaDecisionStateView",
        )?,
    };

    let bdsm = expect_map(
        req_val(m, "batch_decision_state", format, C)?,
        format,
        "NarrativeMediaDeltaBatchDecisionStateView",
    )?;
    ensure_only_fields(
        bdsm,
        &[
            "phase",
            "target_entry_ids",
            "target_decision",
            "reason",
            "confirmation_token",
        ],
        format,
        "NarrativeMediaDeltaBatchDecisionStateView",
    )?;
    let bdp_s = req_str(
        bdsm,
        "phase",
        format,
        "NarrativeMediaDeltaBatchDecisionStateView",
    )?;
    let bd_phase = NarrativeMediaDeltaReviewPhase::from_str_strict(&bdp_s).ok_or_else(|| {
        NarrativeMediaDeltaPatchCodecError::InvalidValue {
            format,
            field: "phase",
            detail: format!("unknown phase '{bdp_s}'"),
        }
    })?;
    let batch_decision_state = NarrativeMediaDeltaBatchDecisionStateView {
        phase: bd_phase,
        target_entry_ids: req_str_vec(
            bdsm,
            "target_entry_ids",
            format,
            "NarrativeMediaDeltaBatchDecisionStateView",
        )?,
        target_decision: match req_opt_str(
            bdsm,
            "target_decision",
            format,
            "NarrativeMediaDeltaBatchDecisionStateView",
        )? {
            Some(s) => Some(
                NarrativeMediaDeltaDecisionTarget::from_str_strict(&s).ok_or_else(|| {
                    NarrativeMediaDeltaPatchCodecError::InvalidValue {
                        format,
                        field: "target_decision",
                        detail: format!("unknown target_decision '{s}'"),
                    }
                })?,
            ),
            None => None,
        },
        reason: req_opt_str(
            bdsm,
            "reason",
            format,
            "NarrativeMediaDeltaBatchDecisionStateView",
        )?,
        confirmation_token: req_opt_str(
            bdsm,
            "confirmation_token",
            format,
            "NarrativeMediaDeltaBatchDecisionStateView",
        )?,
    };

    let view = NarrativeMediaDeltaPatchView {
        schema_version,
        view_revision: req_u64(m, "view_revision", format, C)?,
        state_digest_blake3: req_str(m, "state_digest_blake3", format, C)?,
        view_digest_blake3: req_str(m, "view_digest_blake3", format, C)?,
        filter,
        sort_order,
        pagination,
        selected_batch_id: req_opt_str(m, "selected_batch_id", format, C)?,
        selected_entry_id: req_opt_str(m, "selected_entry_id", format, C)?,
        summary,
        diff_summary,
        batches,
        items,
        selected_detail,
        decision_state,
        batch_decision_state,
    };

    let expected_view = compute_view_digest_blake3(&view);
    if view.view_digest_blake3 != expected_view {
        return Err(NarrativeMediaDeltaPatchCodecError::DigestMismatch {
            expected: expected_view,
            actual: view.view_digest_blake3,
        });
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(seed: &[u8]) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(seed);
        hash_to_hex(&h.finalize())
    }

    fn sample_batch(id: &str, seq: u64, rollback_plan: bool) -> NarrativeMediaDeltaBatchInput {
        NarrativeMediaDeltaBatchInput {
            batch_id: id.to_owned(),
            logical_patch_version: seq + 10,
            snapshot_seq: seq,
            base_default_locale: "en_us".to_owned(),
            target_default_locale: "zh_hans_cn".to_owned(),
            base_manifest_digest_blake3: hex_of(b"base"),
            target_manifest_digest_blake3: hex_of(format!("target-{seq}").as_bytes()),
            patch_digest_blake3: hex_of(format!("patch-{seq}").as_bytes()),
            rollback_plan_available: rollback_plan,
            rollback_digest_blake3: rollback_plan.then(|| hex_of(format!("rb-{seq}").as_bytes())),
            applied_to_active: seq == 1,
            tags: BTreeSet::from(["chapter-1".to_owned()]),
            notes: "初始批次".to_owned(),
        }
    }

    fn sample_clean_entry(entry_id: &str, batch_id: &str) -> NarrativeMediaDeltaEntryInput {
        NarrativeMediaDeltaEntryInput {
            entry_id: entry_id.to_owned(),
            batch_id: batch_id.to_owned(),
            line_or_variant_id: "ch01.intro.001".to_owned(),
            locale_tag: "zh_hans_cn".to_owned(),
            track_kind: NarrativeMediaDeltaTrackKind::Voiceover,
            op_kind: NarrativeMediaDeltaOpKind::Modify,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_path: Some("audio/vo/zh-Hans-CN/ch01_001_v1.ogg".to_owned()),
            next_path: Some("audio/vo/zh-Hans-CN/ch01_001_v2.ogg".to_owned()),
            previous_digest_blake3: Some(hex_of(b"prev-vo")),
            next_digest_blake3: Some(hex_of(b"next-vo")),
            previous_byte_len: 12_000,
            next_byte_len: 14_000,
            previous_duration_ms: 2_500,
            next_duration_ms: 2_800,
            previous_cue_count: 10,
            next_cue_count: 12,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: NarrativeMediaDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        }
    }

    #[test]
    fn unit_auto_risk_detection_and_blocking_gate() {
        let mut bad = sample_clean_entry("delta.bad", "batch-1");
        bad.precondition_matched = false;
        bad.next_path = Some("../escape/vo.ogg".to_owned());
        bad.next_digest_blake3 = Some("not-a-hex".to_owned());
        bad.next_duration_ms = 6_000;
        bad.next_byte_len = 5 * 1024 * 1024;

        let vm = NarrativeMediaDeltaPatchViewModel::new(
            vec![sample_batch("batch-1", 1, true)],
            vec![bad],
        );
        let snap = vm.snapshot();
        assert_eq!(snap.items.len(), 1);
        let item = &snap.items[0];
        assert_eq!(item.verdict, NarrativeMediaDeltaReviewVerdict::Blocked);
        assert!(!item.approve_allowed);
        assert_eq!(item.unresolved_blocking_count, 3);
        assert_eq!(item.unresolved_warning_count, 3);
    }

    #[test]
    fn unit_annotations_and_pagination_determinism() {
        let mut entries = Vec::new();
        for i in 0..5u64 {
            let mut e = sample_clean_entry(&format!("delta.{i:02}"), "batch-1");
            e.next_byte_len = 12_000 + i * 1_000;
            entries.push(e);
        }
        let mut vm =
            NarrativeMediaDeltaPatchViewModel::new(vec![sample_batch("batch-1", 1, true)], entries);
        vm.dispatch(NarrativeMediaDeltaPatchAction::SetPagination {
            page_index: 1,
            page_size: 2,
        })
        .expect("set pagination");
        let snap = vm.snapshot();
        assert_eq!(snap.pagination.total_matching_items, 5);
        assert_eq!(snap.pagination.total_pages, 3);
        assert_eq!(snap.pagination.page_index, 1);
        assert!(snap.pagination.has_prev_page);
        assert!(snap.pagination.has_next_page);
        assert_eq!(snap.items.len(), 2);

        vm.dispatch(NarrativeMediaDeltaPatchAction::UpsertAnnotation {
            entry_id: "delta.00".to_owned(),
            annotation: NarrativeMediaDeltaAnnotationInput {
                annotation_id: "ann-1".to_owned(),
                author: "reviewer-a".to_owned(),
                logical_tick: 42,
                body: "已核对波形与口型".to_owned(),
                linked_risk_code: None,
            },
        })
        .expect("upsert annotation");
        let detail = vm
            .snapshot()
            .selected_detail
            .expect("selected detail exists");
        assert_eq!(detail.annotations.len(), 1);
        assert_eq!(detail.annotations[0].author, "reviewer-a");

        vm.dispatch(NarrativeMediaDeltaPatchAction::RemoveAnnotation {
            entry_id: "delta.00".to_owned(),
            annotation_id: "ann-1".to_owned(),
        })
        .expect("remove annotation");
        assert!(
            vm.snapshot()
                .selected_detail
                .expect("selected detail")
                .annotations
                .is_empty()
        );
    }

    #[test]
    fn unit_strict_json_and_ron_roundtrip() {
        let vm = NarrativeMediaDeltaPatchViewModel::new(
            vec![sample_batch("batch-1", 1, true)],
            vec![sample_clean_entry("delta.01", "batch-1")],
        );
        let snap = vm.snapshot();
        let json = format_narrative_media_delta_patch_view_json(&snap);
        let ron = format_narrative_media_delta_patch_view_ron(&snap);
        assert!(json.ends_with('\n') && !json.contains('\r'));
        assert!(ron.ends_with('\n') && !ron.contains('\r'));
        assert_eq!(
            parse_narrative_media_delta_patch_view_json_strict(&json).expect("json roundtrip"),
            snap
        );
        assert_eq!(
            parse_narrative_media_delta_patch_view_ron_strict(&ron).expect("ron roundtrip"),
            snap
        );
    }
}
