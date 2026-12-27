//! Mod 依赖锁变更审阅与安全升级无头视图模型（Spec #293）。
//!
//! 本模块面向 UI 层提供纯无头、零新增依赖、跨平台字节级确定性的 Mod 依赖锁变更审阅视图模型与两阶段安全确认状态机：
//! - 投影 Mod 依赖锁变更记录（`Add`/`Upgrade`/`Downgrade`/`Pin`/`Remove`）、风险等级分级（`Compatible`/`MinorUpgrade`/`BreakingRisk`/`Blocked`）与裁决摘要（`Approve`/`ApproveWithWarnings`/`RequireManualReview`/`Reject`）；
//! - 支持按变更类型、风险等级、最低风险等级、审阅状态、未解决冲突与关键字多维确定性筛选与多种稳定排序，保证任意输入顺序产出逐字节一致的域隔离 BLAKE3 摘要；
//! - 实现 `Idle -> Previewed -> AwaitingConfirmation -> Applied / Pinned / Rejected / Cancelled` 两阶段审阅确认状态机与域隔离 BLAKE3 确认令牌核验，强制拦截 `Blocked` 或存在未解决冲突项的 `Apply` 放行，同时允许 `Pin` 与 `Reject`；
//! - 提供基线与目标变更条目的差异对比预览，以及带 `*_into(&mut String)` 缓冲复用的 LF 规范化 JSON/RON 导出与严格往返解析（拒绝未知字段、重复字段、缺失字段、不支持版本与篡改摘要）。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex, hex_to_hash};

/// Mod 依赖锁变更审阅视图快照的 Schema 版本号。
pub const MOD_DEPENDENCY_LOCK_VIEW_SCHEMA_VERSION: u32 = 1;

/// 视图模型原始状态 BLAKE3 摘要域隔离前缀。
pub const MOD_DEPENDENCY_LOCK_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-dependency-lock-state-v1";

/// 视图快照整体 BLAKE3 摘要域隔离前缀。
pub const MOD_DEPENDENCY_LOCK_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-dependency-lock-view-v1";

/// 单条依赖锁变更投影条目 BLAKE3 摘要域隔离前缀。
pub const MOD_DEPENDENCY_LOCK_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-dependency-lock-item-v1";

/// 基线与目标依赖锁变更差异预览 BLAKE3 摘要域隔离前缀。
pub const MOD_DEPENDENCY_LOCK_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-dependency-lock-diff-v1";

/// 两阶段审阅确认令牌 BLAKE3 域隔离前缀。
pub const MOD_DEPENDENCY_LOCK_TOKEN_DOMAIN: &[u8] =
    b"unbound-engine-ui::mod-dependency-lock-token-v1";

/// Mod 依赖锁变更操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLockChangeKind {
    /// 新增依赖锁条目。
    Add,
    /// 升级依赖版本。
    Upgrade,
    /// 降级依赖版本。
    Downgrade,
    /// 锁定固定版本。
    Pin,
    /// 移除依赖锁条目。
    Remove,
}

impl ModLockChangeKind {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Upgrade => "upgrade",
            Self::Downgrade => "downgrade",
            Self::Pin => "pin",
            Self::Remove => "remove",
        }
    }

    /// 严格从规范化标识字符串解析变更类型。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "add" => Some(Self::Add),
            "upgrade" => Some(Self::Upgrade),
            "downgrade" => Some(Self::Downgrade),
            "pin" => Some(Self::Pin),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// Mod 依赖锁变更风险等级分级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLockRiskLevel {
    /// 兼容变更（如版本固定或无冲突补丁级升级）。
    Compatible,
    /// 次级升级风险（如新增兼容依赖或次版本升级）。
    MinorUpgrade,
    /// 破坏性风险（如主版本跃迁、降级、移除或显式破坏性 API 变更）。
    BreakingRisk,
    /// 阻断级风险（如完整性校验失败、引擎版本不兼容或存在未解决阻断冲突）。
    Blocked,
}

impl ModLockRiskLevel {
    /// 返回用于确定性排序和阈值比较的数值等级（越大风险越高）。
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Compatible => 0,
            Self::MinorUpgrade => 1,
            Self::BreakingRisk => 2,
            Self::Blocked => 3,
        }
    }

    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::MinorUpgrade => "minor_upgrade",
            Self::BreakingRisk => "breaking_risk",
            Self::Blocked => "blocked",
        }
    }

    /// 严格从规范化标识字符串解析风险等级。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "compatible" => Some(Self::Compatible),
            "minor_upgrade" => Some(Self::MinorUpgrade),
            "breaking_risk" => Some(Self::BreakingRisk),
            "blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// Mod 依赖锁变更裁决摘要等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLockVerdict {
    /// 安全放行。
    Approve,
    /// 带告警放行。
    ApproveWithWarnings,
    /// 需要人工复核确认。
    RequireManualReview,
    /// 拒绝放行（存在阻断项）。
    Reject,
}

impl ModLockVerdict {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::ApproveWithWarnings => "approve_with_warnings",
            Self::RequireManualReview => "require_manual_review",
            Self::Reject => "reject",
        }
    }

    /// 严格从规范化标识字符串解析裁决等级。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "approve" => Some(Self::Approve),
            "approve_with_warnings" => Some(Self::ApproveWithWarnings),
            "require_manual_review" => Some(Self::RequireManualReview),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// 依赖冲突类别分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLockConflictKind {
    /// 缺失必需依赖。
    MissingDependency,
    /// 依赖版本区间不兼容。
    VersionIncompatible,
    /// 存在显式互斥冲突。
    MutualExclusion,
    /// 存在循环依赖环路。
    CyclicDependency,
    /// 清单或文件完整性摘要不匹配。
    IntegrityMismatch,
    /// 与当前引擎版本区间不兼容。
    EngineIncompatible,
}

impl ModLockConflictKind {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingDependency => "missing_dependency",
            Self::VersionIncompatible => "version_incompatible",
            Self::MutualExclusion => "mutual_exclusion",
            Self::CyclicDependency => "cyclic_dependency",
            Self::IntegrityMismatch => "integrity_mismatch",
            Self::EngineIncompatible => "engine_incompatible",
        }
    }

    /// 严格从规范化标识字符串解析冲突类别。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "missing_dependency" => Some(Self::MissingDependency),
            "version_incompatible" => Some(Self::VersionIncompatible),
            "mutual_exclusion" => Some(Self::MutualExclusion),
            "cyclic_dependency" => Some(Self::CyclicDependency),
            "integrity_mismatch" => Some(Self::IntegrityMismatch),
            "engine_incompatible" => Some(Self::EngineIncompatible),
            _ => None,
        }
    }
}

/// 依赖冲突严重度级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLockConflictSeverity {
    /// 告警级冲突。
    Warning,
    /// 阻断级冲突。
    Blocker,
}

impl ModLockConflictSeverity {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Blocker => "blocker",
        }
    }

    /// 严格从规范化标识字符串解析冲突严重度。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "warning" => Some(Self::Warning),
            "blocker" => Some(Self::Blocker),
            _ => None,
        }
    }
}

/// 单条依赖冲突诊断视图。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModLockConflictView {
    /// 冲突规则编码（如 `E_MOD_DEP_CYCLE`）。
    pub code: String,
    /// 冲突类别。
    pub kind: ModLockConflictKind,
    /// 冲突严重度。
    pub severity: ModLockConflictSeverity,
    /// 关联的冲突 Mod ID。
    pub related_mod_id: String,
    /// 该冲突是否已被显式标记为已解决。
    pub resolved: bool,
    /// 冲突详情说明。
    pub detail: String,
}

/// 条目级审阅状态（用于多维筛选）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLockReviewStatus {
    /// 尚未提交最终处置。
    Pending,
    /// 已确认应用变更。
    Applied,
    /// 已确认锁定当前基线版本。
    Pinned,
    /// 已确认拒绝变更。
    Rejected,
}

impl ModLockReviewStatus {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Pinned => "pinned",
            Self::Rejected => "rejected",
        }
    }

    /// 严格从规范化标识字符串解析审阅状态。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "applied" => Some(Self::Applied),
            "pinned" => Some(Self::Pinned),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// 两阶段审阅处置目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLockDispositionTarget {
    /// 应用依赖锁变更（受 `Blocked` 与未解决冲突项强制拦截）。
    Apply,
    /// 锁定当前版本基线（允许在阻断或冲突项上执行）。
    Pin,
    /// 拒绝该依赖锁变更（允许在阻断或冲突项上执行）。
    Reject,
}

impl ModLockDispositionTarget {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Pin => "pin",
            Self::Reject => "reject",
        }
    }

    /// 严格从规范化标识字符串解析处置目标动作。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "apply" => Some(Self::Apply),
            "pin" => Some(Self::Pin),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// 两阶段审阅与确认状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLockReviewPhase {
    /// 空闲态，尚未发起处置审阅。
    Idle,
    /// 已预览目标变更处置影响，等待进入二次确认。
    Previewed,
    /// 已颁发确定性 BLAKE3 确认令牌，等待显式提交确认。
    AwaitingConfirmation,
    /// 已确认应用变更。
    Applied,
    /// 已确认锁定版本。
    Pinned,
    /// 已确认拒绝变更。
    Rejected,
    /// 审阅流程已取消。
    Cancelled,
}

impl ModLockReviewPhase {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Previewed => "previewed",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Applied => "applied",
            Self::Pinned => "pinned",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    /// 严格从规范化标识字符串解析状态机阶段。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(Self::Idle),
            "previewed" => Some(Self::Previewed),
            "awaiting_confirmation" => Some(Self::AwaitingConfirmation),
            "applied" => Some(Self::Applied),
            "pinned" => Some(Self::Pinned),
            "rejected" => Some(Self::Rejected),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 单条 Mod 依赖锁变更记录的视图模型输入结构。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockChangeInput {
    /// 变更记录在审阅列表中的唯一标识。
    pub change_id: String,
    /// 关联的 Mod ID（如 `mod.economy_overhaul`）。
    pub mod_id: String,
    /// 面向 UI 展示的 Mod 名称。
    pub display_name: String,
    /// 依赖锁变更类型。
    pub change_kind: ModLockChangeKind,
    /// 变更前基线版本（`Add` 时可为 `None`）。
    pub baseline_version: Option<String>,
    /// 变更后目标版本（`Remove` 时可为 `None`）。
    pub target_version: Option<String>,
    /// 声明的 SemVer 兼容区间要求（如 `^1.2.0`）。
    pub version_req: Option<String>,
    /// 基线锁定摘要（64 位小写十六进制 BLAKE3）。
    pub baseline_digest_blake3: Option<String>,
    /// 目标锁定摘要（64 位小写十六进制 BLAKE3）。
    pub target_digest_blake3: Option<String>,
    /// 拓扑装载顺序序号（用于确定性装载排序）。
    pub load_order_rank: u16,
    /// 是否为直接依赖（`false` 表示传递依赖）。
    pub is_direct_dependency: bool,
    /// 是否满足当前引擎版本兼容性约束。
    pub engine_compatible: bool,
    /// 目标包完整性校验是否通过。
    pub integrity_verified: bool,
    /// 是否存在显式破坏性 API/Schema 变更标记。
    pub breaking_api_change: bool,
    /// 关联的依赖冲突诊断列表。
    pub conflicts: Vec<ModLockConflictView>,
    /// 附加标签列表。
    pub tags: Vec<String>,
}

/// 单条 Mod 依赖锁变更记录的只读投影视图条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockItemView {
    /// 变更记录唯一标识。
    pub change_id: String,
    /// 关联的 Mod ID。
    pub mod_id: String,
    /// 展示名称。
    pub display_name: String,
    /// 变更类型。
    pub change_kind: ModLockChangeKind,
    /// 基线版本。
    pub baseline_version: Option<String>,
    /// 目标版本。
    pub target_version: Option<String>,
    /// 版本区间约束。
    pub version_req: Option<String>,
    /// 基线 BLAKE3 摘要。
    pub baseline_digest_blake3: Option<String>,
    /// 目标 BLAKE3 摘要。
    pub target_digest_blake3: Option<String>,
    /// 拓扑装载顺序序号。
    pub load_order_rank: u16,
    /// 是否为直接依赖。
    pub is_direct_dependency: bool,
    /// 是否满足引擎版本兼容约束。
    pub engine_compatible: bool,
    /// 完整性校验是否通过。
    pub integrity_verified: bool,
    /// 是否存在显式破坏性变更标记。
    pub breaking_api_change: bool,
    /// 风险等级分级。
    pub risk_level: ModLockRiskLevel,
    /// 单条裁决摘要。
    pub verdict: ModLockVerdict,
    /// 当前审阅状态。
    pub review_status: ModLockReviewStatus,
    /// 未解决冲突总数。
    pub unresolved_conflict_count: u32,
    /// 未解决阻断级冲突数。
    pub unresolved_blocker_count: u32,
    /// 未解决告警级冲突数。
    pub unresolved_warning_count: u32,
    /// 已解决冲突数。
    pub resolved_conflict_count: u32,
    /// 规范化排序去重后的冲突列表。
    pub conflicts: Vec<ModLockConflictView>,
    /// 规范化去重升序后的标签列表。
    pub tags: Vec<String>,
    /// 是否允许通过 `Apply` 放行。
    pub apply_allowed: bool,
    /// 若禁止 `Apply` 放行，列出全部强制拦截原因码。
    pub apply_block_reasons: Vec<String>,
    /// 该变更最近一次已确认提交的处置结果（若存在）。
    pub committed_disposition: Option<ModLockDispositionTarget>,
    /// 条目域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub item_digest_blake3: String,
}

/// 依赖锁变更审阅列表多维确定性筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModDependencyLockFilter {
    /// 按变更类型筛选。
    pub change_kind: Option<ModLockChangeKind>,
    /// 按精确风险等级筛选。
    pub risk_level: Option<ModLockRiskLevel>,
    /// 按最低风险等级筛选（包含该级别及更高风险）。
    pub min_risk_level: Option<ModLockRiskLevel>,
    /// 按审阅状态筛选。
    pub review_status: Option<ModLockReviewStatus>,
    /// 仅保留存在未解决冲突的变更条目。
    pub unresolved_conflicts_only: bool,
    /// 关键字过滤（ASCII 大小写不敏感匹配变更 ID、Mod ID、名称、版本、标签与冲突详情）。
    pub keyword: String,
}

/// 依赖锁变更审阅列表确定性排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModDependencyLockSortOrder {
    /// 默认：风险等级降序，其次按变更 ID 字典序升序。
    #[default]
    RiskDescThenIdAsc,
    /// 按变更 ID 字典序升序。
    IdAsc,
    /// 按 Mod ID 字典序升序，其次按变更 ID 升序。
    ModIdAscThenIdAsc,
    /// 按变更类型枚举序升序，其次按变更 ID 升序。
    ChangeKindAscThenIdAsc,
    /// 按拓扑装载顺序升序，其次按变更 ID 升序。
    LoadOrderAscThenIdAsc,
    /// 按未解决冲突总数降序，其次按未解决阻断数降序，最后按变更 ID 升序。
    UnresolvedConflictsDescThenIdAsc,
}

impl ModDependencyLockSortOrder {
    /// 返回规范化静态标识字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskDescThenIdAsc => "risk_desc_then_id_asc",
            Self::IdAsc => "id_asc",
            Self::ModIdAscThenIdAsc => "mod_id_asc_then_id_asc",
            Self::ChangeKindAscThenIdAsc => "change_kind_asc_then_id_asc",
            Self::LoadOrderAscThenIdAsc => "load_order_asc_then_id_asc",
            Self::UnresolvedConflictsDescThenIdAsc => "unresolved_conflicts_desc_then_id_asc",
        }
    }

    /// 严格从规范化标识字符串解析排序策略。
    #[must_use]
    pub fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "risk_desc_then_id_asc" => Some(Self::RiskDescThenIdAsc),
            "id_asc" => Some(Self::IdAsc),
            "mod_id_asc_then_id_asc" => Some(Self::ModIdAscThenIdAsc),
            "change_kind_asc_then_id_asc" => Some(Self::ChangeKindAscThenIdAsc),
            "load_order_asc_then_id_asc" => Some(Self::LoadOrderAscThenIdAsc),
            "unresolved_conflicts_desc_then_id_asc" => Some(Self::UnresolvedConflictsDescThenIdAsc),
            _ => None,
        }
    }
}

/// 两阶段审阅与确认状态机对外投影。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockReviewStateView {
    /// 当前审阅状态机阶段。
    pub phase: ModLockReviewPhase,
    /// 当前正在审阅处置的目标变更 ID。
    pub target_change_id: Option<String>,
    /// 当前目标处置动作。
    pub target_disposition: Option<ModLockDispositionTarget>,
    /// 进入 `AwaitingConfirmation` 时颁发的确定性 BLAKE3 确认令牌。
    pub confirmation_token: Option<String>,
    /// 审阅人填写的处置说明。
    pub reason: Option<String>,
    /// 当前目标是否触发 `Apply` 强制拦截。
    pub apply_blocked: bool,
    /// 强制拦截原因码列表。
    pub block_reasons: Vec<String>,
}

impl Default for ModLockReviewStateView {
    fn default() -> Self {
        Self {
            phase: ModLockReviewPhase::Idle,
            target_change_id: None,
            target_disposition: None,
            confirmation_token: None,
            reason: None,
            apply_blocked: false,
            block_reasons: Vec::new(),
        }
    }
}

/// 基线与目标依赖锁变更条目的差异对比预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockDiffView {
    /// 基线变更条目 ID。
    pub baseline_change_id: String,
    /// 目标变更条目 ID。
    pub target_change_id: String,
    /// Mod ID 是否发生变化。
    pub mod_id_changed: bool,
    /// 变更类型是否发生变化。
    pub change_kind_changed: bool,
    /// 风险等级是否发生变化。
    pub risk_level_changed: bool,
    /// 裁决等级是否发生变化。
    pub verdict_changed: bool,
    /// 完整性校验状态是否发生变化。
    pub integrity_changed: bool,
    /// 引擎兼容性状态是否发生变化。
    pub engine_compat_changed: bool,
    /// 基线条目目标版本（或基线版本）。
    pub baseline_effective_version: Option<String>,
    /// 目标条目目标版本（或基线版本）。
    pub target_effective_version: Option<String>,
    /// 拓扑装载顺序序号变化量（目标 - 基线）。
    pub load_order_rank_delta: i32,
    /// 未解决冲突总数变化量（目标 - 基线）。
    pub unresolved_conflict_delta: i32,
    /// 未解决阻断冲突数变化量（目标 - 基线）。
    pub unresolved_blocker_delta: i32,
    /// 目标条目新增的冲突编码（规范化升序）。
    pub added_conflict_codes: Vec<String>,
    /// 较基线消除的冲突编码（规范化升序）。
    pub removed_conflict_codes: Vec<String>,
    /// 目标条目新增的标签（规范化升序）。
    pub added_tags: Vec<String>,
    /// 较基线移除的标签（规范化升序）。
    pub removed_tags: Vec<String>,
    /// 差异视图域隔离 BLAKE3 摘要（64 位小写十六进制）。
    pub diff_digest_blake3: String,
}

/// 审阅面板顶部汇总统计与全局裁决摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockSummary {
    /// 全局综合裁决摘要。
    pub overall_verdict: ModLockVerdict,
    /// 变更条目总数。
    pub total_count: u32,
    /// 当前筛选条件下可见条目数。
    pub visible_count: u32,
    /// `Add` 变更条目数。
    pub add_count: u32,
    /// `Upgrade` 变更条目数。
    pub upgrade_count: u32,
    /// `Downgrade` 变更条目数。
    pub downgrade_count: u32,
    /// `Pin` 变更条目数。
    pub pin_count: u32,
    /// `Remove` 变更条目数。
    pub remove_count: u32,
    /// `Compatible` 风险条目数。
    pub compatible_count: u32,
    /// `MinorUpgrade` 风险条目数。
    pub minor_upgrade_count: u32,
    /// `BreakingRisk` 风险条目数。
    pub breaking_risk_count: u32,
    /// `Blocked` 风险条目数。
    pub blocked_count: u32,
    /// 存在未解决冲突的条目数。
    pub unresolved_conflict_item_count: u32,
    /// 待审阅条目数。
    pub pending_count: u32,
    /// 已确认应用条目数。
    pub applied_count: u32,
    /// 已确认锁定条目数。
    pub pinned_count: u32,
    /// 已确认拒绝条目数。
    pub rejected_count: u32,
}

impl Default for ModDependencyLockSummary {
    fn default() -> Self {
        Self {
            overall_verdict: ModLockVerdict::Approve,
            total_count: 0,
            visible_count: 0,
            add_count: 0,
            upgrade_count: 0,
            downgrade_count: 0,
            pin_count: 0,
            remove_count: 0,
            compatible_count: 0,
            minor_upgrade_count: 0,
            breaking_risk_count: 0,
            blocked_count: 0,
            unresolved_conflict_item_count: 0,
            pending_count: 0,
            applied_count: 0,
            pinned_count: 0,
            rejected_count: 0,
        }
    }
}

/// 完整的 Mod 依赖锁变更审阅与安全升级只读快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockView {
    /// 视图快照 Schema 版本号。
    pub schema_version: u32,
    /// 视图模型单调递增修订号。
    pub view_revision: u64,
    /// 当前激活的多维筛选条件。
    pub filter: ModDependencyLockFilter,
    /// 当前激活的确定性排序策略。
    pub sort_order: ModDependencyLockSortOrder,
    /// 当前选中的变更条目 ID。
    pub selected_change_id: Option<String>,
    /// 当前用于差异对比的基线变更条目 ID。
    pub baseline_change_id: Option<String>,
    /// 全局汇总统计与裁决摘要。
    pub summary: ModDependencyLockSummary,
    /// 经过筛选与排序后的可见变更投影列表。
    pub items: Vec<ModDependencyLockItemView>,
    /// 当前选中变更条目的完整详情投影。
    pub selected_detail: Option<ModDependencyLockItemView>,
    /// 基线与当前选中变更条目的差异对比预览（两者均有效时产出）。
    pub diff_preview: Option<ModDependencyLockDiffView>,
    /// 两阶段审阅确认状态机当前投影。
    pub review_state: ModLockReviewStateView,
    /// 视图模型原始状态域隔离 BLAKE3 摘要。
    pub state_digest_blake3: String,
    /// 视图快照整体域隔离 BLAKE3 摘要。
    pub view_digest_blake3: String,
}

/// 视图模型可派发的受控审阅与升级确认指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModDependencyLockAction {
    /// 选中指定变更条目（传 `None` 清空选择）。
    SelectChange {
        /// 目标变更条目 ID。
        change_id: Option<String>,
    },
    /// 设置基线差异对比条目（传 `None` 清空基线）。
    SetDiffBaseline {
        /// 基线变更条目 ID。
        change_id: Option<String>,
    },
    /// 更新多维筛选条件。
    SetFilter {
        /// 新筛选条件。
        filter: ModDependencyLockFilter,
    },
    /// 重置筛选条件为默认空过滤。
    ResetFilter,
    /// 切换列表确定性排序策略。
    SetSortOrder {
        /// 新排序策略。
        sort_order: ModDependencyLockSortOrder,
    },
    /// 更新指定冲突条目的解决状态（状态变更将使进行中的二次确认令牌失效）。
    MarkConflictResolved {
        /// 目标变更条目 ID。
        change_id: String,
        /// 目标冲突编码。
        conflict_code: String,
        /// 是否标记为已解决。
        resolved: bool,
    },
    /// 阶段一：预览指定变更条目的处置动作（`Apply` 受 `Blocked` 与未解决冲突强制拦截）。
    PreviewTransition {
        /// 目标变更条目 ID。
        change_id: String,
        /// 目标处置动作。
        target: ModLockDispositionTarget,
        /// 可选审阅说明。
        reason: Option<String>,
    },
    /// 阶段二前奏：基于当前预览生成确定性 BLAKE3 确认令牌并进入 `AwaitingConfirmation`。
    RequestTransitionConfirmation,
    /// 阶段二提交：核验确认令牌并落盘处置结果，同时产出外部执行意图。
    ConfirmTransition {
        /// 与当前状态机颁发的令牌一致的 64 位小写十六进制确认令牌。
        confirmation_token: String,
    },
    /// 取消当前处于预览或等待确认态的审阅流程。
    CancelTransition,
    /// 将审阅状态机复位回 `Idle`。
    ResetTransitionReview,
}

/// 视图模型在确认提交后发出的外部业务执行意图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModDependencyLockIntent {
    /// 请求上层引擎/持久化层执行已确认的依赖锁变更处置。
    CommitTransition {
        /// 目标变更条目 ID。
        change_id: String,
        /// 关联的 Mod ID。
        mod_id: String,
        /// 依赖锁变更类型。
        change_kind: ModLockChangeKind,
        /// 确认执行的处置动作。
        disposition: ModLockDispositionTarget,
        /// 核验通过的确认令牌。
        confirmation_token: String,
        /// 审阅说明。
        reason: Option<String>,
        /// 确认时刻的条目摘要。
        item_digest_blake3: String,
    },
}

/// 单次派发操作的结果回报。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockActionOutcome {
    /// 本次操作是否引发状态变化。
    pub changed: bool,
    /// 操作后的最新视图修订号。
    pub view_revision: u64,
    /// 操作后的审阅状态机阶段。
    pub phase: ModLockReviewPhase,
    /// 若进入等待确认态，返回颁发的确定性确认令牌。
    pub confirmation_token: Option<String>,
    /// 本次操作产出的外部执行意图（若有）。
    pub emitted_intent: Option<ModDependencyLockIntent>,
}

/// 视图模型操作错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModDependencyLockError {
    /// 指定的变更条目 ID 不存在。
    ChangeNotFound {
        /// 未找到的变更条目 ID。
        change_id: String,
    },
    /// 指定变更条目下未找到对应冲突编码。
    ConflictNotFound {
        /// 变更条目 ID。
        change_id: String,
        /// 冲突编码。
        conflict_code: String,
    },
    /// 强制安全拦截：目标变更处于 `Blocked` 风险或仍含未解决冲突，禁止 `Apply` 放行。
    ApplyBlocked {
        /// 被拦截的变更条目 ID。
        change_id: String,
        /// 全部强制拦截原因码。
        reasons: Vec<String>,
    },
    /// 当前状态机阶段不允许执行该流转。
    InvalidReviewTransition {
        /// 当前阶段。
        current_phase: ModLockReviewPhase,
        /// 期望阶段说明。
        expected: &'static str,
    },
    /// 二次确认令牌不匹配或缺失。
    InvalidConfirmationToken {
        /// 实际传入的令牌。
        provided: String,
    },
}

impl fmt::Display for ModDependencyLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ChangeNotFound { change_id } => {
                write!(f, "未找到 Mod 依赖锁变更条目：{change_id}")
            }
            Self::ConflictNotFound {
                change_id,
                conflict_code,
            } => write!(f, "变更条目 {change_id} 中未找到冲突编码：{conflict_code}"),
            Self::ApplyBlocked { change_id, reasons } => write!(
                f,
                "强制拦截：Mod 依赖锁变更 {change_id} 禁止 Apply 放行（原因：{}）",
                reasons.join(", ")
            ),
            Self::InvalidReviewTransition {
                current_phase,
                expected,
            } => write!(
                f,
                "非法审阅状态流转：当前阶段 {}，期望 {}",
                current_phase.as_str(),
                expected
            ),
            Self::InvalidConfirmationToken { provided } => {
                write!(f, "二次确认令牌无效：{provided}")
            }
        }
    }
}

impl std::error::Error for ModDependencyLockError {}

/// 只读快照 JSON/RON 严格解析与往返校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModDependencyLockCodecError {
    /// 词法或语法错误。
    Syntax {
        /// 错误位置字节偏移。
        offset: usize,
        /// 错误详情。
        message: String,
    },
    /// 字段类型或取值非法。
    InvalidValue {
        /// 字段路径。
        field: String,
        /// 错误详情。
        message: String,
    },
    /// 存在未声明的未知字段（严格拒绝未知字段）。
    UnknownField {
        /// 未知字段名。
        field: String,
    },
    /// 同一对象中出现重复字段。
    DuplicateField {
        /// 重复字段名。
        field: String,
    },
    /// 缺失必填字段。
    MissingField {
        /// 缺失字段名。
        field: String,
    },
    /// 不支持的 Schema 版本号。
    UnsupportedSchemaVersion {
        /// 输入中的版本号。
        found: u32,
        /// 期望的版本号。
        expected: u32,
    },
    /// BLAKE3 摘要核验失败（内容被篡改）。
    DigestMismatch {
        /// 摘要字段名称。
        field: String,
        /// 重新计算的期望摘要。
        expected: String,
        /// 输入中声称的摘要。
        found: String,
    },
}

impl fmt::Display for ModDependencyLockCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { offset, message } => {
                write!(f, "语法错误（偏移 {offset}）：{message}")
            }
            Self::InvalidValue { field, message } => {
                write!(f, "字段 `{field}` 取值非法：{message}")
            }
            Self::UnknownField { field } => write!(f, "存在未知字段：`{field}`"),
            Self::DuplicateField { field } => write!(f, "存在重复字段：`{field}`"),
            Self::MissingField { field } => write!(f, "缺失必填字段：`{field}`"),
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(f, "不支持的 Schema 版本：{found}（期望 {expected}）")
            }
            Self::DigestMismatch {
                field,
                expected,
                found,
            } => write!(f, "摘要核验失败（{field}）：期望 {expected}，实际 {found}"),
        }
    }
}

impl std::error::Error for ModDependencyLockCodecError {}

/// 计算两阶段依赖锁变更审阅确认令牌（域隔离 BLAKE3 64 位小写十六进制）。
#[must_use]
pub fn compute_mod_dependency_lock_confirmation_token(
    change_id: &str,
    item_digest_blake3: &str,
    target: ModLockDispositionTarget,
    state_digest_blake3: &str,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DEPENDENCY_LOCK_TOKEN_DOMAIN);
    hash_str(&mut hasher, change_id);
    hash_str(&mut hasher, item_digest_blake3);
    hash_str(&mut hasher, target.as_str());
    hash_str(&mut hasher, state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 解析显式 SemVer 三元组（`major.minor.patch`，纯整数零浮点）。
#[must_use]
pub fn parse_semver_triple(version: &str) -> Option<(u32, u32, u32)> {
    let core = version.trim().split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next()?.parse::<u32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Mod 依赖锁变更审阅与安全升级无头视图模型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDependencyLockViewModel {
    entries: BTreeMap<String, ModDependencyLockChangeInput>,
    filter: ModDependencyLockFilter,
    sort_order: ModDependencyLockSortOrder,
    selected_change_id: Option<String>,
    baseline_change_id: Option<String>,
    committed_dispositions: BTreeMap<String, ModLockDispositionTarget>,
    review_state: ModLockReviewStateView,
    pending_intents: Vec<ModDependencyLockIntent>,
    view_revision: u64,
}

impl ModDependencyLockViewModel {
    /// 从一组 Mod 依赖锁变更记录创建确定性视图模型（跨输入顺序逐字节一致）。
    #[must_use]
    pub fn new(entries: Vec<ModDependencyLockChangeInput>) -> Self {
        let mut map = BTreeMap::new();
        for entry in entries {
            let canonical = canonicalize_change_input(entry);
            if !canonical.change_id.is_empty() {
                map.insert(canonical.change_id.clone(), canonical);
            }
        }
        Self {
            entries: map,
            filter: ModDependencyLockFilter::default(),
            sort_order: ModDependencyLockSortOrder::default(),
            selected_change_id: None,
            baseline_change_id: None,
            committed_dispositions: BTreeMap::new(),
            review_state: ModLockReviewStateView::default(),
            pending_intents: Vec::new(),
            view_revision: 0,
        }
    }

    /// 返回当前视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回待消费的外部执行意图只读切片。
    #[must_use]
    pub fn pending_intents(&self) -> &[ModDependencyLockIntent] {
        &self.pending_intents
    }

    /// 取出并清空当前累积的全部待消费外部执行意图。
    pub fn drain_pending_intents(&mut self) -> Vec<ModDependencyLockIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 返回视图模型原始状态的域隔离 BLAKE3 摘要（与输入顺序无关）。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        compute_state_digest(self)
    }

    /// 投影生成当前只读审阅视图快照。
    #[must_use]
    pub fn snapshot(&self) -> ModDependencyLockView {
        let state_digest_blake3 = self.state_digest_blake3();
        let mut all_items: BTreeMap<String, ModDependencyLockItemView> = BTreeMap::new();
        let mut summary = ModDependencyLockSummary {
            total_count: u32::try_from(self.entries.len()).unwrap_or(u32::MAX),
            ..ModDependencyLockSummary::default()
        };

        for (id, entry) in &self.entries {
            let committed = self.committed_dispositions.get(id).copied();
            let projected = project_change_entry(entry, committed);
            match projected.change_kind {
                ModLockChangeKind::Add => summary.add_count += 1,
                ModLockChangeKind::Upgrade => summary.upgrade_count += 1,
                ModLockChangeKind::Downgrade => summary.downgrade_count += 1,
                ModLockChangeKind::Pin => summary.pin_count += 1,
                ModLockChangeKind::Remove => summary.remove_count += 1,
            }
            match projected.risk_level {
                ModLockRiskLevel::Compatible => summary.compatible_count += 1,
                ModLockRiskLevel::MinorUpgrade => summary.minor_upgrade_count += 1,
                ModLockRiskLevel::BreakingRisk => summary.breaking_risk_count += 1,
                ModLockRiskLevel::Blocked => summary.blocked_count += 1,
            }
            if projected.unresolved_conflict_count > 0 {
                summary.unresolved_conflict_item_count += 1;
            }
            match projected.review_status {
                ModLockReviewStatus::Pending => summary.pending_count += 1,
                ModLockReviewStatus::Applied => summary.applied_count += 1,
                ModLockReviewStatus::Pinned => summary.pinned_count += 1,
                ModLockReviewStatus::Rejected => summary.rejected_count += 1,
            }
            all_items.insert(id.clone(), projected);
        }

        summary.overall_verdict = if summary.blocked_count > 0 {
            ModLockVerdict::Reject
        } else if summary.breaking_risk_count > 0 || summary.unresolved_conflict_item_count > 0 {
            ModLockVerdict::RequireManualReview
        } else if summary.minor_upgrade_count > 0 {
            ModLockVerdict::ApproveWithWarnings
        } else {
            ModLockVerdict::Approve
        };

        let mut visible: Vec<ModDependencyLockItemView> = all_items
            .values()
            .filter(|item| matches_filter(item, &self.filter))
            .cloned()
            .collect();
        sort_items(&mut visible, self.sort_order);
        summary.visible_count = u32::try_from(visible.len()).unwrap_or(u32::MAX);

        let selected_detail = self
            .selected_change_id
            .as_ref()
            .and_then(|id| all_items.get(id).cloned());
        let diff_preview = match (&self.baseline_change_id, &selected_detail) {
            (Some(base_id), Some(target_item)) => all_items
                .get(base_id)
                .map(|base_item| build_diff_preview(base_item, target_item)),
            _ => None,
        };

        let mut view = ModDependencyLockView {
            schema_version: MOD_DEPENDENCY_LOCK_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            selected_change_id: self.selected_change_id.clone(),
            baseline_change_id: self.baseline_change_id.clone(),
            summary,
            items: visible,
            selected_detail,
            diff_preview,
            review_state: self.review_state.clone(),
            state_digest_blake3,
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_view_digest(&view);
        view
    }

    /// 纯函数式派发操作：不修改原实例，返回更新后的新视图模型与操作回报。
    pub fn with_action(
        &self,
        action: ModDependencyLockAction,
    ) -> Result<(Self, ModDependencyLockActionOutcome), ModDependencyLockError> {
        let mut next = self.clone();
        let outcome = next.dispatch(action)?;
        Ok((next, outcome))
    }

    /// 原地派发审阅与升级确认操作指令。
    pub fn dispatch(
        &mut self,
        action: ModDependencyLockAction,
    ) -> Result<ModDependencyLockActionOutcome, ModDependencyLockError> {
        let mut changed = false;
        let mut emitted_intent = None;

        match action {
            ModDependencyLockAction::SelectChange { change_id } => {
                let normalized = normalize_optional_text(change_id);
                if let Some(ref id) = normalized
                    && !self.entries.contains_key(id)
                {
                    return Err(ModDependencyLockError::ChangeNotFound {
                        change_id: id.clone(),
                    });
                }
                if self.selected_change_id != normalized {
                    self.selected_change_id = normalized;
                    changed = true;
                }
            }
            ModDependencyLockAction::SetDiffBaseline { change_id } => {
                let normalized = normalize_optional_text(change_id);
                if let Some(ref id) = normalized
                    && !self.entries.contains_key(id)
                {
                    return Err(ModDependencyLockError::ChangeNotFound {
                        change_id: id.clone(),
                    });
                }
                if self.baseline_change_id != normalized {
                    self.baseline_change_id = normalized;
                    changed = true;
                }
            }
            ModDependencyLockAction::SetFilter { filter } => {
                let normalized = normalize_filter(filter);
                if self.filter != normalized {
                    self.filter = normalized;
                    changed = true;
                }
            }
            ModDependencyLockAction::ResetFilter => {
                let default_filter = ModDependencyLockFilter::default();
                if self.filter != default_filter {
                    self.filter = default_filter;
                    changed = true;
                }
            }
            ModDependencyLockAction::SetSortOrder { sort_order } => {
                if self.sort_order != sort_order {
                    self.sort_order = sort_order;
                    changed = true;
                }
            }
            ModDependencyLockAction::MarkConflictResolved {
                change_id,
                conflict_code,
                resolved,
            } => {
                let trimmed_id = change_id.trim().to_string();
                let trimmed_code = conflict_code.trim().to_string();
                let Some(entry) = self.entries.get_mut(&trimmed_id) else {
                    return Err(ModDependencyLockError::ChangeNotFound {
                        change_id: trimmed_id,
                    });
                };
                let mut matched = false;
                for conflict in &mut entry.conflicts {
                    if conflict.code == trimmed_code {
                        matched = true;
                        if conflict.resolved != resolved {
                            conflict.resolved = resolved;
                            changed = true;
                        }
                    }
                }
                if !matched {
                    return Err(ModDependencyLockError::ConflictNotFound {
                        change_id: trimmed_id,
                        conflict_code: trimmed_code,
                    });
                }
                if changed {
                    entry.conflicts.sort();
                    entry.conflicts.dedup();
                    self.invalidate_stale_confirmation_if_needed();
                }
            }
            ModDependencyLockAction::PreviewTransition {
                change_id,
                target,
                reason,
            } => {
                let trimmed = change_id.trim().to_string();
                let projected = self.project_by_id(&trimmed)?;
                if target == ModLockDispositionTarget::Apply && !projected.apply_allowed {
                    return Err(ModDependencyLockError::ApplyBlocked {
                        change_id: trimmed,
                        reasons: projected.apply_block_reasons,
                    });
                }
                self.selected_change_id = Some(trimmed.clone());
                self.review_state = ModLockReviewStateView {
                    phase: ModLockReviewPhase::Previewed,
                    target_change_id: Some(trimmed),
                    target_disposition: Some(target),
                    confirmation_token: None,
                    reason: normalize_optional_text(reason),
                    apply_blocked: !projected.apply_allowed,
                    block_reasons: projected.apply_block_reasons,
                };
                changed = true;
            }
            ModDependencyLockAction::RequestTransitionConfirmation => {
                if self.review_state.phase != ModLockReviewPhase::Previewed {
                    return Err(ModDependencyLockError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed",
                    });
                }
                let Some(target_id) = self.review_state.target_change_id.clone() else {
                    return Err(ModDependencyLockError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed with target_change_id",
                    });
                };
                let Some(target_disp) = self.review_state.target_disposition else {
                    return Err(ModDependencyLockError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "previewed with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == ModLockDispositionTarget::Apply && !projected.apply_allowed {
                    self.review_state.apply_blocked = true;
                    self.review_state.block_reasons = projected.apply_block_reasons.clone();
                    return Err(ModDependencyLockError::ApplyBlocked {
                        change_id: target_id,
                        reasons: projected.apply_block_reasons,
                    });
                }
                let state_digest = self.state_digest_blake3();
                let token = compute_mod_dependency_lock_confirmation_token(
                    &target_id,
                    &projected.item_digest_blake3,
                    target_disp,
                    &state_digest,
                );
                self.review_state.phase = ModLockReviewPhase::AwaitingConfirmation;
                self.review_state.confirmation_token = Some(token);
                self.review_state.apply_blocked = !projected.apply_allowed;
                self.review_state.block_reasons = projected.apply_block_reasons;
                changed = true;
            }
            ModDependencyLockAction::ConfirmTransition { confirmation_token } => {
                if self.review_state.phase != ModLockReviewPhase::AwaitingConfirmation {
                    return Err(ModDependencyLockError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_confirmation",
                    });
                }
                let expected_token = self
                    .review_state
                    .confirmation_token
                    .as_deref()
                    .unwrap_or("");
                if confirmation_token.trim() != expected_token || expected_token.is_empty() {
                    return Err(ModDependencyLockError::InvalidConfirmationToken {
                        provided: confirmation_token,
                    });
                }
                let Some(target_id) = self.review_state.target_change_id.clone() else {
                    return Err(ModDependencyLockError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_confirmation with target_change_id",
                    });
                };
                let Some(target_disp) = self.review_state.target_disposition else {
                    return Err(ModDependencyLockError::InvalidReviewTransition {
                        current_phase: self.review_state.phase,
                        expected: "awaiting_confirmation with target_disposition",
                    });
                };
                let projected = self.project_by_id(&target_id)?;
                if target_disp == ModLockDispositionTarget::Apply && !projected.apply_allowed {
                    self.review_state.apply_blocked = true;
                    self.review_state.block_reasons = projected.apply_block_reasons.clone();
                    return Err(ModDependencyLockError::ApplyBlocked {
                        change_id: target_id,
                        reasons: projected.apply_block_reasons,
                    });
                }
                let next_phase = match target_disp {
                    ModLockDispositionTarget::Apply => ModLockReviewPhase::Applied,
                    ModLockDispositionTarget::Pin => ModLockReviewPhase::Pinned,
                    ModLockDispositionTarget::Reject => ModLockReviewPhase::Rejected,
                };
                self.committed_dispositions
                    .insert(target_id.clone(), target_disp);
                self.review_state.phase = next_phase;
                let intent = ModDependencyLockIntent::CommitTransition {
                    change_id: target_id,
                    mod_id: projected.mod_id,
                    change_kind: projected.change_kind,
                    disposition: target_disp,
                    confirmation_token: expected_token.to_string(),
                    reason: self.review_state.reason.clone(),
                    item_digest_blake3: projected.item_digest_blake3,
                };
                self.pending_intents.push(intent.clone());
                emitted_intent = Some(intent);
                changed = true;
            }
            ModDependencyLockAction::CancelTransition => match self.review_state.phase {
                ModLockReviewPhase::Previewed | ModLockReviewPhase::AwaitingConfirmation => {
                    self.review_state.phase = ModLockReviewPhase::Cancelled;
                    self.review_state.confirmation_token = None;
                    changed = true;
                }
                ModLockReviewPhase::Idle | ModLockReviewPhase::Cancelled => {}
                other => {
                    return Err(ModDependencyLockError::InvalidReviewTransition {
                        current_phase: other,
                        expected: "previewed or awaiting_confirmation",
                    });
                }
            },
            ModDependencyLockAction::ResetTransitionReview => {
                let idle = ModLockReviewStateView::default();
                if self.review_state != idle {
                    self.review_state = idle;
                    changed = true;
                }
            }
        }

        if changed {
            self.view_revision = self.view_revision.saturating_add(1);
        }

        Ok(ModDependencyLockActionOutcome {
            changed,
            view_revision: self.view_revision,
            phase: self.review_state.phase,
            confirmation_token: self.review_state.confirmation_token.clone(),
            emitted_intent,
        })
    }

    fn project_by_id(
        &self,
        change_id: &str,
    ) -> Result<ModDependencyLockItemView, ModDependencyLockError> {
        let Some(entry) = self.entries.get(change_id) else {
            return Err(ModDependencyLockError::ChangeNotFound {
                change_id: change_id.to_string(),
            });
        };
        let committed = self.committed_dispositions.get(change_id).copied();
        Ok(project_change_entry(entry, committed))
    }

    fn invalidate_stale_confirmation_if_needed(&mut self) {
        if self.review_state.phase == ModLockReviewPhase::AwaitingConfirmation {
            self.review_state.phase = ModLockReviewPhase::Previewed;
            self.review_state.confirmation_token = None;
        }
        if let Some(ref target_id) = self.review_state.target_change_id
            && let Ok(projected) = self.project_by_id(target_id)
        {
            self.review_state.apply_blocked = !projected.apply_allowed;
            self.review_state.block_reasons = projected.apply_block_reasons;
        }
    }
}

fn canonicalize_change_input(
    mut entry: ModDependencyLockChangeInput,
) -> ModDependencyLockChangeInput {
    entry.change_id = entry.change_id.trim().to_string();
    entry.mod_id = entry.mod_id.trim().to_string();
    entry.display_name = entry.display_name.trim().to_string();
    entry.baseline_version = normalize_optional_text(entry.baseline_version);
    entry.target_version = normalize_optional_text(entry.target_version);
    entry.version_req = normalize_optional_text(entry.version_req);
    entry.baseline_digest_blake3 =
        normalize_optional_text(entry.baseline_digest_blake3).map(|s| s.to_ascii_lowercase());
    entry.target_digest_blake3 =
        normalize_optional_text(entry.target_digest_blake3).map(|s| s.to_ascii_lowercase());

    for conflict in &mut entry.conflicts {
        conflict.code = conflict.code.trim().to_string();
        conflict.related_mod_id = conflict.related_mod_id.trim().to_string();
        conflict.detail = conflict.detail.trim().to_string();
    }
    entry.conflicts.sort();
    entry.conflicts.dedup();

    let tag_set: BTreeSet<String> = entry
        .tags
        .into_iter()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect();
    entry.tags = tag_set.into_iter().collect();
    entry
}

fn normalize_filter(mut filter: ModDependencyLockFilter) -> ModDependencyLockFilter {
    filter.keyword = filter.keyword.trim().to_string();
    filter
}

fn normalize_optional_text(input: Option<String>) -> Option<String> {
    input.and_then(|raw| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn is_major_version_jump(baseline: Option<&str>, target: Option<&str>) -> bool {
    let Some(base_ver) = baseline.and_then(parse_semver_triple) else {
        return false;
    };
    let Some(target_ver) = target.and_then(parse_semver_triple) else {
        return false;
    };
    target_ver.0 > base_ver.0
}

fn is_patch_only_upgrade(baseline: Option<&str>, target: Option<&str>) -> bool {
    let Some(base_ver) = baseline.and_then(parse_semver_triple) else {
        return false;
    };
    let Some(target_ver) = target.and_then(parse_semver_triple) else {
        return false;
    };
    target_ver.0 == base_ver.0 && target_ver.1 == base_ver.1 && target_ver.2 >= base_ver.2
}

fn project_change_entry(
    entry: &ModDependencyLockChangeInput,
    committed_disposition: Option<ModLockDispositionTarget>,
) -> ModDependencyLockItemView {
    let mut unresolved_blocker_count = 0u32;
    let mut unresolved_warning_count = 0u32;
    let mut resolved_conflict_count = 0u32;
    for conflict in &entry.conflicts {
        if conflict.resolved {
            resolved_conflict_count = resolved_conflict_count.saturating_add(1);
        } else {
            match conflict.severity {
                ModLockConflictSeverity::Blocker => {
                    unresolved_blocker_count = unresolved_blocker_count.saturating_add(1);
                }
                ModLockConflictSeverity::Warning => {
                    unresolved_warning_count = unresolved_warning_count.saturating_add(1);
                }
            }
        }
    }
    let unresolved_conflict_count =
        unresolved_blocker_count.saturating_add(unresolved_warning_count);

    let major_jump = is_major_version_jump(
        entry.baseline_version.as_deref(),
        entry.target_version.as_deref(),
    );
    let patch_only = is_patch_only_upgrade(
        entry.baseline_version.as_deref(),
        entry.target_version.as_deref(),
    );

    let risk_level =
        if !entry.integrity_verified || !entry.engine_compatible || unresolved_blocker_count > 0 {
            ModLockRiskLevel::Blocked
        } else if entry.breaking_api_change
            || matches!(
                entry.change_kind,
                ModLockChangeKind::Downgrade | ModLockChangeKind::Remove
            )
            || (entry.change_kind == ModLockChangeKind::Upgrade && major_jump)
        {
            ModLockRiskLevel::BreakingRisk
        } else if unresolved_warning_count > 0
            || entry.change_kind == ModLockChangeKind::Add
            || (entry.change_kind == ModLockChangeKind::Upgrade && !patch_only)
        {
            ModLockRiskLevel::MinorUpgrade
        } else {
            ModLockRiskLevel::Compatible
        };

    let mut apply_block_reasons = Vec::new();
    if !entry.integrity_verified {
        apply_block_reasons.push("integrity:unverified".to_string());
    }
    if !entry.engine_compatible {
        apply_block_reasons.push("compat:engine_incompatible".to_string());
    }
    if unresolved_blocker_count > 0 {
        apply_block_reasons.push(format!(
            "conflict:unresolved_blockers:{unresolved_blocker_count}"
        ));
    }
    if unresolved_warning_count > 0 {
        apply_block_reasons.push(format!(
            "conflict:unresolved_warnings:{unresolved_warning_count}"
        ));
    }
    if risk_level == ModLockRiskLevel::Blocked && apply_block_reasons.is_empty() {
        apply_block_reasons.push("risk:blocked".to_string());
    }

    let apply_allowed = risk_level != ModLockRiskLevel::Blocked && unresolved_conflict_count == 0;

    let verdict = match risk_level {
        ModLockRiskLevel::Blocked => ModLockVerdict::Reject,
        ModLockRiskLevel::BreakingRisk => ModLockVerdict::RequireManualReview,
        ModLockRiskLevel::MinorUpgrade => {
            if unresolved_conflict_count > 0 {
                ModLockVerdict::RequireManualReview
            } else {
                ModLockVerdict::ApproveWithWarnings
            }
        }
        ModLockRiskLevel::Compatible => {
            if unresolved_conflict_count > 0 {
                ModLockVerdict::RequireManualReview
            } else {
                ModLockVerdict::Approve
            }
        }
    };

    let review_status = match committed_disposition {
        Some(ModLockDispositionTarget::Apply) => ModLockReviewStatus::Applied,
        Some(ModLockDispositionTarget::Pin) => ModLockReviewStatus::Pinned,
        Some(ModLockDispositionTarget::Reject) => ModLockReviewStatus::Rejected,
        None => ModLockReviewStatus::Pending,
    };

    let mut item = ModDependencyLockItemView {
        change_id: entry.change_id.clone(),
        mod_id: entry.mod_id.clone(),
        display_name: entry.display_name.clone(),
        change_kind: entry.change_kind,
        baseline_version: entry.baseline_version.clone(),
        target_version: entry.target_version.clone(),
        version_req: entry.version_req.clone(),
        baseline_digest_blake3: entry.baseline_digest_blake3.clone(),
        target_digest_blake3: entry.target_digest_blake3.clone(),
        load_order_rank: entry.load_order_rank,
        is_direct_dependency: entry.is_direct_dependency,
        engine_compatible: entry.engine_compatible,
        integrity_verified: entry.integrity_verified,
        breaking_api_change: entry.breaking_api_change,
        risk_level,
        verdict,
        review_status,
        unresolved_conflict_count,
        unresolved_blocker_count,
        unresolved_warning_count,
        resolved_conflict_count,
        conflicts: entry.conflicts.clone(),
        tags: entry.tags.clone(),
        apply_allowed,
        apply_block_reasons,
        committed_disposition,
        item_digest_blake3: String::new(),
    };
    item.item_digest_blake3 = compute_item_digest(&item);
    item
}

fn matches_filter(item: &ModDependencyLockItemView, filter: &ModDependencyLockFilter) -> bool {
    if let Some(expected_kind) = filter.change_kind
        && item.change_kind != expected_kind
    {
        return false;
    }
    if let Some(expected_risk) = filter.risk_level
        && item.risk_level != expected_risk
    {
        return false;
    }
    if let Some(min_risk) = filter.min_risk_level
        && item.risk_level.severity_rank() < min_risk.severity_rank()
    {
        return false;
    }
    if let Some(expected_status) = filter.review_status
        && item.review_status != expected_status
    {
        return false;
    }
    if filter.unresolved_conflicts_only && item.unresolved_conflict_count == 0 {
        return false;
    }
    if !filter.keyword.is_empty() {
        let needle = filter.keyword.to_ascii_lowercase();
        let hay_hit = item.change_id.to_ascii_lowercase().contains(&needle)
            || item.mod_id.to_ascii_lowercase().contains(&needle)
            || item.display_name.to_ascii_lowercase().contains(&needle)
            || item
                .baseline_version
                .as_deref()
                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
            || item
                .target_version
                .as_deref()
                .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
            || item
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle))
            || item.conflicts.iter().any(|c| {
                c.code.to_ascii_lowercase().contains(&needle)
                    || c.related_mod_id.to_ascii_lowercase().contains(&needle)
                    || c.detail.to_ascii_lowercase().contains(&needle)
            });
        if !hay_hit {
            return false;
        }
    }
    true
}

fn sort_items(items: &mut [ModDependencyLockItemView], order: ModDependencyLockSortOrder) {
    items.sort_by(|a, b| match order {
        ModDependencyLockSortOrder::RiskDescThenIdAsc => b
            .risk_level
            .severity_rank()
            .cmp(&a.risk_level.severity_rank())
            .then_with(|| a.change_id.cmp(&b.change_id)),
        ModDependencyLockSortOrder::IdAsc => a.change_id.cmp(&b.change_id),
        ModDependencyLockSortOrder::ModIdAscThenIdAsc => a
            .mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.change_id.cmp(&b.change_id)),
        ModDependencyLockSortOrder::ChangeKindAscThenIdAsc => a
            .change_kind
            .cmp(&b.change_kind)
            .then_with(|| a.change_id.cmp(&b.change_id)),
        ModDependencyLockSortOrder::LoadOrderAscThenIdAsc => a
            .load_order_rank
            .cmp(&b.load_order_rank)
            .then_with(|| a.change_id.cmp(&b.change_id)),
        ModDependencyLockSortOrder::UnresolvedConflictsDescThenIdAsc => b
            .unresolved_conflict_count
            .cmp(&a.unresolved_conflict_count)
            .then_with(|| b.unresolved_blocker_count.cmp(&a.unresolved_blocker_count))
            .then_with(|| a.change_id.cmp(&b.change_id)),
    });
}

fn build_diff_preview(
    baseline: &ModDependencyLockItemView,
    target: &ModDependencyLockItemView,
) -> ModDependencyLockDiffView {
    let base_codes: BTreeSet<&str> = baseline.conflicts.iter().map(|c| c.code.as_str()).collect();
    let target_codes: BTreeSet<&str> = target.conflicts.iter().map(|c| c.code.as_str()).collect();
    let added_conflict_codes: Vec<String> = target_codes
        .difference(&base_codes)
        .map(|s| (*s).to_string())
        .collect();
    let removed_conflict_codes: Vec<String> = base_codes
        .difference(&target_codes)
        .map(|s| (*s).to_string())
        .collect();

    let base_tags: BTreeSet<&str> = baseline.tags.iter().map(String::as_str).collect();
    let target_tags: BTreeSet<&str> = target.tags.iter().map(String::as_str).collect();
    let added_tags: Vec<String> = target_tags
        .difference(&base_tags)
        .map(|s| (*s).to_string())
        .collect();
    let removed_tags: Vec<String> = base_tags
        .difference(&target_tags)
        .map(|s| (*s).to_string())
        .collect();

    let baseline_effective_version = baseline
        .target_version
        .clone()
        .or_else(|| baseline.baseline_version.clone());
    let target_effective_version = target
        .target_version
        .clone()
        .or_else(|| target.baseline_version.clone());

    let mut diff = ModDependencyLockDiffView {
        baseline_change_id: baseline.change_id.clone(),
        target_change_id: target.change_id.clone(),
        mod_id_changed: baseline.mod_id != target.mod_id,
        change_kind_changed: baseline.change_kind != target.change_kind,
        risk_level_changed: baseline.risk_level != target.risk_level,
        verdict_changed: baseline.verdict != target.verdict,
        integrity_changed: baseline.integrity_verified != target.integrity_verified,
        engine_compat_changed: baseline.engine_compatible != target.engine_compatible,
        baseline_effective_version,
        target_effective_version,
        load_order_rank_delta: i32::from(target.load_order_rank)
            - i32::from(baseline.load_order_rank),
        unresolved_conflict_delta: saturating_diff_u32(
            target.unresolved_conflict_count,
            baseline.unresolved_conflict_count,
        ),
        unresolved_blocker_delta: saturating_diff_u32(
            target.unresolved_blocker_count,
            baseline.unresolved_blocker_count,
        ),
        added_conflict_codes,
        removed_conflict_codes,
        added_tags,
        removed_tags,
        diff_digest_blake3: String::new(),
    };
    diff.diff_digest_blake3 = compute_diff_digest(&diff);
    diff
}

fn saturating_diff_u32(target: u32, baseline: u32) -> i32 {
    match target.cmp(&baseline) {
        Ordering::Greater => i32::try_from(target - baseline).unwrap_or(i32::MAX),
        Ordering::Less => {
            let mag = baseline - target;
            i32::try_from(mag).map(|v| -v).unwrap_or(i32::MIN)
        }
        Ordering::Equal => 0,
    }
}

fn hash_u16(hasher: &mut Blake3Hasher, v: u16) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_i32(hasher: &mut Blake3Hasher, v: i32) {
    hasher.write_bytes(&v.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_bytes(&v.to_le_bytes());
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
            hash_bool(hasher, true);
            hash_str(hasher, val);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_conflict(hasher: &mut Blake3Hasher, c: &ModLockConflictView) {
    hash_str(hasher, &c.code);
    hash_str(hasher, c.kind.as_str());
    hash_str(hasher, c.severity.as_str());
    hash_str(hasher, &c.related_mod_id);
    hash_bool(hasher, c.resolved);
    hash_str(hasher, &c.detail);
}

fn compute_state_digest(vm: &ModDependencyLockViewModel) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DEPENDENCY_LOCK_STATE_DIGEST_DOMAIN);
    hash_u32(&mut hasher, MOD_DEPENDENCY_LOCK_VIEW_SCHEMA_VERSION);

    hash_u64(&mut hasher, vm.entries.len() as u64);
    for entry in vm.entries.values() {
        hash_str(&mut hasher, &entry.change_id);
        hash_str(&mut hasher, &entry.mod_id);
        hash_str(&mut hasher, &entry.display_name);
        hash_str(&mut hasher, entry.change_kind.as_str());
        hash_opt_str(&mut hasher, entry.baseline_version.as_deref());
        hash_opt_str(&mut hasher, entry.target_version.as_deref());
        hash_opt_str(&mut hasher, entry.version_req.as_deref());
        hash_opt_str(&mut hasher, entry.baseline_digest_blake3.as_deref());
        hash_opt_str(&mut hasher, entry.target_digest_blake3.as_deref());
        hash_u16(&mut hasher, entry.load_order_rank);
        hash_bool(&mut hasher, entry.is_direct_dependency);
        hash_bool(&mut hasher, entry.engine_compatible);
        hash_bool(&mut hasher, entry.integrity_verified);
        hash_bool(&mut hasher, entry.breaking_api_change);
        hash_u64(&mut hasher, entry.conflicts.len() as u64);
        for c in &entry.conflicts {
            hash_conflict(&mut hasher, c);
        }
        hash_u64(&mut hasher, entry.tags.len() as u64);
        for t in &entry.tags {
            hash_str(&mut hasher, t);
        }
    }

    hash_u64(&mut hasher, vm.committed_dispositions.len() as u64);
    for (k, disp) in &vm.committed_dispositions {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, disp.as_str());
    }

    hash_to_hex(&hasher.finalize())
}

fn compute_item_digest(item: &ModDependencyLockItemView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DEPENDENCY_LOCK_ITEM_DIGEST_DOMAIN);
    hash_str(&mut hasher, &item.change_id);
    hash_str(&mut hasher, &item.mod_id);
    hash_str(&mut hasher, &item.display_name);
    hash_str(&mut hasher, item.change_kind.as_str());
    hash_opt_str(&mut hasher, item.baseline_version.as_deref());
    hash_opt_str(&mut hasher, item.target_version.as_deref());
    hash_opt_str(&mut hasher, item.version_req.as_deref());
    hash_opt_str(&mut hasher, item.baseline_digest_blake3.as_deref());
    hash_opt_str(&mut hasher, item.target_digest_blake3.as_deref());
    hash_u16(&mut hasher, item.load_order_rank);
    hash_bool(&mut hasher, item.is_direct_dependency);
    hash_bool(&mut hasher, item.engine_compatible);
    hash_bool(&mut hasher, item.integrity_verified);
    hash_bool(&mut hasher, item.breaking_api_change);
    hash_str(&mut hasher, item.risk_level.as_str());
    hash_str(&mut hasher, item.verdict.as_str());
    hash_str(&mut hasher, item.review_status.as_str());
    hash_u32(&mut hasher, item.unresolved_conflict_count);
    hash_u32(&mut hasher, item.unresolved_blocker_count);
    hash_u32(&mut hasher, item.unresolved_warning_count);
    hash_u32(&mut hasher, item.resolved_conflict_count);
    hash_u64(&mut hasher, item.conflicts.len() as u64);
    for c in &item.conflicts {
        hash_conflict(&mut hasher, c);
    }
    hash_u64(&mut hasher, item.tags.len() as u64);
    for t in &item.tags {
        hash_str(&mut hasher, t);
    }
    hash_bool(&mut hasher, item.apply_allowed);
    hash_u64(&mut hasher, item.apply_block_reasons.len() as u64);
    for r in &item.apply_block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_opt_str(
        &mut hasher,
        item.committed_disposition
            .map(ModLockDispositionTarget::as_str),
    );
    hash_to_hex(&hasher.finalize())
}

fn compute_diff_digest(diff: &ModDependencyLockDiffView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DEPENDENCY_LOCK_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &diff.baseline_change_id);
    hash_str(&mut hasher, &diff.target_change_id);
    hash_bool(&mut hasher, diff.mod_id_changed);
    hash_bool(&mut hasher, diff.change_kind_changed);
    hash_bool(&mut hasher, diff.risk_level_changed);
    hash_bool(&mut hasher, diff.verdict_changed);
    hash_bool(&mut hasher, diff.integrity_changed);
    hash_bool(&mut hasher, diff.engine_compat_changed);
    hash_opt_str(&mut hasher, diff.baseline_effective_version.as_deref());
    hash_opt_str(&mut hasher, diff.target_effective_version.as_deref());
    hash_i32(&mut hasher, diff.load_order_rank_delta);
    hash_i32(&mut hasher, diff.unresolved_conflict_delta);
    hash_i32(&mut hasher, diff.unresolved_blocker_delta);
    hash_u64(&mut hasher, diff.added_conflict_codes.len() as u64);
    for c in &diff.added_conflict_codes {
        hash_str(&mut hasher, c);
    }
    hash_u64(&mut hasher, diff.removed_conflict_codes.len() as u64);
    for c in &diff.removed_conflict_codes {
        hash_str(&mut hasher, c);
    }
    hash_u64(&mut hasher, diff.added_tags.len() as u64);
    for t in &diff.added_tags {
        hash_str(&mut hasher, t);
    }
    hash_u64(&mut hasher, diff.removed_tags.len() as u64);
    for t in &diff.removed_tags {
        hash_str(&mut hasher, t);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_view_digest(view: &ModDependencyLockView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DEPENDENCY_LOCK_VIEW_DIGEST_DOMAIN);
    hash_u32(&mut hasher, view.schema_version);
    hash_u64(&mut hasher, view.view_revision);
    hash_opt_str(
        &mut hasher,
        view.filter.change_kind.map(ModLockChangeKind::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter.risk_level.map(ModLockRiskLevel::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter.min_risk_level.map(ModLockRiskLevel::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.filter.review_status.map(ModLockReviewStatus::as_str),
    );
    hash_bool(&mut hasher, view.filter.unresolved_conflicts_only);
    hash_str(&mut hasher, &view.filter.keyword);
    hash_str(&mut hasher, view.sort_order.as_str());
    hash_opt_str(&mut hasher, view.selected_change_id.as_deref());
    hash_opt_str(&mut hasher, view.baseline_change_id.as_deref());
    hash_str(&mut hasher, view.summary.overall_verdict.as_str());
    hash_u32(&mut hasher, view.summary.total_count);
    hash_u32(&mut hasher, view.summary.visible_count);
    hash_u32(&mut hasher, view.summary.add_count);
    hash_u32(&mut hasher, view.summary.upgrade_count);
    hash_u32(&mut hasher, view.summary.downgrade_count);
    hash_u32(&mut hasher, view.summary.pin_count);
    hash_u32(&mut hasher, view.summary.remove_count);
    hash_u32(&mut hasher, view.summary.compatible_count);
    hash_u32(&mut hasher, view.summary.minor_upgrade_count);
    hash_u32(&mut hasher, view.summary.breaking_risk_count);
    hash_u32(&mut hasher, view.summary.blocked_count);
    hash_u32(&mut hasher, view.summary.unresolved_conflict_item_count);
    hash_u32(&mut hasher, view.summary.pending_count);
    hash_u32(&mut hasher, view.summary.applied_count);
    hash_u32(&mut hasher, view.summary.pinned_count);
    hash_u32(&mut hasher, view.summary.rejected_count);
    hash_u64(&mut hasher, view.items.len() as u64);
    for item in &view.items {
        hash_str(&mut hasher, &item.item_digest_blake3);
    }
    hash_opt_str(
        &mut hasher,
        view.selected_detail
            .as_ref()
            .map(|d| d.item_digest_blake3.as_str()),
    );
    hash_opt_str(
        &mut hasher,
        view.diff_preview
            .as_ref()
            .map(|d| d.diff_digest_blake3.as_str()),
    );
    hash_str(&mut hasher, view.review_state.phase.as_str());
    hash_opt_str(&mut hasher, view.review_state.target_change_id.as_deref());
    hash_opt_str(
        &mut hasher,
        view.review_state
            .target_disposition
            .map(ModLockDispositionTarget::as_str),
    );
    hash_opt_str(&mut hasher, view.review_state.confirmation_token.as_deref());
    hash_opt_str(&mut hasher, view.review_state.reason.as_deref());
    hash_bool(&mut hasher, view.review_state.apply_blocked);
    hash_u64(&mut hasher, view.review_state.block_reasons.len() as u64);
    for r in &view.review_state.block_reasons {
        hash_str(&mut hasher, r);
    }
    hash_str(&mut hasher, &view.state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

/// 将视图快照格式化为紧凑只读审阅摘要文本。
#[must_use]
pub fn format_mod_dependency_lock_summary(view: &ModDependencyLockView) -> String {
    let mut out = String::with_capacity(512);
    format_mod_dependency_lock_summary_into(view, &mut out);
    out
}

/// 将视图快照格式化为紧凑只读审阅摘要文本并复用目标缓冲区。
pub fn format_mod_dependency_lock_summary_into(view: &ModDependencyLockView, out: &mut String) {
    out.clear();
    let _ = writeln!(
        out,
        "ModDependencyLockView v{} (rev={}, verdict={})",
        view.schema_version,
        view.view_revision,
        view.summary.overall_verdict.as_str()
    );
    let _ = writeln!(
        out,
        "Total={} Visible={} Compatible={} MinorUpgrade={} BreakingRisk={} Blocked={} UnresolvedConflictItems={}",
        view.summary.total_count,
        view.summary.visible_count,
        view.summary.compatible_count,
        view.summary.minor_upgrade_count,
        view.summary.breaking_risk_count,
        view.summary.blocked_count,
        view.summary.unresolved_conflict_item_count
    );
    let _ = writeln!(
        out,
        "ReviewPhase={} ViewDigest={}",
        view.review_state.phase.as_str(),
        view.view_digest_blake3
    );
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串。
#[must_use]
pub fn format_mod_dependency_lock_view_json(view: &ModDependencyLockView) -> String {
    let mut out = String::with_capacity(4096);
    format_mod_dependency_lock_view_json_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 JSON 字符串并复用目标缓冲区。
pub fn format_mod_dependency_lock_view_json_into(view: &ModDependencyLockView, out: &mut String) {
    out.clear();
    let mut w = JsonWriter::new(out);
    w.write_view(view);
    out.push('\n');
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串。
#[must_use]
pub fn format_mod_dependency_lock_view_ron(view: &ModDependencyLockView) -> String {
    let mut out = String::with_capacity(4096);
    format_mod_dependency_lock_view_ron_into(view, &mut out);
    out
}

/// 将视图快照格式化为规范化 LF 结尾 RON 字符串并复用目标缓冲区。
pub fn format_mod_dependency_lock_view_ron_into(view: &ModDependencyLockView, out: &mut String) {
    out.clear();
    let mut w = RonWriter::new(out);
    w.write_view(view);
    out.push('\n');
}

fn push_escaped_str(out: &mut String, s: &str) {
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
}

struct JsonWriter<'a> {
    out: &'a mut String,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn key(&mut self, name: &str, first: bool) {
        if !first {
            self.out.push(',');
        }
        push_escaped_str(self.out, name);
        self.out.push(':');
    }

    fn str_val(&mut self, s: &str) {
        push_escaped_str(self.out, s);
    }

    fn opt_str_val(&mut self, s: Option<&str>) {
        match s {
            Some(v) => push_escaped_str(self.out, v),
            None => self.out.push_str("null"),
        }
    }

    fn bool_val(&mut self, b: bool) {
        self.out.push_str(if b { "true" } else { "false" });
    }

    fn str_list(&mut self, list: &[String]) {
        self.out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn write_view(&mut self, view: &ModDependencyLockView) {
        self.out.push('{');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_change_id", false);
        self.opt_str_val(view.selected_change_id.as_deref());
        self.key("baseline_change_id", false);
        self.opt_str_val(view.baseline_change_id.as_deref());
        self.key("summary", false);
        self.write_summary(&view.summary);
        self.key("items", false);
        self.out.push('[');
        for (i, item) in view.items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_item(item);
        }
        self.out.push(']');
        self.key("selected_detail", false);
        match &view.selected_detail {
            Some(item) => self.write_item(item),
            None => self.out.push_str("null"),
        }
        self.key("diff_preview", false);
        match &view.diff_preview {
            Some(diff) => self.write_diff(diff),
            None => self.out.push_str("null"),
        }
        self.key("review_state", false);
        self.write_review_state(&view.review_state);
        self.key("state_digest_blake3", false);
        self.str_val(&view.state_digest_blake3);
        self.key("view_digest_blake3", false);
        self.str_val(&view.view_digest_blake3);
        self.out.push('}');
    }

    fn write_filter(&mut self, filter: &ModDependencyLockFilter) {
        self.out.push('{');
        self.key("change_kind", true);
        self.opt_str_val(filter.change_kind.map(ModLockChangeKind::as_str));
        self.key("risk_level", false);
        self.opt_str_val(filter.risk_level.map(ModLockRiskLevel::as_str));
        self.key("min_risk_level", false);
        self.opt_str_val(filter.min_risk_level.map(ModLockRiskLevel::as_str));
        self.key("review_status", false);
        self.opt_str_val(filter.review_status.map(ModLockReviewStatus::as_str));
        self.key("unresolved_conflicts_only", false);
        self.bool_val(filter.unresolved_conflicts_only);
        self.key("keyword", false);
        self.str_val(&filter.keyword);
        self.out.push('}');
    }

    fn write_summary(&mut self, s: &ModDependencyLockSummary) {
        self.out.push('{');
        self.key("overall_verdict", true);
        self.str_val(s.overall_verdict.as_str());
        self.key("total_count", false);
        let _ = write!(self.out, "{}", s.total_count);
        self.key("visible_count", false);
        let _ = write!(self.out, "{}", s.visible_count);
        self.key("add_count", false);
        let _ = write!(self.out, "{}", s.add_count);
        self.key("upgrade_count", false);
        let _ = write!(self.out, "{}", s.upgrade_count);
        self.key("downgrade_count", false);
        let _ = write!(self.out, "{}", s.downgrade_count);
        self.key("pin_count", false);
        let _ = write!(self.out, "{}", s.pin_count);
        self.key("remove_count", false);
        let _ = write!(self.out, "{}", s.remove_count);
        self.key("compatible_count", false);
        let _ = write!(self.out, "{}", s.compatible_count);
        self.key("minor_upgrade_count", false);
        let _ = write!(self.out, "{}", s.minor_upgrade_count);
        self.key("breaking_risk_count", false);
        let _ = write!(self.out, "{}", s.breaking_risk_count);
        self.key("blocked_count", false);
        let _ = write!(self.out, "{}", s.blocked_count);
        self.key("unresolved_conflict_item_count", false);
        let _ = write!(self.out, "{}", s.unresolved_conflict_item_count);
        self.key("pending_count", false);
        let _ = write!(self.out, "{}", s.pending_count);
        self.key("applied_count", false);
        let _ = write!(self.out, "{}", s.applied_count);
        self.key("pinned_count", false);
        let _ = write!(self.out, "{}", s.pinned_count);
        self.key("rejected_count", false);
        let _ = write!(self.out, "{}", s.rejected_count);
        self.out.push('}');
    }

    fn write_item(&mut self, item: &ModDependencyLockItemView) {
        self.out.push('{');
        self.key("change_id", true);
        self.str_val(&item.change_id);
        self.key("mod_id", false);
        self.str_val(&item.mod_id);
        self.key("display_name", false);
        self.str_val(&item.display_name);
        self.key("change_kind", false);
        self.str_val(item.change_kind.as_str());
        self.key("baseline_version", false);
        self.opt_str_val(item.baseline_version.as_deref());
        self.key("target_version", false);
        self.opt_str_val(item.target_version.as_deref());
        self.key("version_req", false);
        self.opt_str_val(item.version_req.as_deref());
        self.key("baseline_digest_blake3", false);
        self.opt_str_val(item.baseline_digest_blake3.as_deref());
        self.key("target_digest_blake3", false);
        self.opt_str_val(item.target_digest_blake3.as_deref());
        self.key("load_order_rank", false);
        let _ = write!(self.out, "{}", item.load_order_rank);
        self.key("is_direct_dependency", false);
        self.bool_val(item.is_direct_dependency);
        self.key("engine_compatible", false);
        self.bool_val(item.engine_compatible);
        self.key("integrity_verified", false);
        self.bool_val(item.integrity_verified);
        self.key("breaking_api_change", false);
        self.bool_val(item.breaking_api_change);
        self.key("risk_level", false);
        self.str_val(item.risk_level.as_str());
        self.key("verdict", false);
        self.str_val(item.verdict.as_str());
        self.key("review_status", false);
        self.str_val(item.review_status.as_str());
        self.key("unresolved_conflict_count", false);
        let _ = write!(self.out, "{}", item.unresolved_conflict_count);
        self.key("unresolved_blocker_count", false);
        let _ = write!(self.out, "{}", item.unresolved_blocker_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", item.unresolved_warning_count);
        self.key("resolved_conflict_count", false);
        let _ = write!(self.out, "{}", item.resolved_conflict_count);
        self.key("conflicts", false);
        self.out.push('[');
        for (i, conflict) in item.conflicts.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_conflict(conflict);
        }
        self.out.push(']');
        self.key("tags", false);
        self.str_list(&item.tags);
        self.key("apply_allowed", false);
        self.bool_val(item.apply_allowed);
        self.key("apply_block_reasons", false);
        self.str_list(&item.apply_block_reasons);
        self.key("committed_disposition", false);
        self.opt_str_val(
            item.committed_disposition
                .map(ModLockDispositionTarget::as_str),
        );
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push('}');
    }

    fn write_conflict(&mut self, c: &ModLockConflictView) {
        self.out.push('{');
        self.key("code", true);
        self.str_val(&c.code);
        self.key("kind", false);
        self.str_val(c.kind.as_str());
        self.key("severity", false);
        self.str_val(c.severity.as_str());
        self.key("related_mod_id", false);
        self.str_val(&c.related_mod_id);
        self.key("resolved", false);
        self.bool_val(c.resolved);
        self.key("detail", false);
        self.str_val(&c.detail);
        self.out.push('}');
    }

    fn write_diff(&mut self, d: &ModDependencyLockDiffView) {
        self.out.push('{');
        self.key("baseline_change_id", true);
        self.str_val(&d.baseline_change_id);
        self.key("target_change_id", false);
        self.str_val(&d.target_change_id);
        self.key("mod_id_changed", false);
        self.bool_val(d.mod_id_changed);
        self.key("change_kind_changed", false);
        self.bool_val(d.change_kind_changed);
        self.key("risk_level_changed", false);
        self.bool_val(d.risk_level_changed);
        self.key("verdict_changed", false);
        self.bool_val(d.verdict_changed);
        self.key("integrity_changed", false);
        self.bool_val(d.integrity_changed);
        self.key("engine_compat_changed", false);
        self.bool_val(d.engine_compat_changed);
        self.key("baseline_effective_version", false);
        self.opt_str_val(d.baseline_effective_version.as_deref());
        self.key("target_effective_version", false);
        self.opt_str_val(d.target_effective_version.as_deref());
        self.key("load_order_rank_delta", false);
        let _ = write!(self.out, "{}", d.load_order_rank_delta);
        self.key("unresolved_conflict_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_conflict_delta);
        self.key("unresolved_blocker_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_blocker_delta);
        self.key("added_conflict_codes", false);
        self.str_list(&d.added_conflict_codes);
        self.key("removed_conflict_codes", false);
        self.str_list(&d.removed_conflict_codes);
        self.key("added_tags", false);
        self.str_list(&d.added_tags);
        self.key("removed_tags", false);
        self.str_list(&d.removed_tags);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push('}');
    }

    fn write_review_state(&mut self, s: &ModLockReviewStateView) {
        self.out.push('{');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_change_id", false);
        self.opt_str_val(s.target_change_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(s.target_disposition.map(ModLockDispositionTarget::as_str));
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("apply_blocked", false);
        self.bool_val(s.apply_blocked);
        self.key("block_reasons", false);
        self.str_list(&s.block_reasons);
        self.out.push('}');
    }
}

struct RonWriter<'a> {
    out: &'a mut String,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn key(&mut self, name: &str, first: bool) {
        if !first {
            self.out.push(',');
        }
        self.out.push_str(name);
        self.out.push(':');
    }

    fn str_val(&mut self, s: &str) {
        push_escaped_str(self.out, s);
    }

    fn opt_str_val(&mut self, s: Option<&str>) {
        match s {
            Some(v) => {
                self.out.push_str("Some(");
                push_escaped_str(self.out, v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn bool_val(&mut self, b: bool) {
        self.out.push_str(if b { "true" } else { "false" });
    }

    fn str_list(&mut self, list: &[String]) {
        self.out.push('[');
        for (i, s) in list.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            push_escaped_str(self.out, s);
        }
        self.out.push(']');
    }

    fn write_view(&mut self, view: &ModDependencyLockView) {
        self.out.push('(');
        self.key("schema_version", true);
        let _ = write!(self.out, "{}", view.schema_version);
        self.key("view_revision", false);
        let _ = write!(self.out, "{}", view.view_revision);
        self.key("filter", false);
        self.write_filter(&view.filter);
        self.key("sort_order", false);
        self.str_val(view.sort_order.as_str());
        self.key("selected_change_id", false);
        self.opt_str_val(view.selected_change_id.as_deref());
        self.key("baseline_change_id", false);
        self.opt_str_val(view.baseline_change_id.as_deref());
        self.key("summary", false);
        self.write_summary(&view.summary);
        self.key("items", false);
        self.out.push('[');
        for (i, item) in view.items.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_item(item);
        }
        self.out.push(']');
        self.key("selected_detail", false);
        match &view.selected_detail {
            Some(item) => {
                self.out.push_str("Some(");
                self.write_item(item);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
        self.key("diff_preview", false);
        match &view.diff_preview {
            Some(diff) => {
                self.out.push_str("Some(");
                self.write_diff(diff);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
        self.key("review_state", false);
        self.write_review_state(&view.review_state);
        self.key("state_digest_blake3", false);
        self.str_val(&view.state_digest_blake3);
        self.key("view_digest_blake3", false);
        self.str_val(&view.view_digest_blake3);
        self.out.push(')');
    }

    fn write_filter(&mut self, filter: &ModDependencyLockFilter) {
        self.out.push('(');
        self.key("change_kind", true);
        self.opt_str_val(filter.change_kind.map(ModLockChangeKind::as_str));
        self.key("risk_level", false);
        self.opt_str_val(filter.risk_level.map(ModLockRiskLevel::as_str));
        self.key("min_risk_level", false);
        self.opt_str_val(filter.min_risk_level.map(ModLockRiskLevel::as_str));
        self.key("review_status", false);
        self.opt_str_val(filter.review_status.map(ModLockReviewStatus::as_str));
        self.key("unresolved_conflicts_only", false);
        self.bool_val(filter.unresolved_conflicts_only);
        self.key("keyword", false);
        self.str_val(&filter.keyword);
        self.out.push(')');
    }

    fn write_summary(&mut self, s: &ModDependencyLockSummary) {
        self.out.push('(');
        self.key("overall_verdict", true);
        self.str_val(s.overall_verdict.as_str());
        self.key("total_count", false);
        let _ = write!(self.out, "{}", s.total_count);
        self.key("visible_count", false);
        let _ = write!(self.out, "{}", s.visible_count);
        self.key("add_count", false);
        let _ = write!(self.out, "{}", s.add_count);
        self.key("upgrade_count", false);
        let _ = write!(self.out, "{}", s.upgrade_count);
        self.key("downgrade_count", false);
        let _ = write!(self.out, "{}", s.downgrade_count);
        self.key("pin_count", false);
        let _ = write!(self.out, "{}", s.pin_count);
        self.key("remove_count", false);
        let _ = write!(self.out, "{}", s.remove_count);
        self.key("compatible_count", false);
        let _ = write!(self.out, "{}", s.compatible_count);
        self.key("minor_upgrade_count", false);
        let _ = write!(self.out, "{}", s.minor_upgrade_count);
        self.key("breaking_risk_count", false);
        let _ = write!(self.out, "{}", s.breaking_risk_count);
        self.key("blocked_count", false);
        let _ = write!(self.out, "{}", s.blocked_count);
        self.key("unresolved_conflict_item_count", false);
        let _ = write!(self.out, "{}", s.unresolved_conflict_item_count);
        self.key("pending_count", false);
        let _ = write!(self.out, "{}", s.pending_count);
        self.key("applied_count", false);
        let _ = write!(self.out, "{}", s.applied_count);
        self.key("pinned_count", false);
        let _ = write!(self.out, "{}", s.pinned_count);
        self.key("rejected_count", false);
        let _ = write!(self.out, "{}", s.rejected_count);
        self.out.push(')');
    }

    fn write_item(&mut self, item: &ModDependencyLockItemView) {
        self.out.push('(');
        self.key("change_id", true);
        self.str_val(&item.change_id);
        self.key("mod_id", false);
        self.str_val(&item.mod_id);
        self.key("display_name", false);
        self.str_val(&item.display_name);
        self.key("change_kind", false);
        self.str_val(item.change_kind.as_str());
        self.key("baseline_version", false);
        self.opt_str_val(item.baseline_version.as_deref());
        self.key("target_version", false);
        self.opt_str_val(item.target_version.as_deref());
        self.key("version_req", false);
        self.opt_str_val(item.version_req.as_deref());
        self.key("baseline_digest_blake3", false);
        self.opt_str_val(item.baseline_digest_blake3.as_deref());
        self.key("target_digest_blake3", false);
        self.opt_str_val(item.target_digest_blake3.as_deref());
        self.key("load_order_rank", false);
        let _ = write!(self.out, "{}", item.load_order_rank);
        self.key("is_direct_dependency", false);
        self.bool_val(item.is_direct_dependency);
        self.key("engine_compatible", false);
        self.bool_val(item.engine_compatible);
        self.key("integrity_verified", false);
        self.bool_val(item.integrity_verified);
        self.key("breaking_api_change", false);
        self.bool_val(item.breaking_api_change);
        self.key("risk_level", false);
        self.str_val(item.risk_level.as_str());
        self.key("verdict", false);
        self.str_val(item.verdict.as_str());
        self.key("review_status", false);
        self.str_val(item.review_status.as_str());
        self.key("unresolved_conflict_count", false);
        let _ = write!(self.out, "{}", item.unresolved_conflict_count);
        self.key("unresolved_blocker_count", false);
        let _ = write!(self.out, "{}", item.unresolved_blocker_count);
        self.key("unresolved_warning_count", false);
        let _ = write!(self.out, "{}", item.unresolved_warning_count);
        self.key("resolved_conflict_count", false);
        let _ = write!(self.out, "{}", item.resolved_conflict_count);
        self.key("conflicts", false);
        self.out.push('[');
        for (i, conflict) in item.conflicts.iter().enumerate() {
            if i > 0 {
                self.out.push(',');
            }
            self.write_conflict(conflict);
        }
        self.out.push(']');
        self.key("tags", false);
        self.str_list(&item.tags);
        self.key("apply_allowed", false);
        self.bool_val(item.apply_allowed);
        self.key("apply_block_reasons", false);
        self.str_list(&item.apply_block_reasons);
        self.key("committed_disposition", false);
        self.opt_str_val(
            item.committed_disposition
                .map(ModLockDispositionTarget::as_str),
        );
        self.key("item_digest_blake3", false);
        self.str_val(&item.item_digest_blake3);
        self.out.push(')');
    }

    fn write_conflict(&mut self, c: &ModLockConflictView) {
        self.out.push('(');
        self.key("code", true);
        self.str_val(&c.code);
        self.key("kind", false);
        self.str_val(c.kind.as_str());
        self.key("severity", false);
        self.str_val(c.severity.as_str());
        self.key("related_mod_id", false);
        self.str_val(&c.related_mod_id);
        self.key("resolved", false);
        self.bool_val(c.resolved);
        self.key("detail", false);
        self.str_val(&c.detail);
        self.out.push(')');
    }

    fn write_diff(&mut self, d: &ModDependencyLockDiffView) {
        self.out.push('(');
        self.key("baseline_change_id", true);
        self.str_val(&d.baseline_change_id);
        self.key("target_change_id", false);
        self.str_val(&d.target_change_id);
        self.key("mod_id_changed", false);
        self.bool_val(d.mod_id_changed);
        self.key("change_kind_changed", false);
        self.bool_val(d.change_kind_changed);
        self.key("risk_level_changed", false);
        self.bool_val(d.risk_level_changed);
        self.key("verdict_changed", false);
        self.bool_val(d.verdict_changed);
        self.key("integrity_changed", false);
        self.bool_val(d.integrity_changed);
        self.key("engine_compat_changed", false);
        self.bool_val(d.engine_compat_changed);
        self.key("baseline_effective_version", false);
        self.opt_str_val(d.baseline_effective_version.as_deref());
        self.key("target_effective_version", false);
        self.opt_str_val(d.target_effective_version.as_deref());
        self.key("load_order_rank_delta", false);
        let _ = write!(self.out, "{}", d.load_order_rank_delta);
        self.key("unresolved_conflict_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_conflict_delta);
        self.key("unresolved_blocker_delta", false);
        let _ = write!(self.out, "{}", d.unresolved_blocker_delta);
        self.key("added_conflict_codes", false);
        self.str_list(&d.added_conflict_codes);
        self.key("removed_conflict_codes", false);
        self.str_list(&d.removed_conflict_codes);
        self.key("added_tags", false);
        self.str_list(&d.added_tags);
        self.key("removed_tags", false);
        self.str_list(&d.removed_tags);
        self.key("diff_digest_blake3", false);
        self.str_val(&d.diff_digest_blake3);
        self.out.push(')');
    }

    fn write_review_state(&mut self, s: &ModLockReviewStateView) {
        self.out.push('(');
        self.key("phase", true);
        self.str_val(s.phase.as_str());
        self.key("target_change_id", false);
        self.opt_str_val(s.target_change_id.as_deref());
        self.key("target_disposition", false);
        self.opt_str_val(s.target_disposition.map(ModLockDispositionTarget::as_str));
        self.key("confirmation_token", false);
        self.opt_str_val(s.confirmation_token.as_deref());
        self.key("reason", false);
        self.opt_str_val(s.reason.as_deref());
        self.key("apply_blocked", false);
        self.bool_val(s.apply_blocked);
        self.key("block_reasons", false);
        self.str_list(&s.block_reasons);
        self.out.push(')');
    }
}

/// 严格解析 JSON 格式的 Mod 依赖锁变更审阅快照，拒绝未知字段、重复字段、缺失字段、非法 Schema 版本与篡改摘要。
pub fn parse_mod_dependency_lock_view_json_strict(
    input: &str,
) -> Result<ModDependencyLockView, ModDependencyLockCodecError> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModDependencyLockCodecError::Syntax {
            offset: parser.pos,
            message: "JSON 末尾存在多余字符".to_string(),
        });
    }
    decode_and_verify_view(val)
}

/// 严格解析 RON 格式的 Mod 依赖锁变更审阅快照，拒绝未知字段、重复字段、缺失字段、非法 Schema 版本与篡改摘要。
pub fn parse_mod_dependency_lock_view_ron_strict(
    input: &str,
) -> Result<ModDependencyLockView, ModDependencyLockCodecError> {
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(ModDependencyLockCodecError::Syntax {
            offset: parser.pos,
            message: "RON 末尾存在多余字符".to_string(),
        });
    }
    decode_and_verify_view(val)
}

#[derive(Debug, Clone)]
enum WireValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<WireValue>),
    Object(BTreeMap<String, WireValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModDependencyLockCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(ModDependencyLockCodecError::Syntax {
                offset: self.pos,
                message: format!("期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_value(&mut self) -> Result<WireValue, ModDependencyLockCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ModDependencyLockCodecError::Syntax {
                offset: self.pos,
                message: "意外遇到输入结束".to_string(),
            });
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(WireValue::Str),
            b't' => self.parse_literal(b"true", WireValue::Bool(true)),
            b'f' => self.parse_literal(b"false", WireValue::Bool(false)),
            b'n' => self.parse_literal(b"null", WireValue::Null),
            b'-' | b'0'..=b'9' => self.parse_int(),
            _ => Err(ModDependencyLockCodecError::Syntax {
                offset: self.pos,
                message: format!("非法起始字符 '{}'", b as char),
            }),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: WireValue,
    ) -> Result<WireValue, ModDependencyLockCodecError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(ModDependencyLockCodecError::Syntax {
                offset: self.pos,
                message: "非法字面量".to_string(),
            })
        }
    }

    fn parse_int(&mut self) -> Result<WireValue, ModDependencyLockCodecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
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
            return Err(ModDependencyLockCodecError::Syntax {
                offset: start,
                message: "无效整数".to_string(),
            });
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModDependencyLockCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 数字".to_string(),
            }
        })?;
        let parsed = slice
            .parse::<i128>()
            .map_err(|_| ModDependencyLockCodecError::Syntax {
                offset: start,
                message: format!("整数溢出或非法：{slice}"),
            })?;
        Ok(WireValue::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, ModDependencyLockCodecError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.peek() else {
                        return Err(ModDependencyLockCodecError::Syntax {
                            offset: self.pos,
                            message: "字符串转义未闭合".to_string(),
                        });
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(ModDependencyLockCodecError::Syntax {
                                    offset: self.pos,
                                    message: "Unicode 转义不足 4 位".to_string(),
                                });
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| ModDependencyLockCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法 Unicode 转义".to_string(),
                                })?;
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModDependencyLockCodecError::Syntax {
                                    offset: self.pos,
                                    message: "非法十六进制转义".to_string(),
                                }
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModDependencyLockCodecError::Syntax {
                                    offset: self.pos,
                                    message: "无效 Unicode 码点".to_string(),
                                }
                            })?;
                            self.pos += 4;
                            out.push(ch);
                        }
                        _ => {
                            return Err(ModDependencyLockCodecError::Syntax {
                                offset: self.pos,
                                message: format!("不支持的转义字符 '{}'", esc as char),
                            });
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..]).map_err(|_| {
                        ModDependencyLockCodecError::Syntax {
                            offset: start,
                            message: "非法 UTF-8 字符".to_string(),
                        }
                    })?;
                    let ch = remaining.chars().next().ok_or_else(|| {
                        ModDependencyLockCodecError::Syntax {
                            offset: start,
                            message: "空字符读取失败".to_string(),
                        }
                    })?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err(ModDependencyLockCodecError::Syntax {
            offset: self.pos,
            message: "字符串未闭合".to_string(),
        })
    }

    fn parse_array(&mut self) -> Result<WireValue, ModDependencyLockCodecError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::Array(items));
                }
                _ => {
                    return Err(ModDependencyLockCodecError::Syntax {
                        offset: self.pos,
                        message: "数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<WireValue, ModDependencyLockCodecError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(WireValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(ModDependencyLockCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(ModDependencyLockCodecError::Syntax {
                        offset: self.pos,
                        message: "对象缺少 ',' 或 '}'".to_string(),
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
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModDependencyLockCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(ModDependencyLockCodecError::Syntax {
                offset: self.pos,
                message: format!("RON 期望字符 '{}'", expected as char),
            }),
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModDependencyLockCodecError> {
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
            return Err(ModDependencyLockCodecError::Syntax {
                offset: start,
                message: "期望 RON 标识符".to_string(),
            });
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModDependencyLockCodecError::Syntax {
                offset: start,
                message: "非 UTF-8 标识符".to_string(),
            }
        })?;
        Ok(s.to_string())
    }

    fn parse_value(&mut self) -> Result<WireValue, ModDependencyLockCodecError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(ModDependencyLockCodecError::Syntax {
                offset: self.pos,
                message: "RON 意外结束".to_string(),
            });
        };
        match b {
            b'(' => self.parse_struct(),
            b'[' => self.parse_array(),
            b'"' => {
                let mut jp = JsonParser {
                    bytes: self.bytes,
                    pos: self.pos,
                };
                let s = jp.parse_string()?;
                self.pos = jp.pos;
                Ok(WireValue::Str(s))
            }
            b'-' | b'0'..=b'9' => {
                let mut jp = JsonParser {
                    bytes: self.bytes,
                    pos: self.pos,
                };
                let v = jp.parse_int()?;
                self.pos = jp.pos;
                Ok(v)
            }
            _ => {
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(WireValue::Bool(true)),
                    "false" => Ok(WireValue::Bool(false)),
                    "None" => Ok(WireValue::Null),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        let inner = self.parse_value()?;
                        self.expect_byte(b')')?;
                        Ok(inner)
                    }
                    _ => Err(ModDependencyLockCodecError::Syntax {
                        offset: self.pos,
                        message: format!("未知 RON 标识符：{ident}"),
                    }),
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<WireValue, ModDependencyLockCodecError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(WireValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        return Ok(WireValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(WireValue::Array(items));
                }
                _ => {
                    return Err(ModDependencyLockCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 数组缺少 ',' 或 ']'".to_string(),
                    });
                }
            }
        }
    }

    fn parse_struct(&mut self) -> Result<WireValue, ModDependencyLockCodecError> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(WireValue::Object(map));
        }
        loop {
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(ModDependencyLockCodecError::DuplicateField { field: key });
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b')') {
                        self.pos += 1;
                        return Ok(WireValue::Object(map));
                    }
                }
                Some(b')') => {
                    self.pos += 1;
                    return Ok(WireValue::Object(map));
                }
                _ => {
                    return Err(ModDependencyLockCodecError::Syntax {
                        offset: self.pos,
                        message: "RON 结构体缺少 ',' 或 ')'".to_string(),
                    });
                }
            }
        }
    }
}

fn expect_obj(
    val: WireValue,
    field: &str,
) -> Result<BTreeMap<String, WireValue>, ModDependencyLockCodecError> {
    match val {
        WireValue::Object(map) => Ok(map),
        _ => Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望对象/结构体".to_string(),
        }),
    }
}

fn ensure_no_unknown_fields(
    map: &BTreeMap<String, WireValue>,
) -> Result<(), ModDependencyLockCodecError> {
    if let Some(key) = map.keys().next() {
        return Err(ModDependencyLockCodecError::UnknownField { field: key.clone() });
    }
    Ok(())
}

fn take_field(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<WireValue, ModDependencyLockCodecError> {
    map.remove(field)
        .ok_or_else(|| ModDependencyLockCodecError::MissingField {
            field: field.to_string(),
        })
}

fn take_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<String, ModDependencyLockCodecError> {
    match take_field(map, field)? {
        WireValue::Str(s) => Ok(s),
        _ => Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串".to_string(),
        }),
    }
}

fn take_opt_str(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Option<String>, ModDependencyLockCodecError> {
    match take_field(map, field)? {
        WireValue::Null => Ok(None),
        WireValue::Str(s) => Ok(Some(s)),
        _ => Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串或 null/None".to_string(),
        }),
    }
}

fn take_bool(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<bool, ModDependencyLockCodecError> {
    match take_field(map, field)? {
        WireValue::Bool(b) => Ok(b),
        _ => Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望布尔值".to_string(),
        }),
    }
}

fn take_u16(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u16, ModDependencyLockCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u16::try_from(v).map_err(|_| ModDependencyLockCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u16 范围：{v}"),
            })
        }
        _ => Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u16 整数".to_string(),
        }),
    }
}

fn take_u32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u32, ModDependencyLockCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u32::try_from(v).map_err(|_| ModDependencyLockCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u32 范围：{v}"),
            })
        }
        _ => Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u32 整数".to_string(),
        }),
    }
}

fn take_i32(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<i32, ModDependencyLockCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            i32::try_from(v).map_err(|_| ModDependencyLockCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 i32 范围：{v}"),
            })
        }
        _ => Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 i32 整数".to_string(),
        }),
    }
}

fn take_u64(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<u64, ModDependencyLockCodecError> {
    match take_field(map, field)? {
        WireValue::Int(v) => {
            u64::try_from(v).map_err(|_| ModDependencyLockCodecError::InvalidValue {
                field: field.to_string(),
                message: format!("超出 u64 范围：{v}"),
            })
        }
        _ => Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望 u64 整数".to_string(),
        }),
    }
}

fn take_str_list(
    map: &mut BTreeMap<String, WireValue>,
    field: &str,
) -> Result<Vec<String>, ModDependencyLockCodecError> {
    let WireValue::Array(arr) = take_field(map, field)? else {
        return Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: "期望字符串数组".to_string(),
        });
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let WireValue::Str(s) = item else {
            return Err(ModDependencyLockCodecError::InvalidValue {
                field: field.to_string(),
                message: "数组元素必须为字符串".to_string(),
            });
        };
        out.push(s);
    }
    Ok(out)
}

fn validate_blake3_hex(value: &str, field: &str) -> Result<(), ModDependencyLockCodecError> {
    if hex_to_hash(value).is_none() || value.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(ModDependencyLockCodecError::InvalidValue {
            field: field.to_string(),
            message: format!("无效的 64 位小写 BLAKE3 十六进制摘要：{value}"),
        });
    }
    Ok(())
}

fn decode_and_verify_view(
    val: WireValue,
) -> Result<ModDependencyLockView, ModDependencyLockCodecError> {
    let mut obj = expect_obj(val, "root")?;
    let schema_version = take_u32(&mut obj, "schema_version")?;
    if schema_version != MOD_DEPENDENCY_LOCK_VIEW_SCHEMA_VERSION {
        return Err(ModDependencyLockCodecError::UnsupportedSchemaVersion {
            found: schema_version,
            expected: MOD_DEPENDENCY_LOCK_VIEW_SCHEMA_VERSION,
        });
    }
    let view_revision = take_u64(&mut obj, "view_revision")?;
    let filter = decode_filter(take_field(&mut obj, "filter")?)?;
    let sort_raw = take_str(&mut obj, "sort_order")?;
    let sort_order = ModDependencyLockSortOrder::from_str_strict(&sort_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "sort_order".to_string(),
            message: format!("未知排序策略：{sort_raw}"),
        }
    })?;
    let selected_change_id = take_opt_str(&mut obj, "selected_change_id")?;
    let baseline_change_id = take_opt_str(&mut obj, "baseline_change_id")?;
    let summary = decode_summary(take_field(&mut obj, "summary")?)?;

    let WireValue::Array(raw_items) = take_field(&mut obj, "items")? else {
        return Err(ModDependencyLockCodecError::InvalidValue {
            field: "items".to_string(),
            message: "期望条目数组".to_string(),
        });
    };
    let mut items = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        items.push(decode_and_verify_item(raw)?);
    }

    let selected_detail = match take_field(&mut obj, "selected_detail")? {
        WireValue::Null => None,
        other => Some(decode_and_verify_item(other)?),
    };
    let diff_preview = match take_field(&mut obj, "diff_preview")? {
        WireValue::Null => None,
        other => Some(decode_and_verify_diff(other)?),
    };
    let review_state = decode_review_state(take_field(&mut obj, "review_state")?)?;
    let state_digest_blake3 = take_str(&mut obj, "state_digest_blake3")?;
    validate_blake3_hex(&state_digest_blake3, "state_digest_blake3")?;
    let view_digest_blake3 = take_str(&mut obj, "view_digest_blake3")?;
    validate_blake3_hex(&view_digest_blake3, "view_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let view = ModDependencyLockView {
        schema_version,
        view_revision,
        filter,
        sort_order,
        selected_change_id,
        baseline_change_id,
        summary,
        items,
        selected_detail,
        diff_preview,
        review_state,
        state_digest_blake3,
        view_digest_blake3: view_digest_blake3.clone(),
    };

    let expected_digest = compute_view_digest(&view);
    if expected_digest != view_digest_blake3 {
        return Err(ModDependencyLockCodecError::DigestMismatch {
            field: "view_digest_blake3".to_string(),
            expected: expected_digest,
            found: view_digest_blake3,
        });
    }
    Ok(view)
}

fn decode_filter(val: WireValue) -> Result<ModDependencyLockFilter, ModDependencyLockCodecError> {
    let mut obj = expect_obj(val, "filter")?;
    let change_kind = match take_opt_str(&mut obj, "change_kind")? {
        Some(raw) => Some(ModLockChangeKind::from_str_strict(&raw).ok_or_else(|| {
            ModDependencyLockCodecError::InvalidValue {
                field: "filter.change_kind".to_string(),
                message: format!("未知变更类型：{raw}"),
            }
        })?),
        None => None,
    };
    let risk_level = match take_opt_str(&mut obj, "risk_level")? {
        Some(raw) => Some(ModLockRiskLevel::from_str_strict(&raw).ok_or_else(|| {
            ModDependencyLockCodecError::InvalidValue {
                field: "filter.risk_level".to_string(),
                message: format!("未知风险等级：{raw}"),
            }
        })?),
        None => None,
    };
    let min_risk_level = match take_opt_str(&mut obj, "min_risk_level")? {
        Some(raw) => Some(ModLockRiskLevel::from_str_strict(&raw).ok_or_else(|| {
            ModDependencyLockCodecError::InvalidValue {
                field: "filter.min_risk_level".to_string(),
                message: format!("未知最低风险等级：{raw}"),
            }
        })?),
        None => None,
    };
    let review_status = match take_opt_str(&mut obj, "review_status")? {
        Some(raw) => Some(ModLockReviewStatus::from_str_strict(&raw).ok_or_else(|| {
            ModDependencyLockCodecError::InvalidValue {
                field: "filter.review_status".to_string(),
                message: format!("未知审阅状态：{raw}"),
            }
        })?),
        None => None,
    };
    let unresolved_conflicts_only = take_bool(&mut obj, "unresolved_conflicts_only")?;
    let keyword = take_str(&mut obj, "keyword")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(ModDependencyLockFilter {
        change_kind,
        risk_level,
        min_risk_level,
        review_status,
        unresolved_conflicts_only,
        keyword,
    })
}

fn decode_summary(val: WireValue) -> Result<ModDependencyLockSummary, ModDependencyLockCodecError> {
    let mut obj = expect_obj(val, "summary")?;
    let verdict_raw = take_str(&mut obj, "overall_verdict")?;
    let overall_verdict = ModLockVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "summary.overall_verdict".to_string(),
            message: format!("未知裁决摘要：{verdict_raw}"),
        }
    })?;
    let out = ModDependencyLockSummary {
        overall_verdict,
        total_count: take_u32(&mut obj, "total_count")?,
        visible_count: take_u32(&mut obj, "visible_count")?,
        add_count: take_u32(&mut obj, "add_count")?,
        upgrade_count: take_u32(&mut obj, "upgrade_count")?,
        downgrade_count: take_u32(&mut obj, "downgrade_count")?,
        pin_count: take_u32(&mut obj, "pin_count")?,
        remove_count: take_u32(&mut obj, "remove_count")?,
        compatible_count: take_u32(&mut obj, "compatible_count")?,
        minor_upgrade_count: take_u32(&mut obj, "minor_upgrade_count")?,
        breaking_risk_count: take_u32(&mut obj, "breaking_risk_count")?,
        blocked_count: take_u32(&mut obj, "blocked_count")?,
        unresolved_conflict_item_count: take_u32(&mut obj, "unresolved_conflict_item_count")?,
        pending_count: take_u32(&mut obj, "pending_count")?,
        applied_count: take_u32(&mut obj, "applied_count")?,
        pinned_count: take_u32(&mut obj, "pinned_count")?,
        rejected_count: take_u32(&mut obj, "rejected_count")?,
    };
    ensure_no_unknown_fields(&obj)?;
    Ok(out)
}

fn decode_and_verify_item(
    val: WireValue,
) -> Result<ModDependencyLockItemView, ModDependencyLockCodecError> {
    let mut obj = expect_obj(val, "item")?;
    let change_id = take_str(&mut obj, "change_id")?;
    let mod_id = take_str(&mut obj, "mod_id")?;
    let display_name = take_str(&mut obj, "display_name")?;
    let kind_raw = take_str(&mut obj, "change_kind")?;
    let change_kind = ModLockChangeKind::from_str_strict(&kind_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "change_kind".to_string(),
            message: format!("未知变更类型：{kind_raw}"),
        }
    })?;
    let baseline_version = take_opt_str(&mut obj, "baseline_version")?;
    let target_version = take_opt_str(&mut obj, "target_version")?;
    let version_req = take_opt_str(&mut obj, "version_req")?;
    let baseline_digest_blake3 = take_opt_str(&mut obj, "baseline_digest_blake3")?;
    let target_digest_blake3 = take_opt_str(&mut obj, "target_digest_blake3")?;
    let load_order_rank = take_u16(&mut obj, "load_order_rank")?;
    let is_direct_dependency = take_bool(&mut obj, "is_direct_dependency")?;
    let engine_compatible = take_bool(&mut obj, "engine_compatible")?;
    let integrity_verified = take_bool(&mut obj, "integrity_verified")?;
    let breaking_api_change = take_bool(&mut obj, "breaking_api_change")?;
    let risk_raw = take_str(&mut obj, "risk_level")?;
    let risk_level = ModLockRiskLevel::from_str_strict(&risk_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "risk_level".to_string(),
            message: format!("未知风险等级：{risk_raw}"),
        }
    })?;
    let verdict_raw = take_str(&mut obj, "verdict")?;
    let verdict = ModLockVerdict::from_str_strict(&verdict_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "verdict".to_string(),
            message: format!("未知裁决摘要：{verdict_raw}"),
        }
    })?;
    let status_raw = take_str(&mut obj, "review_status")?;
    let review_status = ModLockReviewStatus::from_str_strict(&status_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "review_status".to_string(),
            message: format!("未知审阅状态：{status_raw}"),
        }
    })?;
    let unresolved_conflict_count = take_u32(&mut obj, "unresolved_conflict_count")?;
    let unresolved_blocker_count = take_u32(&mut obj, "unresolved_blocker_count")?;
    let unresolved_warning_count = take_u32(&mut obj, "unresolved_warning_count")?;
    let resolved_conflict_count = take_u32(&mut obj, "resolved_conflict_count")?;

    let WireValue::Array(raw_conflicts) = take_field(&mut obj, "conflicts")? else {
        return Err(ModDependencyLockCodecError::InvalidValue {
            field: "conflicts".to_string(),
            message: "期望冲突诊断数组".to_string(),
        });
    };
    let mut conflicts = Vec::with_capacity(raw_conflicts.len());
    for raw in raw_conflicts {
        conflicts.push(decode_conflict(raw)?);
    }

    let tags = take_str_list(&mut obj, "tags")?;
    let apply_allowed = take_bool(&mut obj, "apply_allowed")?;
    let apply_block_reasons = take_str_list(&mut obj, "apply_block_reasons")?;
    let committed_disposition =
        match take_opt_str(&mut obj, "committed_disposition")? {
            Some(raw) => Some(ModLockDispositionTarget::from_str_strict(&raw).ok_or_else(
                || ModDependencyLockCodecError::InvalidValue {
                    field: "committed_disposition".to_string(),
                    message: format!("未知处置动作：{raw}"),
                },
            )?),
            None => None,
        };
    let item_digest_blake3 = take_str(&mut obj, "item_digest_blake3")?;
    validate_blake3_hex(&item_digest_blake3, "item_digest_blake3")?;
    ensure_no_unknown_fields(&obj)?;

    let item = ModDependencyLockItemView {
        change_id,
        mod_id,
        display_name,
        change_kind,
        baseline_version,
        target_version,
        version_req,
        baseline_digest_blake3,
        target_digest_blake3,
        load_order_rank,
        is_direct_dependency,
        engine_compatible,
        integrity_verified,
        breaking_api_change,
        risk_level,
        verdict,
        review_status,
        unresolved_conflict_count,
        unresolved_blocker_count,
        unresolved_warning_count,
        resolved_conflict_count,
        conflicts,
        tags,
        apply_allowed,
        apply_block_reasons,
        committed_disposition,
        item_digest_blake3: item_digest_blake3.clone(),
    };

    let expected_digest = compute_item_digest(&item);
    if expected_digest != item_digest_blake3 {
        return Err(ModDependencyLockCodecError::DigestMismatch {
            field: "item_digest_blake3".to_string(),
            expected: expected_digest,
            found: item_digest_blake3,
        });
    }
    Ok(item)
}

fn decode_conflict(val: WireValue) -> Result<ModLockConflictView, ModDependencyLockCodecError> {
    let mut obj = expect_obj(val, "conflict")?;
    let code = take_str(&mut obj, "code")?;
    let kind_raw = take_str(&mut obj, "kind")?;
    let kind = ModLockConflictKind::from_str_strict(&kind_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "conflict.kind".to_string(),
            message: format!("未知冲突类别：{kind_raw}"),
        }
    })?;
    let sev_raw = take_str(&mut obj, "severity")?;
    let severity = ModLockConflictSeverity::from_str_strict(&sev_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "conflict.severity".to_string(),
            message: format!("未知冲突严重度：{sev_raw}"),
        }
    })?;
    let related_mod_id = take_str(&mut obj, "related_mod_id")?;
    let resolved = take_bool(&mut obj, "resolved")?;
    let detail = take_str(&mut obj, "detail")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(ModLockConflictView {
        code,
        kind,
        severity,
        related_mod_id,
        resolved,
        detail,
    })
}

fn decode_and_verify_diff(
    val: WireValue,
) -> Result<ModDependencyLockDiffView, ModDependencyLockCodecError> {
    let mut obj = expect_obj(val, "diff_preview")?;
    let diff_digest_blake3 = take_str(&mut obj, "diff_digest_blake3")?;
    validate_blake3_hex(&diff_digest_blake3, "diff_digest_blake3")?;
    let diff = ModDependencyLockDiffView {
        baseline_change_id: take_str(&mut obj, "baseline_change_id")?,
        target_change_id: take_str(&mut obj, "target_change_id")?,
        mod_id_changed: take_bool(&mut obj, "mod_id_changed")?,
        change_kind_changed: take_bool(&mut obj, "change_kind_changed")?,
        risk_level_changed: take_bool(&mut obj, "risk_level_changed")?,
        verdict_changed: take_bool(&mut obj, "verdict_changed")?,
        integrity_changed: take_bool(&mut obj, "integrity_changed")?,
        engine_compat_changed: take_bool(&mut obj, "engine_compat_changed")?,
        baseline_effective_version: take_opt_str(&mut obj, "baseline_effective_version")?,
        target_effective_version: take_opt_str(&mut obj, "target_effective_version")?,
        load_order_rank_delta: take_i32(&mut obj, "load_order_rank_delta")?,
        unresolved_conflict_delta: take_i32(&mut obj, "unresolved_conflict_delta")?,
        unresolved_blocker_delta: take_i32(&mut obj, "unresolved_blocker_delta")?,
        added_conflict_codes: take_str_list(&mut obj, "added_conflict_codes")?,
        removed_conflict_codes: take_str_list(&mut obj, "removed_conflict_codes")?,
        added_tags: take_str_list(&mut obj, "added_tags")?,
        removed_tags: take_str_list(&mut obj, "removed_tags")?,
        diff_digest_blake3: diff_digest_blake3.clone(),
    };
    ensure_no_unknown_fields(&obj)?;

    let expected_digest = compute_diff_digest(&diff);
    if expected_digest != diff_digest_blake3 {
        return Err(ModDependencyLockCodecError::DigestMismatch {
            field: "diff_digest_blake3".to_string(),
            expected: expected_digest,
            found: diff_digest_blake3,
        });
    }
    Ok(diff)
}

fn decode_review_state(
    val: WireValue,
) -> Result<ModLockReviewStateView, ModDependencyLockCodecError> {
    let mut obj = expect_obj(val, "review_state")?;
    let phase_raw = take_str(&mut obj, "phase")?;
    let phase = ModLockReviewPhase::from_str_strict(&phase_raw).ok_or_else(|| {
        ModDependencyLockCodecError::InvalidValue {
            field: "review_state.phase".to_string(),
            message: format!("未知审阅阶段：{phase_raw}"),
        }
    })?;
    let target_change_id = take_opt_str(&mut obj, "target_change_id")?;
    let target_disposition =
        match take_opt_str(&mut obj, "target_disposition")? {
            Some(raw) => Some(ModLockDispositionTarget::from_str_strict(&raw).ok_or_else(
                || ModDependencyLockCodecError::InvalidValue {
                    field: "review_state.target_disposition".to_string(),
                    message: format!("未知处置目标：{raw}"),
                },
            )?),
            None => None,
        };
    let confirmation_token = take_opt_str(&mut obj, "confirmation_token")?;
    let reason = take_opt_str(&mut obj, "reason")?;
    let apply_blocked = take_bool(&mut obj, "apply_blocked")?;
    let block_reasons = take_str_list(&mut obj, "block_reasons")?;
    ensure_no_unknown_fields(&obj)?;
    Ok(ModLockReviewStateView {
        phase,
        target_change_id,
        target_disposition,
        confirmation_token,
        reason,
        apply_blocked,
        block_reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hex(byte: u8) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(&[byte]);
        hash_to_hex(&h.finalize())
    }

    fn make_compatible_patch(id: &str, mod_id: &str) -> ModDependencyLockChangeInput {
        ModDependencyLockChangeInput {
            change_id: id.to_string(),
            mod_id: mod_id.to_string(),
            display_name: "Core Patch".to_string(),
            change_kind: ModLockChangeKind::Upgrade,
            baseline_version: Some("1.2.0".to_string()),
            target_version: Some("1.2.3".to_string()),
            version_req: Some("^1.2.0".to_string()),
            baseline_digest_blake3: Some(sample_hex(1)),
            target_digest_blake3: Some(sample_hex(2)),
            load_order_rank: 1,
            is_direct_dependency: true,
            engine_compatible: true,
            integrity_verified: true,
            breaking_api_change: false,
            conflicts: Vec::new(),
            tags: vec!["patch".to_string()],
        }
    }

    #[test]
    fn semver_triple_parser_handles_valid_and_invalid_inputs() {
        assert_eq!(parse_semver_triple("1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver_triple("2.0.1-rc.1+build.9"), Some((2, 0, 1)));
        assert_eq!(parse_semver_triple("1.2"), None);
        assert_eq!(parse_semver_triple("1.2.3.4"), None);
        assert_eq!(parse_semver_triple("a.b.c"), None);
    }

    #[test]
    fn json_and_ron_roundtrip_preserve_view_and_digests() {
        let vm = ModDependencyLockViewModel::new(vec![make_compatible_patch("chg-01", "mod.core")]);
        let snap = vm.snapshot();
        assert_eq!(snap.items[0].risk_level, ModLockRiskLevel::Compatible);
        assert_eq!(snap.items[0].verdict, ModLockVerdict::Approve);
        let json = format_mod_dependency_lock_view_json(&snap);
        let ron = format_mod_dependency_lock_view_ron(&snap);
        assert!(json.ends_with('\n'));
        assert!(ron.ends_with('\n'));
        assert_eq!(
            parse_mod_dependency_lock_view_json_strict(&json).expect("json roundtrip"),
            snap
        );
        assert_eq!(
            parse_mod_dependency_lock_view_ron_strict(&ron).expect("ron roundtrip"),
            snap
        );
    }
}
