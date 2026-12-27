//! 无头 Mod 隔离区增量补丁审查视图模型（Spec #293）。
//!
//! 与 `unbound-engine-persist::mod_quarantine_delta_patch_store`（PR #586）及
//! `unbound-engine-assets::mod_quarantine_delta_patch` 数据契约严格对齐，提供：
//! - 只读快照投影（输入乱序无关，全量 `BTreeMap`/`BTreeSet` 与纯整数基点 `bps`，零浮点/墙钟/随机）
//! - 双层域分离 BLAKE3 摘要校验（`payload_blake3_hex` + `content_blake3_hex`）与视图防篡改摘要
//! - 隔离区安全风险与策略门禁自动诊断（摘要格式/双层摘要不匹配、基线漂移、修订号/策略纪元回退、
//!   未授权解除或修改锁定隔离条目、未授权放宽永久封禁规则、受保护规则篡改/悬空引用、
//!   核心 Mod 误隔离、非法状态回退与审批令牌缺失）
//! - 多维筛选、ASCII 大小写无关检索、确定性排序、安全分页、结构化正向 Diff 与逆向回滚预览
//! - 单条与批量两阶段 BLAKE3 确认令牌审查状态机（`view_revision` 乐观并发校验 + 阻断项禁批护栏）与批注 CRUD
//! - 确定性 LF 文本摘要 / 严格 JSON / 严格 RON 导出（含 `*_into(&mut String)` 缓冲复用）与严格反序列化校验

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// 视图快照协议版本号。
pub const MOD_QUARANTINE_DELTA_PATCH_VIEW_SCHEMA_VERSION: u32 = 1;
/// 基点满值（`10_000 = 100.00%`）。
pub const MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE: u16 = 10_000;
/// BLAKE3 十六进制摘要长度（64 位小写 hex）。
pub const MOD_QUARANTINE_DELTA_PATCH_DIGEST_HEX_LEN: usize = 64;
/// 默认分页大小。
pub const MOD_QUARANTINE_DELTA_PATCH_DEFAULT_PAGE_SIZE: usize = 20;
/// 最大分页大小。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_PAGE_SIZE: usize = 200;
/// 单视图允许保存的最大批注数量。
pub const MOD_QUARANTINE_DELTA_PATCH_MAX_ANNOTATIONS: usize = 128;

/// 内层补丁载荷摘要域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.payload.v1";
/// 外层补丁内容摘要域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.content.v1";
/// 视图模型内部状态摘要域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.state.v1";
/// 视图快照整体防篡改摘要域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.view.v1";
/// 单条增量项摘要域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.item.v1";
/// 补丁批次摘要域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.batch.v1";
/// 差异行与回滚预览摘要域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.diff.v1";
/// 单条两阶段确认令牌域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.confirm_token.v1";
/// 批量两阶段确认令牌域分离标签。
pub const MOD_QUARANTINE_DELTA_PATCH_BATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.mod_quarantine_delta_patch.batch_confirm_token.v1";

/// Mod 隔离条目状态（与 Assets/Persist `ModQuarantineStatus` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineStatus {
    /// 正在隔离中。
    Active,
    /// 人工复核中。
    UnderReview,
    /// 已解除隔离。
    Released,
    /// 已升级至永久/硬性封禁清单。
    EscalatedToBlocklist,
}

impl ModQuarantineStatus {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::UnderReview => "UnderReview",
            Self::Released => "Released",
            Self::EscalatedToBlocklist => "EscalatedToBlocklist",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Active" => Some(Self::Active),
            "UnderReview" => Some(Self::UnderReview),
            "Released" => Some(Self::Released),
            "EscalatedToBlocklist" => Some(Self::EscalatedToBlocklist),
            _ => None,
        }
    }

    /// 判断从 `before` 变更到 `after` 是否属于非法/需审批的状态回退。
    #[must_use]
    pub const fn is_illegal_regression(before: Self, after: Self) -> bool {
        match (before, after) {
            // 已升级至封禁清单后退回任意非封禁状态视为非法回退
            (Self::EscalatedToBlocklist, Self::Active | Self::UnderReview | Self::Released) => true,
            // 正在隔离中直接未经复核跳到已解除，或已复核退回活跃待查
            (Self::Active, Self::Released) => true,
            _ => false,
        }
    }
}

/// Mod 隔离条目严重度（与 Assets/Persist `ModQuarantineSeverity` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineSeverity {
    /// 低风险。
    Low,
    /// 中风险。
    Medium,
    /// 高风险。
    High,
    /// 严重风险。
    Critical,
}

impl ModQuarantineSeverity {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Low" => Some(Self::Low),
            "Medium" => Some(Self::Medium),
            "High" => Some(Self::High),
            "Critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// 返回对应风险权重基点（`bps`）。
    #[must_use]
    pub const fn weight_bps(self) -> u16 {
        match self {
            Self::Low => 1_500,
            Self::Medium => 3_500,
            Self::High => 6_500,
            Self::Critical => 9_000,
        }
    }
}

/// Mod 隔离原因分类（与 Assets/Persist `ModQuarantineReasonKind` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineReasonKind {
    /// 文件完整性或摘要不匹配。
    IntegrityMismatch,
    /// 沙箱越权或违规访问。
    SandboxViolation,
    /// 能力声明滥用。
    CapabilityAbuse,
    /// 依赖冲突。
    DependencyConflict,
    /// 连续崩溃循环。
    CrashLoop,
    /// 人工手动扣留隔离。
    ManualHold,
}

impl ModQuarantineReasonKind {
    /// 返回稳定字符串标识。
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

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "IntegrityMismatch" => Some(Self::IntegrityMismatch),
            "SandboxViolation" => Some(Self::SandboxViolation),
            "CapabilityAbuse" => Some(Self::CapabilityAbuse),
            "DependencyConflict" => Some(Self::DependencyConflict),
            "CrashLoop" => Some(Self::CrashLoop),
            "ManualHold" => Some(Self::ManualHold),
            _ => None,
        }
    }
}

/// 封禁清单匹配范围（与 Assets/Persist `ModBlocklistScope` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModBlocklistScope {
    /// 按 Mod ID 封禁。
    ModId,
    /// 按内容摘要封禁。
    ContentDigest,
    /// 按发布者公钥封禁。
    PublisherKey,
}

impl ModBlocklistScope {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModId => "ModId",
            Self::ContentDigest => "ContentDigest",
            Self::PublisherKey => "PublisherKey",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "ModId" => Some(Self::ModId),
            "ContentDigest" => Some(Self::ContentDigest),
            "PublisherKey" => Some(Self::PublisherKey),
            _ => None,
        }
    }
}

/// 封禁清单执行强度（与 Assets/Persist `ModBlocklistEnforcement` 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModBlocklistEnforcement {
    /// 仅告警。
    WarnOnly,
    /// 阻止加载。
    BlockLoad,
    /// 硬性吊销并阻断。
    HardRevoke,
}

impl ModBlocklistEnforcement {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarnOnly => "WarnOnly",
            Self::BlockLoad => "BlockLoad",
            Self::HardRevoke => "HardRevoke",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "WarnOnly" => Some(Self::WarnOnly),
            "BlockLoad" => Some(Self::BlockLoad),
            "HardRevoke" => Some(Self::HardRevoke),
            _ => None,
        }
    }

    /// 返回执行强度等级（1..=3，越大越严格）。
    #[must_use]
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::WarnOnly => 1,
            Self::BlockLoad => 2,
            Self::HardRevoke => 3,
        }
    }
}

/// 增量补丁操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineDeltaOpKind {
    /// 新增。
    Add,
    /// 更新。
    Update,
    /// 移除。
    Remove,
}

impl ModQuarantineDeltaOpKind {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }

    /// 返回逆向回滚操作类型。
    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Add => Self::Remove,
            Self::Update => Self::Update,
            Self::Remove => Self::Add,
        }
    }
}

/// 增量补丁条目所属领域类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineDeltaItemKind {
    /// 隔离区条目变更。
    QuarantineEntry,
    /// 封禁清单规则变更。
    BlocklistRule,
    /// 受保护规则策略列表变更。
    ProtectedRulePolicy,
}

impl ModQuarantineDeltaItemKind {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuarantineEntry => "QuarantineEntry",
            Self::BlocklistRule => "BlocklistRule",
            Self::ProtectedRulePolicy => "ProtectedRulePolicy",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "QuarantineEntry" => Some(Self::QuarantineEntry),
            "BlocklistRule" => Some(Self::BlocklistRule),
            "ProtectedRulePolicy" => Some(Self::ProtectedRulePolicy),
            _ => None,
        }
    }
}

/// 策略违规与诊断级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantinePolicyViolationLevel {
    /// 提示级信息。
    Info,
    /// 告警级提示。
    Warning,
    /// 阻断级安全门禁违规。
    Blocking,
}

impl ModQuarantinePolicyViolationLevel {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 隔离区增量补丁安全风险与策略门禁诊断分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineRiskKind {
    /// 摘要格式非法（非 64 位小写十六进制）。
    InvalidDigestFormat,
    /// 内层载荷 BLAKE3 摘要不匹配。
    PayloadDigestMismatch,
    /// 外层内容 BLAKE3 摘要不匹配。
    ContentDigestMismatch,
    /// 基线快照摘要、基线修订号或基线策略纪元漂移。
    BaselineDrift,
    /// 修订号回退（`target_revision <= base_revision`）。
    RevisionRegression,
    /// 策略纪元回退（`target_policy_epoch < base_policy_epoch` 且未授权）。
    PolicyEpochRegression,
    /// 未授权解除、移除或修改已锁定的隔离条目。
    UnauthorizedLockedEntryMutation,
    /// 未授权放宽执行强度、取消永久标记或移除永久封禁规则。
    UnauthorizedPermanentRuleRelaxation,
    /// 未授权篡改受保护规则策略清单。
    ProtectedRulePolicyTampering,
    /// 受保护规则悬空引用（目标封禁规则不存在）。
    DanglingProtectedRuleReference,
    /// 核心 Mod 误隔离。
    CoreModMisQuarantine,
    /// 非法隔离状态回退。
    IllegalStatusRegression,
    /// 高风险操作或覆写缺少审批令牌。
    MissingApprovalToken,
    /// 高危或严重隔离项变更告警。
    HighSeverityEscalation,
    /// 无实质字段变更的空操作项。
    NoopDeltaEntry,
}

impl ModQuarantineRiskKind {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDigestFormat => "InvalidDigestFormat",
            Self::PayloadDigestMismatch => "PayloadDigestMismatch",
            Self::ContentDigestMismatch => "ContentDigestMismatch",
            Self::BaselineDrift => "BaselineDrift",
            Self::RevisionRegression => "RevisionRegression",
            Self::PolicyEpochRegression => "PolicyEpochRegression",
            Self::UnauthorizedLockedEntryMutation => "UnauthorizedLockedEntryMutation",
            Self::UnauthorizedPermanentRuleRelaxation => "UnauthorizedPermanentRuleRelaxation",
            Self::ProtectedRulePolicyTampering => "ProtectedRulePolicyTampering",
            Self::DanglingProtectedRuleReference => "DanglingProtectedRuleReference",
            Self::CoreModMisQuarantine => "CoreModMisQuarantine",
            Self::IllegalStatusRegression => "IllegalStatusRegression",
            Self::MissingApprovalToken => "MissingApprovalToken",
            Self::HighSeverityEscalation => "HighSeverityEscalation",
            Self::NoopDeltaEntry => "NoopDeltaEntry",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "InvalidDigestFormat" => Some(Self::InvalidDigestFormat),
            "PayloadDigestMismatch" => Some(Self::PayloadDigestMismatch),
            "ContentDigestMismatch" => Some(Self::ContentDigestMismatch),
            "BaselineDrift" => Some(Self::BaselineDrift),
            "RevisionRegression" => Some(Self::RevisionRegression),
            "PolicyEpochRegression" => Some(Self::PolicyEpochRegression),
            "UnauthorizedLockedEntryMutation" => Some(Self::UnauthorizedLockedEntryMutation),
            "UnauthorizedPermanentRuleRelaxation" => {
                Some(Self::UnauthorizedPermanentRuleRelaxation)
            }
            "ProtectedRulePolicyTampering" => Some(Self::ProtectedRulePolicyTampering),
            "DanglingProtectedRuleReference" => Some(Self::DanglingProtectedRuleReference),
            "CoreModMisQuarantine" => Some(Self::CoreModMisQuarantine),
            "IllegalStatusRegression" => Some(Self::IllegalStatusRegression),
            "MissingApprovalToken" => Some(Self::MissingApprovalToken),
            "HighSeverityEscalation" => Some(Self::HighSeverityEscalation),
            "NoopDeltaEntry" => Some(Self::NoopDeltaEntry),
            _ => None,
        }
    }

    /// 返回默认诊断级别。
    #[must_use]
    pub const fn default_level(self) -> ModQuarantinePolicyViolationLevel {
        match self {
            Self::HighSeverityEscalation => ModQuarantinePolicyViolationLevel::Warning,
            Self::NoopDeltaEntry => ModQuarantinePolicyViolationLevel::Info,
            _ => ModQuarantinePolicyViolationLevel::Blocking,
        }
    }

    /// 返回稳定短诊断码。
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidDigestFormat => "MQDP-E001",
            Self::PayloadDigestMismatch => "MQDP-E002",
            Self::ContentDigestMismatch => "MQDP-E003",
            Self::BaselineDrift => "MQDP-E004",
            Self::RevisionRegression => "MQDP-E005",
            Self::PolicyEpochRegression => "MQDP-E006",
            Self::UnauthorizedLockedEntryMutation => "MQDP-E007",
            Self::UnauthorizedPermanentRuleRelaxation => "MQDP-E008",
            Self::ProtectedRulePolicyTampering => "MQDP-E009",
            Self::DanglingProtectedRuleReference => "MQDP-E010",
            Self::CoreModMisQuarantine => "MQDP-E011",
            Self::IllegalStatusRegression => "MQDP-E012",
            Self::MissingApprovalToken => "MQDP-E013",
            Self::HighSeverityEscalation => "MQDP-W001",
            Self::NoopDeltaEntry => "MQDP-I001",
        }
    }
}

/// 人工审查裁决。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineReviewVerdict {
    /// 批准通过。
    Approve,
    /// 驳回拒绝。
    Reject,
    /// 暂缓待议。
    Defer,
}

impl ModQuarantineReviewVerdict {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "Approve",
            Self::Reject => "Reject",
            Self::Defer => "Defer",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Approve" => Some(Self::Approve),
            "Reject" => Some(Self::Reject),
            "Defer" => Some(Self::Defer),
            _ => None,
        }
    }
}

/// 条目或批次当前审查状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineReviewStatus {
    /// 尚未审查。
    Pending,
    /// 已发起一阶段请求，等待二阶段令牌确认。
    PendingConfirm,
    /// 已确认批准。
    Approved,
    /// 已确认驳回。
    Rejected,
    /// 已确认暂缓。
    Deferred,
}

impl ModQuarantineReviewStatus {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::PendingConfirm => "PendingConfirm",
            Self::Approved => "Approved",
            Self::Rejected => "Rejected",
            Self::Deferred => "Deferred",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Pending" => Some(Self::Pending),
            "PendingConfirm" => Some(Self::PendingConfirm),
            "Approved" => Some(Self::Approved),
            "Rejected" => Some(Self::Rejected),
            "Deferred" => Some(Self::Deferred),
            _ => None,
        }
    }
}

/// 两阶段确认状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineReviewPhase {
    /// 空闲态。
    Idle,
    /// 等待二阶段确认令牌。
    AwaitingConfirm,
    /// 已提交终态。
    Committed,
}

impl ModQuarantineReviewPhase {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::AwaitingConfirm => "AwaitingConfirm",
            Self::Committed => "Committed",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Idle" => Some(Self::Idle),
            "AwaitingConfirm" => Some(Self::AwaitingConfirm),
            "Committed" => Some(Self::Committed),
            _ => None,
        }
    }
}

/// 列表确定性排序方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineDeltaSortOrder {
    /// 按条目标识升序。
    ItemIdAsc,
    /// 按条目标识降序。
    ItemIdDesc,
    /// 按 Mod ID 升序。
    ModIdAsc,
    /// 按 Mod ID 降序。
    ModIdDesc,
    /// 按隔离严重度降序（Critical 优先）。
    SeverityDesc,
    /// 按隔离严重度升序。
    SeverityAsc,
    /// 按策略违规级别降序（Blocking 优先）。
    ViolationLevelDesc,
    /// 按策略违规级别升序。
    ViolationLevelAsc,
    /// 按补丁操作类型升序。
    OpKindAsc,
    /// 按隔离状态升序。
    StatusAsc,
}

impl ModQuarantineDeltaSortOrder {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ItemIdAsc => "ItemIdAsc",
            Self::ItemIdDesc => "ItemIdDesc",
            Self::ModIdAsc => "ModIdAsc",
            Self::ModIdDesc => "ModIdDesc",
            Self::SeverityDesc => "SeverityDesc",
            Self::SeverityAsc => "SeverityAsc",
            Self::ViolationLevelDesc => "ViolationLevelDesc",
            Self::ViolationLevelAsc => "ViolationLevelAsc",
            Self::OpKindAsc => "OpKindAsc",
            Self::StatusAsc => "StatusAsc",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "ItemIdAsc" => Some(Self::ItemIdAsc),
            "ItemIdDesc" => Some(Self::ItemIdDesc),
            "ModIdAsc" => Some(Self::ModIdAsc),
            "ModIdDesc" => Some(Self::ModIdDesc),
            "SeverityDesc" => Some(Self::SeverityDesc),
            "SeverityAsc" => Some(Self::SeverityAsc),
            "ViolationLevelDesc" => Some(Self::ViolationLevelDesc),
            "ViolationLevelAsc" => Some(Self::ViolationLevelAsc),
            "OpKindAsc" => Some(Self::OpKindAsc),
            "StatusAsc" => Some(Self::StatusAsc),
            _ => None,
        }
    }
}

/// 结构化差异行变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineDiffLineKind {
    /// 新增字段或值。
    Added,
    /// 移除字段或值。
    Removed,
    /// 修改字段值。
    Modified,
    /// 未变化字段。
    Unchanged,
}

impl ModQuarantineDiffLineKind {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
            Self::Unchanged => "Unchanged",
        }
    }

    /// 严格解析字符串标识。
    #[must_use]
    pub fn from_str_strict(value: &str) -> Option<Self> {
        match value {
            "Added" => Some(Self::Added),
            "Removed" => Some(Self::Removed),
            "Modified" => Some(Self::Modified),
            "Unchanged" => Some(Self::Unchanged),
            _ => None,
        }
    }

    /// 返回逆向回滚时的差异行类型。
    #[must_use]
    pub const fn inverse(self) -> Self {
        match self {
            Self::Added => Self::Removed,
            Self::Removed => Self::Added,
            Self::Modified => Self::Modified,
            Self::Unchanged => Self::Unchanged,
        }
    }
}

/// 单个隔离条目快照状态（用于补丁前后对比）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineEntryState {
    /// 隔离条目唯一标识。
    pub entry_id: String,
    /// 目标 Mod ID。
    pub mod_id: String,
    /// 受影响版本集合。
    pub affected_versions: BTreeSet<String>,
    /// 隔离状态。
    pub status: ModQuarantineStatus,
    /// 严重度。
    pub severity: ModQuarantineSeverity,
    /// 隔离原因类别。
    pub reason_kind: ModQuarantineReasonKind,
    /// 隔离原因说明。
    pub reason_detail: String,
    /// 上报来源。
    pub reported_by: String,
    /// 是否锁定（禁止未授权修改或解除）。
    pub locked: bool,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 确定性元数据键值表。
    pub metadata: BTreeMap<String, String>,
}

/// 单条封禁清单规则快照状态（用于补丁前后对比）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModBlocklistRuleState {
    /// 规则唯一标识。
    pub rule_id: String,
    /// 匹配范围。
    pub scope: ModBlocklistScope,
    /// 目标匹配值（Mod ID / 摘要 / 公钥）。
    pub target_value: String,
    /// 执行强度。
    pub enforcement: ModBlocklistEnforcement,
    /// 封禁原因说明。
    pub reason: String,
    /// 签发人。
    pub issued_by: String,
    /// 是否为永久封禁规则。
    pub permanent: bool,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 确定性元数据键值表。
    pub metadata: BTreeMap<String, String>,
}

/// 隔离区增量补丁单条输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaItemInput {
    /// 规范条目标识（全局唯一）。
    pub item_id: String,
    /// 条目类别（隔离条目 / 封禁规则 / 受保护规则策略）。
    pub item_kind: ModQuarantineDeltaItemKind,
    /// 补丁操作类型。
    pub op_kind: ModQuarantineDeltaOpKind,
    /// 目标实体 ID（`entry_id` 或 `rule_id`）。
    pub target_id: String,
    /// 关联 Mod ID（若为摘要/公钥规则可为空或填目标标识）。
    pub mod_id: String,
    /// 隔离条目变更前状态。
    pub before_entry: Option<ModQuarantineEntryState>,
    /// 隔离条目变更后状态。
    pub after_entry: Option<ModQuarantineEntryState>,
    /// 封禁规则变更前状态。
    pub before_rule: Option<ModBlocklistRuleState>,
    /// 封禁规则变更后状态。
    pub after_rule: Option<ModBlocklistRuleState>,
    /// 受保护规则目标是否存在于已知封禁规则中（悬空引用检测）。
    pub protected_rule_referenced_exists: bool,
    /// 条目级显式覆写审批标记。
    pub override_approved: bool,
    /// 是否强制要求审批令牌。
    pub requires_approval_token: bool,
    /// 条目级审批令牌（可选）。
    pub approval_token: Option<String>,
    /// 变更说明。
    pub reason: String,
}

/// 隔离区增量补丁策略授权选项（与 Persist `ModQuarantineDeltaApplyOptions` 对齐）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModQuarantineDeltaApprovalPolicy {
    /// 是否允许修改或解除已锁定隔离条目。
    pub allow_locked_quarantine_mutation: bool,
    /// 获得单条放行审批的锁定隔离条目 ID 集合。
    pub approved_locked_entry_ids: BTreeSet<String>,
    /// 是否允许放宽或移除永久封禁规则。
    pub allow_permanent_blocklist_relaxation: bool,
    /// 获得单条放行审批的永久封禁规则 ID 集合。
    pub approved_permanent_rule_ids: BTreeSet<String>,
    /// 是否允许变更受保护规则策略清单。
    pub allow_protected_rule_policy_change: bool,
    /// 是否允许策略纪元回退。
    pub allow_policy_epoch_regression: bool,
    /// 是否允许隔离核心 Mod。
    pub allow_core_mod_quarantine: bool,
    /// 是否允许状态回退。
    pub allow_status_regression: bool,
    /// 核心 Mod ID 集合（误隔离检测基线）。
    pub core_mod_ids: BTreeSet<String>,
    /// 当前受保护规则 ID 集合。
    pub protected_rule_ids: BTreeSet<String>,
    /// 当前已知有效封禁规则 ID 集合（悬空引用检测基线）。
    pub known_blocklist_rule_ids: BTreeSet<String>,
}

/// 隔离区增量补丁批次输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchBatchInput {
    /// 契约版本号（应为 `1`）。
    pub schema_version: u32,
    /// 补丁批次唯一标识。
    pub patch_id: String,
    /// 补丁递增序号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 期望基线修订号（用于基线漂移诊断）。
    pub expected_base_revision: Option<u64>,
    /// 基线策略纪元。
    pub base_policy_epoch: u64,
    /// 目标策略纪元。
    pub target_policy_epoch: u64,
    /// 期望基线策略纪元（用于基线漂移诊断）。
    pub expected_base_policy_epoch: Option<u64>,
    /// 基线快照 BLAKE3 摘要（64 位小写 hex）。
    pub base_snapshot_blake3_hex: String,
    /// 期望基线快照 BLAKE3 摘要（用于基线漂移诊断）。
    pub expected_base_snapshot_blake3_hex: Option<String>,
    /// 目标快照 BLAKE3 摘要（64 位小写 hex）。
    pub target_snapshot_blake3_hex: String,
    /// 上一补丁快照 BLAKE3 摘要（可选）。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 补丁作者。
    pub author: String,
    /// 补丁原因说明。
    pub reason: String,
    /// 批次级审批令牌（可选）。
    pub approval_token: Option<String>,
    /// 审批备注列表。
    pub approval_notes: Vec<String>,
    /// 策略门禁授权配置。
    pub approval_policy: ModQuarantineDeltaApprovalPolicy,
    /// 增量条目列表（输入顺序无关）。
    pub items: Vec<ModQuarantineDeltaItemInput>,
    /// 内层载荷 BLAKE3 摘要（64 位小写 hex）。
    pub payload_blake3_hex: String,
    /// 外层内容 BLAKE3 摘要（64 位小写 hex）。
    pub content_blake3_hex: String,
}

/// 多维筛选条件。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModQuarantineDeltaFilter {
    /// 按 Mod ID 精确匹配（ASCII 大小写无关）。
    pub mod_id: Option<String>,
    /// 按条目/规则 ID 精确或前缀匹配（ASCII 大小写无关）。
    pub target_id: Option<String>,
    /// 按条目类别筛选。
    pub item_kind: Option<ModQuarantineDeltaItemKind>,
    /// 按隔离状态筛选。
    pub quarantine_status: Option<ModQuarantineStatus>,
    /// 按隔离严重度筛选。
    pub severity: Option<ModQuarantineSeverity>,
    /// 按封禁范围筛选。
    pub blocklist_scope: Option<ModBlocklistScope>,
    /// 按封禁执行强度筛选。
    pub blocklist_enforcement: Option<ModBlocklistEnforcement>,
    /// 按补丁操作类型筛选。
    pub op_kind: Option<ModQuarantineDeltaOpKind>,
    /// 按最低策略违规级别筛选。
    pub min_violation_level: Option<ModQuarantinePolicyViolationLevel>,
    /// 按当前审查状态筛选。
    pub review_status: Option<ModQuarantineReviewStatus>,
    /// 仅保留存在阻断级风险的条目。
    pub only_blocking: bool,
    /// ASCII 大小写无关全文检索关键词。
    pub search_query: String,
}

/// 分页参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModQuarantineDeltaPagination {
    /// 页码（从 0 开始）。
    pub page: usize,
    /// 每页条目数（自动钳制在 `1..=MOD_QUARANTINE_DELTA_PATCH_MAX_PAGE_SIZE`）。
    pub page_size: usize,
}

impl Default for ModQuarantineDeltaPagination {
    fn default() -> Self {
        Self {
            page: 0,
            page_size: MOD_QUARANTINE_DELTA_PATCH_DEFAULT_PAGE_SIZE,
        }
    }
}

/// 风险与策略门禁诊断条目视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRiskFlagView {
    /// 诊断分类。
    pub kind: ModQuarantineRiskKind,
    /// 违规级别。
    pub level: ModQuarantinePolicyViolationLevel,
    /// 稳定诊断码。
    pub code: String,
    /// 人类可读诊断说明。
    pub message: String,
}

/// 结构化字段差异行视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDiffLineView {
    /// 字段名。
    pub field: String,
    /// 变更类型。
    pub kind: ModQuarantineDiffLineKind,
    /// 变更前值。
    pub before: String,
    /// 变更后值。
    pub after: String,
}

/// 逆向回滚预览视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineRollbackPreviewView {
    /// 条目标识。
    pub item_id: String,
    /// 目标实体 ID。
    pub target_id: String,
    /// 回滚操作类型。
    pub inverse_op_kind: ModQuarantineDeltaOpKind,
    /// 回滚摘要。
    pub summary: String,
    /// 回滚字段差异行。
    pub diff_lines: Vec<ModQuarantineDiffLineView>,
    /// 回滚预览确定性 BLAKE3 摘要。
    pub diff_digest_blake3: String,
}

/// 批注创建输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaAnnotationInput {
    /// 批注唯一 ID。
    pub annotation_id: String,
    /// 关联条目 ID（`None` 表示批次级批注）。
    pub target_item_id: Option<String>,
    /// 批注作者。
    pub author: String,
    /// 批注正文。
    pub body: String,
}

/// 批注只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaAnnotationView {
    /// 批注唯一 ID。
    pub annotation_id: String,
    /// 关联条目 ID（`None` 表示批次级批注）。
    pub target_item_id: Option<String>,
    /// 批注作者。
    pub author: String,
    /// 批注正文。
    pub body: String,
    /// 最近修改时的视图修订号。
    pub revision: u64,
}

/// 审查状态机快照视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaDecisionStateView {
    /// 目标标识（条目 ID 或批次 ID）。
    pub target_id: String,
    /// 是否为批次级决策。
    pub is_batch: bool,
    /// 当前两阶段确认阶段。
    pub phase: ModQuarantineReviewPhase,
    /// 待确认裁决。
    pub pending_verdict: Option<ModQuarantineReviewVerdict>,
    /// 待确认 BLAKE3 令牌。
    pub pending_token: Option<String>,
    /// 发起待确认时的视图修订号。
    pub pending_view_revision: Option<u64>,
    /// 已提交终态裁决。
    pub committed_verdict: Option<ModQuarantineReviewVerdict>,
    /// 已提交终态令牌。
    pub committed_token: Option<String>,
    /// 操作人。
    pub actor: String,
    /// 审查备注。
    pub note: String,
}

/// 单条隔离区增量补丁投影视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaItemView {
    /// 规范条目标识。
    pub item_id: String,
    /// 条目类别。
    pub item_kind: ModQuarantineDeltaItemKind,
    /// 补丁操作类型。
    pub op_kind: ModQuarantineDeltaOpKind,
    /// 目标实体 ID。
    pub target_id: String,
    /// 关联 Mod ID。
    pub mod_id: String,
    /// 变更后（或当前有效）隔离状态。
    pub quarantine_status: Option<ModQuarantineStatus>,
    /// 变更前隔离状态。
    pub before_quarantine_status: Option<ModQuarantineStatus>,
    /// 隔离严重度。
    pub severity: Option<ModQuarantineSeverity>,
    /// 隔离原因类别。
    pub reason_kind: Option<ModQuarantineReasonKind>,
    /// 封禁范围。
    pub blocklist_scope: Option<ModBlocklistScope>,
    /// 变更后（或当前有效）封禁执行强度。
    pub blocklist_enforcement: Option<ModBlocklistEnforcement>,
    /// 变更前封禁执行强度。
    pub before_blocklist_enforcement: Option<ModBlocklistEnforcement>,
    /// 是否涉及锁定隔离条目。
    pub locked: bool,
    /// 是否涉及永久封禁规则。
    pub permanent: bool,
    /// 是否涉及受保护规则。
    pub protected_rule: bool,
    /// 是否已显式覆写审批。
    pub override_approved: bool,
    /// 最高策略违规级别。
    pub highest_violation_level: Option<ModQuarantinePolicyViolationLevel>,
    /// 阻断级诊断数量。
    pub blocking_count: usize,
    /// 告警级诊断数量。
    pub warning_count: usize,
    /// 提示级诊断数量。
    pub info_count: usize,
    /// 整数风险评分基点（`0..=10_000`）。
    pub risk_score_bps: u16,
    /// 条目级风险诊断列表。
    pub risk_flags: Vec<ModQuarantineRiskFlagView>,
    /// 结构化正向差异行列表。
    pub forward_diff: Vec<ModQuarantineDiffLineView>,
    /// 逆向回滚预览。
    pub rollback_preview: ModQuarantineRollbackPreviewView,
    /// 当前审查状态。
    pub review_status: ModQuarantineReviewStatus,
    /// 待确认裁决。
    pub pending_verdict: Option<ModQuarantineReviewVerdict>,
    /// 已提交终态裁决。
    pub committed_verdict: Option<ModQuarantineReviewVerdict>,
    /// 合并标签集合。
    pub tags: BTreeSet<String>,
    /// 变更说明。
    pub reason: String,
    /// 单条确定性 BLAKE3 摘要。
    pub item_digest_blake3: String,
}

/// 补丁批次摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaBatchSummaryView {
    /// 补丁批次标识。
    pub patch_id: String,
    /// 补丁序号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 基线策略纪元。
    pub base_policy_epoch: u64,
    /// 目标策略纪元。
    pub target_policy_epoch: u64,
    /// 补丁作者。
    pub author: String,
    /// 补丁说明。
    pub reason: String,
    /// 内层载荷 BLAKE3 摘要是否校验通过。
    pub payload_digest_valid: bool,
    /// 外层内容 BLAKE3 摘要是否校验通过。
    pub content_digest_valid: bool,
    /// 批次级风险诊断列表。
    pub batch_risk_flags: Vec<ModQuarantineRiskFlagView>,
    /// 总条目数。
    pub total_items: usize,
    /// 隔离条目变更数。
    pub quarantine_item_count: usize,
    /// 封禁规则变更数。
    pub blocklist_item_count: usize,
    /// 受保护规则策略变更数。
    pub protected_policy_item_count: usize,
    /// 存在阻断级诊断的条目数。
    pub blocking_item_count: usize,
    /// 存在告警级诊断的条目数。
    pub warning_item_count: usize,
    /// 无阻断/告警的洁净条目数。
    pub clean_item_count: usize,
    /// 已批准条目数。
    pub approved_item_count: usize,
    /// 已驳回条目数。
    pub rejected_item_count: usize,
    /// 已暂缓条目数。
    pub deferred_item_count: usize,
    /// 待审查条目数。
    pub pending_item_count: usize,
    /// 阻断条目占比基点（`0..=10_000`）。
    pub blocking_ratio_bps: u16,
    /// 已完成终态审查条目占比基点（`0..=10_000`）。
    pub reviewed_ratio_bps: u16,
    /// 批次聚合风险评分基点（`0..=10_000`）。
    pub aggregate_risk_score_bps: u16,
    /// 批次整体审查状态。
    pub batch_review_status: ModQuarantineReviewStatus,
    /// 批次确定性 BLAKE3 摘要。
    pub batch_digest_blake3: String,
}

/// 隔离区增量补丁完整无头只读视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchView {
    /// 视图协议版本号。
    pub schema_version: u32,
    /// 乐观并发视图修订号。
    pub view_revision: u64,
    /// 视图内部状态确定性 BLAKE3 摘要。
    pub state_digest_blake3: String,
    /// 批次级摘要。
    pub batch_summary: ModQuarantineDeltaBatchSummaryView,
    /// 当前排序方式。
    pub sort_order: ModQuarantineDeltaSortOrder,
    /// 当前页码（0-indexed）。
    pub page: usize,
    /// 当前每页条数。
    pub page_size: usize,
    /// 筛选后总条目数。
    pub total_filtered_items: usize,
    /// 筛选后总页数。
    pub total_pages: usize,
    /// 当前页条目列表。
    pub items: Vec<ModQuarantineDeltaItemView>,
    /// 条目级审查状态表。
    pub item_decisions: BTreeMap<String, ModQuarantineDeltaDecisionStateView>,
    /// 批次级审查状态。
    pub batch_decision: ModQuarantineDeltaDecisionStateView,
    /// 批注列表（按 `annotation_id` 确定性排序）。
    pub annotations: Vec<ModQuarantineDeltaAnnotationView>,
    /// 整份视图快照防篡改 BLAKE3 摘要。
    pub view_digest_blake3: String,
}

/// 视图模型支持的交互动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineDeltaPatchAction {
    /// 更新多维筛选条件并重置至第 0 页。
    SetFilter(ModQuarantineDeltaFilter),
    /// 重置全部筛选条件。
    ResetFilter,
    /// 切换确定性排序方式。
    SetSortOrder(ModQuarantineDeltaSortOrder),
    /// 更新分页参数。
    SetPagination(ModQuarantineDeltaPagination),
    /// 一阶段：发起单条审查裁决请求并生成确认令牌。
    RequestItemDecision {
        /// 目标条目 ID。
        item_id: String,
        /// 审查裁决。
        verdict: ModQuarantineReviewVerdict,
        /// 操作人。
        actor: String,
        /// 审查说明。
        note: String,
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
    /// 二阶段：提交确认令牌完成单条审查裁决。
    ConfirmItemDecision {
        /// 目标条目 ID。
        item_id: String,
        /// 两阶段确认令牌。
        confirm_token: String,
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
    /// 取消单条待确认审查请求。
    CancelItemDecision {
        /// 目标条目 ID。
        item_id: String,
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
    /// 一阶段：发起批次级审查裁决请求并生成确认令牌。
    RequestBatchDecision {
        /// 审查裁决。
        verdict: ModQuarantineReviewVerdict,
        /// 操作人。
        actor: String,
        /// 审查说明。
        note: String,
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
    /// 二阶段：提交确认令牌完成批次级审查裁决。
    ConfirmBatchDecision {
        /// 两阶段确认令牌。
        confirm_token: String,
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
    /// 取消批次级待确认审查请求。
    CancelBatchDecision {
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
    /// 新增批注。
    AddAnnotation {
        /// 批注输入。
        input: ModQuarantineDeltaAnnotationInput,
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
    /// 更新批注正文。
    UpdateAnnotation {
        /// 批注唯一 ID。
        annotation_id: String,
        /// 新正文。
        body: String,
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
    /// 删除批注。
    DeleteAnnotation {
        /// 批注唯一 ID。
        annotation_id: String,
        /// 期望的当前视图修订号。
        expected_view_revision: u64,
    },
}

/// 视图模型动作执行后产生的意图事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineDeltaPatchIntent {
    /// 视图筛选/排序/分页已更新。
    ViewUpdated {
        /// 当前视图修订号。
        view_revision: u64,
    },
    /// 单条审查进入待确认阶段。
    ItemDecisionPending {
        /// 条目 ID。
        item_id: String,
        /// 待确认裁决。
        verdict: ModQuarantineReviewVerdict,
        /// 确认令牌。
        confirm_token: String,
        /// 最新视图修订号。
        view_revision: u64,
    },
    /// 单条审查已二阶段提交。
    ItemDecisionCommitted {
        /// 条目 ID。
        item_id: String,
        /// 已提交裁决。
        verdict: ModQuarantineReviewVerdict,
        /// 确认令牌。
        confirm_token: String,
        /// 最新视图修订号。
        view_revision: u64,
    },
    /// 单条待确认请求已取消。
    ItemDecisionCancelled {
        /// 条目 ID。
        item_id: String,
        /// 最新视图修订号。
        view_revision: u64,
    },
    /// 批次审查进入待确认阶段。
    BatchDecisionPending {
        /// 补丁批次 ID。
        patch_id: String,
        /// 待确认裁决。
        verdict: ModQuarantineReviewVerdict,
        /// 确认令牌。
        confirm_token: String,
        /// 最新视图修订号。
        view_revision: u64,
    },
    /// 批次审查已二阶段提交。
    BatchDecisionCommitted {
        /// 补丁批次 ID。
        patch_id: String,
        /// 已提交裁决。
        verdict: ModQuarantineReviewVerdict,
        /// 确认令牌。
        confirm_token: String,
        /// 最新视图修订号。
        view_revision: u64,
    },
    /// 批次待确认请求已取消。
    BatchDecisionCancelled {
        /// 补丁批次 ID。
        patch_id: String,
        /// 最新视图修订号。
        view_revision: u64,
    },
    /// 批注已新增、更新或删除。
    AnnotationMutated {
        /// 批注 ID。
        annotation_id: String,
        /// 最新视图修订号。
        view_revision: u64,
    },
}

/// 视图模型动作执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchActionOutcome {
    /// 执行后的视图修订号。
    pub view_revision: u64,
    /// 本次动作产出的意图事件列表。
    pub intents: Vec<ModQuarantineDeltaPatchIntent>,
}

/// 视图模型业务错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineDeltaPatchError {
    /// 乐观并发 `view_revision` 冲突。
    RevisionConflict {
        /// 调用方期望修订号。
        expected: u64,
        /// 视图当前实际修订号。
        actual: u64,
    },
    /// 未找到目标条目。
    ItemNotFound {
        /// 条目 ID。
        item_id: String,
    },
    /// 阻断级风险条目禁止批准。
    BlockingItemCannotBeApproved {
        /// 条目 ID。
        item_id: String,
        /// 阻断诊断数量。
        blocking_count: usize,
    },
    /// 存在阻断级诊断的批次禁止批准。
    BlockingBatchCannotBeApproved {
        /// 批次 ID。
        patch_id: String,
        /// 总阻断诊断数量（批次级 + 条目级）。
        blocking_count: usize,
    },
    /// 目标当前无待确认审查请求。
    NoPendingDecision {
        /// 目标标识。
        target: String,
    },
    /// 二阶段确认令牌不匹配。
    InvalidConfirmToken {
        /// 期望令牌。
        expected: String,
        /// 传入令牌。
        actual: String,
    },
    /// 操作人为空。
    EmptyActor,
    /// 批注 ID 为空。
    EmptyAnnotationId,
    /// 批注正文为空。
    EmptyAnnotationBody,
    /// 批注 ID 重复。
    DuplicateAnnotationId {
        /// 批注 ID。
        annotation_id: String,
    },
    /// 未找到指定批注。
    AnnotationNotFound {
        /// 批注 ID。
        annotation_id: String,
    },
    /// 超出单视图最大批注数量上限。
    AnnotationLimitExceeded {
        /// 允许最大数量。
        max: usize,
    },
}

impl fmt::Display for ModQuarantineDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RevisionConflict { expected, actual } => {
                write!(
                    f,
                    "view_revision conflict: expected {expected}, actual {actual}"
                )
            }
            Self::ItemNotFound { item_id } => write!(f, "delta item not found: {item_id}"),
            Self::BlockingItemCannotBeApproved {
                item_id,
                blocking_count,
            } => write!(
                f,
                "blocking item '{item_id}' cannot be approved ({blocking_count} blocking risks)"
            ),
            Self::BlockingBatchCannotBeApproved {
                patch_id,
                blocking_count,
            } => write!(
                f,
                "blocking patch batch '{patch_id}' cannot be approved ({blocking_count} blocking risks)"
            ),
            Self::NoPendingDecision { target } => {
                write!(f, "no pending confirmation decision for target '{target}'")
            }
            Self::InvalidConfirmToken { expected, actual } => {
                write!(
                    f,
                    "invalid confirm token: expected {expected}, actual {actual}"
                )
            }
            Self::EmptyActor => write!(f, "actor must not be empty"),
            Self::EmptyAnnotationId => write!(f, "annotation_id must not be empty"),
            Self::EmptyAnnotationBody => write!(f, "annotation body must not be empty"),
            Self::DuplicateAnnotationId { annotation_id } => {
                write!(f, "duplicate annotation_id: {annotation_id}")
            }
            Self::AnnotationNotFound { annotation_id } => {
                write!(f, "annotation not found: {annotation_id}")
            }
            Self::AnnotationLimitExceeded { max } => {
                write!(f, "annotation limit exceeded (max {max})")
            }
        }
    }
}

impl std::error::Error for ModQuarantineDeltaPatchError {}

/// 严格 JSON / RON 编解码错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModQuarantineDeltaPatchCodecError {
    /// 输入提前结束。
    UnexpectedEof {
        /// 字节偏移。
        offset: usize,
    },
    /// 遇到非预期字符。
    UnexpectedChar {
        /// 字节偏移。
        offset: usize,
        /// 期望说明。
        expected: String,
        /// 实际字符。
        found: char,
    },
    /// 遇到非预期词法或语法标记。
    UnexpectedToken {
        /// 字节偏移。
        offset: usize,
        /// 错误说明。
        message: String,
    },
    /// 严格整数模式禁止出现浮点字面量。
    FloatingPointForbidden {
        /// 字节偏移。
        offset: usize,
    },
    /// 存在未知字段（拒绝宽容忽略）。
    UnknownField {
        /// 未知字段名。
        field: String,
    },
    /// 存在重复字段。
    DuplicateField {
        /// 重复字段名。
        field: String,
    },
    /// 缺失必填字段。
    MissingField {
        /// 缺失字段名。
        field: String,
    },
    /// 非法枚举变体值。
    InvalidEnumVariant {
        /// 枚举名称。
        enum_name: String,
        /// 非法字符串值。
        value: String,
    },
    /// 不支持的视图协议版本号。
    UnsupportedSchemaVersion {
        /// 期望版本号。
        expected: u32,
        /// 实际版本号。
        actual: u32,
    },
    /// 视图防篡改摘要不匹配。
    ViewDigestMismatch {
        /// 计算得到的期望摘要。
        expected: String,
        /// 输入携带的摘要。
        actual: String,
    },
}

impl fmt::Display for ModQuarantineDeltaPatchCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof { offset } => write!(f, "unexpected EOF at byte {offset}"),
            Self::UnexpectedChar {
                offset,
                expected,
                found,
            } => write!(
                f,
                "unexpected char '{found}' at byte {offset}, expected {expected}"
            ),
            Self::UnexpectedToken { offset, message } => {
                write!(f, "unexpected token at byte {offset}: {message}")
            }
            Self::FloatingPointForbidden { offset } => {
                write!(f, "floating-point number is forbidden at byte {offset}")
            }
            Self::UnknownField { field } => write!(f, "unknown field '{field}'"),
            Self::DuplicateField { field } => write!(f, "duplicate field '{field}'"),
            Self::MissingField { field } => write!(f, "missing required field '{field}'"),
            Self::InvalidEnumVariant { enum_name, value } => {
                write!(f, "invalid {enum_name} variant '{value}'")
            }
            Self::UnsupportedSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported schema_version: expected {expected}, actual {actual}"
                )
            }
            Self::ViewDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "view_digest_blake3 mismatch: expected {expected}, actual {actual}"
                )
            }
        }
    }
}

impl std::error::Error for ModQuarantineDeltaPatchCodecError {}

/// 校验字符串是否为合法的 64 位小写十六进制 BLAKE3 摘要。
#[must_use]
pub fn is_valid_quarantine_digest_hex(value: &str) -> bool {
    value.len() == MOD_QUARANTINE_DELTA_PATCH_DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hash_u32(hasher: &mut Blake3Hasher, value: u32) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_u64(hasher: &mut Blake3Hasher, value: u64) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_u16(hasher: &mut Blake3Hasher, value: u16) {
    hasher.write_bytes(&value.to_le_bytes());
}

fn hash_usize(hasher: &mut Blake3Hasher, value: usize) {
    hasher.write_bytes(&(value as u64).to_le_bytes());
}

fn hash_bool(hasher: &mut Blake3Hasher, value: bool) {
    hasher.write_bytes(&[u8::from(value)]);
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hash_usize(hasher, value.len());
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hash_bool(hasher, true);
            hash_str(hasher, v);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hash_bool(hasher, true);
            hash_u64(hasher, v);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_set(hasher: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_usize(hasher, set.len());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_map(hasher: &mut Blake3Hasher, map: &BTreeMap<String, String>) {
    hash_usize(hasher, map.len());
    for (k, v) in map {
        hash_str(hasher, k);
        hash_str(hasher, v);
    }
}

fn hash_quarantine_entry_state(hasher: &mut Blake3Hasher, state: &ModQuarantineEntryState) {
    hash_str(hasher, &state.entry_id);
    hash_str(hasher, &state.mod_id);
    hash_set(hasher, &state.affected_versions);
    hash_str(hasher, state.status.as_str());
    hash_str(hasher, state.severity.as_str());
    hash_str(hasher, state.reason_kind.as_str());
    hash_str(hasher, &state.reason_detail);
    hash_str(hasher, &state.reported_by);
    hash_bool(hasher, state.locked);
    hash_set(hasher, &state.tags);
    hash_map(hasher, &state.metadata);
}

fn hash_blocklist_rule_state(hasher: &mut Blake3Hasher, state: &ModBlocklistRuleState) {
    hash_str(hasher, &state.rule_id);
    hash_str(hasher, state.scope.as_str());
    hash_str(hasher, &state.target_value);
    hash_str(hasher, state.enforcement.as_str());
    hash_str(hasher, &state.reason);
    hash_str(hasher, &state.issued_by);
    hash_bool(hasher, state.permanent);
    hash_set(hasher, &state.tags);
    hash_map(hasher, &state.metadata);
}

fn hash_item_input(hasher: &mut Blake3Hasher, item: &ModQuarantineDeltaItemInput) {
    hash_str(hasher, &item.item_id);
    hash_str(hasher, item.item_kind.as_str());
    hash_str(hasher, item.op_kind.as_str());
    hash_str(hasher, &item.target_id);
    hash_str(hasher, &item.mod_id);
    match &item.before_entry {
        Some(e) => {
            hash_bool(hasher, true);
            hash_quarantine_entry_state(hasher, e);
        }
        None => hash_bool(hasher, false),
    }
    match &item.after_entry {
        Some(e) => {
            hash_bool(hasher, true);
            hash_quarantine_entry_state(hasher, e);
        }
        None => hash_bool(hasher, false),
    }
    match &item.before_rule {
        Some(r) => {
            hash_bool(hasher, true);
            hash_blocklist_rule_state(hasher, r);
        }
        None => hash_bool(hasher, false),
    }
    match &item.after_rule {
        Some(r) => {
            hash_bool(hasher, true);
            hash_blocklist_rule_state(hasher, r);
        }
        None => hash_bool(hasher, false),
    }
    hash_bool(hasher, item.protected_rule_referenced_exists);
    hash_bool(hasher, item.override_approved);
    hash_bool(hasher, item.requires_approval_token);
    hash_opt_str(hasher, item.approval_token.as_deref());
    hash_str(hasher, &item.reason);
}

/// 计算补丁批次的内层载荷域分离 BLAKE3 摘要（对 `items`、`approval_notes` 乱序无关）。
#[must_use]
pub fn compute_mod_quarantine_delta_payload_blake3_hex(
    input: &ModQuarantineDeltaPatchBatchInput,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN);
    hash_u32(&mut hasher, input.schema_version);
    hash_str(&mut hasher, &input.patch_id);
    hash_u64(&mut hasher, input.sequence);
    hash_str(&mut hasher, &input.workspace_id);
    hash_u64(&mut hasher, input.base_revision);
    hash_u64(&mut hasher, input.target_revision);
    hash_u64(&mut hasher, input.base_policy_epoch);
    hash_u64(&mut hasher, input.target_policy_epoch);
    hash_str(&mut hasher, &input.base_snapshot_blake3_hex);
    hash_str(&mut hasher, &input.target_snapshot_blake3_hex);
    hash_opt_str(&mut hasher, input.previous_snapshot_blake3_hex.as_deref());
    hash_str(&mut hasher, &input.author);
    hash_str(&mut hasher, &input.reason);
    hash_opt_str(&mut hasher, input.approval_token.as_deref());

    let canonical_notes: BTreeSet<&str> = input.approval_notes.iter().map(String::as_str).collect();
    hash_usize(&mut hasher, canonical_notes.len());
    for note in canonical_notes {
        hash_str(&mut hasher, note);
    }

    let mut canonical_items: BTreeMap<&str, &ModQuarantineDeltaItemInput> = BTreeMap::new();
    for item in &input.items {
        canonical_items.insert(item.item_id.as_str(), item);
    }
    hash_usize(&mut hasher, canonical_items.len());
    for item in canonical_items.values() {
        hash_item_input(&mut hasher, item);
    }

    hash_to_hex(&hasher.finalize())
}

/// 计算补丁批次的外层内容域分离 BLAKE3 摘要（绑定内层载荷摘要与审批策略元数据）。
#[must_use]
pub fn compute_mod_quarantine_delta_content_blake3_hex(
    input: &ModQuarantineDeltaPatchBatchInput,
    payload_blake3_hex: &str,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_CONTENT_DIGEST_DOMAIN);
    hash_u32(&mut hasher, input.schema_version);
    hash_str(&mut hasher, &input.patch_id);
    hash_str(&mut hasher, payload_blake3_hex);
    let p = &input.approval_policy;
    hash_bool(&mut hasher, p.allow_locked_quarantine_mutation);
    hash_set(&mut hasher, &p.approved_locked_entry_ids);
    hash_bool(&mut hasher, p.allow_permanent_blocklist_relaxation);
    hash_set(&mut hasher, &p.approved_permanent_rule_ids);
    hash_bool(&mut hasher, p.allow_protected_rule_policy_change);
    hash_bool(&mut hasher, p.allow_policy_epoch_regression);
    hash_bool(&mut hasher, p.allow_core_mod_quarantine);
    hash_bool(&mut hasher, p.allow_status_regression);
    hash_set(&mut hasher, &p.core_mod_ids);
    hash_set(&mut hasher, &p.protected_rule_ids);
    hash_set(&mut hasher, &p.known_blocklist_rule_ids);
    hash_to_hex(&hasher.finalize())
}

/// 计算单条两阶段审查确认 BLAKE3 令牌。
#[must_use]
pub fn compute_mod_quarantine_delta_decision_token(
    patch_id: &str,
    item_id: &str,
    item_digest_blake3: &str,
    verdict: ModQuarantineReviewVerdict,
    actor: &str,
    note: &str,
    view_revision: u64,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_TOKEN_DOMAIN);
    hash_str(&mut hasher, patch_id);
    hash_str(&mut hasher, item_id);
    hash_str(&mut hasher, item_digest_blake3);
    hash_str(&mut hasher, verdict.as_str());
    hash_str(&mut hasher, actor);
    hash_str(&mut hasher, note);
    hash_u64(&mut hasher, view_revision);
    hash_to_hex(&hasher.finalize())
}

/// 计算批次级两阶段审查确认 BLAKE3 令牌。
#[must_use]
pub fn compute_mod_quarantine_delta_batch_token(
    patch_id: &str,
    batch_digest_blake3: &str,
    verdict: ModQuarantineReviewVerdict,
    actor: &str,
    note: &str,
    view_revision: u64,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_BATCH_TOKEN_DOMAIN);
    hash_str(&mut hasher, patch_id);
    hash_str(&mut hasher, batch_digest_blake3);
    hash_str(&mut hasher, verdict.as_str());
    hash_str(&mut hasher, actor);
    hash_str(&mut hasher, note);
    hash_u64(&mut hasher, view_revision);
    hash_to_hex(&hasher.finalize())
}

fn ratio_to_bps(numerator: usize, denominator: usize) -> u16 {
    if denominator == 0 {
        return 0;
    }
    let scaled =
        (numerator as u128).saturating_mul(u128::from(MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE));
    let rounded = (scaled + (denominator as u128) / 2) / (denominator as u128);
    if rounded > u128::from(MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE) {
        MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE
    } else {
        rounded as u16
    }
}

fn join_set(set: &BTreeSet<String>) -> String {
    let mut out = String::new();
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(item);
    }
    out
}

fn join_map(map: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

fn push_diff_line(
    lines: &mut Vec<ModQuarantineDiffLineView>,
    field: &str,
    before: Option<String>,
    after: Option<String>,
) {
    match (before, after) {
        (None, Some(a)) => lines.push(ModQuarantineDiffLineView {
            field: field.to_owned(),
            kind: ModQuarantineDiffLineKind::Added,
            before: String::new(),
            after: a,
        }),
        (Some(b), None) => lines.push(ModQuarantineDiffLineView {
            field: field.to_owned(),
            kind: ModQuarantineDiffLineKind::Removed,
            before: b,
            after: String::new(),
        }),
        (Some(b), Some(a)) if b != a => lines.push(ModQuarantineDiffLineView {
            field: field.to_owned(),
            kind: ModQuarantineDiffLineKind::Modified,
            before: b,
            after: a,
        }),
        _ => {}
    }
}

fn build_forward_diff(item: &ModQuarantineDeltaItemInput) -> Vec<ModQuarantineDiffLineView> {
    let mut lines = Vec::new();
    match item.item_kind {
        ModQuarantineDeltaItemKind::QuarantineEntry => {
            let b = item.before_entry.as_ref();
            let a = item.after_entry.as_ref();
            push_diff_line(
                &mut lines,
                "mod_id",
                b.map(|e| e.mod_id.clone()),
                a.map(|e| e.mod_id.clone()),
            );
            push_diff_line(
                &mut lines,
                "affected_versions",
                b.map(|e| join_set(&e.affected_versions)),
                a.map(|e| join_set(&e.affected_versions)),
            );
            push_diff_line(
                &mut lines,
                "status",
                b.map(|e| e.status.as_str().to_owned()),
                a.map(|e| e.status.as_str().to_owned()),
            );
            push_diff_line(
                &mut lines,
                "severity",
                b.map(|e| e.severity.as_str().to_owned()),
                a.map(|e| e.severity.as_str().to_owned()),
            );
            push_diff_line(
                &mut lines,
                "reason_kind",
                b.map(|e| e.reason_kind.as_str().to_owned()),
                a.map(|e| e.reason_kind.as_str().to_owned()),
            );
            push_diff_line(
                &mut lines,
                "reason_detail",
                b.map(|e| e.reason_detail.clone()),
                a.map(|e| e.reason_detail.clone()),
            );
            push_diff_line(
                &mut lines,
                "reported_by",
                b.map(|e| e.reported_by.clone()),
                a.map(|e| e.reported_by.clone()),
            );
            push_diff_line(
                &mut lines,
                "locked",
                b.map(|e| e.locked.to_string()),
                a.map(|e| e.locked.to_string()),
            );
            push_diff_line(
                &mut lines,
                "tags",
                b.map(|e| join_set(&e.tags)),
                a.map(|e| join_set(&e.tags)),
            );
            push_diff_line(
                &mut lines,
                "metadata",
                b.map(|e| join_map(&e.metadata)),
                a.map(|e| join_map(&e.metadata)),
            );
        }
        ModQuarantineDeltaItemKind::BlocklistRule => {
            let b = item.before_rule.as_ref();
            let a = item.after_rule.as_ref();
            push_diff_line(
                &mut lines,
                "scope",
                b.map(|r| r.scope.as_str().to_owned()),
                a.map(|r| r.scope.as_str().to_owned()),
            );
            push_diff_line(
                &mut lines,
                "target_value",
                b.map(|r| r.target_value.clone()),
                a.map(|r| r.target_value.clone()),
            );
            push_diff_line(
                &mut lines,
                "enforcement",
                b.map(|r| r.enforcement.as_str().to_owned()),
                a.map(|r| r.enforcement.as_str().to_owned()),
            );
            push_diff_line(
                &mut lines,
                "reason",
                b.map(|r| r.reason.clone()),
                a.map(|r| r.reason.clone()),
            );
            push_diff_line(
                &mut lines,
                "issued_by",
                b.map(|r| r.issued_by.clone()),
                a.map(|r| r.issued_by.clone()),
            );
            push_diff_line(
                &mut lines,
                "permanent",
                b.map(|r| r.permanent.to_string()),
                a.map(|r| r.permanent.to_string()),
            );
            push_diff_line(
                &mut lines,
                "tags",
                b.map(|r| join_set(&r.tags)),
                a.map(|r| join_set(&r.tags)),
            );
            push_diff_line(
                &mut lines,
                "metadata",
                b.map(|r| join_map(&r.metadata)),
                a.map(|r| join_map(&r.metadata)),
            );
        }
        ModQuarantineDeltaItemKind::ProtectedRulePolicy => match item.op_kind {
            ModQuarantineDeltaOpKind::Add => push_diff_line(
                &mut lines,
                "protected_rule_id",
                None,
                Some(item.target_id.clone()),
            ),
            ModQuarantineDeltaOpKind::Remove => push_diff_line(
                &mut lines,
                "protected_rule_id",
                Some(item.target_id.clone()),
                None,
            ),
            ModQuarantineDeltaOpKind::Update => push_diff_line(
                &mut lines,
                "protected_rule_id",
                Some(item.target_id.clone()),
                Some(item.target_id.clone()),
            ),
        },
    }
    lines
}

fn build_rollback_preview(
    item: &ModQuarantineDeltaItemInput,
    forward_diff: &[ModQuarantineDiffLineView],
) -> ModQuarantineRollbackPreviewView {
    let inverse_op_kind = item.op_kind.inverse();
    let diff_lines: Vec<ModQuarantineDiffLineView> = forward_diff
        .iter()
        .map(|line| ModQuarantineDiffLineView {
            field: line.field.clone(),
            kind: line.kind.inverse(),
            before: line.after.clone(),
            after: line.before.clone(),
        })
        .collect();
    let summary = format!(
        "Rollback {} {} ({}) via {}",
        item.item_kind.as_str(),
        item.target_id,
        item.op_kind.as_str(),
        inverse_op_kind.as_str()
    );
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_str(&mut hasher, &item.item_id);
    hash_str(&mut hasher, &item.target_id);
    hash_str(&mut hasher, inverse_op_kind.as_str());
    hash_str(&mut hasher, &summary);
    hash_usize(&mut hasher, diff_lines.len());
    for line in &diff_lines {
        hash_str(&mut hasher, &line.field);
        hash_str(&mut hasher, line.kind.as_str());
        hash_str(&mut hasher, &line.before);
        hash_str(&mut hasher, &line.after);
    }
    let diff_digest_blake3 = hash_to_hex(&hasher.finalize());
    ModQuarantineRollbackPreviewView {
        item_id: item.item_id.clone(),
        target_id: item.target_id.clone(),
        inverse_op_kind,
        summary,
        diff_lines,
        diff_digest_blake3,
    }
}

fn make_flag(kind: ModQuarantineRiskKind, message: String) -> ModQuarantineRiskFlagView {
    ModQuarantineRiskFlagView {
        kind,
        level: kind.default_level(),
        code: kind.code().to_owned(),
        message,
    }
}

fn has_non_empty_token(token: Option<&str>) -> bool {
    token.is_some_and(|t| !t.trim().is_empty())
}

fn diagnose_batch(
    input: &ModQuarantineDeltaPatchBatchInput,
) -> (bool, bool, Vec<ModQuarantineRiskFlagView>) {
    let mut flags = Vec::new();

    if !is_valid_quarantine_digest_hex(&input.base_snapshot_blake3_hex) {
        flags.push(make_flag(
            ModQuarantineRiskKind::InvalidDigestFormat,
            "base_snapshot_blake3_hex is not a valid 64-char lowercase hex digest".to_owned(),
        ));
    }
    if !is_valid_quarantine_digest_hex(&input.target_snapshot_blake3_hex) {
        flags.push(make_flag(
            ModQuarantineRiskKind::InvalidDigestFormat,
            "target_snapshot_blake3_hex is not a valid 64-char lowercase hex digest".to_owned(),
        ));
    }
    if let Some(prev) = input.previous_snapshot_blake3_hex.as_deref()
        && !is_valid_quarantine_digest_hex(prev)
    {
        flags.push(make_flag(
            ModQuarantineRiskKind::InvalidDigestFormat,
            "previous_snapshot_blake3_hex is not a valid 64-char lowercase hex digest".to_owned(),
        ));
    }

    let payload_format_ok = is_valid_quarantine_digest_hex(&input.payload_blake3_hex);
    if !payload_format_ok {
        flags.push(make_flag(
            ModQuarantineRiskKind::InvalidDigestFormat,
            "payload_blake3_hex is not a valid 64-char lowercase hex digest".to_owned(),
        ));
    }
    let content_format_ok = is_valid_quarantine_digest_hex(&input.content_blake3_hex);
    if !content_format_ok {
        flags.push(make_flag(
            ModQuarantineRiskKind::InvalidDigestFormat,
            "content_blake3_hex is not a valid 64-char lowercase hex digest".to_owned(),
        ));
    }

    let expected_payload = compute_mod_quarantine_delta_payload_blake3_hex(input);
    let payload_digest_valid = payload_format_ok && input.payload_blake3_hex == expected_payload;
    if payload_format_ok && !payload_digest_valid {
        flags.push(make_flag(
            ModQuarantineRiskKind::PayloadDigestMismatch,
            format!(
                "payload_blake3_hex mismatch (expected {expected_payload}, got {})",
                input.payload_blake3_hex
            ),
        ));
    }

    let expected_content =
        compute_mod_quarantine_delta_content_blake3_hex(input, &input.payload_blake3_hex);
    let content_digest_valid =
        payload_digest_valid && content_format_ok && input.content_blake3_hex == expected_content;
    if content_format_ok && input.content_blake3_hex != expected_content {
        flags.push(make_flag(
            ModQuarantineRiskKind::ContentDigestMismatch,
            format!(
                "content_blake3_hex mismatch (expected {expected_content}, got {})",
                input.content_blake3_hex
            ),
        ));
    }

    if let Some(expected_base_snap) = input.expected_base_snapshot_blake3_hex.as_deref()
        && expected_base_snap != input.base_snapshot_blake3_hex
    {
        flags.push(make_flag(
            ModQuarantineRiskKind::BaselineDrift,
            format!(
                "base_snapshot_blake3_hex drift (expected {expected_base_snap}, got {})",
                input.base_snapshot_blake3_hex
            ),
        ));
    }
    if let Some(expected_base_rev) = input.expected_base_revision
        && expected_base_rev != input.base_revision
    {
        flags.push(make_flag(
            ModQuarantineRiskKind::BaselineDrift,
            format!(
                "base_revision drift (expected {expected_base_rev}, got {})",
                input.base_revision
            ),
        ));
    }
    if let Some(expected_base_epoch) = input.expected_base_policy_epoch
        && expected_base_epoch != input.base_policy_epoch
    {
        flags.push(make_flag(
            ModQuarantineRiskKind::BaselineDrift,
            format!(
                "base_policy_epoch drift (expected {expected_base_epoch}, got {})",
                input.base_policy_epoch
            ),
        ));
    }

    if input.target_revision <= input.base_revision {
        flags.push(make_flag(
            ModQuarantineRiskKind::RevisionRegression,
            format!(
                "target_revision ({}) must be strictly greater than base_revision ({})",
                input.target_revision, input.base_revision
            ),
        ));
    }

    if input.target_policy_epoch < input.base_policy_epoch
        && !input.approval_policy.allow_policy_epoch_regression
    {
        flags.push(make_flag(
            ModQuarantineRiskKind::PolicyEpochRegression,
            format!(
                "target_policy_epoch ({}) regresses below base_policy_epoch ({})",
                input.target_policy_epoch, input.base_policy_epoch
            ),
        ));
    }

    flags.sort_by(|a, b| {
        b.level
            .cmp(&a.level)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });

    (payload_digest_valid, content_digest_valid, flags)
}

fn diagnose_item(
    item: &ModQuarantineDeltaItemInput,
    batch: &ModQuarantineDeltaPatchBatchInput,
    forward_diff: &[ModQuarantineDiffLineView],
) -> Vec<ModQuarantineRiskFlagView> {
    let mut flags = Vec::new();
    let policy = &batch.approval_policy;

    if forward_diff.is_empty() {
        flags.push(make_flag(
            ModQuarantineRiskKind::NoopDeltaEntry,
            format!("item '{}' has no effective field changes", item.item_id),
        ));
    }

    let effective_token_present = has_non_empty_token(item.approval_token.as_deref())
        || has_non_empty_token(batch.approval_token.as_deref());
    if item.requires_approval_token && !effective_token_present {
        flags.push(make_flag(
            ModQuarantineRiskKind::MissingApprovalToken,
            format!(
                "item '{}' requires a non-empty approval token",
                item.item_id
            ),
        ));
    }

    match item.item_kind {
        ModQuarantineDeltaItemKind::QuarantineEntry => {
            let before_locked = item.before_entry.as_ref().is_some_and(|e| e.locked);
            let is_locked_approved = item.override_approved
                || policy.allow_locked_quarantine_mutation
                || policy.approved_locked_entry_ids.contains(&item.target_id);
            if before_locked
                && matches!(
                    item.op_kind,
                    ModQuarantineDeltaOpKind::Update | ModQuarantineDeltaOpKind::Remove
                )
                && !is_locked_approved
            {
                flags.push(make_flag(
                    ModQuarantineRiskKind::UnauthorizedLockedEntryMutation,
                    format!(
                        "locked quarantine entry '{}' cannot be modified or removed without approval",
                        item.target_id
                    ),
                ));
            }

            if let (Some(b), Some(a)) = (item.before_entry.as_ref(), item.after_entry.as_ref())
                && ModQuarantineStatus::is_illegal_regression(b.status, a.status)
                && !policy.allow_status_regression
                && !item.override_approved
            {
                flags.push(make_flag(
                    ModQuarantineRiskKind::IllegalStatusRegression,
                    format!(
                        "quarantine entry '{}' illegal status regression: {} -> {}",
                        item.target_id,
                        b.status.as_str(),
                        a.status.as_str()
                    ),
                ));
            }

            let effective_mod_id = item
                .after_entry
                .as_ref()
                .map(|e| e.mod_id.as_str())
                .or_else(|| item.before_entry.as_ref().map(|e| e.mod_id.as_str()))
                .unwrap_or(item.mod_id.as_str());
            let putting_in_quarantine = item.after_entry.as_ref().is_some_and(|e| {
                matches!(
                    e.status,
                    ModQuarantineStatus::Active
                        | ModQuarantineStatus::UnderReview
                        | ModQuarantineStatus::EscalatedToBlocklist
                )
            });
            if putting_in_quarantine
                && policy.core_mod_ids.contains(effective_mod_id)
                && !policy.allow_core_mod_quarantine
                && !item.override_approved
            {
                flags.push(make_flag(
                    ModQuarantineRiskKind::CoreModMisQuarantine,
                    format!(
                        "core mod '{effective_mod_id}' cannot be quarantined without core-mod override"
                    ),
                ));
            }

            if let Some(after) = item.after_entry.as_ref()
                && matches!(
                    after.severity,
                    ModQuarantineSeverity::High | ModQuarantineSeverity::Critical
                )
            {
                flags.push(make_flag(
                    ModQuarantineRiskKind::HighSeverityEscalation,
                    format!(
                        "quarantine entry '{}' carries {} severity",
                        item.target_id,
                        after.severity.as_str()
                    ),
                ));
            }
        }
        ModQuarantineDeltaItemKind::BlocklistRule => {
            let before_perm = item.before_rule.as_ref().is_some_and(|r| r.permanent);
            let is_protected = policy.protected_rule_ids.contains(&item.target_id);
            let is_perm_approved = item.override_approved
                || policy.allow_permanent_blocklist_relaxation
                || policy.approved_permanent_rule_ids.contains(&item.target_id);

            let relaxed_or_removed = match item.op_kind {
                ModQuarantineDeltaOpKind::Remove => before_perm || is_protected,
                ModQuarantineDeltaOpKind::Update => {
                    if let (Some(b), Some(a)) =
                        (item.before_rule.as_ref(), item.after_rule.as_ref())
                    {
                        let lowered_enforcement =
                            a.enforcement.strictness_rank() < b.enforcement.strictness_rank();
                        let cleared_permanent = b.permanent && !a.permanent;
                        (before_perm || is_protected) && (lowered_enforcement || cleared_permanent)
                    } else {
                        false
                    }
                }
                ModQuarantineDeltaOpKind::Add => false,
            };

            if relaxed_or_removed && !is_perm_approved {
                flags.push(make_flag(
                    ModQuarantineRiskKind::UnauthorizedPermanentRuleRelaxation,
                    format!(
                        "permanent/protected blocklist rule '{}' cannot be relaxed or removed without approval",
                        item.target_id
                    ),
                ));
            }

            if let Some(after) = item.after_rule.as_ref()
                && after.scope == ModBlocklistScope::ModId
                && policy.core_mod_ids.contains(&after.target_value)
                && !policy.allow_core_mod_quarantine
                && !item.override_approved
            {
                flags.push(make_flag(
                    ModQuarantineRiskKind::CoreModMisQuarantine,
                    format!(
                        "core mod '{}' cannot be targeted by blocklist rule '{}' without override",
                        after.target_value, item.target_id
                    ),
                ));
            }
        }
        ModQuarantineDeltaItemKind::ProtectedRulePolicy => {
            if !policy.allow_protected_rule_policy_change && !item.override_approved {
                flags.push(make_flag(
                    ModQuarantineRiskKind::ProtectedRulePolicyTampering,
                    format!(
                        "protected rule policy change for '{}' is not authorized",
                        item.target_id
                    ),
                ));
            }
            if item.op_kind == ModQuarantineDeltaOpKind::Add {
                let exists_in_known = policy.known_blocklist_rule_ids.is_empty()
                    || policy.known_blocklist_rule_ids.contains(&item.target_id);
                if !item.protected_rule_referenced_exists || !exists_in_known {
                    flags.push(make_flag(
                        ModQuarantineRiskKind::DanglingProtectedRuleReference,
                        format!(
                            "protected rule '{}' references a non-existent blocklist rule",
                            item.target_id
                        ),
                    ));
                }
            }
        }
    }

    flags.sort_by(|a, b| {
        b.level
            .cmp(&a.level)
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });
    flags
}

fn compute_item_risk_score_bps(
    flags: &[ModQuarantineRiskFlagView],
    severity: Option<ModQuarantineSeverity>,
) -> u16 {
    let mut score: u32 = severity.map_or(0, |s| u32::from(s.weight_bps()) / 4);
    for flag in flags {
        let delta: u32 = match flag.level {
            ModQuarantinePolicyViolationLevel::Blocking => 4_000,
            ModQuarantinePolicyViolationLevel::Warning => 1_500,
            ModQuarantinePolicyViolationLevel::Info => 250,
        };
        score = score.saturating_add(delta);
    }
    let cap = u32::from(MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE);
    score.min(cap) as u16
}

fn compute_item_digest(item: &ModQuarantineDeltaItemView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_ITEM_DIGEST_DOMAIN);
    hash_str(&mut hasher, &item.item_id);
    hash_str(&mut hasher, item.item_kind.as_str());
    hash_str(&mut hasher, item.op_kind.as_str());
    hash_str(&mut hasher, &item.target_id);
    hash_str(&mut hasher, &item.mod_id);
    hash_opt_str(&mut hasher, item.quarantine_status.map(|s| s.as_str()));
    hash_opt_str(
        &mut hasher,
        item.before_quarantine_status.map(|s| s.as_str()),
    );
    hash_opt_str(&mut hasher, item.severity.map(|s| s.as_str()));
    hash_opt_str(&mut hasher, item.reason_kind.map(|r| r.as_str()));
    hash_opt_str(&mut hasher, item.blocklist_scope.map(|s| s.as_str()));
    hash_opt_str(&mut hasher, item.blocklist_enforcement.map(|e| e.as_str()));
    hash_opt_str(
        &mut hasher,
        item.before_blocklist_enforcement.map(|e| e.as_str()),
    );
    hash_bool(&mut hasher, item.locked);
    hash_bool(&mut hasher, item.permanent);
    hash_bool(&mut hasher, item.protected_rule);
    hash_bool(&mut hasher, item.override_approved);
    hash_u16(&mut hasher, item.risk_score_bps);
    hash_usize(&mut hasher, item.risk_flags.len());
    for flag in &item.risk_flags {
        hash_str(&mut hasher, flag.kind.as_str());
        hash_str(&mut hasher, flag.level.as_str());
        hash_str(&mut hasher, &flag.code);
        hash_str(&mut hasher, &flag.message);
    }
    hash_usize(&mut hasher, item.forward_diff.len());
    for line in &item.forward_diff {
        hash_str(&mut hasher, &line.field);
        hash_str(&mut hasher, line.kind.as_str());
        hash_str(&mut hasher, &line.before);
        hash_str(&mut hasher, &line.after);
    }
    hash_str(&mut hasher, &item.rollback_preview.diff_digest_blake3);
    hash_set(&mut hasher, &item.tags);
    hash_str(&mut hasher, &item.reason);
    hash_to_hex(&hasher.finalize())
}

fn compute_batch_digest(
    summary: &ModQuarantineDeltaBatchSummaryView,
    items: &BTreeMap<String, ModQuarantineDeltaItemView>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_BATCH_DIGEST_DOMAIN);
    hash_str(&mut hasher, &summary.patch_id);
    hash_u64(&mut hasher, summary.sequence);
    hash_str(&mut hasher, &summary.workspace_id);
    hash_u64(&mut hasher, summary.base_revision);
    hash_u64(&mut hasher, summary.target_revision);
    hash_u64(&mut hasher, summary.base_policy_epoch);
    hash_u64(&mut hasher, summary.target_policy_epoch);
    hash_str(&mut hasher, &summary.author);
    hash_str(&mut hasher, &summary.reason);
    hash_bool(&mut hasher, summary.payload_digest_valid);
    hash_bool(&mut hasher, summary.content_digest_valid);
    hash_usize(&mut hasher, summary.batch_risk_flags.len());
    for flag in &summary.batch_risk_flags {
        hash_str(&mut hasher, flag.kind.as_str());
        hash_str(&mut hasher, flag.level.as_str());
        hash_str(&mut hasher, &flag.code);
        hash_str(&mut hasher, &flag.message);
    }
    hash_usize(&mut hasher, items.len());
    for (id, item) in items {
        hash_str(&mut hasher, id);
        hash_str(&mut hasher, &item.item_digest_blake3);
    }
    hash_to_hex(&hasher.finalize())
}

fn hash_decision_state(hasher: &mut Blake3Hasher, state: &ModQuarantineDeltaDecisionStateView) {
    hash_str(hasher, &state.target_id);
    hash_bool(hasher, state.is_batch);
    hash_str(hasher, state.phase.as_str());
    hash_opt_str(hasher, state.pending_verdict.map(|v| v.as_str()));
    hash_opt_str(hasher, state.pending_token.as_deref());
    hash_opt_u64(hasher, state.pending_view_revision);
    hash_opt_str(hasher, state.committed_verdict.map(|v| v.as_str()));
    hash_opt_str(hasher, state.committed_token.as_deref());
    hash_str(hasher, &state.actor);
    hash_str(hasher, &state.note);
}

fn hash_item_view_for_snapshot(hasher: &mut Blake3Hasher, item: &ModQuarantineDeltaItemView) {
    hash_str(hasher, &item.item_id);
    hash_str(hasher, item.item_kind.as_str());
    hash_str(hasher, item.op_kind.as_str());
    hash_str(hasher, &item.target_id);
    hash_str(hasher, &item.mod_id);
    hash_opt_str(hasher, item.quarantine_status.map(|s| s.as_str()));
    hash_opt_str(hasher, item.before_quarantine_status.map(|s| s.as_str()));
    hash_opt_str(hasher, item.severity.map(|s| s.as_str()));
    hash_opt_str(hasher, item.reason_kind.map(|r| r.as_str()));
    hash_opt_str(hasher, item.blocklist_scope.map(|s| s.as_str()));
    hash_opt_str(hasher, item.blocklist_enforcement.map(|e| e.as_str()));
    hash_opt_str(
        hasher,
        item.before_blocklist_enforcement.map(|e| e.as_str()),
    );
    hash_bool(hasher, item.locked);
    hash_bool(hasher, item.permanent);
    hash_bool(hasher, item.protected_rule);
    hash_bool(hasher, item.override_approved);
    hash_opt_str(hasher, item.highest_violation_level.map(|l| l.as_str()));
    hash_usize(hasher, item.blocking_count);
    hash_usize(hasher, item.warning_count);
    hash_usize(hasher, item.info_count);
    hash_u16(hasher, item.risk_score_bps);
    hash_usize(hasher, item.risk_flags.len());
    for flag in &item.risk_flags {
        hash_str(hasher, flag.kind.as_str());
        hash_str(hasher, flag.level.as_str());
        hash_str(hasher, &flag.code);
        hash_str(hasher, &flag.message);
    }
    hash_usize(hasher, item.forward_diff.len());
    for line in &item.forward_diff {
        hash_str(hasher, &line.field);
        hash_str(hasher, line.kind.as_str());
        hash_str(hasher, &line.before);
        hash_str(hasher, &line.after);
    }
    hash_str(hasher, &item.rollback_preview.item_id);
    hash_str(hasher, &item.rollback_preview.target_id);
    hash_str(hasher, item.rollback_preview.inverse_op_kind.as_str());
    hash_str(hasher, &item.rollback_preview.summary);
    hash_usize(hasher, item.rollback_preview.diff_lines.len());
    for line in &item.rollback_preview.diff_lines {
        hash_str(hasher, &line.field);
        hash_str(hasher, line.kind.as_str());
        hash_str(hasher, &line.before);
        hash_str(hasher, &line.after);
    }
    hash_str(hasher, &item.rollback_preview.diff_digest_blake3);
    hash_str(hasher, item.review_status.as_str());
    hash_opt_str(hasher, item.pending_verdict.map(|v| v.as_str()));
    hash_opt_str(hasher, item.committed_verdict.map(|v| v.as_str()));
    hash_set(hasher, &item.tags);
    hash_str(hasher, &item.reason);
    hash_str(hasher, &item.item_digest_blake3);
}

/// 计算完整视图快照防篡改 BLAKE3 摘要。
#[must_use]
pub fn compute_mod_quarantine_delta_view_digest(view: &ModQuarantineDeltaPatchView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_VIEW_DIGEST_DOMAIN);
    hash_u32(&mut hasher, view.schema_version);
    hash_u64(&mut hasher, view.view_revision);
    hash_str(&mut hasher, &view.state_digest_blake3);

    let s = &view.batch_summary;
    hash_str(&mut hasher, &s.patch_id);
    hash_u64(&mut hasher, s.sequence);
    hash_str(&mut hasher, &s.workspace_id);
    hash_u64(&mut hasher, s.base_revision);
    hash_u64(&mut hasher, s.target_revision);
    hash_u64(&mut hasher, s.base_policy_epoch);
    hash_u64(&mut hasher, s.target_policy_epoch);
    hash_str(&mut hasher, &s.author);
    hash_str(&mut hasher, &s.reason);
    hash_bool(&mut hasher, s.payload_digest_valid);
    hash_bool(&mut hasher, s.content_digest_valid);
    hash_usize(&mut hasher, s.batch_risk_flags.len());
    for flag in &s.batch_risk_flags {
        hash_str(&mut hasher, flag.kind.as_str());
        hash_str(&mut hasher, flag.level.as_str());
        hash_str(&mut hasher, &flag.code);
        hash_str(&mut hasher, &flag.message);
    }
    hash_usize(&mut hasher, s.total_items);
    hash_usize(&mut hasher, s.quarantine_item_count);
    hash_usize(&mut hasher, s.blocklist_item_count);
    hash_usize(&mut hasher, s.protected_policy_item_count);
    hash_usize(&mut hasher, s.blocking_item_count);
    hash_usize(&mut hasher, s.warning_item_count);
    hash_usize(&mut hasher, s.clean_item_count);
    hash_usize(&mut hasher, s.approved_item_count);
    hash_usize(&mut hasher, s.rejected_item_count);
    hash_usize(&mut hasher, s.deferred_item_count);
    hash_usize(&mut hasher, s.pending_item_count);
    hash_u16(&mut hasher, s.blocking_ratio_bps);
    hash_u16(&mut hasher, s.reviewed_ratio_bps);
    hash_u16(&mut hasher, s.aggregate_risk_score_bps);
    hash_str(&mut hasher, s.batch_review_status.as_str());
    hash_str(&mut hasher, &s.batch_digest_blake3);

    hash_str(&mut hasher, view.sort_order.as_str());
    hash_usize(&mut hasher, view.page);
    hash_usize(&mut hasher, view.page_size);
    hash_usize(&mut hasher, view.total_filtered_items);
    hash_usize(&mut hasher, view.total_pages);
    hash_usize(&mut hasher, view.items.len());
    for item in &view.items {
        hash_item_view_for_snapshot(&mut hasher, item);
    }
    hash_usize(&mut hasher, view.item_decisions.len());
    for (k, v) in &view.item_decisions {
        hash_str(&mut hasher, k);
        hash_decision_state(&mut hasher, v);
    }
    hash_decision_state(&mut hasher, &view.batch_decision);
    hash_usize(&mut hasher, view.annotations.len());
    for ann in &view.annotations {
        hash_str(&mut hasher, &ann.annotation_id);
        hash_opt_str(&mut hasher, ann.target_item_id.as_deref());
        hash_str(&mut hasher, &ann.author);
        hash_str(&mut hasher, &ann.body);
        hash_u64(&mut hasher, ann.revision);
    }

    hash_to_hex(&hasher.finalize())
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len())
        .any(|window| window.eq_ignore_ascii_case(n))
}

fn eq_ascii_case_insensitive(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn decision_to_review_status(
    decision: &ModQuarantineDeltaDecisionStateView,
) -> ModQuarantineReviewStatus {
    match decision.phase {
        ModQuarantineReviewPhase::Idle => ModQuarantineReviewStatus::Pending,
        ModQuarantineReviewPhase::AwaitingConfirm => ModQuarantineReviewStatus::PendingConfirm,
        ModQuarantineReviewPhase::Committed => match decision.committed_verdict {
            Some(ModQuarantineReviewVerdict::Approve) => ModQuarantineReviewStatus::Approved,
            Some(ModQuarantineReviewVerdict::Reject) => ModQuarantineReviewStatus::Rejected,
            Some(ModQuarantineReviewVerdict::Defer) => ModQuarantineReviewStatus::Deferred,
            None => ModQuarantineReviewStatus::Pending,
        },
    }
}

/// 无头 Mod 隔离区增量补丁审查视图模型。
#[derive(Debug, Clone)]
pub struct ModQuarantineDeltaPatchViewModel {
    view_revision: u64,
    batch_summary_base: ModQuarantineDeltaBatchSummaryView,
    items: BTreeMap<String, ModQuarantineDeltaItemView>,
    filter: ModQuarantineDeltaFilter,
    sort_order: ModQuarantineDeltaSortOrder,
    pagination: ModQuarantineDeltaPagination,
    item_decisions: BTreeMap<String, ModQuarantineDeltaDecisionStateView>,
    batch_decision: ModQuarantineDeltaDecisionStateView,
    annotations: BTreeMap<String, ModQuarantineDeltaAnnotationView>,
}

impl ModQuarantineDeltaPatchViewModel {
    /// 从只读补丁批次输入构建视图模型（输入条目乱序无关）。
    #[must_use]
    pub fn from_batch(input: &ModQuarantineDeltaPatchBatchInput) -> Self {
        let (payload_digest_valid, content_digest_valid, batch_risk_flags) = diagnose_batch(input);
        let mut items = BTreeMap::new();
        let mut item_decisions = BTreeMap::new();

        for raw_item in &input.items {
            let forward_diff = build_forward_diff(raw_item);
            let rollback_preview = build_rollback_preview(raw_item, &forward_diff);
            let risk_flags = diagnose_item(raw_item, input, &forward_diff);

            let mut blocking_count = 0usize;
            let mut warning_count = 0usize;
            let mut info_count = 0usize;
            let mut highest_violation_level: Option<ModQuarantinePolicyViolationLevel> = None;

            for flag in &risk_flags {
                match flag.level {
                    ModQuarantinePolicyViolationLevel::Blocking => blocking_count += 1,
                    ModQuarantinePolicyViolationLevel::Warning => warning_count += 1,
                    ModQuarantinePolicyViolationLevel::Info => info_count += 1,
                }
                highest_violation_level = Some(match highest_violation_level {
                    Some(prev) => prev.max(flag.level),
                    None => flag.level,
                });
            }

            let quarantine_status = raw_item
                .after_entry
                .as_ref()
                .map(|e| e.status)
                .or_else(|| raw_item.before_entry.as_ref().map(|e| e.status));
            let before_quarantine_status = raw_item.before_entry.as_ref().map(|e| e.status);
            let severity = raw_item
                .after_entry
                .as_ref()
                .map(|e| e.severity)
                .or_else(|| raw_item.before_entry.as_ref().map(|e| e.severity));
            let reason_kind = raw_item
                .after_entry
                .as_ref()
                .map(|e| e.reason_kind)
                .or_else(|| raw_item.before_entry.as_ref().map(|e| e.reason_kind));
            let blocklist_scope = raw_item
                .after_rule
                .as_ref()
                .map(|r| r.scope)
                .or_else(|| raw_item.before_rule.as_ref().map(|r| r.scope));
            let blocklist_enforcement = raw_item
                .after_rule
                .as_ref()
                .map(|r| r.enforcement)
                .or_else(|| raw_item.before_rule.as_ref().map(|r| r.enforcement));
            let before_blocklist_enforcement = raw_item.before_rule.as_ref().map(|r| r.enforcement);
            let locked = raw_item.before_entry.as_ref().is_some_and(|e| e.locked)
                || raw_item.after_entry.as_ref().is_some_and(|e| e.locked);
            let permanent = raw_item.before_rule.as_ref().is_some_and(|r| r.permanent)
                || raw_item.after_rule.as_ref().is_some_and(|r| r.permanent);
            let protected_rule = raw_item.item_kind
                == ModQuarantineDeltaItemKind::ProtectedRulePolicy
                || input
                    .approval_policy
                    .protected_rule_ids
                    .contains(&raw_item.target_id);

            let mut tags = BTreeSet::new();
            if let Some(e) = raw_item.before_entry.as_ref() {
                tags.extend(e.tags.iter().cloned());
            }
            if let Some(e) = raw_item.after_entry.as_ref() {
                tags.extend(e.tags.iter().cloned());
            }
            if let Some(r) = raw_item.before_rule.as_ref() {
                tags.extend(r.tags.iter().cloned());
            }
            if let Some(r) = raw_item.after_rule.as_ref() {
                tags.extend(r.tags.iter().cloned());
            }

            let risk_score_bps = compute_item_risk_score_bps(&risk_flags, severity);

            let mut item_view = ModQuarantineDeltaItemView {
                item_id: raw_item.item_id.clone(),
                item_kind: raw_item.item_kind,
                op_kind: raw_item.op_kind,
                target_id: raw_item.target_id.clone(),
                mod_id: raw_item.mod_id.clone(),
                quarantine_status,
                before_quarantine_status,
                severity,
                reason_kind,
                blocklist_scope,
                blocklist_enforcement,
                before_blocklist_enforcement,
                locked,
                permanent,
                protected_rule,
                override_approved: raw_item.override_approved,
                highest_violation_level,
                blocking_count,
                warning_count,
                info_count,
                risk_score_bps,
                risk_flags,
                forward_diff,
                rollback_preview,
                review_status: ModQuarantineReviewStatus::Pending,
                pending_verdict: None,
                committed_verdict: None,
                tags,
                reason: raw_item.reason.clone(),
                item_digest_blake3: String::new(),
            };
            item_view.item_digest_blake3 = compute_item_digest(&item_view);

            item_decisions.insert(
                raw_item.item_id.clone(),
                ModQuarantineDeltaDecisionStateView {
                    target_id: raw_item.item_id.clone(),
                    is_batch: false,
                    phase: ModQuarantineReviewPhase::Idle,
                    pending_verdict: None,
                    pending_token: None,
                    pending_view_revision: None,
                    committed_verdict: None,
                    committed_token: None,
                    actor: String::new(),
                    note: String::new(),
                },
            );
            items.insert(raw_item.item_id.clone(), item_view);
        }

        let total_items = items.len();
        let quarantine_item_count = items
            .values()
            .filter(|i| i.item_kind == ModQuarantineDeltaItemKind::QuarantineEntry)
            .count();
        let blocklist_item_count = items
            .values()
            .filter(|i| i.item_kind == ModQuarantineDeltaItemKind::BlocklistRule)
            .count();
        let protected_policy_item_count = items
            .values()
            .filter(|i| i.item_kind == ModQuarantineDeltaItemKind::ProtectedRulePolicy)
            .count();
        let blocking_item_count = items.values().filter(|i| i.blocking_count > 0).count();
        let warning_item_count = items
            .values()
            .filter(|i| i.blocking_count == 0 && i.warning_count > 0)
            .count();
        let clean_item_count = items
            .values()
            .filter(|i| i.blocking_count == 0 && i.warning_count == 0)
            .count();
        let blocking_ratio_bps = ratio_to_bps(blocking_item_count, total_items);

        let batch_blocking_bonus: u32 = batch_risk_flags
            .iter()
            .map(|f| match f.level {
                ModQuarantinePolicyViolationLevel::Blocking => 4_000u32,
                ModQuarantinePolicyViolationLevel::Warning => 1_500u32,
                ModQuarantinePolicyViolationLevel::Info => 250u32,
            })
            .sum();
        let avg_item_risk: u32 = if total_items == 0 {
            0
        } else {
            let sum: u32 = items.values().map(|i| u32::from(i.risk_score_bps)).sum();
            sum / (total_items as u32)
        };
        let aggregate_risk_score_bps = avg_item_risk
            .saturating_add(batch_blocking_bonus)
            .min(u32::from(MOD_QUARANTINE_DELTA_PATCH_BPS_SCALE))
            as u16;

        let mut batch_summary_base = ModQuarantineDeltaBatchSummaryView {
            patch_id: input.patch_id.clone(),
            sequence: input.sequence,
            workspace_id: input.workspace_id.clone(),
            base_revision: input.base_revision,
            target_revision: input.target_revision,
            base_policy_epoch: input.base_policy_epoch,
            target_policy_epoch: input.target_policy_epoch,
            author: input.author.clone(),
            reason: input.reason.clone(),
            payload_digest_valid,
            content_digest_valid,
            batch_risk_flags,
            total_items,
            quarantine_item_count,
            blocklist_item_count,
            protected_policy_item_count,
            blocking_item_count,
            warning_item_count,
            clean_item_count,
            approved_item_count: 0,
            rejected_item_count: 0,
            deferred_item_count: 0,
            pending_item_count: total_items,
            blocking_ratio_bps,
            reviewed_ratio_bps: 0,
            aggregate_risk_score_bps,
            batch_review_status: ModQuarantineReviewStatus::Pending,
            batch_digest_blake3: String::new(),
        };
        batch_summary_base.batch_digest_blake3 = compute_batch_digest(&batch_summary_base, &items);

        let batch_decision = ModQuarantineDeltaDecisionStateView {
            target_id: input.patch_id.clone(),
            is_batch: true,
            phase: ModQuarantineReviewPhase::Idle,
            pending_verdict: None,
            pending_token: None,
            pending_view_revision: None,
            committed_verdict: None,
            committed_token: None,
            actor: String::new(),
            note: String::new(),
        };

        Self {
            view_revision: 1,
            batch_summary_base,
            items,
            filter: ModQuarantineDeltaFilter::default(),
            sort_order: ModQuarantineDeltaSortOrder::ViolationLevelDesc,
            pagination: ModQuarantineDeltaPagination::default(),
            item_decisions,
            batch_decision,
            annotations: BTreeMap::new(),
        }
    }

    /// 返回当前乐观并发视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 返回当前筛选条件只读引用。
    #[must_use]
    pub const fn filter(&self) -> &ModQuarantineDeltaFilter {
        &self.filter
    }

    /// 返回当前排序方式。
    #[must_use]
    pub const fn sort_order(&self) -> ModQuarantineDeltaSortOrder {
        self.sort_order
    }

    /// 返回当前分页设置。
    #[must_use]
    pub const fn pagination(&self) -> ModQuarantineDeltaPagination {
        self.pagination
    }

    fn total_batch_blocking_count(&self) -> usize {
        let batch_blocking = self
            .batch_summary_base
            .batch_risk_flags
            .iter()
            .filter(|f| f.level == ModQuarantinePolicyViolationLevel::Blocking)
            .count();
        let item_blocking: usize = self.items.values().map(|i| i.blocking_count).sum();
        batch_blocking.saturating_add(item_blocking)
    }

    fn check_revision(&self, expected: u64) -> Result<(), ModQuarantineDeltaPatchError> {
        if expected != self.view_revision {
            return Err(ModQuarantineDeltaPatchError::RevisionConflict {
                expected,
                actual: self.view_revision,
            });
        }
        Ok(())
    }

    fn bump_revision(&mut self) -> u64 {
        self.view_revision = self.view_revision.saturating_add(1);
        self.view_revision
    }

    /// 执行视图动作并返回意图结果。
    pub fn dispatch(
        &mut self,
        action: ModQuarantineDeltaPatchAction,
    ) -> Result<ModQuarantineDeltaPatchActionOutcome, ModQuarantineDeltaPatchError> {
        match action {
            ModQuarantineDeltaPatchAction::SetFilter(filter) => {
                self.filter = filter;
                self.pagination.page = 0;
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: self.view_revision,
                    intents: vec![ModQuarantineDeltaPatchIntent::ViewUpdated {
                        view_revision: self.view_revision,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::ResetFilter => {
                self.filter = ModQuarantineDeltaFilter::default();
                self.pagination.page = 0;
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: self.view_revision,
                    intents: vec![ModQuarantineDeltaPatchIntent::ViewUpdated {
                        view_revision: self.view_revision,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::SetSortOrder(order) => {
                self.sort_order = order;
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: self.view_revision,
                    intents: vec![ModQuarantineDeltaPatchIntent::ViewUpdated {
                        view_revision: self.view_revision,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::SetPagination(pagination) => {
                self.pagination = ModQuarantineDeltaPagination {
                    page: pagination.page,
                    page_size: pagination
                        .page_size
                        .clamp(1, MOD_QUARANTINE_DELTA_PATCH_MAX_PAGE_SIZE),
                };
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: self.view_revision,
                    intents: vec![ModQuarantineDeltaPatchIntent::ViewUpdated {
                        view_revision: self.view_revision,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::RequestItemDecision {
                item_id,
                verdict,
                actor,
                note,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if actor.trim().is_empty() {
                    return Err(ModQuarantineDeltaPatchError::EmptyActor);
                }
                let item = self.items.get(&item_id).ok_or_else(|| {
                    ModQuarantineDeltaPatchError::ItemNotFound {
                        item_id: item_id.clone(),
                    }
                })?;
                if verdict == ModQuarantineReviewVerdict::Approve && item.blocking_count > 0 {
                    return Err(ModQuarantineDeltaPatchError::BlockingItemCannotBeApproved {
                        item_id,
                        blocking_count: item.blocking_count,
                    });
                }
                let item_digest = item.item_digest_blake3.clone();
                let next_rev = self.bump_revision();
                let token = compute_mod_quarantine_delta_decision_token(
                    &self.batch_summary_base.patch_id,
                    &item_id,
                    &item_digest,
                    verdict,
                    actor.trim(),
                    note.trim(),
                    next_rev,
                );
                if let Some(decision) = self.item_decisions.get_mut(&item_id) {
                    decision.phase = ModQuarantineReviewPhase::AwaitingConfirm;
                    decision.pending_verdict = Some(verdict);
                    decision.pending_token = Some(token.clone());
                    decision.pending_view_revision = Some(next_rev);
                    decision.actor = actor.trim().to_owned();
                    decision.note = note.trim().to_owned();
                }
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::ItemDecisionPending {
                        item_id,
                        verdict,
                        confirm_token: token,
                        view_revision: next_rev,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::ConfirmItemDecision {
                item_id,
                confirm_token,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                let item = self.items.get(&item_id).ok_or_else(|| {
                    ModQuarantineDeltaPatchError::ItemNotFound {
                        item_id: item_id.clone(),
                    }
                })?;
                let blocking_count = item.blocking_count;
                let decision = self.item_decisions.get(&item_id).ok_or_else(|| {
                    ModQuarantineDeltaPatchError::ItemNotFound {
                        item_id: item_id.clone(),
                    }
                })?;
                if decision.phase != ModQuarantineReviewPhase::AwaitingConfirm {
                    return Err(ModQuarantineDeltaPatchError::NoPendingDecision {
                        target: item_id,
                    });
                }
                let expected_token = decision.pending_token.as_deref().unwrap_or("");
                if confirm_token != expected_token {
                    return Err(ModQuarantineDeltaPatchError::InvalidConfirmToken {
                        expected: expected_token.to_owned(),
                        actual: confirm_token,
                    });
                }
                let verdict = decision.pending_verdict.ok_or_else(|| {
                    ModQuarantineDeltaPatchError::NoPendingDecision {
                        target: item_id.clone(),
                    }
                })?;
                if verdict == ModQuarantineReviewVerdict::Approve && blocking_count > 0 {
                    return Err(ModQuarantineDeltaPatchError::BlockingItemCannotBeApproved {
                        item_id,
                        blocking_count,
                    });
                }
                let next_rev = self.bump_revision();
                if let Some(d) = self.item_decisions.get_mut(&item_id) {
                    d.phase = ModQuarantineReviewPhase::Committed;
                    d.committed_verdict = Some(verdict);
                    d.committed_token = Some(confirm_token.clone());
                    d.pending_verdict = None;
                    d.pending_token = None;
                    d.pending_view_revision = None;
                }
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::ItemDecisionCommitted {
                        item_id,
                        verdict,
                        confirm_token,
                        view_revision: next_rev,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::CancelItemDecision {
                item_id,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                let decision = self.item_decisions.get(&item_id).ok_or_else(|| {
                    ModQuarantineDeltaPatchError::ItemNotFound {
                        item_id: item_id.clone(),
                    }
                })?;
                if decision.phase != ModQuarantineReviewPhase::AwaitingConfirm {
                    return Err(ModQuarantineDeltaPatchError::NoPendingDecision {
                        target: item_id,
                    });
                }
                let next_rev = self.bump_revision();
                if let Some(d) = self.item_decisions.get_mut(&item_id) {
                    d.phase = if d.committed_verdict.is_some() {
                        ModQuarantineReviewPhase::Committed
                    } else {
                        ModQuarantineReviewPhase::Idle
                    };
                    d.pending_verdict = None;
                    d.pending_token = None;
                    d.pending_view_revision = None;
                }
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::ItemDecisionCancelled {
                        item_id,
                        view_revision: next_rev,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::RequestBatchDecision {
                verdict,
                actor,
                note,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if actor.trim().is_empty() {
                    return Err(ModQuarantineDeltaPatchError::EmptyActor);
                }
                let total_blocking = self.total_batch_blocking_count();
                if verdict == ModQuarantineReviewVerdict::Approve && total_blocking > 0 {
                    return Err(
                        ModQuarantineDeltaPatchError::BlockingBatchCannotBeApproved {
                            patch_id: self.batch_summary_base.patch_id.clone(),
                            blocking_count: total_blocking,
                        },
                    );
                }
                let next_rev = self.bump_revision();
                let token = compute_mod_quarantine_delta_batch_token(
                    &self.batch_summary_base.patch_id,
                    &self.batch_summary_base.batch_digest_blake3,
                    verdict,
                    actor.trim(),
                    note.trim(),
                    next_rev,
                );
                self.batch_decision.phase = ModQuarantineReviewPhase::AwaitingConfirm;
                self.batch_decision.pending_verdict = Some(verdict);
                self.batch_decision.pending_token = Some(token.clone());
                self.batch_decision.pending_view_revision = Some(next_rev);
                self.batch_decision.actor = actor.trim().to_owned();
                self.batch_decision.note = note.trim().to_owned();
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::BatchDecisionPending {
                        patch_id: self.batch_summary_base.patch_id.clone(),
                        verdict,
                        confirm_token: token,
                        view_revision: next_rev,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::ConfirmBatchDecision {
                confirm_token,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.batch_decision.phase != ModQuarantineReviewPhase::AwaitingConfirm {
                    return Err(ModQuarantineDeltaPatchError::NoPendingDecision {
                        target: self.batch_summary_base.patch_id.clone(),
                    });
                }
                let expected_token = self.batch_decision.pending_token.as_deref().unwrap_or("");
                if confirm_token != expected_token {
                    return Err(ModQuarantineDeltaPatchError::InvalidConfirmToken {
                        expected: expected_token.to_owned(),
                        actual: confirm_token,
                    });
                }
                let verdict = self.batch_decision.pending_verdict.ok_or_else(|| {
                    ModQuarantineDeltaPatchError::NoPendingDecision {
                        target: self.batch_summary_base.patch_id.clone(),
                    }
                })?;
                let total_blocking = self.total_batch_blocking_count();
                if verdict == ModQuarantineReviewVerdict::Approve && total_blocking > 0 {
                    return Err(
                        ModQuarantineDeltaPatchError::BlockingBatchCannotBeApproved {
                            patch_id: self.batch_summary_base.patch_id.clone(),
                            blocking_count: total_blocking,
                        },
                    );
                }
                let next_rev = self.bump_revision();
                self.batch_decision.phase = ModQuarantineReviewPhase::Committed;
                self.batch_decision.committed_verdict = Some(verdict);
                self.batch_decision.committed_token = Some(confirm_token.clone());
                self.batch_decision.pending_verdict = None;
                self.batch_decision.pending_token = None;
                self.batch_decision.pending_view_revision = None;
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::BatchDecisionCommitted {
                        patch_id: self.batch_summary_base.patch_id.clone(),
                        verdict,
                        confirm_token,
                        view_revision: next_rev,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::CancelBatchDecision {
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.batch_decision.phase != ModQuarantineReviewPhase::AwaitingConfirm {
                    return Err(ModQuarantineDeltaPatchError::NoPendingDecision {
                        target: self.batch_summary_base.patch_id.clone(),
                    });
                }
                let next_rev = self.bump_revision();
                self.batch_decision.phase = if self.batch_decision.committed_verdict.is_some() {
                    ModQuarantineReviewPhase::Committed
                } else {
                    ModQuarantineReviewPhase::Idle
                };
                self.batch_decision.pending_verdict = None;
                self.batch_decision.pending_token = None;
                self.batch_decision.pending_view_revision = None;
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::BatchDecisionCancelled {
                        patch_id: self.batch_summary_base.patch_id.clone(),
                        view_revision: next_rev,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::AddAnnotation {
                input,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                let id = input.annotation_id.trim().to_owned();
                if id.is_empty() {
                    return Err(ModQuarantineDeltaPatchError::EmptyAnnotationId);
                }
                if input.author.trim().is_empty() {
                    return Err(ModQuarantineDeltaPatchError::EmptyActor);
                }
                if input.body.trim().is_empty() {
                    return Err(ModQuarantineDeltaPatchError::EmptyAnnotationBody);
                }
                if self.annotations.contains_key(&id) {
                    return Err(ModQuarantineDeltaPatchError::DuplicateAnnotationId {
                        annotation_id: id,
                    });
                }
                if self.annotations.len() >= MOD_QUARANTINE_DELTA_PATCH_MAX_ANNOTATIONS {
                    return Err(ModQuarantineDeltaPatchError::AnnotationLimitExceeded {
                        max: MOD_QUARANTINE_DELTA_PATCH_MAX_ANNOTATIONS,
                    });
                }
                if let Some(target_item_id) = input.target_item_id.as_deref()
                    && !self.items.contains_key(target_item_id)
                {
                    return Err(ModQuarantineDeltaPatchError::ItemNotFound {
                        item_id: target_item_id.to_owned(),
                    });
                }
                let next_rev = self.bump_revision();
                self.annotations.insert(
                    id.clone(),
                    ModQuarantineDeltaAnnotationView {
                        annotation_id: id.clone(),
                        target_item_id: input.target_item_id,
                        author: input.author.trim().to_owned(),
                        body: input.body.trim().to_owned(),
                        revision: next_rev,
                    },
                );
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::AnnotationMutated {
                        annotation_id: id,
                        view_revision: next_rev,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::UpdateAnnotation {
                annotation_id,
                body,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if body.trim().is_empty() {
                    return Err(ModQuarantineDeltaPatchError::EmptyAnnotationBody);
                }
                if !self.annotations.contains_key(&annotation_id) {
                    return Err(ModQuarantineDeltaPatchError::AnnotationNotFound { annotation_id });
                }
                let next_rev = self.bump_revision();
                if let Some(ann) = self.annotations.get_mut(&annotation_id) {
                    ann.body = body.trim().to_owned();
                    ann.revision = next_rev;
                }
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::AnnotationMutated {
                        annotation_id,
                        view_revision: next_rev,
                    }],
                })
            }
            ModQuarantineDeltaPatchAction::DeleteAnnotation {
                annotation_id,
                expected_view_revision,
            } => {
                self.check_revision(expected_view_revision)?;
                if self.annotations.remove(&annotation_id).is_none() {
                    return Err(ModQuarantineDeltaPatchError::AnnotationNotFound { annotation_id });
                }
                let next_rev = self.bump_revision();
                Ok(ModQuarantineDeltaPatchActionOutcome {
                    view_revision: next_rev,
                    intents: vec![ModQuarantineDeltaPatchIntent::AnnotationMutated {
                        annotation_id,
                        view_revision: next_rev,
                    }],
                })
            }
        }
    }

    fn compute_state_digest(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_QUARANTINE_DELTA_PATCH_STATE_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.view_revision);
        hash_str(&mut hasher, &self.batch_summary_base.batch_digest_blake3);
        hash_str(&mut hasher, self.sort_order.as_str());
        hash_usize(&mut hasher, self.pagination.page);
        hash_usize(&mut hasher, self.pagination.page_size);
        hash_opt_str(&mut hasher, self.filter.mod_id.as_deref());
        hash_opt_str(&mut hasher, self.filter.target_id.as_deref());
        hash_opt_str(&mut hasher, self.filter.item_kind.map(|k| k.as_str()));
        hash_opt_str(
            &mut hasher,
            self.filter.quarantine_status.map(|s| s.as_str()),
        );
        hash_opt_str(&mut hasher, self.filter.severity.map(|s| s.as_str()));
        hash_opt_str(&mut hasher, self.filter.blocklist_scope.map(|s| s.as_str()));
        hash_opt_str(
            &mut hasher,
            self.filter.blocklist_enforcement.map(|e| e.as_str()),
        );
        hash_opt_str(&mut hasher, self.filter.op_kind.map(|o| o.as_str()));
        hash_opt_str(
            &mut hasher,
            self.filter.min_violation_level.map(|l| l.as_str()),
        );
        hash_opt_str(&mut hasher, self.filter.review_status.map(|s| s.as_str()));
        hash_bool(&mut hasher, self.filter.only_blocking);
        hash_str(&mut hasher, &self.filter.search_query);
        hash_usize(&mut hasher, self.item_decisions.len());
        for (k, d) in &self.item_decisions {
            hash_str(&mut hasher, k);
            hash_decision_state(&mut hasher, d);
        }
        hash_decision_state(&mut hasher, &self.batch_decision);
        hash_usize(&mut hasher, self.annotations.len());
        for (k, ann) in &self.annotations {
            hash_str(&mut hasher, k);
            hash_opt_str(&mut hasher, ann.target_item_id.as_deref());
            hash_str(&mut hasher, &ann.author);
            hash_str(&mut hasher, &ann.body);
            hash_u64(&mut hasher, ann.revision);
        }
        hash_to_hex(&hasher.finalize())
    }

    fn matches_filter(&self, item: &ModQuarantineDeltaItemView) -> bool {
        let f = &self.filter;
        if let Some(mod_id) = f.mod_id.as_deref()
            && !eq_ascii_case_insensitive(&item.mod_id, mod_id)
        {
            return false;
        }
        if let Some(target_id) = f.target_id.as_deref()
            && !contains_ascii_case_insensitive(&item.target_id, target_id)
            && !contains_ascii_case_insensitive(&item.item_id, target_id)
        {
            return false;
        }
        if let Some(kind) = f.item_kind
            && item.item_kind != kind
        {
            return false;
        }
        if let Some(status) = f.quarantine_status
            && item.quarantine_status != Some(status)
        {
            return false;
        }
        if let Some(severity) = f.severity
            && item.severity != Some(severity)
        {
            return false;
        }
        if let Some(scope) = f.blocklist_scope
            && item.blocklist_scope != Some(scope)
        {
            return false;
        }
        if let Some(enforcement) = f.blocklist_enforcement
            && item.blocklist_enforcement != Some(enforcement)
        {
            return false;
        }
        if let Some(op) = f.op_kind
            && item.op_kind != op
        {
            return false;
        }
        if let Some(min_level) = f.min_violation_level {
            match item.highest_violation_level {
                Some(level) if level >= min_level => {}
                _ => return false,
            }
        }
        if let Some(review_status) = f.review_status
            && item.review_status != review_status
        {
            return false;
        }
        if f.only_blocking && item.blocking_count == 0 {
            return false;
        }
        if !f.search_query.is_empty() {
            let q = f.search_query.as_str();
            let hit = contains_ascii_case_insensitive(&item.item_id, q)
                || contains_ascii_case_insensitive(&item.target_id, q)
                || contains_ascii_case_insensitive(&item.mod_id, q)
                || contains_ascii_case_insensitive(&item.reason, q)
                || item
                    .tags
                    .iter()
                    .any(|t| contains_ascii_case_insensitive(t, q))
                || item.risk_flags.iter().any(|rf| {
                    contains_ascii_case_insensitive(&rf.code, q)
                        || contains_ascii_case_insensitive(&rf.message, q)
                });
            if !hit {
                return false;
            }
        }
        true
    }

    /// 生成确定性只读视图快照（附带防篡改 `view_digest_blake3`）。
    #[must_use]
    pub fn view(&self) -> ModQuarantineDeltaPatchView {
        let mut hydrated_items: Vec<ModQuarantineDeltaItemView> =
            Vec::with_capacity(self.items.len());
        let mut approved_item_count = 0usize;
        let mut rejected_item_count = 0usize;
        let mut deferred_item_count = 0usize;
        let mut pending_item_count = 0usize;

        for (id, base_item) in &self.items {
            let mut item = base_item.clone();
            if let Some(decision) = self.item_decisions.get(id) {
                item.review_status = decision_to_review_status(decision);
                item.pending_verdict = decision.pending_verdict;
                item.committed_verdict = decision.committed_verdict;
            }
            match item.review_status {
                ModQuarantineReviewStatus::Approved => approved_item_count += 1,
                ModQuarantineReviewStatus::Rejected => rejected_item_count += 1,
                ModQuarantineReviewStatus::Deferred => deferred_item_count += 1,
                ModQuarantineReviewStatus::Pending | ModQuarantineReviewStatus::PendingConfirm => {
                    pending_item_count += 1;
                }
            }
            hydrated_items.push(item);
        }

        let mut filtered: Vec<ModQuarantineDeltaItemView> = hydrated_items
            .into_iter()
            .filter(|item| self.matches_filter(item))
            .collect();

        filtered.sort_by(|a, b| match self.sort_order {
            ModQuarantineDeltaSortOrder::ItemIdAsc => a.item_id.cmp(&b.item_id),
            ModQuarantineDeltaSortOrder::ItemIdDesc => b.item_id.cmp(&a.item_id),
            ModQuarantineDeltaSortOrder::ModIdAsc => a
                .mod_id
                .cmp(&b.mod_id)
                .then_with(|| a.item_id.cmp(&b.item_id)),
            ModQuarantineDeltaSortOrder::ModIdDesc => b
                .mod_id
                .cmp(&a.mod_id)
                .then_with(|| a.item_id.cmp(&b.item_id)),
            ModQuarantineDeltaSortOrder::SeverityDesc => b
                .severity
                .cmp(&a.severity)
                .then_with(|| b.risk_score_bps.cmp(&a.risk_score_bps))
                .then_with(|| a.item_id.cmp(&b.item_id)),
            ModQuarantineDeltaSortOrder::SeverityAsc => a
                .severity
                .cmp(&b.severity)
                .then_with(|| a.risk_score_bps.cmp(&b.risk_score_bps))
                .then_with(|| a.item_id.cmp(&b.item_id)),
            ModQuarantineDeltaSortOrder::ViolationLevelDesc => b
                .highest_violation_level
                .cmp(&a.highest_violation_level)
                .then_with(|| b.blocking_count.cmp(&a.blocking_count))
                .then_with(|| b.risk_score_bps.cmp(&a.risk_score_bps))
                .then_with(|| a.item_id.cmp(&b.item_id)),
            ModQuarantineDeltaSortOrder::ViolationLevelAsc => a
                .highest_violation_level
                .cmp(&b.highest_violation_level)
                .then_with(|| a.blocking_count.cmp(&b.blocking_count))
                .then_with(|| a.item_id.cmp(&b.item_id)),
            ModQuarantineDeltaSortOrder::OpKindAsc => a
                .op_kind
                .cmp(&b.op_kind)
                .then_with(|| a.item_id.cmp(&b.item_id)),
            ModQuarantineDeltaSortOrder::StatusAsc => a
                .quarantine_status
                .cmp(&b.quarantine_status)
                .then_with(|| a.item_id.cmp(&b.item_id)),
        });

        let total_filtered_items = filtered.len();
        let page_size = self
            .pagination
            .page_size
            .clamp(1, MOD_QUARANTINE_DELTA_PATCH_MAX_PAGE_SIZE);
        let total_pages = if total_filtered_items == 0 {
            1
        } else {
            total_filtered_items.div_ceil(page_size)
        };
        let page = self.pagination.page.min(total_pages.saturating_sub(1));
        let start = page.saturating_mul(page_size);
        let end = start.saturating_add(page_size).min(total_filtered_items);
        let page_items = if start < end {
            filtered[start..end].to_vec()
        } else {
            Vec::new()
        };

        let mut batch_summary = self.batch_summary_base.clone();
        batch_summary.approved_item_count = approved_item_count;
        batch_summary.rejected_item_count = rejected_item_count;
        batch_summary.deferred_item_count = deferred_item_count;
        batch_summary.pending_item_count = pending_item_count;
        let reviewed_count = approved_item_count
            .saturating_add(rejected_item_count)
            .saturating_add(deferred_item_count);
        batch_summary.reviewed_ratio_bps = ratio_to_bps(reviewed_count, batch_summary.total_items);
        batch_summary.batch_review_status = decision_to_review_status(&self.batch_decision);

        let mut view = ModQuarantineDeltaPatchView {
            schema_version: MOD_QUARANTINE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            state_digest_blake3: self.compute_state_digest(),
            batch_summary,
            sort_order: self.sort_order,
            page,
            page_size,
            total_filtered_items,
            total_pages,
            items: page_items,
            item_decisions: self.item_decisions.clone(),
            batch_decision: self.batch_decision.clone(),
            annotations: self.annotations.values().cloned().collect(),
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_mod_quarantine_delta_view_digest(&view);
        view
    }
}

/// 将视图快照格式化为确定性 LF 文本摘要（写入外部缓冲复用）。
pub fn format_mod_quarantine_delta_patch_summary_into(
    view: &ModQuarantineDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let s = &view.batch_summary;
    let _ = writeln!(
        out,
        "ModQuarantineDeltaPatchView v{} (rev={}, patch_id={}, seq={})",
        view.schema_version, view.view_revision, s.patch_id, s.sequence
    );
    let _ = writeln!(
        out,
        "workspace={} rev={}->{} policy_epoch={}->{} author={}",
        s.workspace_id,
        s.base_revision,
        s.target_revision,
        s.base_policy_epoch,
        s.target_policy_epoch,
        s.author
    );
    let _ = writeln!(
        out,
        "digests: payload_valid={} content_valid={} batch={} view={}",
        s.payload_digest_valid,
        s.content_digest_valid,
        s.batch_digest_blake3,
        view.view_digest_blake3
    );
    let _ = writeln!(
        out,
        "counts: total={} quarantine={} blocklist={} protected={} blocking={} warning={} clean={}",
        s.total_items,
        s.quarantine_item_count,
        s.blocklist_item_count,
        s.protected_policy_item_count,
        s.blocking_item_count,
        s.warning_item_count,
        s.clean_item_count
    );
    let _ = writeln!(
        out,
        "bps: blocking_ratio={} reviewed_ratio={} aggregate_risk={} batch_status={}",
        s.blocking_ratio_bps,
        s.reviewed_ratio_bps,
        s.aggregate_risk_score_bps,
        s.batch_review_status.as_str()
    );
    let _ = writeln!(
        out,
        "page={}/{} page_size={} filtered={} sort={}",
        view.page + 1,
        view.total_pages,
        view.page_size,
        view.total_filtered_items,
        view.sort_order.as_str()
    );
    for flag in &s.batch_risk_flags {
        let _ = writeln!(
            out,
            "  [BATCH][{}][{}] {}",
            flag.level.as_str(),
            flag.code,
            flag.message
        );
    }
    for item in &view.items {
        let _ = writeln!(
            out,
            "- {} [{} {}] target={} mod={} status={} risk_bps={} blocking={} review={}",
            item.item_id,
            item.item_kind.as_str(),
            item.op_kind.as_str(),
            item.target_id,
            item.mod_id,
            item.quarantine_status.map_or("None", |st| st.as_str()),
            item.risk_score_bps,
            item.blocking_count,
            item.review_status.as_str()
        );
    }
}

/// 将视图快照格式化为确定性 LF 文本摘要。
#[must_use]
pub fn format_mod_quarantine_delta_patch_summary(view: &ModQuarantineDeltaPatchView) -> String {
    let mut out = String::with_capacity(512);
    format_mod_quarantine_delta_patch_summary_into(view, &mut out);
    out
}

fn push_escaped_string(out: &mut String, s: &str) {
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

fn write_json_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => push_escaped_string(out, v),
        None => out.push_str("null"),
    }
}

fn write_json_opt_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

fn write_json_risk_flags(out: &mut String, flags: &[ModQuarantineRiskFlagView]) {
    out.push('[');
    for (idx, flag) in flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"kind\":");
        push_escaped_string(out, flag.kind.as_str());
        out.push_str(",\"level\":");
        push_escaped_string(out, flag.level.as_str());
        out.push_str(",\"code\":");
        push_escaped_string(out, &flag.code);
        out.push_str(",\"message\":");
        push_escaped_string(out, &flag.message);
        out.push('}');
    }
    out.push(']');
}

fn write_json_diff_lines(out: &mut String, lines: &[ModQuarantineDiffLineView]) {
    out.push('[');
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"field\":");
        push_escaped_string(out, &line.field);
        out.push_str(",\"kind\":");
        push_escaped_string(out, line.kind.as_str());
        out.push_str(",\"before\":");
        push_escaped_string(out, &line.before);
        out.push_str(",\"after\":");
        push_escaped_string(out, &line.after);
        out.push('}');
    }
    out.push(']');
}

fn write_json_decision(out: &mut String, d: &ModQuarantineDeltaDecisionStateView) {
    out.push_str("{\"target_id\":");
    push_escaped_string(out, &d.target_id);
    let _ = write!(out, ",\"is_batch\":{}", d.is_batch);
    out.push_str(",\"phase\":");
    push_escaped_string(out, d.phase.as_str());
    out.push_str(",\"pending_verdict\":");
    write_json_opt_str(out, d.pending_verdict.map(|v| v.as_str()));
    out.push_str(",\"pending_token\":");
    write_json_opt_str(out, d.pending_token.as_deref());
    out.push_str(",\"pending_view_revision\":");
    write_json_opt_u64(out, d.pending_view_revision);
    out.push_str(",\"committed_verdict\":");
    write_json_opt_str(out, d.committed_verdict.map(|v| v.as_str()));
    out.push_str(",\"committed_token\":");
    write_json_opt_str(out, d.committed_token.as_deref());
    out.push_str(",\"actor\":");
    push_escaped_string(out, &d.actor);
    out.push_str(",\"note\":");
    push_escaped_string(out, &d.note);
    out.push('}');
}

/// 将视图快照编码为确定性严格 JSON（复用外部字符串缓冲）。
pub fn format_mod_quarantine_delta_patch_view_json_into(
    view: &ModQuarantineDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let s = &view.batch_summary;
    let _ = write!(
        out,
        "{{\"schema_version\":{},\"view_revision\":{},\"state_digest_blake3\":",
        view.schema_version, view.view_revision
    );
    push_escaped_string(out, &view.state_digest_blake3);

    out.push_str(",\"batch_summary\":{\"patch_id\":");
    push_escaped_string(out, &s.patch_id);
    let _ = write!(out, ",\"sequence\":{},\"workspace_id\":", s.sequence);
    push_escaped_string(out, &s.workspace_id);
    let _ = write!(
        out,
        ",\"base_revision\":{},\"target_revision\":{},\"base_policy_epoch\":{},\"target_policy_epoch\":{},\"author\":",
        s.base_revision, s.target_revision, s.base_policy_epoch, s.target_policy_epoch
    );
    push_escaped_string(out, &s.author);
    out.push_str(",\"reason\":");
    push_escaped_string(out, &s.reason);
    let _ = write!(
        out,
        ",\"payload_digest_valid\":{},\"content_digest_valid\":{},\"batch_risk_flags\":",
        s.payload_digest_valid, s.content_digest_valid
    );
    write_json_risk_flags(out, &s.batch_risk_flags);
    let _ = write!(
        out,
        ",\"total_items\":{},\"quarantine_item_count\":{},\"blocklist_item_count\":{},\"protected_policy_item_count\":{},\"blocking_item_count\":{},\"warning_item_count\":{},\"clean_item_count\":{},\"approved_item_count\":{},\"rejected_item_count\":{},\"deferred_item_count\":{},\"pending_item_count\":{},\"blocking_ratio_bps\":{},\"reviewed_ratio_bps\":{},\"aggregate_risk_score_bps\":{},\"batch_review_status\":",
        s.total_items,
        s.quarantine_item_count,
        s.blocklist_item_count,
        s.protected_policy_item_count,
        s.blocking_item_count,
        s.warning_item_count,
        s.clean_item_count,
        s.approved_item_count,
        s.rejected_item_count,
        s.deferred_item_count,
        s.pending_item_count,
        s.blocking_ratio_bps,
        s.reviewed_ratio_bps,
        s.aggregate_risk_score_bps
    );
    push_escaped_string(out, s.batch_review_status.as_str());
    out.push_str(",\"batch_digest_blake3\":");
    push_escaped_string(out, &s.batch_digest_blake3);
    out.push('}');

    out.push_str(",\"sort_order\":");
    push_escaped_string(out, view.sort_order.as_str());
    let _ = write!(
        out,
        ",\"page\":{},\"page_size\":{},\"total_filtered_items\":{},\"total_pages\":{},\"items\":[",
        view.page, view.page_size, view.total_filtered_items, view.total_pages
    );
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"item_id\":");
        push_escaped_string(out, &item.item_id);
        out.push_str(",\"item_kind\":");
        push_escaped_string(out, item.item_kind.as_str());
        out.push_str(",\"op_kind\":");
        push_escaped_string(out, item.op_kind.as_str());
        out.push_str(",\"target_id\":");
        push_escaped_string(out, &item.target_id);
        out.push_str(",\"mod_id\":");
        push_escaped_string(out, &item.mod_id);
        out.push_str(",\"quarantine_status\":");
        write_json_opt_str(out, item.quarantine_status.map(|v| v.as_str()));
        out.push_str(",\"before_quarantine_status\":");
        write_json_opt_str(out, item.before_quarantine_status.map(|v| v.as_str()));
        out.push_str(",\"severity\":");
        write_json_opt_str(out, item.severity.map(|v| v.as_str()));
        out.push_str(",\"reason_kind\":");
        write_json_opt_str(out, item.reason_kind.map(|v| v.as_str()));
        out.push_str(",\"blocklist_scope\":");
        write_json_opt_str(out, item.blocklist_scope.map(|v| v.as_str()));
        out.push_str(",\"blocklist_enforcement\":");
        write_json_opt_str(out, item.blocklist_enforcement.map(|v| v.as_str()));
        out.push_str(",\"before_blocklist_enforcement\":");
        write_json_opt_str(out, item.before_blocklist_enforcement.map(|v| v.as_str()));
        let _ = write!(
            out,
            ",\"locked\":{},\"permanent\":{},\"protected_rule\":{},\"override_approved\":{},\"highest_violation_level\":",
            item.locked, item.permanent, item.protected_rule, item.override_approved
        );
        write_json_opt_str(out, item.highest_violation_level.map(|v| v.as_str()));
        let _ = write!(
            out,
            ",\"blocking_count\":{},\"warning_count\":{},\"info_count\":{},\"risk_score_bps\":{},\"risk_flags\":",
            item.blocking_count, item.warning_count, item.info_count, item.risk_score_bps
        );
        write_json_risk_flags(out, &item.risk_flags);
        out.push_str(",\"forward_diff\":");
        write_json_diff_lines(out, &item.forward_diff);
        out.push_str(",\"rollback_preview\":{\"item_id\":");
        push_escaped_string(out, &item.rollback_preview.item_id);
        out.push_str(",\"target_id\":");
        push_escaped_string(out, &item.rollback_preview.target_id);
        out.push_str(",\"inverse_op_kind\":");
        push_escaped_string(out, item.rollback_preview.inverse_op_kind.as_str());
        out.push_str(",\"summary\":");
        push_escaped_string(out, &item.rollback_preview.summary);
        out.push_str(",\"diff_lines\":");
        write_json_diff_lines(out, &item.rollback_preview.diff_lines);
        out.push_str(",\"diff_digest_blake3\":");
        push_escaped_string(out, &item.rollback_preview.diff_digest_blake3);
        out.push_str("},\"review_status\":");
        push_escaped_string(out, item.review_status.as_str());
        out.push_str(",\"pending_verdict\":");
        write_json_opt_str(out, item.pending_verdict.map(|v| v.as_str()));
        out.push_str(",\"committed_verdict\":");
        write_json_opt_str(out, item.committed_verdict.map(|v| v.as_str()));
        out.push_str(",\"tags\":[");
        for (tidx, tag) in item.tags.iter().enumerate() {
            if tidx > 0 {
                out.push(',');
            }
            push_escaped_string(out, tag);
        }
        out.push_str("],\"reason\":");
        push_escaped_string(out, &item.reason);
        out.push_str(",\"item_digest_blake3\":");
        push_escaped_string(out, &item.item_digest_blake3);
        out.push('}');
    }
    out.push_str("],\"item_decisions\":{");
    for (idx, (k, d)) in view.item_decisions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_string(out, k);
        out.push(':');
        write_json_decision(out, d);
    }
    out.push_str("},\"batch_decision\":");
    write_json_decision(out, &view.batch_decision);
    out.push_str(",\"annotations\":[");
    for (idx, ann) in view.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"annotation_id\":");
        push_escaped_string(out, &ann.annotation_id);
        out.push_str(",\"target_item_id\":");
        write_json_opt_str(out, ann.target_item_id.as_deref());
        out.push_str(",\"author\":");
        push_escaped_string(out, &ann.author);
        out.push_str(",\"body\":");
        push_escaped_string(out, &ann.body);
        let _ = write!(out, ",\"revision\":{}}}", ann.revision);
    }
    out.push_str("],\"view_digest_blake3\":");
    push_escaped_string(out, &view.view_digest_blake3);
    out.push('}');
}

/// 将视图快照编码为确定性严格 JSON。
#[must_use]
pub fn format_mod_quarantine_delta_patch_view_json(view: &ModQuarantineDeltaPatchView) -> String {
    let mut out = String::with_capacity(2048);
    format_mod_quarantine_delta_patch_view_json_into(view, &mut out);
    out
}

fn write_ron_opt_str(out: &mut String, value: Option<&str>) {
    match value {
        Some(v) => {
            out.push_str("Some(");
            push_escaped_string(out, v);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_opt_u64(out: &mut String, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(out, "Some({v})");
        }
        None => out.push_str("None"),
    }
}

fn write_ron_risk_flags(out: &mut String, flags: &[ModQuarantineRiskFlagView]) {
    out.push('[');
    for (idx, flag) in flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(kind:");
        push_escaped_string(out, flag.kind.as_str());
        out.push_str(",level:");
        push_escaped_string(out, flag.level.as_str());
        out.push_str(",code:");
        push_escaped_string(out, &flag.code);
        out.push_str(",message:");
        push_escaped_string(out, &flag.message);
        out.push(')');
    }
    out.push(']');
}

fn write_ron_diff_lines(out: &mut String, lines: &[ModQuarantineDiffLineView]) {
    out.push('[');
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(field:");
        push_escaped_string(out, &line.field);
        out.push_str(",kind:");
        push_escaped_string(out, line.kind.as_str());
        out.push_str(",before:");
        push_escaped_string(out, &line.before);
        out.push_str(",after:");
        push_escaped_string(out, &line.after);
        out.push(')');
    }
    out.push(']');
}

fn write_ron_decision(out: &mut String, d: &ModQuarantineDeltaDecisionStateView) {
    out.push_str("(target_id:");
    push_escaped_string(out, &d.target_id);
    let _ = write!(out, ",is_batch:{}", d.is_batch);
    out.push_str(",phase:");
    push_escaped_string(out, d.phase.as_str());
    out.push_str(",pending_verdict:");
    write_ron_opt_str(out, d.pending_verdict.map(|v| v.as_str()));
    out.push_str(",pending_token:");
    write_ron_opt_str(out, d.pending_token.as_deref());
    out.push_str(",pending_view_revision:");
    write_ron_opt_u64(out, d.pending_view_revision);
    out.push_str(",committed_verdict:");
    write_ron_opt_str(out, d.committed_verdict.map(|v| v.as_str()));
    out.push_str(",committed_token:");
    write_ron_opt_str(out, d.committed_token.as_deref());
    out.push_str(",actor:");
    push_escaped_string(out, &d.actor);
    out.push_str(",note:");
    push_escaped_string(out, &d.note);
    out.push(')');
}

/// 将视图快照编码为确定性严格 RON（复用外部字符串缓冲）。
pub fn format_mod_quarantine_delta_patch_view_ron_into(
    view: &ModQuarantineDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let s = &view.batch_summary;
    let _ = write!(
        out,
        "(schema_version:{},view_revision:{},state_digest_blake3:",
        view.schema_version, view.view_revision
    );
    push_escaped_string(out, &view.state_digest_blake3);

    out.push_str(",batch_summary:(patch_id:");
    push_escaped_string(out, &s.patch_id);
    let _ = write!(out, ",sequence:{},workspace_id:", s.sequence);
    push_escaped_string(out, &s.workspace_id);
    let _ = write!(
        out,
        ",base_revision:{},target_revision:{},base_policy_epoch:{},target_policy_epoch:{},author:",
        s.base_revision, s.target_revision, s.base_policy_epoch, s.target_policy_epoch
    );
    push_escaped_string(out, &s.author);
    out.push_str(",reason:");
    push_escaped_string(out, &s.reason);
    let _ = write!(
        out,
        ",payload_digest_valid:{},content_digest_valid:{},batch_risk_flags:",
        s.payload_digest_valid, s.content_digest_valid
    );
    write_ron_risk_flags(out, &s.batch_risk_flags);
    let _ = write!(
        out,
        ",total_items:{},quarantine_item_count:{},blocklist_item_count:{},protected_policy_item_count:{},blocking_item_count:{},warning_item_count:{},clean_item_count:{},approved_item_count:{},rejected_item_count:{},deferred_item_count:{},pending_item_count:{},blocking_ratio_bps:{},reviewed_ratio_bps:{},aggregate_risk_score_bps:{},batch_review_status:",
        s.total_items,
        s.quarantine_item_count,
        s.blocklist_item_count,
        s.protected_policy_item_count,
        s.blocking_item_count,
        s.warning_item_count,
        s.clean_item_count,
        s.approved_item_count,
        s.rejected_item_count,
        s.deferred_item_count,
        s.pending_item_count,
        s.blocking_ratio_bps,
        s.reviewed_ratio_bps,
        s.aggregate_risk_score_bps
    );
    push_escaped_string(out, s.batch_review_status.as_str());
    out.push_str(",batch_digest_blake3:");
    push_escaped_string(out, &s.batch_digest_blake3);
    out.push(')');

    out.push_str(",sort_order:");
    push_escaped_string(out, view.sort_order.as_str());
    let _ = write!(
        out,
        ",page:{},page_size:{},total_filtered_items:{},total_pages:{},items:[",
        view.page, view.page_size, view.total_filtered_items, view.total_pages
    );
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(item_id:");
        push_escaped_string(out, &item.item_id);
        out.push_str(",item_kind:");
        push_escaped_string(out, item.item_kind.as_str());
        out.push_str(",op_kind:");
        push_escaped_string(out, item.op_kind.as_str());
        out.push_str(",target_id:");
        push_escaped_string(out, &item.target_id);
        out.push_str(",mod_id:");
        push_escaped_string(out, &item.mod_id);
        out.push_str(",quarantine_status:");
        write_ron_opt_str(out, item.quarantine_status.map(|v| v.as_str()));
        out.push_str(",before_quarantine_status:");
        write_ron_opt_str(out, item.before_quarantine_status.map(|v| v.as_str()));
        out.push_str(",severity:");
        write_ron_opt_str(out, item.severity.map(|v| v.as_str()));
        out.push_str(",reason_kind:");
        write_ron_opt_str(out, item.reason_kind.map(|v| v.as_str()));
        out.push_str(",blocklist_scope:");
        write_ron_opt_str(out, item.blocklist_scope.map(|v| v.as_str()));
        out.push_str(",blocklist_enforcement:");
        write_ron_opt_str(out, item.blocklist_enforcement.map(|v| v.as_str()));
        out.push_str(",before_blocklist_enforcement:");
        write_ron_opt_str(out, item.before_blocklist_enforcement.map(|v| v.as_str()));
        let _ = write!(
            out,
            ",locked:{},permanent:{},protected_rule:{},override_approved:{},highest_violation_level:",
            item.locked, item.permanent, item.protected_rule, item.override_approved
        );
        write_ron_opt_str(out, item.highest_violation_level.map(|v| v.as_str()));
        let _ = write!(
            out,
            ",blocking_count:{},warning_count:{},info_count:{},risk_score_bps:{},risk_flags:",
            item.blocking_count, item.warning_count, item.info_count, item.risk_score_bps
        );
        write_ron_risk_flags(out, &item.risk_flags);
        out.push_str(",forward_diff:");
        write_ron_diff_lines(out, &item.forward_diff);
        out.push_str(",rollback_preview:(item_id:");
        push_escaped_string(out, &item.rollback_preview.item_id);
        out.push_str(",target_id:");
        push_escaped_string(out, &item.rollback_preview.target_id);
        out.push_str(",inverse_op_kind:");
        push_escaped_string(out, item.rollback_preview.inverse_op_kind.as_str());
        out.push_str(",summary:");
        push_escaped_string(out, &item.rollback_preview.summary);
        out.push_str(",diff_lines:");
        write_ron_diff_lines(out, &item.rollback_preview.diff_lines);
        out.push_str(",diff_digest_blake3:");
        push_escaped_string(out, &item.rollback_preview.diff_digest_blake3);
        out.push_str("),review_status:");
        push_escaped_string(out, item.review_status.as_str());
        out.push_str(",pending_verdict:");
        write_ron_opt_str(out, item.pending_verdict.map(|v| v.as_str()));
        out.push_str(",committed_verdict:");
        write_ron_opt_str(out, item.committed_verdict.map(|v| v.as_str()));
        out.push_str(",tags:[");
        for (tidx, tag) in item.tags.iter().enumerate() {
            if tidx > 0 {
                out.push(',');
            }
            push_escaped_string(out, tag);
        }
        out.push_str("],reason:");
        push_escaped_string(out, &item.reason);
        out.push_str(",item_digest_blake3:");
        push_escaped_string(out, &item.item_digest_blake3);
        out.push(')');
    }
    out.push_str("],item_decisions:{");
    for (idx, (k, d)) in view.item_decisions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_string(out, k);
        out.push(':');
        write_ron_decision(out, d);
    }
    out.push_str("},batch_decision:");
    write_ron_decision(out, &view.batch_decision);
    out.push_str(",annotations:[");
    for (idx, ann) in view.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(annotation_id:");
        push_escaped_string(out, &ann.annotation_id);
        out.push_str(",target_item_id:");
        write_ron_opt_str(out, ann.target_item_id.as_deref());
        out.push_str(",author:");
        push_escaped_string(out, &ann.author);
        out.push_str(",body:");
        push_escaped_string(out, &ann.body);
        let _ = write!(out, ",revision:{})", ann.revision);
    }
    out.push_str("],view_digest_blake3:");
    push_escaped_string(out, &view.view_digest_blake3);
    out.push(')');
}

/// 将视图快照编码为确定性严格 RON。
#[must_use]
pub fn format_mod_quarantine_delta_patch_view_ron(view: &ModQuarantineDeltaPatchView) -> String {
    let mut out = String::with_capacity(2048);
    format_mod_quarantine_delta_patch_view_ron_into(view, &mut out);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecFormat {
    Json,
    Ron,
}

struct StrictCursor<'a> {
    src: &'a str,
    pos: usize,
    format: CodecFormat,
}

impl<'a> StrictCursor<'a> {
    const fn new(src: &'a str, format: CodecFormat) -> Self {
        Self {
            src,
            pos: 0,
            format,
        }
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.rest().chars().next() {
            if ch.is_ascii_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn expect_char(&mut self, expected: char) -> Result<(), ModQuarantineDeltaPatchCodecError> {
        self.skip_ws();
        match self.peek() {
            Some(c) if c == expected => {
                self.pos += c.len_utf8();
                Ok(())
            }
            Some(found) => Err(ModQuarantineDeltaPatchCodecError::UnexpectedChar {
                offset: self.pos,
                expected: expected.to_string(),
                found,
            }),
            None => Err(ModQuarantineDeltaPatchCodecError::UnexpectedEof { offset: self.pos }),
        }
    }

    fn expect_eof(&mut self) -> Result<(), ModQuarantineDeltaPatchCodecError> {
        self.skip_ws();
        if let Some(found) = self.peek() {
            return Err(ModQuarantineDeltaPatchCodecError::UnexpectedChar {
                offset: self.pos,
                expected: "EOF".to_owned(),
                found,
            });
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, ModQuarantineDeltaPatchCodecError> {
        self.expect_char('"')?;
        let mut out = String::new();
        while let Some(ch) = self.peek() {
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc =
                        self.peek()
                            .ok_or(ModQuarantineDeltaPatchCodecError::UnexpectedEof {
                                offset: self.pos,
                            })?;
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            if self.rest().len() < 4 {
                                return Err(ModQuarantineDeltaPatchCodecError::UnexpectedEof {
                                    offset: self.pos,
                                });
                            }
                            let hex = &self.rest()[..4];
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                                    offset: self.pos,
                                    message: format!("invalid unicode escape \\u{hex}"),
                                }
                            })?;
                            let decoded = char::from_u32(code).ok_or_else(|| {
                                ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                                    offset: self.pos,
                                    message: format!("invalid unicode scalar 0x{code:x}"),
                                }
                            })?;
                            self.pos += 4;
                            out.push(decoded);
                        }
                        other => {
                            return Err(ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                                offset: self.pos,
                                message: format!("unsupported escape \\{other}"),
                            });
                        }
                    }
                }
                c => out.push(c),
            }
        }
        Err(ModQuarantineDeltaPatchCodecError::UnexpectedEof { offset: self.pos })
    }

    fn parse_ident(&mut self) -> Result<String, ModQuarantineDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                offset: self.pos,
                message: "expected identifier".to_owned(),
            });
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_field_key(&mut self) -> Result<String, ModQuarantineDeltaPatchCodecError> {
        match self.format {
            CodecFormat::Json => self.parse_string(),
            CodecFormat::Ron => self.parse_ident(),
        }
    }

    fn parse_bool(&mut self) -> Result<bool, ModQuarantineDeltaPatchCodecError> {
        self.skip_ws();
        if self.rest().starts_with("true") {
            self.pos += 4;
            Ok(true)
        } else if self.rest().starts_with("false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                offset: self.pos,
                message: "expected boolean".to_owned(),
            })
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModQuarantineDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some('-') {
            return Err(ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                offset: self.pos,
                message: "negative integer is not allowed for unsigned field".to_owned(),
            });
        }
        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                offset: self.pos,
                message: "expected unsigned integer".to_owned(),
            });
        }
        if matches!(self.peek(), Some('.' | 'e' | 'E')) {
            return Err(ModQuarantineDeltaPatchCodecError::FloatingPointForbidden {
                offset: self.pos,
            });
        }
        self.src[start..self.pos].parse::<u64>().map_err(|_| {
            ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                offset: start,
                message: "integer overflow".to_owned(),
            }
        })
    }

    fn parse_u32(&mut self) -> Result<u32, ModQuarantineDeltaPatchCodecError> {
        let start = self.pos;
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| ModQuarantineDeltaPatchCodecError::UnexpectedToken {
            offset: start,
            message: "u32 overflow".to_owned(),
        })
    }

    fn parse_u16(&mut self) -> Result<u16, ModQuarantineDeltaPatchCodecError> {
        let start = self.pos;
        let v = self.parse_u64()?;
        u16::try_from(v).map_err(|_| ModQuarantineDeltaPatchCodecError::UnexpectedToken {
            offset: start,
            message: "u16 overflow".to_owned(),
        })
    }

    fn parse_usize(&mut self) -> Result<usize, ModQuarantineDeltaPatchCodecError> {
        let start = self.pos;
        let v = self.parse_u64()?;
        usize::try_from(v).map_err(|_| ModQuarantineDeltaPatchCodecError::UnexpectedToken {
            offset: start,
            message: "usize overflow".to_owned(),
        })
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, ModQuarantineDeltaPatchCodecError> {
        self.skip_ws();
        match self.format {
            CodecFormat::Json => {
                if self.rest().starts_with("null") {
                    self.pos += 4;
                    Ok(None)
                } else {
                    self.parse_string().map(Some)
                }
            }
            CodecFormat::Ron => {
                if self.rest().starts_with("None") {
                    self.pos += 4;
                    Ok(None)
                } else if self.rest().starts_with("Some") {
                    self.pos += 4;
                    self.expect_char('(')?;
                    let val = self.parse_string()?;
                    self.expect_char(')')?;
                    Ok(Some(val))
                } else {
                    Err(ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                        offset: self.pos,
                        message: "expected Some(...) or None".to_owned(),
                    })
                }
            }
        }
    }

    fn parse_opt_u64(&mut self) -> Result<Option<u64>, ModQuarantineDeltaPatchCodecError> {
        self.skip_ws();
        match self.format {
            CodecFormat::Json => {
                if self.rest().starts_with("null") {
                    self.pos += 4;
                    Ok(None)
                } else {
                    self.parse_u64().map(Some)
                }
            }
            CodecFormat::Ron => {
                if self.rest().starts_with("None") {
                    self.pos += 4;
                    Ok(None)
                } else if self.rest().starts_with("Some") {
                    self.pos += 4;
                    self.expect_char('(')?;
                    let val = self.parse_u64()?;
                    self.expect_char(')')?;
                    Ok(Some(val))
                } else {
                    Err(ModQuarantineDeltaPatchCodecError::UnexpectedToken {
                        offset: self.pos,
                        message: "expected Some(...) or None".to_owned(),
                    })
                }
            }
        }
    }

    fn parse_struct<F>(&mut self, mut on_field: F) -> Result<(), ModQuarantineDeltaPatchCodecError>
    where
        F: FnMut(&mut Self, &str) -> Result<(), ModQuarantineDeltaPatchCodecError>,
    {
        let (open, close) = match self.format {
            CodecFormat::Json => ('{', '}'),
            CodecFormat::Ron => ('(', ')'),
        };
        self.expect_char(open)?;
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(close) {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let key = self.parse_field_key()?;
            if !seen.insert(key.clone()) {
                return Err(ModQuarantineDeltaPatchCodecError::DuplicateField { field: key });
            }
            self.expect_char(':')?;
            on_field(self, &key)?;
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.format == CodecFormat::Ron && self.peek() == Some(close) {
                        self.pos += 1;
                        return Ok(());
                    }
                }
                Some(c) if c == close => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(found) => {
                    return Err(ModQuarantineDeltaPatchCodecError::UnexpectedChar {
                        offset: self.pos,
                        expected: format!("',' or '{close}'"),
                        found,
                    });
                }
                None => {
                    return Err(ModQuarantineDeltaPatchCodecError::UnexpectedEof {
                        offset: self.pos,
                    });
                }
            }
        }
    }

    fn parse_list<T, F>(
        &mut self,
        mut parse_elem: F,
    ) -> Result<Vec<T>, ModQuarantineDeltaPatchCodecError>
    where
        F: FnMut(&mut Self) -> Result<T, ModQuarantineDeltaPatchCodecError>,
    {
        self.expect_char('[')?;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            out.push(parse_elem(self)?);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.format == CodecFormat::Ron && self.peek() == Some(']') {
                        self.pos += 1;
                        return Ok(out);
                    }
                }
                Some(']') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(found) => {
                    return Err(ModQuarantineDeltaPatchCodecError::UnexpectedChar {
                        offset: self.pos,
                        expected: "',' or ']'".to_owned(),
                        found,
                    });
                }
                None => {
                    return Err(ModQuarantineDeltaPatchCodecError::UnexpectedEof {
                        offset: self.pos,
                    });
                }
            }
        }
    }

    fn parse_string_map<V, F>(
        &mut self,
        mut parse_val: F,
    ) -> Result<BTreeMap<String, V>, ModQuarantineDeltaPatchCodecError>
    where
        F: FnMut(&mut Self) -> Result<V, ModQuarantineDeltaPatchCodecError>,
    {
        self.expect_char('{')?;
        let mut out = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(out);
        }
        loop {
            let key = self.parse_string()?;
            if out.contains_key(&key) {
                return Err(ModQuarantineDeltaPatchCodecError::DuplicateField { field: key });
            }
            self.expect_char(':')?;
            let val = parse_val(self)?;
            out.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.format == CodecFormat::Ron && self.peek() == Some('}') {
                        self.pos += 1;
                        return Ok(out);
                    }
                }
                Some('}') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(found) => {
                    return Err(ModQuarantineDeltaPatchCodecError::UnexpectedChar {
                        offset: self.pos,
                        expected: "',' or '}'".to_owned(),
                        found,
                    });
                }
                None => {
                    return Err(ModQuarantineDeltaPatchCodecError::UnexpectedEof {
                        offset: self.pos,
                    });
                }
            }
        }
    }
}

fn require_field<T>(
    opt: Option<T>,
    field: &'static str,
) -> Result<T, ModQuarantineDeltaPatchCodecError> {
    opt.ok_or_else(|| ModQuarantineDeltaPatchCodecError::MissingField {
        field: field.to_owned(),
    })
}

fn parse_enum<T, F>(
    val: &str,
    enum_name: &'static str,
    parser: F,
) -> Result<T, ModQuarantineDeltaPatchCodecError>
where
    F: FnOnce(&str) -> Option<T>,
{
    parser(val).ok_or_else(|| ModQuarantineDeltaPatchCodecError::InvalidEnumVariant {
        enum_name: enum_name.to_owned(),
        value: val.to_owned(),
    })
}

fn parse_opt_enum<T, F>(
    val: Option<String>,
    enum_name: &'static str,
    parser: F,
) -> Result<Option<T>, ModQuarantineDeltaPatchCodecError>
where
    F: FnOnce(&str) -> Option<T>,
{
    match val {
        Some(v) => parse_enum(&v, enum_name, parser).map(Some),
        None => Ok(None),
    }
}

fn parse_risk_flag(
    cur: &mut StrictCursor<'_>,
) -> Result<ModQuarantineRiskFlagView, ModQuarantineDeltaPatchCodecError> {
    let mut kind = None;
    let mut level = None;
    let mut code = None;
    let mut message = None;
    cur.parse_struct(|c, key| match key {
        "kind" => {
            let s = c.parse_string()?;
            kind = Some(parse_enum(
                &s,
                "ModQuarantineRiskKind",
                ModQuarantineRiskKind::from_str_strict,
            )?);
            Ok(())
        }
        "level" => {
            let s = c.parse_string()?;
            level = Some(parse_enum(
                &s,
                "ModQuarantinePolicyViolationLevel",
                ModQuarantinePolicyViolationLevel::from_str_strict,
            )?);
            Ok(())
        }
        "code" => {
            code = Some(c.parse_string()?);
            Ok(())
        }
        "message" => {
            message = Some(c.parse_string()?);
            Ok(())
        }
        other => Err(ModQuarantineDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(ModQuarantineRiskFlagView {
        kind: require_field(kind, "kind")?,
        level: require_field(level, "level")?,
        code: require_field(code, "code")?,
        message: require_field(message, "message")?,
    })
}

fn parse_diff_line(
    cur: &mut StrictCursor<'_>,
) -> Result<ModQuarantineDiffLineView, ModQuarantineDeltaPatchCodecError> {
    let mut field = None;
    let mut kind = None;
    let mut before = None;
    let mut after = None;
    cur.parse_struct(|c, key| match key {
        "field" => {
            field = Some(c.parse_string()?);
            Ok(())
        }
        "kind" => {
            let s = c.parse_string()?;
            kind = Some(parse_enum(
                &s,
                "ModQuarantineDiffLineKind",
                ModQuarantineDiffLineKind::from_str_strict,
            )?);
            Ok(())
        }
        "before" => {
            before = Some(c.parse_string()?);
            Ok(())
        }
        "after" => {
            after = Some(c.parse_string()?);
            Ok(())
        }
        other => Err(ModQuarantineDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(ModQuarantineDiffLineView {
        field: require_field(field, "field")?,
        kind: require_field(kind, "kind")?,
        before: require_field(before, "before")?,
        after: require_field(after, "after")?,
    })
}

fn parse_rollback_preview(
    cur: &mut StrictCursor<'_>,
) -> Result<ModQuarantineRollbackPreviewView, ModQuarantineDeltaPatchCodecError> {
    let mut item_id = None;
    let mut target_id = None;
    let mut inverse_op_kind = None;
    let mut summary = None;
    let mut diff_lines = None;
    let mut diff_digest_blake3 = None;
    cur.parse_struct(|c, key| match key {
        "item_id" => {
            item_id = Some(c.parse_string()?);
            Ok(())
        }
        "target_id" => {
            target_id = Some(c.parse_string()?);
            Ok(())
        }
        "inverse_op_kind" => {
            let s = c.parse_string()?;
            inverse_op_kind = Some(parse_enum(
                &s,
                "ModQuarantineDeltaOpKind",
                ModQuarantineDeltaOpKind::from_str_strict,
            )?);
            Ok(())
        }
        "summary" => {
            summary = Some(c.parse_string()?);
            Ok(())
        }
        "diff_lines" => {
            diff_lines = Some(c.parse_list(parse_diff_line)?);
            Ok(())
        }
        "diff_digest_blake3" => {
            diff_digest_blake3 = Some(c.parse_string()?);
            Ok(())
        }
        other => Err(ModQuarantineDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(ModQuarantineRollbackPreviewView {
        item_id: require_field(item_id, "item_id")?,
        target_id: require_field(target_id, "target_id")?,
        inverse_op_kind: require_field(inverse_op_kind, "inverse_op_kind")?,
        summary: require_field(summary, "summary")?,
        diff_lines: require_field(diff_lines, "diff_lines")?,
        diff_digest_blake3: require_field(diff_digest_blake3, "diff_digest_blake3")?,
    })
}

fn parse_decision_state(
    cur: &mut StrictCursor<'_>,
) -> Result<ModQuarantineDeltaDecisionStateView, ModQuarantineDeltaPatchCodecError> {
    let mut target_id = None;
    let mut is_batch = None;
    let mut phase = None;
    let mut pending_verdict = None;
    let mut pending_token = None;
    let mut pending_view_revision = None;
    let mut committed_verdict = None;
    let mut committed_token = None;
    let mut actor = None;
    let mut note = None;
    cur.parse_struct(|c, key| match key {
        "target_id" => {
            target_id = Some(c.parse_string()?);
            Ok(())
        }
        "is_batch" => {
            is_batch = Some(c.parse_bool()?);
            Ok(())
        }
        "phase" => {
            let s = c.parse_string()?;
            phase = Some(parse_enum(
                &s,
                "ModQuarantineReviewPhase",
                ModQuarantineReviewPhase::from_str_strict,
            )?);
            Ok(())
        }
        "pending_verdict" => {
            let opt = c.parse_opt_string()?;
            pending_verdict = Some(parse_opt_enum(
                opt,
                "ModQuarantineReviewVerdict",
                ModQuarantineReviewVerdict::from_str_strict,
            )?);
            Ok(())
        }
        "pending_token" => {
            pending_token = Some(c.parse_opt_string()?);
            Ok(())
        }
        "pending_view_revision" => {
            pending_view_revision = Some(c.parse_opt_u64()?);
            Ok(())
        }
        "committed_verdict" => {
            let opt = c.parse_opt_string()?;
            committed_verdict = Some(parse_opt_enum(
                opt,
                "ModQuarantineReviewVerdict",
                ModQuarantineReviewVerdict::from_str_strict,
            )?);
            Ok(())
        }
        "committed_token" => {
            committed_token = Some(c.parse_opt_string()?);
            Ok(())
        }
        "actor" => {
            actor = Some(c.parse_string()?);
            Ok(())
        }
        "note" => {
            note = Some(c.parse_string()?);
            Ok(())
        }
        other => Err(ModQuarantineDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(ModQuarantineDeltaDecisionStateView {
        target_id: require_field(target_id, "target_id")?,
        is_batch: require_field(is_batch, "is_batch")?,
        phase: require_field(phase, "phase")?,
        pending_verdict: require_field(pending_verdict, "pending_verdict")?,
        pending_token: require_field(pending_token, "pending_token")?,
        pending_view_revision: require_field(pending_view_revision, "pending_view_revision")?,
        committed_verdict: require_field(committed_verdict, "committed_verdict")?,
        committed_token: require_field(committed_token, "committed_token")?,
        actor: require_field(actor, "actor")?,
        note: require_field(note, "note")?,
    })
}

fn parse_annotation(
    cur: &mut StrictCursor<'_>,
) -> Result<ModQuarantineDeltaAnnotationView, ModQuarantineDeltaPatchCodecError> {
    let mut annotation_id = None;
    let mut target_item_id = None;
    let mut author = None;
    let mut body = None;
    let mut revision = None;
    cur.parse_struct(|c, key| match key {
        "annotation_id" => {
            annotation_id = Some(c.parse_string()?);
            Ok(())
        }
        "target_item_id" => {
            target_item_id = Some(c.parse_opt_string()?);
            Ok(())
        }
        "author" => {
            author = Some(c.parse_string()?);
            Ok(())
        }
        "body" => {
            body = Some(c.parse_string()?);
            Ok(())
        }
        "revision" => {
            revision = Some(c.parse_u64()?);
            Ok(())
        }
        other => Err(ModQuarantineDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    Ok(ModQuarantineDeltaAnnotationView {
        annotation_id: require_field(annotation_id, "annotation_id")?,
        target_item_id: require_field(target_item_id, "target_item_id")?,
        author: require_field(author, "author")?,
        body: require_field(body, "body")?,
        revision: require_field(revision, "revision")?,
    })
}

fn parse_item_view(
    cur: &mut StrictCursor<'_>,
) -> Result<ModQuarantineDeltaItemView, ModQuarantineDeltaPatchCodecError> {
    let mut item_id = None;
    let mut item_kind = None;
    let mut op_kind = None;
    let mut target_id = None;
    let mut mod_id = None;
    let mut quarantine_status = None;
    let mut before_quarantine_status = None;
    let mut severity = None;
    let mut reason_kind = None;
    let mut blocklist_scope = None;
    let mut blocklist_enforcement = None;
    let mut before_blocklist_enforcement = None;
    let mut locked = None;
    let mut permanent = None;
    let mut protected_rule = None;
    let mut override_approved = None;
    let mut highest_violation_level = None;
    let mut blocking_count = None;
    let mut warning_count = None;
    let mut info_count = None;
    let mut risk_score_bps = None;
    let mut risk_flags = None;
    let mut forward_diff = None;
    let mut rollback_preview = None;
    let mut review_status = None;
    let mut pending_verdict = None;
    let mut committed_verdict = None;
    let mut tags = None;
    let mut reason = None;
    let mut item_digest_blake3 = None;

    cur.parse_struct(|c, key| match key {
        "item_id" => {
            item_id = Some(c.parse_string()?);
            Ok(())
        }
        "item_kind" => {
            let s = c.parse_string()?;
            item_kind = Some(parse_enum(
                &s,
                "ModQuarantineDeltaItemKind",
                ModQuarantineDeltaItemKind::from_str_strict,
            )?);
            Ok(())
        }
        "op_kind" => {
            let s = c.parse_string()?;
            op_kind = Some(parse_enum(
                &s,
                "ModQuarantineDeltaOpKind",
                ModQuarantineDeltaOpKind::from_str_strict,
            )?);
            Ok(())
        }
        "target_id" => {
            target_id = Some(c.parse_string()?);
            Ok(())
        }
        "mod_id" => {
            mod_id = Some(c.parse_string()?);
            Ok(())
        }
        "quarantine_status" => {
            let opt = c.parse_opt_string()?;
            quarantine_status = Some(parse_opt_enum(
                opt,
                "ModQuarantineStatus",
                ModQuarantineStatus::from_str_strict,
            )?);
            Ok(())
        }
        "before_quarantine_status" => {
            let opt = c.parse_opt_string()?;
            before_quarantine_status = Some(parse_opt_enum(
                opt,
                "ModQuarantineStatus",
                ModQuarantineStatus::from_str_strict,
            )?);
            Ok(())
        }
        "severity" => {
            let opt = c.parse_opt_string()?;
            severity = Some(parse_opt_enum(
                opt,
                "ModQuarantineSeverity",
                ModQuarantineSeverity::from_str_strict,
            )?);
            Ok(())
        }
        "reason_kind" => {
            let opt = c.parse_opt_string()?;
            reason_kind = Some(parse_opt_enum(
                opt,
                "ModQuarantineReasonKind",
                ModQuarantineReasonKind::from_str_strict,
            )?);
            Ok(())
        }
        "blocklist_scope" => {
            let opt = c.parse_opt_string()?;
            blocklist_scope = Some(parse_opt_enum(
                opt,
                "ModBlocklistScope",
                ModBlocklistScope::from_str_strict,
            )?);
            Ok(())
        }
        "blocklist_enforcement" => {
            let opt = c.parse_opt_string()?;
            blocklist_enforcement = Some(parse_opt_enum(
                opt,
                "ModBlocklistEnforcement",
                ModBlocklistEnforcement::from_str_strict,
            )?);
            Ok(())
        }
        "before_blocklist_enforcement" => {
            let opt = c.parse_opt_string()?;
            before_blocklist_enforcement = Some(parse_opt_enum(
                opt,
                "ModBlocklistEnforcement",
                ModBlocklistEnforcement::from_str_strict,
            )?);
            Ok(())
        }
        "locked" => {
            locked = Some(c.parse_bool()?);
            Ok(())
        }
        "permanent" => {
            permanent = Some(c.parse_bool()?);
            Ok(())
        }
        "protected_rule" => {
            protected_rule = Some(c.parse_bool()?);
            Ok(())
        }
        "override_approved" => {
            override_approved = Some(c.parse_bool()?);
            Ok(())
        }
        "highest_violation_level" => {
            let opt = c.parse_opt_string()?;
            highest_violation_level = Some(parse_opt_enum(
                opt,
                "ModQuarantinePolicyViolationLevel",
                ModQuarantinePolicyViolationLevel::from_str_strict,
            )?);
            Ok(())
        }
        "blocking_count" => {
            blocking_count = Some(c.parse_usize()?);
            Ok(())
        }
        "warning_count" => {
            warning_count = Some(c.parse_usize()?);
            Ok(())
        }
        "info_count" => {
            info_count = Some(c.parse_usize()?);
            Ok(())
        }
        "risk_score_bps" => {
            risk_score_bps = Some(c.parse_u16()?);
            Ok(())
        }
        "risk_flags" => {
            risk_flags = Some(c.parse_list(parse_risk_flag)?);
            Ok(())
        }
        "forward_diff" => {
            forward_diff = Some(c.parse_list(parse_diff_line)?);
            Ok(())
        }
        "rollback_preview" => {
            rollback_preview = Some(parse_rollback_preview(c)?);
            Ok(())
        }
        "review_status" => {
            let s = c.parse_string()?;
            review_status = Some(parse_enum(
                &s,
                "ModQuarantineReviewStatus",
                ModQuarantineReviewStatus::from_str_strict,
            )?);
            Ok(())
        }
        "pending_verdict" => {
            let opt = c.parse_opt_string()?;
            pending_verdict = Some(parse_opt_enum(
                opt,
                "ModQuarantineReviewVerdict",
                ModQuarantineReviewVerdict::from_str_strict,
            )?);
            Ok(())
        }
        "committed_verdict" => {
            let opt = c.parse_opt_string()?;
            committed_verdict = Some(parse_opt_enum(
                opt,
                "ModQuarantineReviewVerdict",
                ModQuarantineReviewVerdict::from_str_strict,
            )?);
            Ok(())
        }
        "tags" => {
            let list = c.parse_list(StrictCursor::parse_string)?;
            tags = Some(list.into_iter().collect());
            Ok(())
        }
        "reason" => {
            reason = Some(c.parse_string()?);
            Ok(())
        }
        "item_digest_blake3" => {
            item_digest_blake3 = Some(c.parse_string()?);
            Ok(())
        }
        other => Err(ModQuarantineDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;

    Ok(ModQuarantineDeltaItemView {
        item_id: require_field(item_id, "item_id")?,
        item_kind: require_field(item_kind, "item_kind")?,
        op_kind: require_field(op_kind, "op_kind")?,
        target_id: require_field(target_id, "target_id")?,
        mod_id: require_field(mod_id, "mod_id")?,
        quarantine_status: require_field(quarantine_status, "quarantine_status")?,
        before_quarantine_status: require_field(
            before_quarantine_status,
            "before_quarantine_status",
        )?,
        severity: require_field(severity, "severity")?,
        reason_kind: require_field(reason_kind, "reason_kind")?,
        blocklist_scope: require_field(blocklist_scope, "blocklist_scope")?,
        blocklist_enforcement: require_field(blocklist_enforcement, "blocklist_enforcement")?,
        before_blocklist_enforcement: require_field(
            before_blocklist_enforcement,
            "before_blocklist_enforcement",
        )?,
        locked: require_field(locked, "locked")?,
        permanent: require_field(permanent, "permanent")?,
        protected_rule: require_field(protected_rule, "protected_rule")?,
        override_approved: require_field(override_approved, "override_approved")?,
        highest_violation_level: require_field(highest_violation_level, "highest_violation_level")?,
        blocking_count: require_field(blocking_count, "blocking_count")?,
        warning_count: require_field(warning_count, "warning_count")?,
        info_count: require_field(info_count, "info_count")?,
        risk_score_bps: require_field(risk_score_bps, "risk_score_bps")?,
        risk_flags: require_field(risk_flags, "risk_flags")?,
        forward_diff: require_field(forward_diff, "forward_diff")?,
        rollback_preview: require_field(rollback_preview, "rollback_preview")?,
        review_status: require_field(review_status, "review_status")?,
        pending_verdict: require_field(pending_verdict, "pending_verdict")?,
        committed_verdict: require_field(committed_verdict, "committed_verdict")?,
        tags: require_field(tags, "tags")?,
        reason: require_field(reason, "reason")?,
        item_digest_blake3: require_field(item_digest_blake3, "item_digest_blake3")?,
    })
}

fn parse_batch_summary(
    cur: &mut StrictCursor<'_>,
) -> Result<ModQuarantineDeltaBatchSummaryView, ModQuarantineDeltaPatchCodecError> {
    let mut patch_id = None;
    let mut sequence = None;
    let mut workspace_id = None;
    let mut base_revision = None;
    let mut target_revision = None;
    let mut base_policy_epoch = None;
    let mut target_policy_epoch = None;
    let mut author = None;
    let mut reason = None;
    let mut payload_digest_valid = None;
    let mut content_digest_valid = None;
    let mut batch_risk_flags = None;
    let mut total_items = None;
    let mut quarantine_item_count = None;
    let mut blocklist_item_count = None;
    let mut protected_policy_item_count = None;
    let mut blocking_item_count = None;
    let mut warning_item_count = None;
    let mut clean_item_count = None;
    let mut approved_item_count = None;
    let mut rejected_item_count = None;
    let mut deferred_item_count = None;
    let mut pending_item_count = None;
    let mut blocking_ratio_bps = None;
    let mut reviewed_ratio_bps = None;
    let mut aggregate_risk_score_bps = None;
    let mut batch_review_status = None;
    let mut batch_digest_blake3 = None;

    cur.parse_struct(|c, key| match key {
        "patch_id" => {
            patch_id = Some(c.parse_string()?);
            Ok(())
        }
        "sequence" => {
            sequence = Some(c.parse_u64()?);
            Ok(())
        }
        "workspace_id" => {
            workspace_id = Some(c.parse_string()?);
            Ok(())
        }
        "base_revision" => {
            base_revision = Some(c.parse_u64()?);
            Ok(())
        }
        "target_revision" => {
            target_revision = Some(c.parse_u64()?);
            Ok(())
        }
        "base_policy_epoch" => {
            base_policy_epoch = Some(c.parse_u64()?);
            Ok(())
        }
        "target_policy_epoch" => {
            target_policy_epoch = Some(c.parse_u64()?);
            Ok(())
        }
        "author" => {
            author = Some(c.parse_string()?);
            Ok(())
        }
        "reason" => {
            reason = Some(c.parse_string()?);
            Ok(())
        }
        "payload_digest_valid" => {
            payload_digest_valid = Some(c.parse_bool()?);
            Ok(())
        }
        "content_digest_valid" => {
            content_digest_valid = Some(c.parse_bool()?);
            Ok(())
        }
        "batch_risk_flags" => {
            batch_risk_flags = Some(c.parse_list(parse_risk_flag)?);
            Ok(())
        }
        "total_items" => {
            total_items = Some(c.parse_usize()?);
            Ok(())
        }
        "quarantine_item_count" => {
            quarantine_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "blocklist_item_count" => {
            blocklist_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "protected_policy_item_count" => {
            protected_policy_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "blocking_item_count" => {
            blocking_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "warning_item_count" => {
            warning_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "clean_item_count" => {
            clean_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "approved_item_count" => {
            approved_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "rejected_item_count" => {
            rejected_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "deferred_item_count" => {
            deferred_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "pending_item_count" => {
            pending_item_count = Some(c.parse_usize()?);
            Ok(())
        }
        "blocking_ratio_bps" => {
            blocking_ratio_bps = Some(c.parse_u16()?);
            Ok(())
        }
        "reviewed_ratio_bps" => {
            reviewed_ratio_bps = Some(c.parse_u16()?);
            Ok(())
        }
        "aggregate_risk_score_bps" => {
            aggregate_risk_score_bps = Some(c.parse_u16()?);
            Ok(())
        }
        "batch_review_status" => {
            let s = c.parse_string()?;
            batch_review_status = Some(parse_enum(
                &s,
                "ModQuarantineReviewStatus",
                ModQuarantineReviewStatus::from_str_strict,
            )?);
            Ok(())
        }
        "batch_digest_blake3" => {
            batch_digest_blake3 = Some(c.parse_string()?);
            Ok(())
        }
        other => Err(ModQuarantineDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;

    Ok(ModQuarantineDeltaBatchSummaryView {
        patch_id: require_field(patch_id, "patch_id")?,
        sequence: require_field(sequence, "sequence")?,
        workspace_id: require_field(workspace_id, "workspace_id")?,
        base_revision: require_field(base_revision, "base_revision")?,
        target_revision: require_field(target_revision, "target_revision")?,
        base_policy_epoch: require_field(base_policy_epoch, "base_policy_epoch")?,
        target_policy_epoch: require_field(target_policy_epoch, "target_policy_epoch")?,
        author: require_field(author, "author")?,
        reason: require_field(reason, "reason")?,
        payload_digest_valid: require_field(payload_digest_valid, "payload_digest_valid")?,
        content_digest_valid: require_field(content_digest_valid, "content_digest_valid")?,
        batch_risk_flags: require_field(batch_risk_flags, "batch_risk_flags")?,
        total_items: require_field(total_items, "total_items")?,
        quarantine_item_count: require_field(quarantine_item_count, "quarantine_item_count")?,
        blocklist_item_count: require_field(blocklist_item_count, "blocklist_item_count")?,
        protected_policy_item_count: require_field(
            protected_policy_item_count,
            "protected_policy_item_count",
        )?,
        blocking_item_count: require_field(blocking_item_count, "blocking_item_count")?,
        warning_item_count: require_field(warning_item_count, "warning_item_count")?,
        clean_item_count: require_field(clean_item_count, "clean_item_count")?,
        approved_item_count: require_field(approved_item_count, "approved_item_count")?,
        rejected_item_count: require_field(rejected_item_count, "rejected_item_count")?,
        deferred_item_count: require_field(deferred_item_count, "deferred_item_count")?,
        pending_item_count: require_field(pending_item_count, "pending_item_count")?,
        blocking_ratio_bps: require_field(blocking_ratio_bps, "blocking_ratio_bps")?,
        reviewed_ratio_bps: require_field(reviewed_ratio_bps, "reviewed_ratio_bps")?,
        aggregate_risk_score_bps: require_field(
            aggregate_risk_score_bps,
            "aggregate_risk_score_bps",
        )?,
        batch_review_status: require_field(batch_review_status, "batch_review_status")?,
        batch_digest_blake3: require_field(batch_digest_blake3, "batch_digest_blake3")?,
    })
}

fn parse_view_strict(
    input: &str,
    format: CodecFormat,
) -> Result<ModQuarantineDeltaPatchView, ModQuarantineDeltaPatchCodecError> {
    let mut cur = StrictCursor::new(input, format);
    let mut schema_version = None;
    let mut view_revision = None;
    let mut state_digest_blake3 = None;
    let mut batch_summary = None;
    let mut sort_order = None;
    let mut page = None;
    let mut page_size = None;
    let mut total_filtered_items = None;
    let mut total_pages = None;
    let mut items = None;
    let mut item_decisions = None;
    let mut batch_decision = None;
    let mut annotations = None;
    let mut view_digest_blake3 = None;

    cur.parse_struct(|c, key| match key {
        "schema_version" => {
            schema_version = Some(c.parse_u32()?);
            Ok(())
        }
        "view_revision" => {
            view_revision = Some(c.parse_u64()?);
            Ok(())
        }
        "state_digest_blake3" => {
            state_digest_blake3 = Some(c.parse_string()?);
            Ok(())
        }
        "batch_summary" => {
            batch_summary = Some(parse_batch_summary(c)?);
            Ok(())
        }
        "sort_order" => {
            let s = c.parse_string()?;
            sort_order = Some(parse_enum(
                &s,
                "ModQuarantineDeltaSortOrder",
                ModQuarantineDeltaSortOrder::from_str_strict,
            )?);
            Ok(())
        }
        "page" => {
            page = Some(c.parse_usize()?);
            Ok(())
        }
        "page_size" => {
            page_size = Some(c.parse_usize()?);
            Ok(())
        }
        "total_filtered_items" => {
            total_filtered_items = Some(c.parse_usize()?);
            Ok(())
        }
        "total_pages" => {
            total_pages = Some(c.parse_usize()?);
            Ok(())
        }
        "items" => {
            items = Some(c.parse_list(parse_item_view)?);
            Ok(())
        }
        "item_decisions" => {
            item_decisions = Some(c.parse_string_map(parse_decision_state)?);
            Ok(())
        }
        "batch_decision" => {
            batch_decision = Some(parse_decision_state(c)?);
            Ok(())
        }
        "annotations" => {
            annotations = Some(c.parse_list(parse_annotation)?);
            Ok(())
        }
        "view_digest_blake3" => {
            view_digest_blake3 = Some(c.parse_string()?);
            Ok(())
        }
        other => Err(ModQuarantineDeltaPatchCodecError::UnknownField {
            field: other.to_owned(),
        }),
    })?;
    cur.expect_eof()?;

    let schema_version = require_field(schema_version, "schema_version")?;
    if schema_version != MOD_QUARANTINE_DELTA_PATCH_VIEW_SCHEMA_VERSION {
        return Err(
            ModQuarantineDeltaPatchCodecError::UnsupportedSchemaVersion {
                expected: MOD_QUARANTINE_DELTA_PATCH_VIEW_SCHEMA_VERSION,
                actual: schema_version,
            },
        );
    }

    let view = ModQuarantineDeltaPatchView {
        schema_version,
        view_revision: require_field(view_revision, "view_revision")?,
        state_digest_blake3: require_field(state_digest_blake3, "state_digest_blake3")?,
        batch_summary: require_field(batch_summary, "batch_summary")?,
        sort_order: require_field(sort_order, "sort_order")?,
        page: require_field(page, "page")?,
        page_size: require_field(page_size, "page_size")?,
        total_filtered_items: require_field(total_filtered_items, "total_filtered_items")?,
        total_pages: require_field(total_pages, "total_pages")?,
        items: require_field(items, "items")?,
        item_decisions: require_field(item_decisions, "item_decisions")?,
        batch_decision: require_field(batch_decision, "batch_decision")?,
        annotations: require_field(annotations, "annotations")?,
        view_digest_blake3: require_field(view_digest_blake3, "view_digest_blake3")?,
    };

    let expected_digest = compute_mod_quarantine_delta_view_digest(&view);
    if view.view_digest_blake3 != expected_digest {
        return Err(ModQuarantineDeltaPatchCodecError::ViewDigestMismatch {
            expected: expected_digest,
            actual: view.view_digest_blake3,
        });
    }

    Ok(view)
}

/// 严格反序列化并防篡改校验 JSON 视图快照。
pub fn parse_mod_quarantine_delta_patch_view_json_strict(
    input: &str,
) -> Result<ModQuarantineDeltaPatchView, ModQuarantineDeltaPatchCodecError> {
    parse_view_strict(input, CodecFormat::Json)
}

/// 严格反序列化并防篡改校验 RON 视图快照。
pub fn parse_mod_quarantine_delta_patch_view_ron_strict(
    input: &str,
) -> Result<ModQuarantineDeltaPatchView, ModQuarantineDeltaPatchCodecError> {
    parse_view_strict(input, CodecFormat::Ron)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, MOD_QUARANTINE_DELTA_PATCH_DIGEST_HEX_LEN).collect()
    }

    fn make_entry(
        entry_id: &str,
        mod_id: &str,
        status: ModQuarantineStatus,
        severity: ModQuarantineSeverity,
        locked: bool,
    ) -> ModQuarantineEntryState {
        ModQuarantineEntryState {
            entry_id: entry_id.to_owned(),
            mod_id: mod_id.to_owned(),
            affected_versions: BTreeSet::from(["1.0.0".to_owned()]),
            status,
            severity,
            reason_kind: ModQuarantineReasonKind::SandboxViolation,
            reason_detail: "unauthorized fs probe".to_owned(),
            reported_by: "sec-bot".to_owned(),
            locked,
            tags: BTreeSet::from(["sandbox".to_owned()]),
            metadata: BTreeMap::from([("ticket".to_owned(), "SEC-100".to_owned())]),
        }
    }

    fn make_rule(
        rule_id: &str,
        target: &str,
        enforcement: ModBlocklistEnforcement,
        permanent: bool,
    ) -> ModBlocklistRuleState {
        ModBlocklistRuleState {
            rule_id: rule_id.to_owned(),
            scope: ModBlocklistScope::ModId,
            target_value: target.to_owned(),
            enforcement,
            reason: "malicious native call".to_owned(),
            issued_by: "sec-ops".to_owned(),
            permanent,
            tags: BTreeSet::from(["block".to_owned()]),
            metadata: BTreeMap::from([("policy".to_owned(), "strict".to_owned())]),
        }
    }

    fn seal_batch(
        mut batch: ModQuarantineDeltaPatchBatchInput,
    ) -> ModQuarantineDeltaPatchBatchInput {
        let payload = compute_mod_quarantine_delta_payload_blake3_hex(&batch);
        let content = compute_mod_quarantine_delta_content_blake3_hex(&batch, &payload);
        batch.payload_blake3_hex = payload;
        batch.content_blake3_hex = content;
        batch
    }

    fn clean_batch() -> ModQuarantineDeltaPatchBatchInput {
        let item_a = ModQuarantineDeltaItemInput {
            item_id: "quarantine:q-001".to_owned(),
            item_kind: ModQuarantineDeltaItemKind::QuarantineEntry,
            op_kind: ModQuarantineDeltaOpKind::Add,
            target_id: "q-001".to_owned(),
            mod_id: "mod.alpha".to_owned(),
            before_entry: None,
            after_entry: Some(make_entry(
                "q-001",
                "mod.alpha",
                ModQuarantineStatus::Active,
                ModQuarantineSeverity::Medium,
                false,
            )),
            before_rule: None,
            after_rule: None,
            protected_rule_referenced_exists: true,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "initial quarantine".to_owned(),
        };
        let item_b = ModQuarantineDeltaItemInput {
            item_id: "blocklist:r-001".to_owned(),
            item_kind: ModQuarantineDeltaItemKind::BlocklistRule,
            op_kind: ModQuarantineDeltaOpKind::Add,
            target_id: "r-001".to_owned(),
            mod_id: "mod.beta".to_owned(),
            before_entry: None,
            after_entry: None,
            before_rule: None,
            after_rule: Some(make_rule(
                "r-001",
                "mod.beta",
                ModBlocklistEnforcement::BlockLoad,
                false,
            )),
            protected_rule_referenced_exists: true,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "add blocklist rule".to_owned(),
        };

        seal_batch(ModQuarantineDeltaPatchBatchInput {
            schema_version: 1,
            patch_id: "patch-2026-001".to_owned(),
            sequence: 7,
            workspace_id: "ws-main".to_owned(),
            base_revision: 10,
            target_revision: 11,
            expected_base_revision: Some(10),
            base_policy_epoch: 3,
            target_policy_epoch: 3,
            expected_base_policy_epoch: Some(3),
            base_snapshot_blake3_hex: hex64('a'),
            expected_base_snapshot_blake3_hex: Some(hex64('a')),
            target_snapshot_blake3_hex: hex64('b'),
            previous_snapshot_blake3_hex: Some(hex64('9')),
            author: "alice".to_owned(),
            reason: "routine quarantine update".to_owned(),
            approval_token: None,
            approval_notes: vec!["reviewed-by-ops".to_owned()],
            approval_policy: ModQuarantineDeltaApprovalPolicy {
                core_mod_ids: BTreeSet::from(["mod.core.engine".to_owned()]),
                ..ModQuarantineDeltaApprovalPolicy::default()
            },
            items: vec![item_a, item_b],
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        })
    }

    #[test]
    fn clean_flow_and_input_permutation_invariance() {
        let batch_a = clean_batch();
        let mut batch_b = batch_a.clone();
        batch_b.items.reverse();

        let vm_a = ModQuarantineDeltaPatchViewModel::from_batch(&batch_a);
        let vm_b = ModQuarantineDeltaPatchViewModel::from_batch(&batch_b);
        let view_a = vm_a.view();
        let view_b = vm_b.view();

        assert!(view_a.batch_summary.payload_digest_valid);
        assert!(view_a.batch_summary.content_digest_valid);
        assert_eq!(view_a.batch_summary.blocking_item_count, 0);
        assert_eq!(view_a.batch_summary.total_items, 2);
        assert_eq!(view_a.view_digest_blake3, view_b.view_digest_blake3);
        assert_eq!(
            view_a.batch_summary.batch_digest_blake3,
            view_b.batch_summary.batch_digest_blake3
        );
    }

    #[test]
    fn diagnoses_all_batch_and_item_security_gates() {
        let mut batch = clean_batch();
        batch.base_snapshot_blake3_hex = "INVALID".to_owned();
        batch.expected_base_revision = Some(9);
        batch.target_revision = 10;
        batch.target_policy_epoch = 2;
        batch.payload_blake3_hex = hex64('f');
        batch.content_blake3_hex = hex64('e');

        let locked_mut = ModQuarantineDeltaItemInput {
            item_id: "quarantine:q-locked".to_owned(),
            item_kind: ModQuarantineDeltaItemKind::QuarantineEntry,
            op_kind: ModQuarantineDeltaOpKind::Update,
            target_id: "q-locked".to_owned(),
            mod_id: "mod.core.engine".to_owned(),
            before_entry: Some(make_entry(
                "q-locked",
                "mod.core.engine",
                ModQuarantineStatus::EscalatedToBlocklist,
                ModQuarantineSeverity::Critical,
                true,
            )),
            after_entry: Some(make_entry(
                "q-locked",
                "mod.core.engine",
                ModQuarantineStatus::Active,
                ModQuarantineSeverity::Critical,
                true,
            )),
            before_rule: None,
            after_rule: None,
            protected_rule_referenced_exists: true,
            override_approved: false,
            requires_approval_token: true,
            approval_token: None,
            reason: "attempt unauthorized downgrade".to_owned(),
        };

        let perm_relax = ModQuarantineDeltaItemInput {
            item_id: "blocklist:r-perm".to_owned(),
            item_kind: ModQuarantineDeltaItemKind::BlocklistRule,
            op_kind: ModQuarantineDeltaOpKind::Update,
            target_id: "r-perm".to_owned(),
            mod_id: "mod.bad".to_owned(),
            before_entry: None,
            after_entry: None,
            before_rule: Some(make_rule(
                "r-perm",
                "mod.bad",
                ModBlocklistEnforcement::HardRevoke,
                true,
            )),
            after_rule: Some(make_rule(
                "r-perm",
                "mod.bad",
                ModBlocklistEnforcement::WarnOnly,
                false,
            )),
            protected_rule_referenced_exists: true,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "relax permanent rule".to_owned(),
        };

        let protected_dangling = ModQuarantineDeltaItemInput {
            item_id: "protected:r-missing".to_owned(),
            item_kind: ModQuarantineDeltaItemKind::ProtectedRulePolicy,
            op_kind: ModQuarantineDeltaOpKind::Add,
            target_id: "r-missing".to_owned(),
            mod_id: String::new(),
            before_entry: None,
            after_entry: None,
            before_rule: None,
            after_rule: None,
            protected_rule_referenced_exists: false,
            override_approved: false,
            requires_approval_token: false,
            approval_token: None,
            reason: "tamper protected rule".to_owned(),
        };

        batch.items = vec![locked_mut, perm_relax, protected_dangling];

        let vm = ModQuarantineDeltaPatchViewModel::from_batch(&batch);
        let view = vm.view();
        let batch_kinds: BTreeSet<ModQuarantineRiskKind> = view
            .batch_summary
            .batch_risk_flags
            .iter()
            .map(|f| f.kind)
            .collect();
        assert!(batch_kinds.contains(&ModQuarantineRiskKind::InvalidDigestFormat));
        assert!(batch_kinds.contains(&ModQuarantineRiskKind::PayloadDigestMismatch));
        assert!(batch_kinds.contains(&ModQuarantineRiskKind::ContentDigestMismatch));
        assert!(batch_kinds.contains(&ModQuarantineRiskKind::BaselineDrift));
        assert!(batch_kinds.contains(&ModQuarantineRiskKind::RevisionRegression));
        assert!(batch_kinds.contains(&ModQuarantineRiskKind::PolicyEpochRegression));

        let all_item_kinds: BTreeSet<ModQuarantineRiskKind> = view
            .items
            .iter()
            .flat_map(|i| i.risk_flags.iter().map(|f| f.kind))
            .collect();
        assert!(all_item_kinds.contains(&ModQuarantineRiskKind::UnauthorizedLockedEntryMutation));
        assert!(all_item_kinds.contains(&ModQuarantineRiskKind::IllegalStatusRegression));
        assert!(all_item_kinds.contains(&ModQuarantineRiskKind::CoreModMisQuarantine));
        assert!(all_item_kinds.contains(&ModQuarantineRiskKind::MissingApprovalToken));
        assert!(
            all_item_kinds.contains(&ModQuarantineRiskKind::UnauthorizedPermanentRuleRelaxation)
        );
        assert!(all_item_kinds.contains(&ModQuarantineRiskKind::ProtectedRulePolicyTampering));
        assert!(all_item_kinds.contains(&ModQuarantineRiskKind::DanglingProtectedRuleReference));
    }

    #[test]
    fn two_phase_workflow_guard_and_codec_roundtrip() {
        let batch = clean_batch();
        let mut vm = ModQuarantineDeltaPatchViewModel::from_batch(&batch);
        let rev0 = vm.view_revision();

        let pending = vm
            .dispatch(ModQuarantineDeltaPatchAction::RequestItemDecision {
                item_id: "quarantine:q-001".to_owned(),
                verdict: ModQuarantineReviewVerdict::Approve,
                actor: "reviewer".to_owned(),
                note: "looks good".to_owned(),
                expected_view_revision: rev0,
            })
            .expect("request should succeed");
        let token = match &pending.intents[0] {
            ModQuarantineDeltaPatchIntent::ItemDecisionPending { confirm_token, .. } => {
                confirm_token.clone()
            }
            other => panic!("unexpected intent: {other:?}"),
        };

        let committed = vm
            .dispatch(ModQuarantineDeltaPatchAction::ConfirmItemDecision {
                item_id: "quarantine:q-001".to_owned(),
                confirm_token: token,
                expected_view_revision: pending.view_revision,
            })
            .expect("confirm should succeed");
        assert_eq!(committed.view_revision, rev0 + 2);

        let view = vm.view();
        let json = format_mod_quarantine_delta_patch_view_json(&view);
        let ron = format_mod_quarantine_delta_patch_view_ron(&view);
        let parsed_json =
            parse_mod_quarantine_delta_patch_view_json_strict(&json).expect("json roundtrip");
        let parsed_ron =
            parse_mod_quarantine_delta_patch_view_ron_strict(&ron).expect("ron roundtrip");
        assert_eq!(parsed_json, view);
        assert_eq!(parsed_ron, view);

        let tampered = json.replacen("\"patch-2026-001\"", "\"patch-tampered\"", 1);
        assert!(matches!(
            parse_mod_quarantine_delta_patch_view_json_strict(&tampered),
            Err(ModQuarantineDeltaPatchCodecError::ViewDigestMismatch { .. })
        ));
    }
}
