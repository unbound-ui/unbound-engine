//! Mod 沙箱安全证明增量补丁无头 UI 视图模型（Spec `#293`）。
//!
//! 对齐持久层 `mod_sandbox_attestation_delta_patch_store`（PR `#567`）的数据模型、
//! 双层域分离 BLAKE3 摘要与安全策略语义，提供：
//! - 只读快照投影（信任锚、Mod 安全证明条目、撤销/封禁记录与基线安全策略）；
//! - 多维筛选、不区分 ASCII 大小写关键字检索、稳定排序与安全分页；
//! - 正向结构化差异行预览与互逆回滚预览；
//! - 受保护信任根/核心 Mod 防降级/防删除诊断、基线摘要漂移与双层 BLAKE3 摘要校验；
//! - 两阶段 BLAKE3 确认令牌的单条/批量审阅状态机与审阅批注 CRUD；
//! - 规范 LF 编码摘要 / JSON / RON 导出（支持 `*_into(&mut String)` 缓冲复用）与严格反序列化。
//!
//! 约束：纯无头逻辑、零新外部依赖、零浮点、零墙钟时间、全量 `BTreeMap`/`BTreeSet`。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

/// 视图快照 Schema 版本号。
pub const MOD_SANDBOX_ATTESTATION_DELTA_VIEW_SCHEMA_VERSION: u32 = 1;
/// 默认每页条目数。
pub const MOD_SANDBOX_ATTESTATION_DELTA_DEFAULT_PAGE_SIZE: usize = 20;
/// 允许的最大每页条目数。
pub const MOD_SANDBOX_ATTESTATION_DELTA_MAX_PAGE_SIZE: usize = 200;
/// 信任链允许最大深度（对齐持久层契约）。
pub const MOD_SANDBOX_ATTESTATION_DELTA_MAX_CHAIN_DEPTH: u8 = 8;
/// 备注/原因文本最大字节长度（对齐持久层契约）。
pub const MOD_SANDBOX_ATTESTATION_DELTA_MAX_TEXT_LEN: usize = 256;
/// BLAKE3 十六进制摘要固定长度。
pub const MOD_SANDBOX_ATTESTATION_DELTA_DIGEST_HEX_LEN: usize = 64;

/// 状态摘要 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_sandbox_attestation_delta_patch.state.v1";
/// 视图快照摘要 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_VIEW_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_sandbox_attestation_delta_patch.view.v1";
/// 单条增量项摘要 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_ITEM_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_sandbox_attestation_delta_patch.item.v1";
/// 批次摘要 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_BATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_sandbox_attestation_delta_patch.batch.v1";
/// 差异摘要 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound.ui.mod_sandbox_attestation_delta_patch.diff.v1";
/// 单条审阅决策令牌 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.mod_sandbox_attestation_delta_patch.decision_token.v1";
/// 批量审阅决策令牌 BLAKE3 域分离前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_BATCH_TOKEN_DOMAIN: &[u8] =
    b"unbound.ui.mod_sandbox_attestation_delta_patch.batch_token.v1";

/// 增量记录所属域（对齐持久层信任锚、安全证明、撤销记录与基线策略）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaKind {
    /// 信任锚 / 信任根与签名证书。
    TrustAnchor,
    /// Mod 安全证明条目。
    AttestationRecord,
    /// 吊销 / 封禁记录。
    Revocation,
    /// 基线安全策略（最低信任等级与目标序号）。
    BaselinePolicy,
}

impl ModSandboxAttestationDeltaKind {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustAnchor => "trust_anchor",
            Self::AttestationRecord => "attestation_record",
            Self::Revocation => "revocation",
            Self::BaselinePolicy => "baseline_policy",
        }
    }

    /// 从规范字符串解析增量类别。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "trust_anchor" | "TrustAnchor" => Some(Self::TrustAnchor),
            "attestation_record" | "AttestationRecord" => Some(Self::AttestationRecord),
            "revocation" | "Revocation" => Some(Self::Revocation),
            "baseline_policy" | "BaselinePolicy" => Some(Self::BaselinePolicy),
            _ => None,
        }
    }
}

/// 增量操作类型（对齐持久层 `Add` / `Update` / `Remove`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaOpKind {
    /// 新增条目。
    Add,
    /// 更新既有条目。
    Update,
    /// 移除既有条目。
    Remove,
}

impl ModSandboxAttestationDeltaOpKind {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Update => "update",
            Self::Remove => "remove",
        }
    }

    /// 从规范字符串解析操作类型。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "add" | "Add" => Some(Self::Add),
            "update" | "Update" => Some(Self::Update),
            "remove" | "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// Mod 沙箱信任等级（严格单调递增序：`Untrusted < Community < Verified < Official < CoreSystem`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaTrustTier {
    /// 未受信任。
    Untrusted,
    /// 社区级信任。
    Community,
    /// 已验证级信任。
    Verified,
    /// 官方级信任。
    Official,
    /// 核心系统级信任。
    CoreSystem,
}

impl ModSandboxAttestationDeltaTrustTier {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Community => "community",
            Self::Verified => "verified",
            Self::Official => "official",
            Self::CoreSystem => "core_system",
        }
    }

    /// 从规范字符串解析信任等级。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "untrusted" | "Untrusted" => Some(Self::Untrusted),
            "community" | "Community" => Some(Self::Community),
            "verified" | "Verified" => Some(Self::Verified),
            "official" | "Official" => Some(Self::Official),
            "core_system" | "CoreSystem" => Some(Self::CoreSystem),
            _ => None,
        }
    }
}

/// 签名与证书链强度策略（严格单调递增序：`DigestOnly < Ed25519 < Ed25519MultiSig < HardwareRooted`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaSignaturePolicy {
    /// 仅内容摘要校验。
    DigestOnly,
    /// 单 Ed25519 签名。
    Ed25519,
    /// 多签 Ed25519 门限签名。
    Ed25519MultiSig,
    /// 硬件根信任证书链。
    HardwareRooted,
}

impl ModSandboxAttestationDeltaSignaturePolicy {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DigestOnly => "digest_only",
            Self::Ed25519 => "ed25519",
            Self::Ed25519MultiSig => "ed25519_multi_sig",
            Self::HardwareRooted => "hardware_rooted",
        }
    }

    /// 从规范字符串解析签名策略。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "digest_only" | "DigestOnly" => Some(Self::DigestOnly),
            "ed25519" | "Ed25519" => Some(Self::Ed25519),
            "ed25519_multi_sig" | "Ed25519MultiSig" => Some(Self::Ed25519MultiSig),
            "hardware_rooted" | "HardwareRooted" => Some(Self::HardwareRooted),
            _ => None,
        }
    }
}

/// 信任锚与安全证明锁定策略（严格单调递增序：`Unlocked < Protected < Immutable`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaLockPolicy {
    /// 普通可变更条目。
    Unlocked,
    /// 受保护条目，变更/删除或降级锁定需审批门禁放行。
    Protected,
    /// 不可变核心条目，变更/删除或降级锁定需显式不可变覆写许可。
    Immutable,
}

impl ModSandboxAttestationDeltaLockPolicy {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::Protected => "protected",
            Self::Immutable => "immutable",
        }
    }

    /// 从规范字符串解析锁定策略。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "unlocked" | "Unlocked" => Some(Self::Unlocked),
            "protected" | "Protected" => Some(Self::Protected),
            "immutable" | "Immutable" => Some(Self::Immutable),
            _ => None,
        }
    }
}

/// 撤销目标类型（对齐持久层）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaRevocationTargetKind {
    /// 按安全证明摘要撤销。
    AttestationDigest,
    /// 按 Mod 包摘要撤销。
    PackageDigest,
    /// 按 Mod 标识撤销。
    ModId,
    /// 按签发者标识撤销。
    IssuerId,
}

impl ModSandboxAttestationDeltaRevocationTargetKind {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttestationDigest => "attestation_digest",
            Self::PackageDigest => "package_digest",
            Self::ModId => "mod_id",
            Self::IssuerId => "issuer_id",
        }
    }

    /// 从规范字符串解析撤销目标类型。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "attestation_digest" | "AttestationDigest" => Some(Self::AttestationDigest),
            "package_digest" | "PackageDigest" => Some(Self::PackageDigest),
            "mod_id" | "ModId" => Some(Self::ModId),
            "issuer_id" | "IssuerId" => Some(Self::IssuerId),
            _ => None,
        }
    }
}

/// 撤销严重级别（严格单调递增序：`Advisory < High < Critical`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaRevocationSeverity {
    /// 提示级撤销。
    Advisory,
    /// 高危撤销。
    High,
    /// 严重安全事件撤销。
    Critical,
}

impl ModSandboxAttestationDeltaRevocationSeverity {
    /// 是否属于高危撤销（`High` 或 `Critical`）。
    #[must_use]
    pub const fn is_high_risk(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }

    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "advisory",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// 从规范字符串解析撤销严重级别。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "advisory" | "Advisory" => Some(Self::Advisory),
            "high" | "High" => Some(Self::High),
            "critical" | "Critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// 持久层预检审计状态（对齐 `ModSandboxAttestationDeltaAuditStatus`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaAuditStatus {
    /// 通过预检。
    Approved,
    /// 带告警通过。
    Warning,
    /// 被阻断，禁止自动应用。
    Blocked,
}

impl ModSandboxAttestationDeltaAuditStatus {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }

    /// 从规范字符串解析审计状态。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "approved" | "Approved" => Some(Self::Approved),
            "warning" | "Warning" => Some(Self::Warning),
            "blocked" | "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 差异行类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDiffLineKind {
    /// 上下文保持不变。
    Context,
    /// 新增字段值。
    Added,
    /// 修改字段值。
    Changed,
    /// 移除字段值。
    Removed,
}

impl ModSandboxAttestationDiffLineKind {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::Added => "added",
            Self::Changed => "changed",
            Self::Removed => "removed",
        }
    }

    /// 从规范字符串解析差异行类型。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "context" | "Context" => Some(Self::Context),
            "added" | "Added" => Some(Self::Added),
            "changed" | "Changed" => Some(Self::Changed),
            "removed" | "Removed" => Some(Self::Removed),
            _ => None,
        }
    }
}

/// 结构化差异行视图（用于正向变更预览与互逆回滚预览）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDiffLineView {
    /// 字段名。
    pub field: String,
    /// 差异类型。
    pub kind: ModSandboxAttestationDiffLineKind,
    /// 变更前值（新增时为 `None`）。
    pub before: Option<String>,
    /// 变更后值（移除时为 `None`）。
    pub after: Option<String>,
}

/// 风险严重等级（严格序：`Info < Warning < Blocking`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaRiskSeverity {
    /// 提示级信息。
    Info,
    /// 警告级风险（可审阅通过）。
    Warning,
    /// 阻断级风险（禁止直接批准）。
    Blocking,
}

impl ModSandboxAttestationDeltaRiskSeverity {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    /// 从规范字符串解析严重等级。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "info" | "Info" => Some(Self::Info),
            "warning" | "Warning" => Some(Self::Warning),
            "blocking" | "Blocking" => Some(Self::Blocking),
            _ => None,
        }
    }
}

/// 风险与冲突诊断类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaRiskKind {
    /// 基线快照 BLAKE3 摘要漂移。
    BaseBaselineDigestDrift,
    /// 双层 BLAKE3 摘要校验失败（载荷或外层封装摘要不匹配/非法）。
    PatchDigestIntegrityMismatch,
    /// 持久层预检审计结果为阻断。
    PreflightAuditBlocked,
    /// 持久层预检审计存在告警。
    PreflightAuditWarning,
    /// 条目引用的补丁批次不存在。
    OrphanPatchReference,
    /// 同一批次内存在重复增量锚点。
    DuplicateDeltaAnchor,
    /// 持久层前置条件不匹配。
    PreconditionMismatch,
    /// 非法信任锚标识。
    InvalidAnchorId,
    /// 非法 Mod 标识。
    InvalidModId,
    /// 非法 64 位小写十六进制 BLAKE3 摘要。
    InvalidDigestHex,
    /// 信任链深度越界（须在 `1..=8`）。
    InvalidChainDepth,
    /// 安全证明有效纪元窗口倒挂（`valid_until_epoch < issued_epoch`）。
    InvalidEpochWindow,
    /// 未经审批修改、删除或降级 `Protected` 受保护条目。
    ProtectedMutationUnapproved,
    /// 未经审批修改、删除或降级 `Immutable` 不可变核心条目。
    ImmutableMutationUnapproved,
    /// 未经审批降级信任等级（含基线最低信任等级）。
    TrustTierDowngradeUnapproved,
    /// 未经审批降级签名策略。
    SignaturePolicyDowngradeUnapproved,
    /// 未经审批回退目标基线序号。
    SequenceRegressionUnapproved,
    /// 未经审批移除或降级高危（`High`/`Critical`）撤销条目。
    HighRiskRevocationRemovalUnapproved,
    /// 未经审批移除/降级撤销条目或回退撤销生效纪元。
    RevocationRollbackUnapproved,
    /// 不支持回滚或批次缺少回滚计划。
    RollbackUnavailable,
    /// 基线最低信任等级发生变更。
    BaselineMinimumTrustTierChanged,
    /// 外部注入的自定义诊断项。
    Custom,
}

impl ModSandboxAttestationDeltaRiskKind {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseBaselineDigestDrift => "base_baseline_digest_drift",
            Self::PatchDigestIntegrityMismatch => "patch_digest_integrity_mismatch",
            Self::PreflightAuditBlocked => "preflight_audit_blocked",
            Self::PreflightAuditWarning => "preflight_audit_warning",
            Self::OrphanPatchReference => "orphan_patch_reference",
            Self::DuplicateDeltaAnchor => "duplicate_delta_anchor",
            Self::PreconditionMismatch => "precondition_mismatch",
            Self::InvalidAnchorId => "invalid_anchor_id",
            Self::InvalidModId => "invalid_mod_id",
            Self::InvalidDigestHex => "invalid_digest_hex",
            Self::InvalidChainDepth => "invalid_chain_depth",
            Self::InvalidEpochWindow => "invalid_epoch_window",
            Self::ProtectedMutationUnapproved => "protected_mutation_unapproved",
            Self::ImmutableMutationUnapproved => "immutable_mutation_unapproved",
            Self::TrustTierDowngradeUnapproved => "trust_tier_downgrade_unapproved",
            Self::SignaturePolicyDowngradeUnapproved => "signature_policy_downgrade_unapproved",
            Self::SequenceRegressionUnapproved => "sequence_regression_unapproved",
            Self::HighRiskRevocationRemovalUnapproved => "high_risk_revocation_removal_unapproved",
            Self::RevocationRollbackUnapproved => "revocation_rollback_unapproved",
            Self::RollbackUnavailable => "rollback_unavailable",
            Self::BaselineMinimumTrustTierChanged => "baseline_minimum_trust_tier_changed",
            Self::Custom => "custom",
        }
    }

    /// 从规范字符串解析风险类别。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "base_baseline_digest_drift" | "BaseBaselineDigestDrift" => {
                Some(Self::BaseBaselineDigestDrift)
            }
            "patch_digest_integrity_mismatch" | "PatchDigestIntegrityMismatch" => {
                Some(Self::PatchDigestIntegrityMismatch)
            }
            "preflight_audit_blocked" | "PreflightAuditBlocked" => {
                Some(Self::PreflightAuditBlocked)
            }
            "preflight_audit_warning" | "PreflightAuditWarning" => {
                Some(Self::PreflightAuditWarning)
            }
            "orphan_patch_reference" | "OrphanPatchReference" => Some(Self::OrphanPatchReference),
            "duplicate_delta_anchor" | "DuplicateDeltaAnchor" => Some(Self::DuplicateDeltaAnchor),
            "precondition_mismatch" | "PreconditionMismatch" => Some(Self::PreconditionMismatch),
            "invalid_anchor_id" | "InvalidAnchorId" => Some(Self::InvalidAnchorId),
            "invalid_mod_id" | "InvalidModId" => Some(Self::InvalidModId),
            "invalid_digest_hex" | "InvalidDigestHex" => Some(Self::InvalidDigestHex),
            "invalid_chain_depth" | "InvalidChainDepth" => Some(Self::InvalidChainDepth),
            "invalid_epoch_window" | "InvalidEpochWindow" => Some(Self::InvalidEpochWindow),
            "protected_mutation_unapproved" | "ProtectedMutationUnapproved" => {
                Some(Self::ProtectedMutationUnapproved)
            }
            "immutable_mutation_unapproved" | "ImmutableMutationUnapproved" => {
                Some(Self::ImmutableMutationUnapproved)
            }
            "trust_tier_downgrade_unapproved" | "TrustTierDowngradeUnapproved" => {
                Some(Self::TrustTierDowngradeUnapproved)
            }
            "signature_policy_downgrade_unapproved" | "SignaturePolicyDowngradeUnapproved" => {
                Some(Self::SignaturePolicyDowngradeUnapproved)
            }
            "sequence_regression_unapproved" | "SequenceRegressionUnapproved" => {
                Some(Self::SequenceRegressionUnapproved)
            }
            "high_risk_revocation_removal_unapproved" | "HighRiskRevocationRemovalUnapproved" => {
                Some(Self::HighRiskRevocationRemovalUnapproved)
            }
            "revocation_rollback_unapproved" | "RevocationRollbackUnapproved" => {
                Some(Self::RevocationRollbackUnapproved)
            }
            "rollback_unavailable" | "RollbackUnavailable" => Some(Self::RollbackUnavailable),
            "baseline_minimum_trust_tier_changed" | "BaselineMinimumTrustTierChanged" => {
                Some(Self::BaselineMinimumTrustTierChanged)
            }
            "custom" | "Custom" => Some(Self::Custom),
            _ => None,
        }
    }
}

/// 审阅结论判定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaReviewVerdict {
    /// 无阻断或警告风险，可直接审阅通过。
    Ready,
    /// 存在警告级风险，需人工复核。
    NeedsReview,
    /// 存在阻断级风险，禁止批准。
    Blocked,
}

impl ModSandboxAttestationDeltaReviewVerdict {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NeedsReview => "needs_review",
            Self::Blocked => "blocked",
        }
    }

    /// 从规范字符串解析结论。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "ready" | "Ready" => Some(Self::Ready),
            "needs_review" | "NeedsReview" => Some(Self::NeedsReview),
            "blocked" | "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 审阅状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaReviewStatus {
    /// 待审阅。
    Pending,
    /// 已批准。
    Approved,
    /// 已驳回。
    Rejected,
    /// 已延后。
    Deferred,
    /// 已回滚。
    RolledBack,
}

impl ModSandboxAttestationDeltaReviewStatus {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Deferred => "deferred",
            Self::RolledBack => "rolled_back",
        }
    }

    /// 从规范字符串解析审阅状态。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "pending" | "Pending" => Some(Self::Pending),
            "approved" | "Approved" => Some(Self::Approved),
            "rejected" | "Rejected" => Some(Self::Rejected),
            "deferred" | "Deferred" => Some(Self::Deferred),
            "rolled_back" | "RolledBack" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 两阶段审阅决策目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaDecisionTarget {
    /// 批准增量。
    Approve,
    /// 驳回增量。
    Reject,
    /// 延后处理。
    Defer,
    /// 触发回滚。
    Rollback,
    /// 重置为待审阅。
    ResetPending,
}

impl ModSandboxAttestationDeltaDecisionTarget {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Defer => "defer",
            Self::Rollback => "rollback",
            Self::ResetPending => "reset_pending",
        }
    }

    /// 从规范字符串解析决策目标。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "approve" | "Approve" => Some(Self::Approve),
            "reject" | "Reject" => Some(Self::Reject),
            "defer" | "Defer" => Some(Self::Defer),
            "rollback" | "Rollback" => Some(Self::Rollback),
            "reset_pending" | "ResetPending" => Some(Self::ResetPending),
            _ => None,
        }
    }

    /// 映射为目标审阅状态。
    #[must_use]
    pub const fn resulting_status(self) -> ModSandboxAttestationDeltaReviewStatus {
        match self {
            Self::Approve => ModSandboxAttestationDeltaReviewStatus::Approved,
            Self::Reject => ModSandboxAttestationDeltaReviewStatus::Rejected,
            Self::Defer => ModSandboxAttestationDeltaReviewStatus::Deferred,
            Self::Rollback => ModSandboxAttestationDeltaReviewStatus::RolledBack,
            Self::ResetPending => ModSandboxAttestationDeltaReviewStatus::Pending,
        }
    }
}

/// 两阶段审阅状态机阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaReviewPhase {
    /// 空闲。
    Idle,
    /// 已发起决策，等待确认令牌。
    AwaitingConfirmation,
    /// 已提交生效。
    Committed,
    /// 已取消。
    Cancelled,
}

impl ModSandboxAttestationDeltaReviewPhase {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::AwaitingConfirmation => "awaiting_confirmation",
            Self::Committed => "committed",
            Self::Cancelled => "cancelled",
        }
    }

    /// 从规范字符串解析阶段。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "idle" | "Idle" => Some(Self::Idle),
            "awaiting_confirmation" | "AwaitingConfirmation" => Some(Self::AwaitingConfirmation),
            "committed" | "Committed" => Some(Self::Committed),
            "cancelled" | "Cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// 排序方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDeltaSortOrder {
    /// 风险等级降序，其次锚点升序。
    RiskThenAnchor,
    /// 锚点升序。
    AnchorAsc,
    /// 所属批次快照序号降序，其次锚点升序。
    PatchSeqDesc,
    /// 信任等级降序，其次锚点升序。
    TrustTierDescThenAnchor,
    /// 审阅状态优先，其次风险等级降序。
    ReviewStatusThenRisk,
    /// 增量类别与操作类型优先，其次锚点升序。
    KindThenOpAsc,
}

impl ModSandboxAttestationDeltaSortOrder {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RiskThenAnchor => "risk_then_anchor",
            Self::AnchorAsc => "anchor_asc",
            Self::PatchSeqDesc => "patch_seq_desc",
            Self::TrustTierDescThenAnchor => "trust_tier_desc_then_anchor",
            Self::ReviewStatusThenRisk => "review_status_then_risk",
            Self::KindThenOpAsc => "kind_then_op_asc",
        }
    }

    /// 从规范字符串解析排序方式。
    #[must_use]
    pub fn from_str_strict(s: &str) -> Option<Self> {
        match s {
            "risk_then_anchor" | "RiskThenAnchor" => Some(Self::RiskThenAnchor),
            "anchor_asc" | "AnchorAsc" => Some(Self::AnchorAsc),
            "patch_seq_desc" | "PatchSeqDesc" => Some(Self::PatchSeqDesc),
            "trust_tier_desc_then_anchor" | "TrustTierDescThenAnchor" => {
                Some(Self::TrustTierDescThenAnchor)
            }
            "review_status_then_risk" | "ReviewStatusThenRisk" => Some(Self::ReviewStatusThenRisk),
            "kind_then_op_asc" | "KindThenOpAsc" => Some(Self::KindThenOpAsc),
            _ => None,
        }
    }
}

/// 外部注入的自定义风险输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaRiskInput {
    /// 风险类别。
    pub kind: ModSandboxAttestationDeltaRiskKind,
    /// 严重等级。
    pub severity: ModSandboxAttestationDeltaRiskSeverity,
    /// 风险诊断代码。
    pub code: String,
    /// 风险详情说明。
    pub message: String,
}

/// 外部注入的初始批注输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaAnnotationInput {
    /// 批注作者。
    pub author: String,
    /// 批注正文。
    pub body: String,
    /// 关联审阅修订号。
    pub revision: u64,
}

/// 补丁批次输入（对齐 `ModSandboxAttestationDeltaPatchSnapshot` 元数据、双层摘要与审批门禁选项）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaBatchInput {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 存储单调序号。
    pub sequence: u64,
    /// 确定性逻辑时间戳（tick，非墙钟）。
    pub logical_timestamp_ticks: u64,
    /// 基线唯一标识。
    pub base_baseline_id: String,
    /// 基线单调序号。
    pub base_baseline_sequence: u64,
    /// 补丁声明的基线快照 BLAKE3 摘要（64 位小写十六进制）。
    pub base_baseline_blake3_hex: String,
    /// 运行时期望的基线快照 BLAKE3 摘要（不一致时触发基线漂移阻断）。
    pub expected_base_baseline_blake3_hex: Option<String>,
    /// 基线最低信任等级。
    pub base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 应用后目标基线序号。
    pub target_baseline_sequence: u64,
    /// 应用后目标最低信任等级。
    pub target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 内层业务载荷域分离 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 期望内层载荷 BLAKE3 摘要（不一致时触发双层摘要篡改阻断）。
    pub expected_payload_blake3_hex: Option<String>,
    /// 外层快照封装域分离 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 期望外层封装 BLAKE3 摘要（不一致时触发双层摘要篡改阻断）。
    pub expected_content_blake3_hex: Option<String>,
    /// 持久层预检审计状态。
    pub preflight_audit_status: ModSandboxAttestationDeltaAuditStatus,
    /// 是否具备可用回滚计划。
    pub rollback_plan_available: bool,
    /// 回滚目标摘要（可选）。
    pub rollback_digest_blake3: Option<String>,
    /// 是否已应用至活动状态。
    pub applied_to_active: bool,
    /// 是否允许目标基线序号回退。
    pub allow_sequence_regression: bool,
    /// 是否允许信任等级降级。
    pub allow_trust_tier_downgrade: bool,
    /// 是否允许签名策略降级。
    pub allow_signature_policy_downgrade: bool,
    /// 是否全局允许修改/删除 `Protected` 锁定条目。
    pub allow_protected_mutation: bool,
    /// 是否允许修改/删除 `Immutable` 锁定条目。
    pub allow_immutable_mutation: bool,
    /// 是否允许回滚/移除低危（`Advisory`）撤销条目或回退撤销纪元。
    pub allow_revocation_rollback: bool,
    /// 是否允许移除或降级高危（`High`/`Critical`）撤销条目。
    pub allow_high_risk_revocation_removal: bool,
    /// 白名单放行的受保护信任锚 ID 集合。
    pub approved_protected_anchors: BTreeSet<String>,
    /// 白名单放行的受保护 Mod ID 集合。
    pub approved_protected_mods: BTreeSet<String>,
    /// 补丁备注。
    pub notes: String,
    /// 批次标签。
    pub tags: BTreeSet<String>,
    /// 批次扩展键值元数据。
    pub metadata: BTreeMap<String, String>,
}

/// 单条沙箱安全证明增量项输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaEntryInput {
    /// 条目唯一标识。
    pub entry_id: String,
    /// 所属补丁批次标识。
    pub patch_id: String,
    /// 增量类别（TrustAnchor / AttestationRecord / Revocation / BaselinePolicy）。
    pub delta_kind: ModSandboxAttestationDeltaKind,
    /// 操作类型（Add / Update / Remove）。
    pub op_kind: ModSandboxAttestationDeltaOpKind,
    /// 信任锚 ID（TrustAnchor / AttestationRecord 使用）。
    pub anchor_id: Option<String>,
    /// Mod ID（AttestationRecord 或 ModId 撤销使用）。
    pub mod_id: Option<String>,
    /// 签发者标识（TrustAnchor / AttestationRecord / IssuerId 撤销使用）。
    pub issuer_id: Option<String>,
    /// 撤销规范键（Revocation 必填）。
    pub revocation_key: Option<String>,
    /// 撤销目标类型（Revocation 必填）。
    pub revocation_target_kind: Option<ModSandboxAttestationDeltaRevocationTargetKind>,
    /// 撤销目标值（Revocation 必填）。
    pub revocation_target: Option<String>,
    /// 当前生效锁定策略（变更前有效策略，用于审批门禁判定）。
    pub effective_lock_policy: ModSandboxAttestationDeltaLockPolicy,
    /// 变更前锁定策略。
    pub base_lock_policy: Option<ModSandboxAttestationDeltaLockPolicy>,
    /// 变更后锁定策略。
    pub target_lock_policy: Option<ModSandboxAttestationDeltaLockPolicy>,
    /// 变更前信任等级。
    pub base_trust_tier: Option<ModSandboxAttestationDeltaTrustTier>,
    /// 变更后信任等级。
    pub target_trust_tier: Option<ModSandboxAttestationDeltaTrustTier>,
    /// 变更前签名策略。
    pub base_signature_policy: Option<ModSandboxAttestationDeltaSignaturePolicy>,
    /// 变更后签名策略。
    pub target_signature_policy: Option<ModSandboxAttestationDeltaSignaturePolicy>,
    /// 信任锚变更前最大证书链深度。
    pub base_max_chain_depth: Option<u8>,
    /// 信任锚变更后最大证书链深度。
    pub target_max_chain_depth: Option<u8>,
    /// 信任锚变更前公钥 BLAKE3 摘要。
    pub base_public_key_digest_blake3_hex: Option<String>,
    /// 信任锚变更后公钥 BLAKE3 摘要。
    pub target_public_key_digest_blake3_hex: Option<String>,
    /// 信任锚变更前允许签发的 Mod 前缀集合。
    pub base_allowed_mod_prefixes: BTreeSet<String>,
    /// 信任锚变更后允许签发的 Mod 前缀集合。
    pub target_allowed_mod_prefixes: BTreeSet<String>,
    /// 安全证明变更前证明摘要。
    pub base_attestation_digest_blake3_hex: Option<String>,
    /// 安全证明变更后证明摘要。
    pub target_attestation_digest_blake3_hex: Option<String>,
    /// 安全证明变更前 Mod 包摘要。
    pub base_package_digest_blake3_hex: Option<String>,
    /// 安全证明变更后 Mod 包摘要。
    pub target_package_digest_blake3_hex: Option<String>,
    /// 安全证明变更前策略摘要。
    pub base_policy_digest_blake3_hex: Option<String>,
    /// 安全证明变更后策略摘要。
    pub target_policy_digest_blake3_hex: Option<String>,
    /// 安全证明变更前签发逻辑纪元。
    pub base_issued_epoch: Option<u64>,
    /// 安全证明变更后签发逻辑纪元。
    pub target_issued_epoch: Option<u64>,
    /// 安全证明变更前有效截止逻辑纪元。
    pub base_valid_until_epoch: Option<u64>,
    /// 安全证明变更后有效截止逻辑纪元。
    pub target_valid_until_epoch: Option<u64>,
    /// 撤销变更前严重级别。
    pub base_revocation_severity: Option<ModSandboxAttestationDeltaRevocationSeverity>,
    /// 撤销变更后严重级别。
    pub target_revocation_severity: Option<ModSandboxAttestationDeltaRevocationSeverity>,
    /// 撤销变更前生效逻辑纪元。
    pub base_revoked_at_epoch: Option<u64>,
    /// 撤销变更后生效逻辑纪元。
    pub target_revoked_at_epoch: Option<u64>,
    /// 基线策略变更前序号。
    pub base_baseline_sequence: Option<u64>,
    /// 基线策略变更后序号。
    pub target_baseline_sequence: Option<u64>,
    /// 变更前备注/原因。
    pub base_notes: Option<String>,
    /// 变更后备注/原因。
    pub target_notes: Option<String>,
    /// 变更说明原因。
    pub reason: String,
    /// 是否已单独审批该条目的受保护变更或降级。
    pub override_approved: bool,
    /// 持久层前置条件是否匹配。
    pub precondition_matched: bool,
    /// 单条目是否支持回滚。
    pub rollback_supported: bool,
    /// 是否已应用至活动状态。
    pub applied_to_active: bool,
    /// 初始审阅状态。
    pub initial_review_status: ModSandboxAttestationDeltaReviewStatus,
    /// 外部附加诊断。
    pub extra_risks: Vec<ModSandboxAttestationDeltaRiskInput>,
    /// 初始批注列表。
    pub initial_annotations: Vec<ModSandboxAttestationDeltaAnnotationInput>,
}

/// 筛选条件。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxAttestationDeltaFilter {
    /// 按补丁批次筛选。
    pub patch_id: Option<String>,
    /// 按增量类别筛选。
    pub delta_kind: Option<ModSandboxAttestationDeltaKind>,
    /// 按操作类型筛选。
    pub op_kind: Option<ModSandboxAttestationDeltaOpKind>,
    /// 按信任锚 ID 筛选。
    pub anchor_id: Option<String>,
    /// 按 Mod ID 筛选。
    pub mod_id: Option<String>,
    /// 按签发者 ID 筛选。
    pub issuer_id: Option<String>,
    /// 按最低信任等级筛选（目标或基线信任等级 >= 阈值）。
    pub min_trust_tier: Option<ModSandboxAttestationDeltaTrustTier>,
    /// 按签名策略筛选。
    pub signature_policy: Option<ModSandboxAttestationDeltaSignaturePolicy>,
    /// 按生效锁定策略筛选。
    pub lock_policy: Option<ModSandboxAttestationDeltaLockPolicy>,
    /// 按撤销严重级别筛选。
    pub revocation_severity: Option<ModSandboxAttestationDeltaRevocationSeverity>,
    /// 按审阅状态筛选。
    pub review_status: Option<ModSandboxAttestationDeltaReviewStatus>,
    /// 按审阅判定结论筛选。
    pub verdict: Option<ModSandboxAttestationDeltaReviewVerdict>,
    /// 按最低风险等级筛选。
    pub min_risk_severity: Option<ModSandboxAttestationDeltaRiskSeverity>,
    /// 仅保留存在阻断级风险的条目。
    pub only_with_blocking_risks: bool,
    /// 仅保留未经审批的受保护/不可变变更或降级条目。
    pub only_unapproved_protected_or_downgrade: bool,
    /// 仅保留涉及高危撤销（`High`/`Critical`）的条目。
    pub only_high_risk_revocations: bool,
    /// 仅保留支持回滚的条目。
    pub only_rollback_eligible: bool,
    /// 仅保留包含审阅批注的条目。
    pub only_annotated: bool,
    /// 关键字搜索（不区分 ASCII 大小写）。
    pub search_query: Option<String>,
}

/// 分页状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPagination {
    /// 当前页索引（从 0 开始）。
    pub page_index: usize,
    /// 每页条目数。
    pub page_size: usize,
    /// 筛选后总条目数。
    pub total_items: usize,
    /// 总页数（至少为 1）。
    pub total_pages: usize,
    /// 是否存在上一页。
    pub has_prev: bool,
    /// 是否存在下一页。
    pub has_next: bool,
}

/// 风险标记只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaRiskFlagView {
    /// 风险类别。
    pub kind: ModSandboxAttestationDeltaRiskKind,
    /// 严重等级。
    pub severity: ModSandboxAttestationDeltaRiskSeverity,
    /// 稳定诊断代码。
    pub code: String,
    /// 诊断说明。
    pub message: String,
}

/// 审阅批注只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaAnnotationView {
    /// 批注唯一标识（稳定分配）。
    pub annotation_id: String,
    /// 作者。
    pub author: String,
    /// 正文。
    pub body: String,
    /// 修订号。
    pub revision: u64,
}

/// 回滚预览只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationRollbackPreviewView {
    /// 是否可执行回滚。
    pub eligible: bool,
    /// 回滚摘要说明。
    pub summary: String,
    /// 回滚方向差异行（从目标态恢复至基线态）。
    pub preview_lines: Vec<ModSandboxAttestationDiffLineView>,
}

/// 单条增量项只读视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchItemView {
    /// 条目唯一标识。
    pub entry_id: String,
    /// 所属补丁批次标识。
    pub patch_id: String,
    /// 所属批次序号。
    pub patch_sequence: u64,
    /// 稳定锚点键（用于排序与去重诊断）。
    pub anchor_key: String,
    /// 增量类别。
    pub delta_kind: ModSandboxAttestationDeltaKind,
    /// 操作类型。
    pub op_kind: ModSandboxAttestationDeltaOpKind,
    /// 信任锚 ID（可选）。
    pub anchor_id: Option<String>,
    /// Mod ID（可选）。
    pub mod_id: Option<String>,
    /// 签发者 ID（可选）。
    pub issuer_id: Option<String>,
    /// 撤销规范键（可选）。
    pub revocation_key: Option<String>,
    /// 撤销目标类型（可选）。
    pub revocation_target_kind: Option<ModSandboxAttestationDeltaRevocationTargetKind>,
    /// 生效锁定策略。
    pub effective_lock_policy: ModSandboxAttestationDeltaLockPolicy,
    /// 锁定变更或降级是否满足审批条件。
    pub lock_approval_satisfied: bool,
    /// 变更前信任等级（可选）。
    pub base_trust_tier: Option<ModSandboxAttestationDeltaTrustTier>,
    /// 变更后信任等级（可选）。
    pub target_trust_tier: Option<ModSandboxAttestationDeltaTrustTier>,
    /// 变更前签名策略（可选）。
    pub base_signature_policy: Option<ModSandboxAttestationDeltaSignaturePolicy>,
    /// 变更后签名策略（可选）。
    pub target_signature_policy: Option<ModSandboxAttestationDeltaSignaturePolicy>,
    /// 有效撤销严重级别（取变更前/后最高级别，可选）。
    pub effective_revocation_severity: Option<ModSandboxAttestationDeltaRevocationSeverity>,
    /// 正向差异行预览。
    pub diff_lines: Vec<ModSandboxAttestationDiffLineView>,
    /// 互逆回滚预览。
    pub rollback_preview: ModSandboxAttestationRollbackPreviewView,
    /// 变更原因。
    pub reason: String,
    /// 是否已应用至活动状态。
    pub applied_to_active: bool,
    /// 当前审阅状态。
    pub review_status: ModSandboxAttestationDeltaReviewStatus,
    /// 自动审阅判定。
    pub verdict: ModSandboxAttestationDeltaReviewVerdict,
    /// 最高风险等级。
    pub highest_risk_severity: Option<ModSandboxAttestationDeltaRiskSeverity>,
    /// 风险诊断列表。
    pub risk_flags: Vec<ModSandboxAttestationDeltaRiskFlagView>,
    /// 批注列表。
    pub annotations: Vec<ModSandboxAttestationDeltaAnnotationView>,
    /// 条目内容 BLAKE3 摘要。
    pub item_digest_blake3: String,
}

/// 补丁批次只读汇总视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaBatchSummaryView {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 存储单调序号。
    pub sequence: u64,
    /// 确定性逻辑时间戳（tick）。
    pub logical_timestamp_ticks: u64,
    /// 基线标识。
    pub base_baseline_id: String,
    /// 基线序号。
    pub base_baseline_sequence: u64,
    /// 目标基线序号。
    pub target_baseline_sequence: u64,
    /// 基线最低信任等级。
    pub base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 目标最低信任等级。
    pub target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier,
    /// 基线摘要（64 位小写十六进制）。
    pub base_baseline_blake3_hex: String,
    /// 内层业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 外层快照封装 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 是否检测到基线摘要漂移。
    pub base_digest_drifted: bool,
    /// 双层 BLAKE3 摘要校验是否通过。
    pub dual_digest_verified: bool,
    /// 持久层预检审计状态。
    pub preflight_audit_status: ModSandboxAttestationDeltaAuditStatus,
    /// 是否具备回滚计划。
    pub rollback_plan_available: bool,
    /// 回滚目标摘要（可选）。
    pub rollback_digest_blake3: Option<String>,
    /// 是否已应用至活动状态。
    pub applied_to_active: bool,
    /// 批次内总条目数。
    pub total_entries: usize,
    /// 批次内阻断条目数。
    pub blocked_entries: usize,
    /// 批次内警告条目数。
    pub warning_entries: usize,
    /// 批次内已批准条目数。
    pub approved_entries: usize,
    /// 批次内可回滚条目数。
    pub rollback_eligible_entries: usize,
    /// 批次标签。
    pub tags: BTreeSet<String>,
    /// 批次摘要 BLAKE3。
    pub batch_digest_blake3: String,
}

/// 全局差异统计摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaDiffSummaryView {
    /// 信任锚增量数。
    pub trust_anchor_delta_count: usize,
    /// 安全证明增量数。
    pub attestation_delta_count: usize,
    /// 撤销记录增量数。
    pub revocation_delta_count: usize,
    /// 基线策略增量数。
    pub baseline_policy_delta_count: usize,
    /// Add 操作数。
    pub add_count: usize,
    /// Update 操作数。
    pub update_count: usize,
    /// Remove 操作数。
    pub remove_count: usize,
    /// 未审批受保护/不可变变更条目数。
    pub unapproved_protected_count: usize,
    /// 未审批降级条目数（信任等级/签名策略/高危撤销）。
    pub unapproved_downgrade_count: usize,
    /// 存在基线或双层摘要校验失败的条目数。
    pub digest_integrity_failure_count: usize,
    /// 差异汇总 BLAKE3 摘要。
    pub diff_digest_blake3: String,
}

/// 单条两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaDecisionStateView {
    /// 当前阶段。
    pub phase: ModSandboxAttestationDeltaReviewPhase,
    /// 目标条目标识。
    pub target_entry_id: Option<String>,
    /// 决策目标动作。
    pub target_decision: Option<ModSandboxAttestationDeltaDecisionTarget>,
    /// 期望确认令牌（仅在 `AwaitingConfirmation` 时存在）。
    pub expected_token: Option<String>,
    /// 发起时视图修订号。
    pub initiated_revision: Option<u64>,
    /// 决策原因说明。
    pub reason: Option<String>,
}

/// 批量两阶段决策状态视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaBatchDecisionStateView {
    /// 当前阶段。
    pub phase: ModSandboxAttestationDeltaReviewPhase,
    /// 目标条目集合（有序去重）。
    pub target_entry_ids: Vec<String>,
    /// 决策目标动作。
    pub target_decision: Option<ModSandboxAttestationDeltaDecisionTarget>,
    /// 期望确认令牌（仅在 `AwaitingConfirmation` 时存在）。
    pub expected_token: Option<String>,
    /// 发起时视图修订号。
    pub initiated_revision: Option<u64>,
    /// 决策原因说明。
    pub reason: Option<String>,
}

/// 顶部聚合计数汇总。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchSummary {
    /// 总批次数。
    pub total_batches: usize,
    /// 总条目数。
    pub total_entries: usize,
    /// 筛选后条目数。
    pub filtered_entries: usize,
    /// 待审阅数。
    pub pending_count: usize,
    /// 已批准数。
    pub approved_count: usize,
    /// 已驳回数。
    pub rejected_count: usize,
    /// 已延后数。
    pub deferred_count: usize,
    /// 已回滚数。
    pub rolled_back_count: usize,
    /// 就绪判定数。
    pub ready_verdict_count: usize,
    /// 需复核判定数。
    pub needs_review_verdict_count: usize,
    /// 阻断判定数。
    pub blocked_verdict_count: usize,
    /// 可回滚条目数。
    pub rollback_eligible_count: usize,
    /// 含批注条目数。
    pub annotated_entry_count: usize,
}

/// 只读完整视图快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchView {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 视图单调递增修订号。
    pub view_revision: u64,
    /// 当前筛选条件。
    pub filter: ModSandboxAttestationDeltaFilter,
    /// 当前排序方式。
    pub sort_order: ModSandboxAttestationDeltaSortOrder,
    /// 分页信息。
    pub pagination: ModSandboxAttestationDeltaPagination,
    /// 当前选中的条目 ID。
    pub selected_entry_id: Option<String>,
    /// 顶部聚合汇总。
    pub summary: ModSandboxAttestationDeltaPatchSummary,
    /// 差异统计汇总。
    pub diff_summary: ModSandboxAttestationDeltaDiffSummaryView,
    /// 批次汇总列表。
    pub batches: Vec<ModSandboxAttestationDeltaBatchSummaryView>,
    /// 当前页条目列表。
    pub items: Vec<ModSandboxAttestationDeltaPatchItemView>,
    /// 单条决策状态。
    pub decision_state: ModSandboxAttestationDeltaDecisionStateView,
    /// 批量决策状态。
    pub batch_decision_state: ModSandboxAttestationDeltaBatchDecisionStateView,
    /// 内部状态摘要 BLAKE3。
    pub state_digest_blake3: String,
    /// 视图快照摘要 BLAKE3。
    pub view_digest_blake3: String,
}

/// UI 动作枚举。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaPatchAction {
    /// 替换筛选条件（重置页码至 0）。
    SetFilter(ModSandboxAttestationDeltaFilter),
    /// 清空筛选条件。
    ClearFilter,
    /// 切换排序方式（重置页码至 0）。
    SetSortOrder(ModSandboxAttestationDeltaSortOrder),
    /// 跳转页码。
    SetPage(usize),
    /// 调整每页条目数（夹逼至 `1..=MAX_PAGE_SIZE`，重置页码至 0）。
    SetPageSize(usize),
    /// 选中条目。
    SelectEntry(Option<String>),
    /// 为条目添加审阅批注。
    AddAnnotation {
        /// 目标条目 ID。
        entry_id: String,
        /// 作者。
        author: String,
        /// 批注内容。
        body: String,
    },
    /// 删除指定审阅批注。
    RemoveAnnotation {
        /// 目标条目 ID。
        entry_id: String,
        /// 批注 ID。
        annotation_id: String,
    },
    /// 发起单条两阶段决策。
    BeginDecision {
        /// 目标条目 ID。
        entry_id: String,
        /// 目标决策动作。
        target: ModSandboxAttestationDeltaDecisionTarget,
        /// 原因说明。
        reason: String,
    },
    /// 确认单条两阶段决策。
    ConfirmDecision {
        /// 确认令牌。
        token: String,
        /// 客户端观测到的视图修订号。
        expected_revision: u64,
    },
    /// 取消单条两阶段决策。
    CancelDecision,
    /// 发起批量两阶段决策。
    BeginBatchDecision {
        /// 目标条目 ID 列表。
        entry_ids: Vec<String>,
        /// 目标决策动作。
        target: ModSandboxAttestationDeltaDecisionTarget,
        /// 原因说明。
        reason: String,
    },
    /// 确认批量两阶段决策。
    ConfirmBatchDecision {
        /// 确认令牌。
        token: String,
        /// 客户端观测到的视图修订号。
        expected_revision: u64,
    },
    /// 取消批量两阶段决策。
    CancelBatchDecision,
}

/// 视图模型对外发出的意图（供上层持久层/宿主执行）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaPatchIntent {
    /// 单条审阅状态已提交变更。
    DecisionCommitted {
        /// 所属补丁 ID。
        patch_id: String,
        /// 条目 ID。
        entry_id: String,
        /// 决策目标。
        target: ModSandboxAttestationDeltaDecisionTarget,
        /// 生效后的审阅状态。
        new_status: ModSandboxAttestationDeltaReviewStatus,
        /// 原因说明。
        reason: String,
        /// 对应确认令牌。
        confirmation_token: String,
    },
    /// 批量审阅状态已提交变更。
    BatchDecisionCommitted {
        /// 目标条目 ID 列表。
        entry_ids: Vec<String>,
        /// 决策目标。
        target: ModSandboxAttestationDeltaDecisionTarget,
        /// 生效后的审阅状态。
        new_status: ModSandboxAttestationDeltaReviewStatus,
        /// 原因说明。
        reason: String,
        /// 对应确认令牌。
        confirmation_token: String,
    },
    /// 批注已新增。
    AnnotationAdded {
        /// 条目 ID。
        entry_id: String,
        /// 批注 ID。
        annotation_id: String,
    },
    /// 批注已移除。
    AnnotationRemoved {
        /// 条目 ID。
        entry_id: String,
        /// 批注 ID。
        annotation_id: String,
    },
}

/// 动作派发结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaPatchActionOutcome {
    /// 动作是否引起状态或投影变化。
    pub changed: bool,
    /// 动作后的视图修订号。
    pub view_revision: u64,
    /// 本次产生的意图列表。
    pub emitted_intents: Vec<ModSandboxAttestationDeltaPatchIntent>,
}

/// 动作执行错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaPatchError {
    /// 目标条目不存在。
    EntryNotFound(String),
    /// 目标批注不存在。
    AnnotationNotFound {
        /// 条目 ID。
        entry_id: String,
        /// 批注 ID。
        annotation_id: String,
    },
    /// 字段为空或非法。
    EmptyInput(&'static str),
    /// 存在阻断级风险，禁止批准。
    BlockedByRiskFlags {
        /// 条目 ID。
        entry_id: String,
        /// 阻断原因代码列表。
        blocking_codes: Vec<String>,
    },
    /// 不支持回滚。
    RollbackNotSupported(String),
    /// 当前无待确认的决策会话。
    NoPendingDecision,
    /// 视图修订号已过期。
    StaleViewRevision {
        /// 期望修订号。
        expected: u64,
        /// 当前实际修订号。
        actual: u64,
    },
    /// 确认令牌不匹配。
    InvalidConfirmationToken,
    /// 批量目标条目集合为空。
    EmptyBatchSelection,
}

impl fmt::Display for ModSandboxAttestationDeltaPatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryNotFound(id) => write!(f, "entry not found: {id}"),
            Self::AnnotationNotFound {
                entry_id,
                annotation_id,
            } => write!(
                f,
                "annotation `{annotation_id}` not found on entry `{entry_id}`"
            ),
            Self::EmptyInput(field) => write!(f, "empty input field: {field}"),
            Self::BlockedByRiskFlags {
                entry_id,
                blocking_codes,
            } => write!(
                f,
                "entry `{entry_id}` is blocked by risk flags: {}",
                blocking_codes.join(", ")
            ),
            Self::RollbackNotSupported(id) => {
                write!(f, "rollback is not supported for entry `{id}`")
            }
            Self::NoPendingDecision => write!(f, "no pending decision to confirm or cancel"),
            Self::StaleViewRevision { expected, actual } => {
                write!(
                    f,
                    "stale view revision: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidConfirmationToken => write!(f, "invalid confirmation token"),
            Self::EmptyBatchSelection => write!(f, "batch decision entry list is empty"),
        }
    }
}

impl std::error::Error for ModSandboxAttestationDeltaPatchError {}

/// 严格编解码错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationDeltaPatchCodecError {
    /// 语法或词法解析失败。
    ParseError(String),
    /// 检测到不支持的浮点数。
    FloatNotAllowed(String),
    /// 存在未知字段。
    UnknownField(String),
    /// 存在重复字段。
    DuplicateField(String),
    /// 缺少必填字段。
    MissingField(&'static str),
    /// 非法枚举或字段值。
    InvalidValue {
        /// 字段名。
        field: &'static str,
        /// 详情。
        detail: String,
    },
    /// Schema 版本不匹配。
    SchemaVersionMismatch {
        /// 期望版本。
        expected: u32,
        /// 实际版本。
        actual: u32,
    },
    /// 视图摘要校验失败（疑似篡改）。
    ViewDigestMismatch {
        /// 声明摘要。
        claimed: String,
        /// 重算摘要。
        computed: String,
    },
}

impl fmt::Display for ModSandboxAttestationDeltaPatchCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseError(msg) => write!(f, "parse error: {msg}"),
            Self::FloatNotAllowed(tok) => write!(f, "floating-point literal not allowed: {tok}"),
            Self::UnknownField(name) => write!(f, "unknown field: {name}"),
            Self::DuplicateField(name) => write!(f, "duplicate field: {name}"),
            Self::MissingField(name) => write!(f, "missing required field: {name}"),
            Self::InvalidValue { field, detail } => {
                write!(f, "invalid value for `{field}`: {detail}")
            }
            Self::SchemaVersionMismatch { expected, actual } => {
                write!(
                    f,
                    "schema version mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::ViewDigestMismatch { claimed, computed } => {
                write!(
                    f,
                    "view digest mismatch: claimed {claimed}, computed {computed}"
                )
            }
        }
    }
}

impl std::error::Error for ModSandboxAttestationDeltaPatchCodecError {}

/// 校验 64 位小写十六进制 BLAKE3 摘要格式。
#[must_use]
pub fn is_valid_attestation_digest_hex(digest: &str) -> bool {
    digest.len() == MOD_SANDBOX_ATTESTATION_DELTA_DIGEST_HEX_LEN
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_slug_id(value: &str) -> bool {
    let len = value.len();
    if !(3..=64).contains(&len) || value.contains("..") {
        return false;
    }
    let bytes = value.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_' | b'.'))
}

fn is_valid_mod_id(mod_id: &str) -> bool {
    let len = mod_id.len();
    if !(2..=64).contains(&len) || mod_id.contains("..") {
        return false;
    }
    let bytes = mod_id.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'.' | b'_' | b'-'))
}

/// 计算单条审阅决策的确定性 BLAKE3 确认令牌。
#[must_use]
pub fn compute_mod_sandbox_attestation_delta_decision_token(
    state_digest_blake3: &str,
    entry_id: &str,
    target: ModSandboxAttestationDeltaDecisionTarget,
    view_revision: u64,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_TOKEN_DOMAIN);
    hash_str(&mut hasher, state_digest_blake3);
    hash_str(&mut hasher, entry_id);
    hash_str(&mut hasher, target.as_str());
    hasher.write_bytes(&view_revision.to_le_bytes());
    hash_to_hex(&hasher.finalize())
}

/// 计算批量审阅决策的确定性 BLAKE3 确认令牌。
#[must_use]
pub fn compute_mod_sandbox_attestation_delta_batch_token(
    state_digest_blake3: &str,
    entry_ids: &[String],
    target: ModSandboxAttestationDeltaDecisionTarget,
    view_revision: u64,
) -> String {
    let canonical: BTreeSet<&str> = entry_ids.iter().map(String::as_str).collect();
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_BATCH_TOKEN_DOMAIN);
    hash_str(&mut hasher, state_digest_blake3);
    hash_str(&mut hasher, target.as_str());
    hasher.write_bytes(&view_revision.to_le_bytes());
    hasher.write_bytes(&(canonical.len() as u64).to_le_bytes());
    for id in canonical {
        hash_str(&mut hasher, id);
    }
    hash_to_hex(&hasher.finalize())
}

#[derive(Debug, Clone)]
struct BatchRecord {
    input: ModSandboxAttestationDeltaBatchInput,
    base_digest_drifted: bool,
    dual_digest_verified: bool,
    batch_digest_blake3: String,
}

#[derive(Debug, Clone)]
struct EntryRecord {
    input: ModSandboxAttestationDeltaEntryInput,
    patch_sequence: u64,
    anchor_key: String,
    lock_approval_satisfied: bool,
    effective_revocation_severity: Option<ModSandboxAttestationDeltaRevocationSeverity>,
    diff_lines: Vec<ModSandboxAttestationDiffLineView>,
    rollback_preview: ModSandboxAttestationRollbackPreviewView,
    review_status: ModSandboxAttestationDeltaReviewStatus,
    risk_flags: Vec<ModSandboxAttestationDeltaRiskFlagView>,
    annotations: Vec<ModSandboxAttestationDeltaAnnotationView>,
    next_annotation_seq: u64,
}

impl EntryRecord {
    fn highest_risk_severity(&self) -> Option<ModSandboxAttestationDeltaRiskSeverity> {
        self.risk_flags.iter().map(|r| r.severity).max()
    }

    fn verdict(&self) -> ModSandboxAttestationDeltaReviewVerdict {
        match self.highest_risk_severity() {
            Some(ModSandboxAttestationDeltaRiskSeverity::Blocking) => {
                ModSandboxAttestationDeltaReviewVerdict::Blocked
            }
            Some(ModSandboxAttestationDeltaRiskSeverity::Warning) => {
                ModSandboxAttestationDeltaReviewVerdict::NeedsReview
            }
            _ => ModSandboxAttestationDeltaReviewVerdict::Ready,
        }
    }

    fn blocking_codes(&self) -> Vec<String> {
        self.risk_flags
            .iter()
            .filter(|r| r.severity == ModSandboxAttestationDeltaRiskSeverity::Blocking)
            .map(|r| r.code.clone())
            .collect()
    }

    fn has_unapproved_protected_risk(&self) -> bool {
        self.risk_flags.iter().any(|r| {
            matches!(
                r.kind,
                ModSandboxAttestationDeltaRiskKind::ProtectedMutationUnapproved
                    | ModSandboxAttestationDeltaRiskKind::ImmutableMutationUnapproved
            )
        })
    }

    fn has_unapproved_downgrade_risk(&self) -> bool {
        self.risk_flags.iter().any(|r| {
            matches!(
                r.kind,
                ModSandboxAttestationDeltaRiskKind::TrustTierDowngradeUnapproved
                    | ModSandboxAttestationDeltaRiskKind::SignaturePolicyDowngradeUnapproved
                    | ModSandboxAttestationDeltaRiskKind::HighRiskRevocationRemovalUnapproved
                    | ModSandboxAttestationDeltaRiskKind::RevocationRollbackUnapproved
                    | ModSandboxAttestationDeltaRiskKind::SequenceRegressionUnapproved
            )
        })
    }

    fn has_digest_integrity_failure(&self) -> bool {
        self.risk_flags.iter().any(|r| {
            matches!(
                r.kind,
                ModSandboxAttestationDeltaRiskKind::BaseBaselineDigestDrift
                    | ModSandboxAttestationDeltaRiskKind::PatchDigestIntegrityMismatch
                    | ModSandboxAttestationDeltaRiskKind::InvalidDigestHex
            )
        })
    }

    fn effective_trust_tier(&self) -> Option<ModSandboxAttestationDeltaTrustTier> {
        self.input.target_trust_tier.or(self.input.base_trust_tier)
    }

    fn compute_item_digest(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_ITEM_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.input.entry_id);
        hash_str(&mut hasher, &self.input.patch_id);
        hasher.write_bytes(&self.patch_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.anchor_key);
        hash_str(&mut hasher, self.input.delta_kind.as_str());
        hash_str(&mut hasher, self.input.op_kind.as_str());
        hash_opt_str(&mut hasher, self.input.anchor_id.as_deref());
        hash_opt_str(&mut hasher, self.input.mod_id.as_deref());
        hash_opt_str(&mut hasher, self.input.issuer_id.as_deref());
        hash_opt_str(&mut hasher, self.input.revocation_key.as_deref());
        hash_opt_str(
            &mut hasher,
            self.input
                .revocation_target_kind
                .map(ModSandboxAttestationDeltaRevocationTargetKind::as_str),
        );
        hash_str(&mut hasher, self.input.effective_lock_policy.as_str());
        hasher.write_bytes(&[u8::from(self.lock_approval_satisfied)]);
        hash_opt_str(
            &mut hasher,
            self.input
                .base_trust_tier
                .map(ModSandboxAttestationDeltaTrustTier::as_str),
        );
        hash_opt_str(
            &mut hasher,
            self.input
                .target_trust_tier
                .map(ModSandboxAttestationDeltaTrustTier::as_str),
        );
        hash_opt_str(
            &mut hasher,
            self.input
                .base_signature_policy
                .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
        );
        hash_opt_str(
            &mut hasher,
            self.input
                .target_signature_policy
                .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
        );
        hash_opt_str(
            &mut hasher,
            self.effective_revocation_severity
                .map(ModSandboxAttestationDeltaRevocationSeverity::as_str),
        );
        hasher.write_bytes(&(self.diff_lines.len() as u64).to_le_bytes());
        for line in &self.diff_lines {
            hash_diff_line(&mut hasher, line);
        }
        hasher.write_bytes(&[u8::from(self.rollback_preview.eligible)]);
        hash_str(&mut hasher, &self.rollback_preview.summary);
        hasher.write_bytes(&(self.rollback_preview.preview_lines.len() as u64).to_le_bytes());
        for line in &self.rollback_preview.preview_lines {
            hash_diff_line(&mut hasher, line);
        }
        hash_str(&mut hasher, &self.input.reason);
        hasher.write_bytes(&[u8::from(self.input.applied_to_active)]);
        hash_str(&mut hasher, self.review_status.as_str());
        hash_str(&mut hasher, self.verdict().as_str());
        hasher.write_bytes(&(self.risk_flags.len() as u64).to_le_bytes());
        for rf in &self.risk_flags {
            hash_str(&mut hasher, rf.kind.as_str());
            hash_str(&mut hasher, rf.severity.as_str());
            hash_str(&mut hasher, &rf.code);
            hash_str(&mut hasher, &rf.message);
        }
        hasher.write_bytes(&(self.annotations.len() as u64).to_le_bytes());
        for ann in &self.annotations {
            hash_str(&mut hasher, &ann.annotation_id);
            hash_str(&mut hasher, &ann.author);
            hash_str(&mut hasher, &ann.body);
            hasher.write_bytes(&ann.revision.to_le_bytes());
        }
        hash_to_hex(&hasher.finalize())
    }

    fn to_item_view(&self) -> ModSandboxAttestationDeltaPatchItemView {
        ModSandboxAttestationDeltaPatchItemView {
            entry_id: self.input.entry_id.clone(),
            patch_id: self.input.patch_id.clone(),
            patch_sequence: self.patch_sequence,
            anchor_key: self.anchor_key.clone(),
            delta_kind: self.input.delta_kind,
            op_kind: self.input.op_kind,
            anchor_id: self.input.anchor_id.clone(),
            mod_id: self.input.mod_id.clone(),
            issuer_id: self.input.issuer_id.clone(),
            revocation_key: self.input.revocation_key.clone(),
            revocation_target_kind: self.input.revocation_target_kind,
            effective_lock_policy: self.input.effective_lock_policy,
            lock_approval_satisfied: self.lock_approval_satisfied,
            base_trust_tier: self.input.base_trust_tier,
            target_trust_tier: self.input.target_trust_tier,
            base_signature_policy: self.input.base_signature_policy,
            target_signature_policy: self.input.target_signature_policy,
            effective_revocation_severity: self.effective_revocation_severity,
            diff_lines: self.diff_lines.clone(),
            rollback_preview: self.rollback_preview.clone(),
            reason: self.input.reason.clone(),
            applied_to_active: self.input.applied_to_active,
            review_status: self.review_status,
            verdict: self.verdict(),
            highest_risk_severity: self.highest_risk_severity(),
            risk_flags: self.risk_flags.clone(),
            annotations: self.annotations.clone(),
            item_digest_blake3: self.compute_item_digest(),
        }
    }
}

/// Mod 沙箱安全证明增量补丁无头 UI 视图模型。
#[derive(Debug, Clone)]
pub struct ModSandboxAttestationDeltaPatchViewModel {
    batches: BTreeMap<String, BatchRecord>,
    entries: BTreeMap<String, EntryRecord>,
    filter: ModSandboxAttestationDeltaFilter,
    sort_order: ModSandboxAttestationDeltaSortOrder,
    page_index: usize,
    page_size: usize,
    selected_entry_id: Option<String>,
    decision_state: ModSandboxAttestationDeltaDecisionStateView,
    batch_decision_state: ModSandboxAttestationDeltaBatchDecisionStateView,
    view_revision: u64,
    pending_intents: Vec<ModSandboxAttestationDeltaPatchIntent>,
}

impl ModSandboxAttestationDeltaPatchViewModel {
    /// 根据批次与条目输入构造确定性无头视图模型（与输入切片顺序无关）。
    #[must_use]
    pub fn new(
        batches: Vec<ModSandboxAttestationDeltaBatchInput>,
        entries: Vec<ModSandboxAttestationDeltaEntryInput>,
    ) -> Self {
        let mut batch_map = BTreeMap::new();
        for batch in batches {
            let base_digest_drifted = batch
                .expected_base_baseline_blake3_hex
                .as_deref()
                .is_some_and(|exp| exp != batch.base_baseline_blake3_hex);
            let payload_ok = is_valid_attestation_digest_hex(&batch.payload_blake3_hex)
                && batch
                    .expected_payload_blake3_hex
                    .as_deref()
                    .is_none_or(|exp| exp == batch.payload_blake3_hex);
            let content_ok = is_valid_attestation_digest_hex(&batch.content_blake3_hex)
                && batch
                    .expected_content_blake3_hex
                    .as_deref()
                    .is_none_or(|exp| exp == batch.content_blake3_hex);
            let dual_digest_verified = payload_ok && content_ok;
            let batch_digest_blake3 =
                compute_batch_input_digest(&batch, base_digest_drifted, dual_digest_verified);
            batch_map.insert(
                batch.patch_id.clone(),
                BatchRecord {
                    input: batch,
                    base_digest_drifted,
                    dual_digest_verified,
                    batch_digest_blake3,
                },
            );
        }

        let mut sorted_entries = entries;
        sorted_entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));

        let mut anchor_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
        for entry in &sorted_entries {
            let anchor = build_anchor_key(entry);
            *anchor_counts
                .entry((entry.patch_id.clone(), anchor))
                .or_insert(0) += 1;
        }

        let mut entry_map = BTreeMap::new();
        for entry in sorted_entries {
            let batch_opt = batch_map.get(&entry.patch_id);
            let patch_sequence = batch_opt.map_or(0, |b| b.input.sequence);
            let anchor_key = build_anchor_key(&entry);
            let is_duplicate_anchor = anchor_counts
                .get(&(entry.patch_id.clone(), anchor_key.clone()))
                .copied()
                .unwrap_or(0)
                > 1;

            let record = build_entry_record(
                entry,
                batch_opt,
                patch_sequence,
                anchor_key,
                is_duplicate_anchor,
            );
            entry_map.insert(record.input.entry_id.clone(), record);
        }

        Self {
            batches: batch_map,
            entries: entry_map,
            filter: ModSandboxAttestationDeltaFilter::default(),
            sort_order: ModSandboxAttestationDeltaSortOrder::RiskThenAnchor,
            page_index: 0,
            page_size: MOD_SANDBOX_ATTESTATION_DELTA_DEFAULT_PAGE_SIZE,
            selected_entry_id: None,
            decision_state: idle_decision_state(),
            batch_decision_state: idle_batch_decision_state(),
            view_revision: 1,
            pending_intents: Vec::new(),
        }
    }

    /// 返回当前单调递增视图修订号。
    #[must_use]
    pub const fn view_revision(&self) -> u64 {
        self.view_revision
    }

    /// 查看尚未消费的待发意图。
    #[must_use]
    pub fn pending_intents(&self) -> &[ModSandboxAttestationDeltaPatchIntent] {
        &self.pending_intents
    }

    /// 取出并清空待发意图。
    pub fn drain_pending_intents(&mut self) -> Vec<ModSandboxAttestationDeltaPatchIntent> {
        std::mem::take(&mut self.pending_intents)
    }

    /// 计算当前内部状态的确定性 BLAKE3 摘要。
    #[must_use]
    pub fn state_digest_blake3(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_STATE_DIGEST_DOMAIN);
        hasher.write_bytes(&MOD_SANDBOX_ATTESTATION_DELTA_VIEW_SCHEMA_VERSION.to_le_bytes());
        hasher.write_bytes(&(self.batches.len() as u64).to_le_bytes());
        for batch in self.batches.values() {
            hash_str(&mut hasher, &batch.batch_digest_blake3);
        }
        hasher.write_bytes(&(self.entries.len() as u64).to_le_bytes());
        for entry in self.entries.values() {
            hash_str(&mut hasher, &entry.compute_item_digest());
        }
        hash_filter(&mut hasher, &self.filter);
        hash_str(&mut hasher, self.sort_order.as_str());
        hasher.write_bytes(&(self.page_index as u64).to_le_bytes());
        hasher.write_bytes(&(self.page_size as u64).to_le_bytes());
        hash_opt_str(&mut hasher, self.selected_entry_id.as_deref());
        hash_to_hex(&hasher.finalize())
    }

    /// 链式派发动作（便于测试与流式构建）。
    pub fn with_action(
        mut self,
        action: ModSandboxAttestationDeltaPatchAction,
    ) -> Result<Self, ModSandboxAttestationDeltaPatchError> {
        let _ = self.dispatch(action)?;
        Ok(self)
    }

    /// 派发 UI 动作并返回结果与产生的意图。
    pub fn dispatch(
        &mut self,
        action: ModSandboxAttestationDeltaPatchAction,
    ) -> Result<ModSandboxAttestationDeltaPatchActionOutcome, ModSandboxAttestationDeltaPatchError>
    {
        let mut changed = false;
        let mut emitted = Vec::new();

        match action {
            ModSandboxAttestationDeltaPatchAction::SetFilter(filter) => {
                let normalized = normalize_filter(filter);
                if self.filter != normalized || self.page_index != 0 {
                    self.filter = normalized;
                    self.page_index = 0;
                    changed = true;
                }
            }
            ModSandboxAttestationDeltaPatchAction::ClearFilter => {
                let default_filter = ModSandboxAttestationDeltaFilter::default();
                if self.filter != default_filter || self.page_index != 0 {
                    self.filter = default_filter;
                    self.page_index = 0;
                    changed = true;
                }
            }
            ModSandboxAttestationDeltaPatchAction::SetSortOrder(order) => {
                if self.sort_order != order || self.page_index != 0 {
                    self.sort_order = order;
                    self.page_index = 0;
                    changed = true;
                }
            }
            ModSandboxAttestationDeltaPatchAction::SetPage(page) => {
                let total_pages = self.compute_total_pages();
                let clamped = page.min(total_pages.saturating_sub(1));
                if self.page_index != clamped {
                    self.page_index = clamped;
                    changed = true;
                }
            }
            ModSandboxAttestationDeltaPatchAction::SetPageSize(size) => {
                let clamped = size.clamp(1, MOD_SANDBOX_ATTESTATION_DELTA_MAX_PAGE_SIZE);
                if self.page_size != clamped || self.page_index != 0 {
                    self.page_size = clamped;
                    self.page_index = 0;
                    changed = true;
                }
            }
            ModSandboxAttestationDeltaPatchAction::SelectEntry(entry_id) => {
                if let Some(ref id) = entry_id
                    && !self.entries.contains_key(id)
                {
                    return Err(ModSandboxAttestationDeltaPatchError::EntryNotFound(
                        id.clone(),
                    ));
                }
                if self.selected_entry_id != entry_id {
                    self.selected_entry_id = entry_id;
                    changed = true;
                }
            }
            ModSandboxAttestationDeltaPatchAction::AddAnnotation {
                entry_id,
                author,
                body,
            } => {
                let author_trimmed = author.trim();
                let body_trimmed = body.trim();
                if author_trimmed.is_empty() {
                    return Err(ModSandboxAttestationDeltaPatchError::EmptyInput("author"));
                }
                if body_trimmed.is_empty() {
                    return Err(ModSandboxAttestationDeltaPatchError::EmptyInput("body"));
                }
                let next_rev = self.view_revision.saturating_add(1);
                let Some(record) = self.entries.get_mut(&entry_id) else {
                    return Err(ModSandboxAttestationDeltaPatchError::EntryNotFound(
                        entry_id,
                    ));
                };
                let seq = record.next_annotation_seq;
                record.next_annotation_seq = record.next_annotation_seq.saturating_add(1);
                let annotation_id = format!("ann-{}-{seq:04}", record.input.entry_id);
                record
                    .annotations
                    .push(ModSandboxAttestationDeltaAnnotationView {
                        annotation_id: annotation_id.clone(),
                        author: author_trimmed.to_string(),
                        body: body_trimmed.to_string(),
                        revision: next_rev,
                    });
                emitted.push(ModSandboxAttestationDeltaPatchIntent::AnnotationAdded {
                    entry_id,
                    annotation_id,
                });
                changed = true;
            }
            ModSandboxAttestationDeltaPatchAction::RemoveAnnotation {
                entry_id,
                annotation_id,
            } => {
                let Some(record) = self.entries.get_mut(&entry_id) else {
                    return Err(ModSandboxAttestationDeltaPatchError::EntryNotFound(
                        entry_id,
                    ));
                };
                let before = record.annotations.len();
                record
                    .annotations
                    .retain(|ann| ann.annotation_id != annotation_id);
                if record.annotations.len() == before {
                    return Err(ModSandboxAttestationDeltaPatchError::AnnotationNotFound {
                        entry_id,
                        annotation_id,
                    });
                }
                emitted.push(ModSandboxAttestationDeltaPatchIntent::AnnotationRemoved {
                    entry_id,
                    annotation_id,
                });
                changed = true;
            }
            ModSandboxAttestationDeltaPatchAction::BeginDecision {
                entry_id,
                target,
                reason,
            } => {
                let reason_trimmed = reason.trim();
                if reason_trimmed.is_empty() {
                    return Err(ModSandboxAttestationDeltaPatchError::EmptyInput("reason"));
                }
                let Some(record) = self.entries.get(&entry_id) else {
                    return Err(ModSandboxAttestationDeltaPatchError::EntryNotFound(
                        entry_id,
                    ));
                };
                validate_decision_eligibility(record, target)?;
                let next_rev = self.view_revision.saturating_add(1);
                let state_digest = self.state_digest_blake3();
                let token = compute_mod_sandbox_attestation_delta_decision_token(
                    &state_digest,
                    &entry_id,
                    target,
                    next_rev,
                );
                self.decision_state = ModSandboxAttestationDeltaDecisionStateView {
                    phase: ModSandboxAttestationDeltaReviewPhase::AwaitingConfirmation,
                    target_entry_id: Some(entry_id),
                    target_decision: Some(target),
                    expected_token: Some(token),
                    initiated_revision: Some(next_rev),
                    reason: Some(reason_trimmed.to_string()),
                };
                changed = true;
            }
            ModSandboxAttestationDeltaPatchAction::ConfirmDecision {
                token,
                expected_revision,
            } => {
                if self.decision_state.phase
                    != ModSandboxAttestationDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModSandboxAttestationDeltaPatchError::NoPendingDecision);
                }
                if expected_revision != self.view_revision
                    || self.decision_state.initiated_revision != Some(self.view_revision)
                {
                    return Err(ModSandboxAttestationDeltaPatchError::StaleViewRevision {
                        expected: expected_revision,
                        actual: self.view_revision,
                    });
                }
                if self.decision_state.expected_token.as_deref() != Some(token.as_str()) {
                    return Err(ModSandboxAttestationDeltaPatchError::InvalidConfirmationToken);
                }
                let entry_id = self
                    .decision_state
                    .target_entry_id
                    .clone()
                    .ok_or(ModSandboxAttestationDeltaPatchError::NoPendingDecision)?;
                let target = self
                    .decision_state
                    .target_decision
                    .ok_or(ModSandboxAttestationDeltaPatchError::NoPendingDecision)?;
                let reason = self.decision_state.reason.clone().unwrap_or_default();

                let Some(record) = self.entries.get(&entry_id) else {
                    return Err(ModSandboxAttestationDeltaPatchError::EntryNotFound(
                        entry_id,
                    ));
                };
                validate_decision_eligibility(record, target)?;
                let new_status = target.resulting_status();
                let patch_id = record.input.patch_id.clone();

                if let Some(record_mut) = self.entries.get_mut(&entry_id) {
                    record_mut.review_status = new_status;
                }
                self.decision_state = ModSandboxAttestationDeltaDecisionStateView {
                    phase: ModSandboxAttestationDeltaReviewPhase::Committed,
                    target_entry_id: Some(entry_id.clone()),
                    target_decision: Some(target),
                    expected_token: None,
                    initiated_revision: Some(self.view_revision),
                    reason: Some(reason.clone()),
                };
                emitted.push(ModSandboxAttestationDeltaPatchIntent::DecisionCommitted {
                    patch_id,
                    entry_id,
                    target,
                    new_status,
                    reason,
                    confirmation_token: token,
                });
                changed = true;
            }
            ModSandboxAttestationDeltaPatchAction::CancelDecision => {
                if self.decision_state.phase
                    != ModSandboxAttestationDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModSandboxAttestationDeltaPatchError::NoPendingDecision);
                }
                self.decision_state.phase = ModSandboxAttestationDeltaReviewPhase::Cancelled;
                self.decision_state.expected_token = None;
                changed = true;
            }
            ModSandboxAttestationDeltaPatchAction::BeginBatchDecision {
                entry_ids,
                target,
                reason,
            } => {
                let reason_trimmed = reason.trim();
                if reason_trimmed.is_empty() {
                    return Err(ModSandboxAttestationDeltaPatchError::EmptyInput("reason"));
                }
                let unique_ids: Vec<String> = entry_ids
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if unique_ids.is_empty() {
                    return Err(ModSandboxAttestationDeltaPatchError::EmptyBatchSelection);
                }
                for id in &unique_ids {
                    let Some(record) = self.entries.get(id) else {
                        return Err(ModSandboxAttestationDeltaPatchError::EntryNotFound(
                            id.clone(),
                        ));
                    };
                    validate_decision_eligibility(record, target)?;
                }
                let next_rev = self.view_revision.saturating_add(1);
                let state_digest = self.state_digest_blake3();
                let token = compute_mod_sandbox_attestation_delta_batch_token(
                    &state_digest,
                    &unique_ids,
                    target,
                    next_rev,
                );
                self.batch_decision_state = ModSandboxAttestationDeltaBatchDecisionStateView {
                    phase: ModSandboxAttestationDeltaReviewPhase::AwaitingConfirmation,
                    target_entry_ids: unique_ids,
                    target_decision: Some(target),
                    expected_token: Some(token),
                    initiated_revision: Some(next_rev),
                    reason: Some(reason_trimmed.to_string()),
                };
                changed = true;
            }
            ModSandboxAttestationDeltaPatchAction::ConfirmBatchDecision {
                token,
                expected_revision,
            } => {
                if self.batch_decision_state.phase
                    != ModSandboxAttestationDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModSandboxAttestationDeltaPatchError::NoPendingDecision);
                }
                if expected_revision != self.view_revision
                    || self.batch_decision_state.initiated_revision != Some(self.view_revision)
                {
                    return Err(ModSandboxAttestationDeltaPatchError::StaleViewRevision {
                        expected: expected_revision,
                        actual: self.view_revision,
                    });
                }
                if self.batch_decision_state.expected_token.as_deref() != Some(token.as_str()) {
                    return Err(ModSandboxAttestationDeltaPatchError::InvalidConfirmationToken);
                }
                let ids = self.batch_decision_state.target_entry_ids.clone();
                let target = self
                    .batch_decision_state
                    .target_decision
                    .ok_or(ModSandboxAttestationDeltaPatchError::NoPendingDecision)?;
                let reason = self.batch_decision_state.reason.clone().unwrap_or_default();
                for id in &ids {
                    let Some(record) = self.entries.get(id) else {
                        return Err(ModSandboxAttestationDeltaPatchError::EntryNotFound(
                            id.clone(),
                        ));
                    };
                    validate_decision_eligibility(record, target)?;
                }
                let new_status = target.resulting_status();
                for id in &ids {
                    if let Some(record_mut) = self.entries.get_mut(id) {
                        record_mut.review_status = new_status;
                    }
                }
                self.batch_decision_state = ModSandboxAttestationDeltaBatchDecisionStateView {
                    phase: ModSandboxAttestationDeltaReviewPhase::Committed,
                    target_entry_ids: ids.clone(),
                    target_decision: Some(target),
                    expected_token: None,
                    initiated_revision: Some(self.view_revision),
                    reason: Some(reason.clone()),
                };
                emitted.push(
                    ModSandboxAttestationDeltaPatchIntent::BatchDecisionCommitted {
                        entry_ids: ids,
                        target,
                        new_status,
                        reason,
                        confirmation_token: token,
                    },
                );
                changed = true;
            }
            ModSandboxAttestationDeltaPatchAction::CancelBatchDecision => {
                if self.batch_decision_state.phase
                    != ModSandboxAttestationDeltaReviewPhase::AwaitingConfirmation
                {
                    return Err(ModSandboxAttestationDeltaPatchError::NoPendingDecision);
                }
                self.batch_decision_state.phase = ModSandboxAttestationDeltaReviewPhase::Cancelled;
                self.batch_decision_state.expected_token = None;
                changed = true;
            }
        }

        if changed {
            self.view_revision = self.view_revision.saturating_add(1);
        }
        self.pending_intents.extend(emitted.iter().cloned());

        Ok(ModSandboxAttestationDeltaPatchActionOutcome {
            changed,
            view_revision: self.view_revision,
            emitted_intents: emitted,
        })
    }

    /// 生成只读确定性视图快照。
    #[must_use]
    pub fn snapshot(&self) -> ModSandboxAttestationDeltaPatchView {
        let mut matched: Vec<&EntryRecord> = self
            .entries
            .values()
            .filter(|rec| matches_filter(rec, &self.filter))
            .collect();
        sort_entry_records(&mut matched, self.sort_order);

        let total_filtered = matched.len();
        let total_pages = if total_filtered == 0 {
            1
        } else {
            total_filtered.div_ceil(self.page_size)
        };
        let clamped_page = self.page_index.min(total_pages.saturating_sub(1));
        let start = clamped_page.saturating_mul(self.page_size);
        let end = start.saturating_add(self.page_size).min(total_filtered);

        let items: Vec<ModSandboxAttestationDeltaPatchItemView> = matched[start..end]
            .iter()
            .map(|rec| rec.to_item_view())
            .collect();

        let pagination = ModSandboxAttestationDeltaPagination {
            page_index: clamped_page,
            page_size: self.page_size,
            total_items: total_filtered,
            total_pages,
            has_prev: clamped_page > 0,
            has_next: clamped_page + 1 < total_pages,
        };

        let summary = self.build_summary(total_filtered);
        let diff_summary = self.build_diff_summary();
        let batches = self.build_batch_summaries();
        let state_digest_blake3 = self.state_digest_blake3();

        let mut view = ModSandboxAttestationDeltaPatchView {
            schema_version: MOD_SANDBOX_ATTESTATION_DELTA_VIEW_SCHEMA_VERSION,
            view_revision: self.view_revision,
            filter: self.filter.clone(),
            sort_order: self.sort_order,
            pagination,
            selected_entry_id: self.selected_entry_id.clone(),
            summary,
            diff_summary,
            batches,
            items,
            decision_state: self.decision_state.clone(),
            batch_decision_state: self.batch_decision_state.clone(),
            state_digest_blake3,
            view_digest_blake3: String::new(),
        };
        view.view_digest_blake3 = compute_view_digest(&view);
        view
    }

    fn compute_total_pages(&self) -> usize {
        let count = self
            .entries
            .values()
            .filter(|rec| matches_filter(rec, &self.filter))
            .count();
        if count == 0 {
            1
        } else {
            count.div_ceil(self.page_size)
        }
    }

    fn build_summary(&self, filtered_entries: usize) -> ModSandboxAttestationDeltaPatchSummary {
        let mut pending_count = 0usize;
        let mut approved_count = 0usize;
        let mut rejected_count = 0usize;
        let mut deferred_count = 0usize;
        let mut rolled_back_count = 0usize;
        let mut ready_verdict_count = 0usize;
        let mut needs_review_verdict_count = 0usize;
        let mut blocked_verdict_count = 0usize;
        let mut rollback_eligible_count = 0usize;
        let mut annotated_entry_count = 0usize;

        for rec in self.entries.values() {
            match rec.review_status {
                ModSandboxAttestationDeltaReviewStatus::Pending => pending_count += 1,
                ModSandboxAttestationDeltaReviewStatus::Approved => approved_count += 1,
                ModSandboxAttestationDeltaReviewStatus::Rejected => rejected_count += 1,
                ModSandboxAttestationDeltaReviewStatus::Deferred => deferred_count += 1,
                ModSandboxAttestationDeltaReviewStatus::RolledBack => rolled_back_count += 1,
            }
            match rec.verdict() {
                ModSandboxAttestationDeltaReviewVerdict::Ready => ready_verdict_count += 1,
                ModSandboxAttestationDeltaReviewVerdict::NeedsReview => {
                    needs_review_verdict_count += 1;
                }
                ModSandboxAttestationDeltaReviewVerdict::Blocked => blocked_verdict_count += 1,
            }
            if rec.rollback_preview.eligible {
                rollback_eligible_count += 1;
            }
            if !rec.annotations.is_empty() {
                annotated_entry_count += 1;
            }
        }

        ModSandboxAttestationDeltaPatchSummary {
            total_batches: self.batches.len(),
            total_entries: self.entries.len(),
            filtered_entries,
            pending_count,
            approved_count,
            rejected_count,
            deferred_count,
            rolled_back_count,
            ready_verdict_count,
            needs_review_verdict_count,
            blocked_verdict_count,
            rollback_eligible_count,
            annotated_entry_count,
        }
    }

    fn build_diff_summary(&self) -> ModSandboxAttestationDeltaDiffSummaryView {
        let mut trust_anchor_delta_count = 0usize;
        let mut attestation_delta_count = 0usize;
        let mut revocation_delta_count = 0usize;
        let mut baseline_policy_delta_count = 0usize;
        let mut add_count = 0usize;
        let mut update_count = 0usize;
        let mut remove_count = 0usize;
        let mut unapproved_protected_count = 0usize;
        let mut unapproved_downgrade_count = 0usize;
        let mut digest_integrity_failure_count = 0usize;

        for rec in self.entries.values() {
            match rec.input.delta_kind {
                ModSandboxAttestationDeltaKind::TrustAnchor => trust_anchor_delta_count += 1,
                ModSandboxAttestationDeltaKind::AttestationRecord => attestation_delta_count += 1,
                ModSandboxAttestationDeltaKind::Revocation => revocation_delta_count += 1,
                ModSandboxAttestationDeltaKind::BaselinePolicy => baseline_policy_delta_count += 1,
            }
            match rec.input.op_kind {
                ModSandboxAttestationDeltaOpKind::Add => add_count += 1,
                ModSandboxAttestationDeltaOpKind::Update => update_count += 1,
                ModSandboxAttestationDeltaOpKind::Remove => remove_count += 1,
            }
            if rec.has_unapproved_protected_risk() {
                unapproved_protected_count += 1;
            }
            if rec.has_unapproved_downgrade_risk() {
                unapproved_downgrade_count += 1;
            }
            if rec.has_digest_integrity_failure() {
                digest_integrity_failure_count += 1;
            }
        }

        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_DIFF_DIGEST_DOMAIN);
        for val in [
            trust_anchor_delta_count,
            attestation_delta_count,
            revocation_delta_count,
            baseline_policy_delta_count,
            add_count,
            update_count,
            remove_count,
            unapproved_protected_count,
            unapproved_downgrade_count,
            digest_integrity_failure_count,
        ] {
            hasher.write_bytes(&(val as u64).to_le_bytes());
        }
        let diff_digest_blake3 = hash_to_hex(&hasher.finalize());

        ModSandboxAttestationDeltaDiffSummaryView {
            trust_anchor_delta_count,
            attestation_delta_count,
            revocation_delta_count,
            baseline_policy_delta_count,
            add_count,
            update_count,
            remove_count,
            unapproved_protected_count,
            unapproved_downgrade_count,
            digest_integrity_failure_count,
            diff_digest_blake3,
        }
    }

    fn build_batch_summaries(&self) -> Vec<ModSandboxAttestationDeltaBatchSummaryView> {
        let mut out = Vec::with_capacity(self.batches.len());
        for batch in self.batches.values() {
            let mut total_entries = 0usize;
            let mut blocked_entries = 0usize;
            let mut warning_entries = 0usize;
            let mut approved_entries = 0usize;
            let mut rollback_eligible_entries = 0usize;
            for rec in self.entries.values() {
                if rec.input.patch_id != batch.input.patch_id {
                    continue;
                }
                total_entries += 1;
                match rec.verdict() {
                    ModSandboxAttestationDeltaReviewVerdict::Blocked => blocked_entries += 1,
                    ModSandboxAttestationDeltaReviewVerdict::NeedsReview => warning_entries += 1,
                    ModSandboxAttestationDeltaReviewVerdict::Ready => {}
                }
                if rec.review_status == ModSandboxAttestationDeltaReviewStatus::Approved {
                    approved_entries += 1;
                }
                if rec.rollback_preview.eligible {
                    rollback_eligible_entries += 1;
                }
            }
            out.push(ModSandboxAttestationDeltaBatchSummaryView {
                patch_id: batch.input.patch_id.clone(),
                sequence: batch.input.sequence,
                logical_timestamp_ticks: batch.input.logical_timestamp_ticks,
                base_baseline_id: batch.input.base_baseline_id.clone(),
                base_baseline_sequence: batch.input.base_baseline_sequence,
                target_baseline_sequence: batch.input.target_baseline_sequence,
                base_minimum_trust_tier: batch.input.base_minimum_trust_tier,
                target_minimum_trust_tier: batch.input.target_minimum_trust_tier,
                base_baseline_blake3_hex: batch.input.base_baseline_blake3_hex.clone(),
                payload_blake3_hex: batch.input.payload_blake3_hex.clone(),
                content_blake3_hex: batch.input.content_blake3_hex.clone(),
                base_digest_drifted: batch.base_digest_drifted,
                dual_digest_verified: batch.dual_digest_verified,
                preflight_audit_status: batch.input.preflight_audit_status,
                rollback_plan_available: batch.input.rollback_plan_available,
                rollback_digest_blake3: batch.input.rollback_digest_blake3.clone(),
                applied_to_active: batch.input.applied_to_active,
                total_entries,
                blocked_entries,
                warning_entries,
                approved_entries,
                rollback_eligible_entries,
                tags: batch.input.tags.clone(),
                batch_digest_blake3: batch.batch_digest_blake3.clone(),
            });
        }
        out.sort_by(|a, b| {
            b.sequence
                .cmp(&a.sequence)
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        });
        out
    }
}

fn idle_decision_state() -> ModSandboxAttestationDeltaDecisionStateView {
    ModSandboxAttestationDeltaDecisionStateView {
        phase: ModSandboxAttestationDeltaReviewPhase::Idle,
        target_entry_id: None,
        target_decision: None,
        expected_token: None,
        initiated_revision: None,
        reason: None,
    }
}

fn idle_batch_decision_state() -> ModSandboxAttestationDeltaBatchDecisionStateView {
    ModSandboxAttestationDeltaBatchDecisionStateView {
        phase: ModSandboxAttestationDeltaReviewPhase::Idle,
        target_entry_ids: Vec::new(),
        target_decision: None,
        expected_token: None,
        initiated_revision: None,
        reason: None,
    }
}

fn validate_decision_eligibility(
    record: &EntryRecord,
    target: ModSandboxAttestationDeltaDecisionTarget,
) -> Result<(), ModSandboxAttestationDeltaPatchError> {
    match target {
        ModSandboxAttestationDeltaDecisionTarget::Approve => {
            let blocking = record.blocking_codes();
            if !blocking.is_empty() {
                return Err(ModSandboxAttestationDeltaPatchError::BlockedByRiskFlags {
                    entry_id: record.input.entry_id.clone(),
                    blocking_codes: blocking,
                });
            }
        }
        ModSandboxAttestationDeltaDecisionTarget::Rollback => {
            if !record.rollback_preview.eligible {
                return Err(ModSandboxAttestationDeltaPatchError::RollbackNotSupported(
                    record.input.entry_id.clone(),
                ));
            }
        }
        ModSandboxAttestationDeltaDecisionTarget::Reject
        | ModSandboxAttestationDeltaDecisionTarget::Defer
        | ModSandboxAttestationDeltaDecisionTarget::ResetPending => {}
    }
    Ok(())
}

fn normalize_filter(
    mut filter: ModSandboxAttestationDeltaFilter,
) -> ModSandboxAttestationDeltaFilter {
    filter.patch_id = filter
        .patch_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter.anchor_id = filter
        .anchor_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter.mod_id = filter
        .mod_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter.issuer_id = filter
        .issuer_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter.search_query = filter
        .search_query
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    filter
}

fn build_anchor_key(entry: &ModSandboxAttestationDeltaEntryInput) -> String {
    match entry.delta_kind {
        ModSandboxAttestationDeltaKind::TrustAnchor => {
            format!(
                "trust_anchor:{}",
                entry.anchor_id.as_deref().unwrap_or("<missing>")
            )
        }
        ModSandboxAttestationDeltaKind::AttestationRecord => {
            format!(
                "attestation:{}",
                entry.mod_id.as_deref().unwrap_or("<missing>")
            )
        }
        ModSandboxAttestationDeltaKind::Revocation => {
            if let Some(ref key) = entry.revocation_key {
                format!("revocation:{key}")
            } else {
                format!(
                    "revocation:{}:{}",
                    entry.revocation_target_kind.map_or(
                        "<missing>",
                        ModSandboxAttestationDeltaRevocationTargetKind::as_str
                    ),
                    entry.revocation_target.as_deref().unwrap_or("<missing>")
                )
            }
        }
        ModSandboxAttestationDeltaKind::BaselinePolicy => {
            format!("baseline_policy:{}", entry.patch_id)
        }
    }
}

fn evaluate_lock_approval(
    entry: &ModSandboxAttestationDeltaEntryInput,
    batch_opt: Option<&BatchRecord>,
) -> bool {
    if entry.op_kind == ModSandboxAttestationDeltaOpKind::Add {
        return true;
    }
    if entry.override_approved {
        return true;
    }
    let Some(batch) = batch_opt else {
        return false;
    };
    let batch_in = &batch.input;
    let lock_downgraded = entry
        .target_lock_policy
        .is_some_and(|next| next < entry.effective_lock_policy);
    match entry.effective_lock_policy {
        ModSandboxAttestationDeltaLockPolicy::Unlocked => true,
        ModSandboxAttestationDeltaLockPolicy::Immutable => batch_in.allow_immutable_mutation,
        ModSandboxAttestationDeltaLockPolicy::Protected => {
            if batch_in.allow_protected_mutation {
                return true;
            }
            if lock_downgraded {
                return false;
            }
            match entry.delta_kind {
                ModSandboxAttestationDeltaKind::TrustAnchor => entry
                    .anchor_id
                    .as_ref()
                    .is_some_and(|id| batch_in.approved_protected_anchors.contains(id)),
                ModSandboxAttestationDeltaKind::AttestationRecord => entry
                    .mod_id
                    .as_ref()
                    .is_some_and(|id| batch_in.approved_protected_mods.contains(id)),
                ModSandboxAttestationDeltaKind::Revocation
                | ModSandboxAttestationDeltaKind::BaselinePolicy => false,
            }
        }
    }
}

fn build_entry_record(
    entry: ModSandboxAttestationDeltaEntryInput,
    batch_opt: Option<&BatchRecord>,
    patch_sequence: u64,
    anchor_key: String,
    is_duplicate_anchor: bool,
) -> EntryRecord {
    let mut risks = Vec::new();

    match batch_opt {
        None => {
            risks.push(ModSandboxAttestationDeltaRiskFlagView {
                kind: ModSandboxAttestationDeltaRiskKind::OrphanPatchReference,
                severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                code: "ORPHAN_PATCH_REFERENCE".to_string(),
                message: format!("referenced patch `{}` not found", entry.patch_id),
            });
        }
        Some(batch) => {
            if batch.base_digest_drifted {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::BaseBaselineDigestDrift,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "BASE_BASELINE_DIGEST_DRIFT".to_string(),
                    message: format!(
                        "base baseline digest `{}` mismatches expected",
                        batch.input.base_baseline_blake3_hex
                    ),
                });
            }
            if !batch.dual_digest_verified {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::PatchDigestIntegrityMismatch,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "PATCH_DIGEST_INTEGRITY_MISMATCH".to_string(),
                    message: "patch dual-layer BLAKE3 digest verification failed".to_string(),
                });
            }
            match batch.input.preflight_audit_status {
                ModSandboxAttestationDeltaAuditStatus::Blocked => {
                    risks.push(ModSandboxAttestationDeltaRiskFlagView {
                        kind: ModSandboxAttestationDeltaRiskKind::PreflightAuditBlocked,
                        severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                        code: "PREFLIGHT_AUDIT_BLOCKED".to_string(),
                        message: format!(
                            "patch `{}` preflight audit status is Blocked",
                            batch.input.patch_id
                        ),
                    });
                }
                ModSandboxAttestationDeltaAuditStatus::Warning => {
                    risks.push(ModSandboxAttestationDeltaRiskFlagView {
                        kind: ModSandboxAttestationDeltaRiskKind::PreflightAuditWarning,
                        severity: ModSandboxAttestationDeltaRiskSeverity::Warning,
                        code: "PREFLIGHT_AUDIT_WARNING".to_string(),
                        message: format!(
                            "patch `{}` preflight audit reported warnings",
                            batch.input.patch_id
                        ),
                    });
                }
                ModSandboxAttestationDeltaAuditStatus::Approved => {}
            }
            if batch.input.base_minimum_trust_tier != batch.input.target_minimum_trust_tier {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::BaselineMinimumTrustTierChanged,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Info,
                    code: "BASELINE_MIN_TRUST_TIER_CHANGED".to_string(),
                    message: format!(
                        "baseline minimum_trust_tier changed from `{}` to `{}`",
                        batch.input.base_minimum_trust_tier.as_str(),
                        batch.input.target_minimum_trust_tier.as_str()
                    ),
                });
            }
        }
    }

    if is_duplicate_anchor {
        risks.push(ModSandboxAttestationDeltaRiskFlagView {
            kind: ModSandboxAttestationDeltaRiskKind::DuplicateDeltaAnchor,
            severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
            code: "DUPLICATE_DELTA_ANCHOR".to_string(),
            message: format!("duplicate delta anchor `{anchor_key}` within patch"),
        });
    }

    if !entry.precondition_matched {
        risks.push(ModSandboxAttestationDeltaRiskFlagView {
            kind: ModSandboxAttestationDeltaRiskKind::PreconditionMismatch,
            severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
            code: "PRECONDITION_MISMATCH".to_string(),
            message: "delta before-state precondition does not match active baseline".to_string(),
        });
    }

    // 校验标识符、摘要与窗口约束
    validate_entry_fields(&entry, &mut risks);

    // 受保护/不可变防篡改与防降级安全策略校验
    let lock_approval_satisfied = evaluate_lock_approval(&entry, batch_opt);
    evaluate_security_policy_gates(&entry, batch_opt, lock_approval_satisfied, &mut risks);

    // 正向差异行与互逆回滚预览
    let diff_lines = build_forward_diff_lines(&entry);
    let batch_rollback_available = batch_opt.is_some_and(|b| b.input.rollback_plan_available);
    let rollback_eligible = entry.rollback_supported && batch_rollback_available;
    if !rollback_eligible {
        risks.push(ModSandboxAttestationDeltaRiskFlagView {
            kind: ModSandboxAttestationDeltaRiskKind::RollbackUnavailable,
            severity: ModSandboxAttestationDeltaRiskSeverity::Warning,
            code: "ROLLBACK_UNAVAILABLE".to_string(),
            message: if !batch_rollback_available {
                "batch has no rollback plan".to_string()
            } else {
                "entry does not support rollback".to_string()
            },
        });
    }
    let rollback_preview = build_rollback_preview(&entry, &diff_lines, rollback_eligible);

    // 合并外部风险并确定性排序去重
    for extra in &entry.extra_risks {
        risks.push(ModSandboxAttestationDeltaRiskFlagView {
            kind: extra.kind,
            severity: extra.severity,
            code: extra.code.clone(),
            message: extra.message.clone(),
        });
    }
    risks.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.message.cmp(&b.message))
    });
    risks.dedup();

    // 规范化初始批注
    let mut annotations = Vec::with_capacity(entry.initial_annotations.len());
    let mut next_annotation_seq = 1u64;
    for ann in &entry.initial_annotations {
        let author = ann.author.trim();
        let body = ann.body.trim();
        if author.is_empty() || body.is_empty() {
            continue;
        }
        annotations.push(ModSandboxAttestationDeltaAnnotationView {
            annotation_id: format!("ann-{}-{next_annotation_seq:04}", entry.entry_id),
            author: author.to_string(),
            body: body.to_string(),
            revision: ann.revision,
        });
        next_annotation_seq = next_annotation_seq.saturating_add(1);
    }

    let effective_revocation_severity = match (
        entry.base_revocation_severity,
        entry.target_revocation_severity,
    ) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let review_status = entry.initial_review_status;

    EntryRecord {
        input: entry,
        patch_sequence,
        anchor_key,
        lock_approval_satisfied,
        effective_revocation_severity,
        diff_lines,
        rollback_preview,
        review_status,
        risk_flags: risks,
        annotations,
        next_annotation_seq,
    }
}

fn validate_entry_fields(
    entry: &ModSandboxAttestationDeltaEntryInput,
    risks: &mut Vec<ModSandboxAttestationDeltaRiskFlagView>,
) {
    match entry.delta_kind {
        ModSandboxAttestationDeltaKind::TrustAnchor => {
            if !entry.anchor_id.as_deref().is_some_and(is_valid_slug_id) {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::InvalidAnchorId,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "INVALID_ANCHOR_ID".to_string(),
                    message: format!(
                        "invalid anchor_id `{}`",
                        entry.anchor_id.as_deref().unwrap_or("<missing>")
                    ),
                });
            }
            if let Some(depth) = entry.target_max_chain_depth
                && (depth == 0 || depth > MOD_SANDBOX_ATTESTATION_DELTA_MAX_CHAIN_DEPTH)
            {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::InvalidChainDepth,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "INVALID_CHAIN_DEPTH".to_string(),
                    message: format!(
                        "max_chain_depth {depth} must be in 1..={}",
                        MOD_SANDBOX_ATTESTATION_DELTA_MAX_CHAIN_DEPTH
                    ),
                });
            }
            if let Some(ref digest) = entry.target_public_key_digest_blake3_hex
                && !is_valid_attestation_digest_hex(digest)
            {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::InvalidDigestHex,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "INVALID_PUBLIC_KEY_DIGEST".to_string(),
                    message: "public_key_digest_blake3_hex must be 64-char lowercase hex"
                        .to_string(),
                });
            }
        }
        ModSandboxAttestationDeltaKind::AttestationRecord => {
            if !entry.mod_id.as_deref().is_some_and(is_valid_mod_id) {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::InvalidModId,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "INVALID_MOD_ID".to_string(),
                    message: format!(
                        "invalid mod_id `{}`",
                        entry.mod_id.as_deref().unwrap_or("<missing>")
                    ),
                });
            }
            if let Some(ref anchor_id) = entry.anchor_id
                && !is_valid_slug_id(anchor_id)
            {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::InvalidAnchorId,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "INVALID_ANCHOR_ID".to_string(),
                    message: format!("invalid anchor_id `{anchor_id}`"),
                });
            }
            for (field, opt_hex) in [
                (
                    "attestation_digest_blake3_hex",
                    entry.target_attestation_digest_blake3_hex.as_deref(),
                ),
                (
                    "package_digest_blake3_hex",
                    entry.target_package_digest_blake3_hex.as_deref(),
                ),
                (
                    "policy_digest_blake3_hex",
                    entry.target_policy_digest_blake3_hex.as_deref(),
                ),
            ] {
                if let Some(hex) = opt_hex
                    && !is_valid_attestation_digest_hex(hex)
                {
                    risks.push(ModSandboxAttestationDeltaRiskFlagView {
                        kind: ModSandboxAttestationDeltaRiskKind::InvalidDigestHex,
                        severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                        code: "INVALID_DIGEST_HEX".to_string(),
                        message: format!("{field} must be 64-char lowercase hex"),
                    });
                }
            }
            if let (Some(issued), Some(until)) =
                (entry.target_issued_epoch, entry.target_valid_until_epoch)
                && until < issued
            {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::InvalidEpochWindow,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "INVALID_EPOCH_WINDOW".to_string(),
                    message: format!("valid_until_epoch {until} < issued_epoch {issued}"),
                });
            }
        }
        ModSandboxAttestationDeltaKind::Revocation => {
            if let (Some(kind), Some(target)) = (
                entry.revocation_target_kind,
                entry.revocation_target.as_deref(),
            ) {
                match kind {
                    ModSandboxAttestationDeltaRevocationTargetKind::AttestationDigest
                    | ModSandboxAttestationDeltaRevocationTargetKind::PackageDigest => {
                        if !is_valid_attestation_digest_hex(target) {
                            risks.push(ModSandboxAttestationDeltaRiskFlagView {
                                kind: ModSandboxAttestationDeltaRiskKind::InvalidDigestHex,
                                severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                                code: "INVALID_REVOCATION_DIGEST".to_string(),
                                message: "revocation digest target must be 64-char lowercase hex"
                                    .to_string(),
                            });
                        }
                    }
                    ModSandboxAttestationDeltaRevocationTargetKind::ModId => {
                        if !is_valid_mod_id(target) {
                            risks.push(ModSandboxAttestationDeltaRiskFlagView {
                                kind: ModSandboxAttestationDeltaRiskKind::InvalidModId,
                                severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                                code: "INVALID_REVOCATION_MOD_ID".to_string(),
                                message: format!("invalid revocation mod_id `{target}`"),
                            });
                        }
                    }
                    ModSandboxAttestationDeltaRevocationTargetKind::IssuerId => {}
                }
            }
        }
        ModSandboxAttestationDeltaKind::BaselinePolicy => {}
    }
}

fn evaluate_security_policy_gates(
    entry: &ModSandboxAttestationDeltaEntryInput,
    batch_opt: Option<&BatchRecord>,
    lock_approval_satisfied: bool,
    risks: &mut Vec<ModSandboxAttestationDeltaRiskFlagView>,
) {
    let allow_trust_downgrade =
        entry.override_approved || batch_opt.is_some_and(|b| b.input.allow_trust_tier_downgrade);
    let allow_sig_downgrade = entry.override_approved
        || batch_opt.is_some_and(|b| b.input.allow_signature_policy_downgrade);
    let allow_seq_regression =
        entry.override_approved || batch_opt.is_some_and(|b| b.input.allow_sequence_regression);
    let allow_revocation_rollback =
        entry.override_approved || batch_opt.is_some_and(|b| b.input.allow_revocation_rollback);
    let allow_high_risk_revocation_removal = entry.override_approved
        || batch_opt.is_some_and(|b| b.input.allow_high_risk_revocation_removal);

    // 1) 受保护 / 不可变信任锚与安全证明防删除与防篡改
    if matches!(
        entry.delta_kind,
        ModSandboxAttestationDeltaKind::TrustAnchor
            | ModSandboxAttestationDeltaKind::AttestationRecord
    ) && entry.op_kind != ModSandboxAttestationDeltaOpKind::Add
        && !lock_approval_satisfied
    {
        match entry.effective_lock_policy {
            ModSandboxAttestationDeltaLockPolicy::Protected => {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::ProtectedMutationUnapproved,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "PROTECTED_MUTATION_UNAPPROVED".to_string(),
                    message: format!(
                        "protected {} {} requires explicit approval",
                        entry.delta_kind.as_str(),
                        entry.op_kind.as_str()
                    ),
                });
            }
            ModSandboxAttestationDeltaLockPolicy::Immutable => {
                risks.push(ModSandboxAttestationDeltaRiskFlagView {
                    kind: ModSandboxAttestationDeltaRiskKind::ImmutableMutationUnapproved,
                    severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                    code: "IMMUTABLE_MUTATION_UNAPPROVED".to_string(),
                    message: format!(
                        "immutable {} {} requires allow_immutable_mutation",
                        entry.delta_kind.as_str(),
                        entry.op_kind.as_str()
                    ),
                });
            }
            ModSandboxAttestationDeltaLockPolicy::Unlocked => {}
        }
    }

    // 2) 信任等级降级检查（TrustAnchor / AttestationRecord / BaselinePolicy）
    if let (Some(base_tier), Some(target_tier)) = (entry.base_trust_tier, entry.target_trust_tier)
        && target_tier < base_tier
        && !allow_trust_downgrade
    {
        risks.push(ModSandboxAttestationDeltaRiskFlagView {
            kind: ModSandboxAttestationDeltaRiskKind::TrustTierDowngradeUnapproved,
            severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
            code: "TRUST_TIER_DOWNGRADE_UNAPPROVED".to_string(),
            message: format!(
                "trust_tier downgrade `{}` -> `{}` requires allow_trust_tier_downgrade",
                base_tier.as_str(),
                target_tier.as_str()
            ),
        });
    }

    // 3) 签名策略降级检查
    if let (Some(base_sig), Some(target_sig)) =
        (entry.base_signature_policy, entry.target_signature_policy)
        && target_sig < base_sig
        && !allow_sig_downgrade
    {
        risks.push(ModSandboxAttestationDeltaRiskFlagView {
            kind: ModSandboxAttestationDeltaRiskKind::SignaturePolicyDowngradeUnapproved,
            severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
            code: "SIGNATURE_POLICY_DOWNGRADE_UNAPPROVED".to_string(),
            message: format!(
                "signature_policy downgrade `{}` -> `{}` requires allow_signature_policy_downgrade",
                base_sig.as_str(),
                target_sig.as_str()
            ),
        });
    }

    // 4) 基线序号回退检查
    if entry.delta_kind == ModSandboxAttestationDeltaKind::BaselinePolicy
        && let (Some(base_seq), Some(target_seq)) =
            (entry.base_baseline_sequence, entry.target_baseline_sequence)
        && target_seq < base_seq
        && !allow_seq_regression
    {
        risks.push(ModSandboxAttestationDeltaRiskFlagView {
            kind: ModSandboxAttestationDeltaRiskKind::SequenceRegressionUnapproved,
            severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
            code: "SEQUENCE_REGRESSION_UNAPPROVED".to_string(),
            message: format!(
                "baseline sequence regression {base_seq} -> {target_seq} requires allow_sequence_regression"
            ),
        });
    }

    // 5) 撤销移除、严重级别降级与撤销纪元回退检查
    if entry.delta_kind == ModSandboxAttestationDeltaKind::Revocation {
        match entry.op_kind {
            ModSandboxAttestationDeltaOpKind::Remove => {
                if let Some(base_sev) = entry.base_revocation_severity {
                    if base_sev.is_high_risk() {
                        if !allow_high_risk_revocation_removal {
                            risks.push(ModSandboxAttestationDeltaRiskFlagView {
                                kind: ModSandboxAttestationDeltaRiskKind::HighRiskRevocationRemovalUnapproved,
                                severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                                code: "HIGH_RISK_REVOCATION_REMOVAL_UNAPPROVED".to_string(),
                                message: format!(
                                    "removing {} revocation requires allow_high_risk_revocation_removal",
                                    base_sev.as_str()
                                ),
                            });
                        }
                    } else if !allow_revocation_rollback {
                        risks.push(ModSandboxAttestationDeltaRiskFlagView {
                            kind: ModSandboxAttestationDeltaRiskKind::RevocationRollbackUnapproved,
                            severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                            code: "REVOCATION_ROLLBACK_UNAPPROVED".to_string(),
                            message:
                                "removing advisory revocation requires allow_revocation_rollback"
                                    .to_string(),
                        });
                    }
                }
            }
            ModSandboxAttestationDeltaOpKind::Update => {
                if let (Some(base_sev), Some(target_sev)) = (
                    entry.base_revocation_severity,
                    entry.target_revocation_severity,
                ) && target_sev < base_sev
                {
                    if base_sev.is_high_risk() {
                        if !allow_high_risk_revocation_removal {
                            risks.push(ModSandboxAttestationDeltaRiskFlagView {
                                kind: ModSandboxAttestationDeltaRiskKind::HighRiskRevocationRemovalUnapproved,
                                severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                                code: "HIGH_RISK_REVOCATION_DOWNGRADE_UNAPPROVED".to_string(),
                                message: format!(
                                    "downgrading {} revocation to {} requires allow_high_risk_revocation_removal",
                                    base_sev.as_str(),
                                    target_sev.as_str()
                                ),
                            });
                        }
                    } else if !allow_revocation_rollback {
                        risks.push(ModSandboxAttestationDeltaRiskFlagView {
                            kind: ModSandboxAttestationDeltaRiskKind::RevocationRollbackUnapproved,
                            severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                            code: "REVOCATION_SEVERITY_DOWNGRADE_UNAPPROVED".to_string(),
                            message:
                                "revocation severity downgrade requires allow_revocation_rollback"
                                    .to_string(),
                        });
                    }
                }
                if let (Some(base_ep), Some(target_ep)) =
                    (entry.base_revoked_at_epoch, entry.target_revoked_at_epoch)
                    && target_ep < base_ep
                    && !allow_revocation_rollback
                {
                    risks.push(ModSandboxAttestationDeltaRiskFlagView {
                        kind: ModSandboxAttestationDeltaRiskKind::RevocationRollbackUnapproved,
                        severity: ModSandboxAttestationDeltaRiskSeverity::Blocking,
                        code: "REVOCATION_EPOCH_ROLLBACK_UNAPPROVED".to_string(),
                        message: format!(
                            "revoked_at_epoch rollback {base_ep} -> {target_ep} requires allow_revocation_rollback"
                        ),
                    });
                }
            }
            ModSandboxAttestationDeltaOpKind::Add => {}
        }
    }
}

fn build_forward_diff_lines(
    entry: &ModSandboxAttestationDeltaEntryInput,
) -> Vec<ModSandboxAttestationDiffLineView> {
    let mut lines = Vec::new();
    match entry.delta_kind {
        ModSandboxAttestationDeltaKind::TrustAnchor => {
            push_opt_diff(
                &mut lines,
                "public_key_digest_blake3_hex",
                entry.base_public_key_digest_blake3_hex.clone(),
                entry.target_public_key_digest_blake3_hex.clone(),
            );
            push_opt_diff(
                &mut lines,
                "trust_tier",
                entry.base_trust_tier.map(|v| v.as_str().to_string()),
                entry.target_trust_tier.map(|v| v.as_str().to_string()),
            );
            push_opt_diff(
                &mut lines,
                "signature_policy",
                entry.base_signature_policy.map(|v| v.as_str().to_string()),
                entry
                    .target_signature_policy
                    .map(|v| v.as_str().to_string()),
            );
            push_opt_diff(
                &mut lines,
                "max_chain_depth",
                entry.base_max_chain_depth.map(|v| v.to_string()),
                entry.target_max_chain_depth.map(|v| v.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "lock_policy",
                entry.base_lock_policy.map(|v| v.as_str().to_string()),
                entry.target_lock_policy.map(|v| v.as_str().to_string()),
            );
            if !entry.base_allowed_mod_prefixes.is_empty()
                || !entry.target_allowed_mod_prefixes.is_empty()
            {
                let before = if entry.op_kind == ModSandboxAttestationDeltaOpKind::Add
                    && entry.base_allowed_mod_prefixes.is_empty()
                {
                    None
                } else {
                    Some(join_set(&entry.base_allowed_mod_prefixes))
                };
                let after = if entry.op_kind == ModSandboxAttestationDeltaOpKind::Remove
                    && entry.target_allowed_mod_prefixes.is_empty()
                {
                    None
                } else {
                    Some(join_set(&entry.target_allowed_mod_prefixes))
                };
                push_opt_diff(&mut lines, "allowed_mod_prefixes", before, after);
            }
            push_opt_diff(
                &mut lines,
                "notes",
                entry.base_notes.clone(),
                entry.target_notes.clone(),
            );
        }
        ModSandboxAttestationDeltaKind::AttestationRecord => {
            push_opt_diff(
                &mut lines,
                "attestation_digest_blake3_hex",
                entry.base_attestation_digest_blake3_hex.clone(),
                entry.target_attestation_digest_blake3_hex.clone(),
            );
            push_opt_diff(
                &mut lines,
                "package_digest_blake3_hex",
                entry.base_package_digest_blake3_hex.clone(),
                entry.target_package_digest_blake3_hex.clone(),
            );
            push_opt_diff(
                &mut lines,
                "policy_digest_blake3_hex",
                entry.base_policy_digest_blake3_hex.clone(),
                entry.target_policy_digest_blake3_hex.clone(),
            );
            push_opt_diff(
                &mut lines,
                "issued_epoch",
                entry.base_issued_epoch.map(|v| v.to_string()),
                entry.target_issued_epoch.map(|v| v.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "valid_until_epoch",
                entry.base_valid_until_epoch.map(|v| v.to_string()),
                entry.target_valid_until_epoch.map(|v| v.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "trust_tier",
                entry.base_trust_tier.map(|v| v.as_str().to_string()),
                entry.target_trust_tier.map(|v| v.as_str().to_string()),
            );
            push_opt_diff(
                &mut lines,
                "signature_policy",
                entry.base_signature_policy.map(|v| v.as_str().to_string()),
                entry
                    .target_signature_policy
                    .map(|v| v.as_str().to_string()),
            );
            push_opt_diff(
                &mut lines,
                "lock_policy",
                entry.base_lock_policy.map(|v| v.as_str().to_string()),
                entry.target_lock_policy.map(|v| v.as_str().to_string()),
            );
            push_opt_diff(
                &mut lines,
                "notes",
                entry.base_notes.clone(),
                entry.target_notes.clone(),
            );
        }
        ModSandboxAttestationDeltaKind::Revocation => {
            push_opt_diff(
                &mut lines,
                "severity",
                entry
                    .base_revocation_severity
                    .map(|v| v.as_str().to_string()),
                entry
                    .target_revocation_severity
                    .map(|v| v.as_str().to_string()),
            );
            push_opt_diff(
                &mut lines,
                "revoked_at_epoch",
                entry.base_revoked_at_epoch.map(|v| v.to_string()),
                entry.target_revoked_at_epoch.map(|v| v.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "notes",
                entry.base_notes.clone(),
                entry.target_notes.clone(),
            );
        }
        ModSandboxAttestationDeltaKind::BaselinePolicy => {
            push_opt_diff(
                &mut lines,
                "baseline_sequence",
                entry.base_baseline_sequence.map(|v| v.to_string()),
                entry.target_baseline_sequence.map(|v| v.to_string()),
            );
            push_opt_diff(
                &mut lines,
                "minimum_trust_tier",
                entry.base_trust_tier.map(|v| v.as_str().to_string()),
                entry.target_trust_tier.map(|v| v.as_str().to_string()),
            );
            push_opt_diff(
                &mut lines,
                "notes",
                entry.base_notes.clone(),
                entry.target_notes.clone(),
            );
        }
    }
    lines
}

fn push_opt_diff(
    lines: &mut Vec<ModSandboxAttestationDiffLineView>,
    field: &str,
    before: Option<String>,
    after: Option<String>,
) {
    let kind = match (&before, &after) {
        (None, None) => return,
        (None, Some(_)) => ModSandboxAttestationDiffLineKind::Added,
        (Some(_), None) => ModSandboxAttestationDiffLineKind::Removed,
        (Some(a), Some(b)) if a == b => ModSandboxAttestationDiffLineKind::Context,
        (Some(_), Some(_)) => ModSandboxAttestationDiffLineKind::Changed,
    };
    lines.push(ModSandboxAttestationDiffLineView {
        field: field.to_string(),
        kind,
        before,
        after,
    });
}

fn build_rollback_preview(
    entry: &ModSandboxAttestationDeltaEntryInput,
    forward_lines: &[ModSandboxAttestationDiffLineView],
    eligible: bool,
) -> ModSandboxAttestationRollbackPreviewView {
    if !eligible {
        return ModSandboxAttestationRollbackPreviewView {
            eligible: false,
            summary: "rollback unavailable".to_string(),
            preview_lines: Vec::new(),
        };
    }
    let inverse_op = match entry.op_kind {
        ModSandboxAttestationDeltaOpKind::Add => "remove added delta",
        ModSandboxAttestationDeltaOpKind::Update => "restore previous value",
        ModSandboxAttestationDeltaOpKind::Remove => "restore removed delta",
    };
    let preview_lines = forward_lines
        .iter()
        .map(|line| {
            let kind = match line.kind {
                ModSandboxAttestationDiffLineKind::Added => {
                    ModSandboxAttestationDiffLineKind::Removed
                }
                ModSandboxAttestationDiffLineKind::Removed => {
                    ModSandboxAttestationDiffLineKind::Added
                }
                ModSandboxAttestationDiffLineKind::Changed => {
                    ModSandboxAttestationDiffLineKind::Changed
                }
                ModSandboxAttestationDiffLineKind::Context => {
                    ModSandboxAttestationDiffLineKind::Context
                }
            };
            ModSandboxAttestationDiffLineView {
                field: line.field.clone(),
                kind,
                before: line.after.clone(),
                after: line.before.clone(),
            }
        })
        .collect();
    ModSandboxAttestationRollbackPreviewView {
        eligible: true,
        summary: format!(
            "{inverse_op} ({}:{})",
            entry.delta_kind.as_str(),
            entry.op_kind.as_str()
        ),
        preview_lines,
    }
}

fn join_set(set: &BTreeSet<String>) -> String {
    let mut out = String::new();
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push_str(item);
    }
    out
}

fn matches_filter(rec: &EntryRecord, filter: &ModSandboxAttestationDeltaFilter) -> bool {
    if let Some(ref patch_id) = filter.patch_id
        && &rec.input.patch_id != patch_id
    {
        return false;
    }
    if let Some(kind) = filter.delta_kind
        && rec.input.delta_kind != kind
    {
        return false;
    }
    if let Some(op) = filter.op_kind
        && rec.input.op_kind != op
    {
        return false;
    }
    if let Some(ref anchor_id) = filter.anchor_id
        && rec.input.anchor_id.as_deref() != Some(anchor_id.as_str())
    {
        return false;
    }
    if let Some(ref mod_id) = filter.mod_id
        && rec.input.mod_id.as_deref() != Some(mod_id.as_str())
    {
        return false;
    }
    if let Some(ref issuer_id) = filter.issuer_id
        && rec.input.issuer_id.as_deref() != Some(issuer_id.as_str())
    {
        return false;
    }
    if let Some(min_tier) = filter.min_trust_tier
        && !rec.effective_trust_tier().is_some_and(|t| t >= min_tier)
    {
        return false;
    }
    if let Some(sig_policy) = filter.signature_policy {
        let matched_sig = rec.input.target_signature_policy == Some(sig_policy)
            || rec.input.base_signature_policy == Some(sig_policy);
        if !matched_sig {
            return false;
        }
    }
    if let Some(policy) = filter.lock_policy
        && rec.input.effective_lock_policy != policy
    {
        return false;
    }
    if let Some(rev_sev) = filter.revocation_severity
        && rec.effective_revocation_severity != Some(rev_sev)
    {
        return false;
    }
    if let Some(status) = filter.review_status
        && rec.review_status != status
    {
        return false;
    }
    if let Some(verdict) = filter.verdict
        && rec.verdict() != verdict
    {
        return false;
    }
    if let Some(min_sev) = filter.min_risk_severity
        && !rec.highest_risk_severity().is_some_and(|s| s >= min_sev)
    {
        return false;
    }
    if filter.only_with_blocking_risks
        && rec.highest_risk_severity() != Some(ModSandboxAttestationDeltaRiskSeverity::Blocking)
    {
        return false;
    }
    if filter.only_unapproved_protected_or_downgrade
        && !(rec.has_unapproved_protected_risk() || rec.has_unapproved_downgrade_risk())
    {
        return false;
    }
    if filter.only_high_risk_revocations
        && !rec
            .effective_revocation_severity
            .is_some_and(ModSandboxAttestationDeltaRevocationSeverity::is_high_risk)
    {
        return false;
    }
    if filter.only_rollback_eligible && !rec.rollback_preview.eligible {
        return false;
    }
    if filter.only_annotated && rec.annotations.is_empty() {
        return false;
    }
    if let Some(ref q) = filter.search_query {
        let needle = q.to_ascii_lowercase();
        let hay_match = |s: &str| s.to_ascii_lowercase().contains(&needle);
        let opt_match = |o: Option<&str>| o.is_some_and(hay_match);
        let matched = hay_match(&rec.input.entry_id)
            || hay_match(&rec.input.patch_id)
            || hay_match(&rec.anchor_key)
            || opt_match(rec.input.anchor_id.as_deref())
            || opt_match(rec.input.mod_id.as_deref())
            || opt_match(rec.input.issuer_id.as_deref())
            || opt_match(rec.input.revocation_key.as_deref())
            || opt_match(rec.input.revocation_target.as_deref())
            || opt_match(rec.input.base_notes.as_deref())
            || opt_match(rec.input.target_notes.as_deref())
            || hay_match(&rec.input.reason)
            || rec.diff_lines.iter().any(|l| {
                hay_match(&l.field)
                    || opt_match(l.before.as_deref())
                    || opt_match(l.after.as_deref())
            })
            || rec
                .risk_flags
                .iter()
                .any(|r| hay_match(&r.code) || hay_match(&r.message))
            || rec
                .annotations
                .iter()
                .any(|a| hay_match(&a.author) || hay_match(&a.body));
        if !matched {
            return false;
        }
    }
    true
}

fn sort_entry_records(records: &mut [&EntryRecord], order: ModSandboxAttestationDeltaSortOrder) {
    records.sort_by(|a, b| match order {
        ModSandboxAttestationDeltaSortOrder::RiskThenAnchor => b
            .highest_risk_severity()
            .cmp(&a.highest_risk_severity())
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModSandboxAttestationDeltaSortOrder::AnchorAsc => a
            .anchor_key
            .cmp(&b.anchor_key)
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModSandboxAttestationDeltaSortOrder::PatchSeqDesc => b
            .patch_sequence
            .cmp(&a.patch_sequence)
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModSandboxAttestationDeltaSortOrder::TrustTierDescThenAnchor => b
            .effective_trust_tier()
            .cmp(&a.effective_trust_tier())
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModSandboxAttestationDeltaSortOrder::ReviewStatusThenRisk => a
            .review_status
            .cmp(&b.review_status)
            .then_with(|| b.highest_risk_severity().cmp(&a.highest_risk_severity()))
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
        ModSandboxAttestationDeltaSortOrder::KindThenOpAsc => a
            .input
            .delta_kind
            .cmp(&b.input.delta_kind)
            .then_with(|| a.input.op_kind.cmp(&b.input.op_kind))
            .then_with(|| a.anchor_key.cmp(&b.anchor_key))
            .then_with(|| a.input.entry_id.cmp(&b.input.entry_id)),
    });
}

fn compute_batch_input_digest(
    batch: &ModSandboxAttestationDeltaBatchInput,
    base_digest_drifted: bool,
    dual_digest_verified: bool,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_BATCH_DIGEST_DOMAIN);
    hash_str(&mut hasher, &batch.patch_id);
    hasher.write_bytes(&batch.sequence.to_le_bytes());
    hasher.write_bytes(&batch.logical_timestamp_ticks.to_le_bytes());
    hash_str(&mut hasher, &batch.base_baseline_id);
    hasher.write_bytes(&batch.base_baseline_sequence.to_le_bytes());
    hasher.write_bytes(&batch.target_baseline_sequence.to_le_bytes());
    hash_str(&mut hasher, batch.base_minimum_trust_tier.as_str());
    hash_str(&mut hasher, batch.target_minimum_trust_tier.as_str());
    hash_str(&mut hasher, &batch.base_baseline_blake3_hex);
    hash_str(&mut hasher, &batch.payload_blake3_hex);
    hash_str(&mut hasher, &batch.content_blake3_hex);
    hash_str(&mut hasher, batch.preflight_audit_status.as_str());
    hasher.write_bytes(&[
        u8::from(base_digest_drifted),
        u8::from(dual_digest_verified),
        u8::from(batch.rollback_plan_available),
        u8::from(batch.applied_to_active),
    ]);
    hash_opt_str(&mut hasher, batch.rollback_digest_blake3.as_deref());
    hasher.write_bytes(&(batch.tags.len() as u64).to_le_bytes());
    for tag in &batch.tags {
        hash_str(&mut hasher, tag);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_view_digest(view: &ModSandboxAttestationDeltaPatchView) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_VIEW_DIGEST_DOMAIN);
    hasher.write_bytes(&view.schema_version.to_le_bytes());
    hasher.write_bytes(&view.view_revision.to_le_bytes());
    hash_filter(&mut hasher, &view.filter);
    hash_str(&mut hasher, view.sort_order.as_str());
    hasher.write_bytes(&(view.pagination.page_index as u64).to_le_bytes());
    hasher.write_bytes(&(view.pagination.page_size as u64).to_le_bytes());
    hasher.write_bytes(&(view.pagination.total_items as u64).to_le_bytes());
    hasher.write_bytes(&(view.pagination.total_pages as u64).to_le_bytes());
    hasher.write_bytes(&[
        u8::from(view.pagination.has_prev),
        u8::from(view.pagination.has_next),
    ]);
    hash_opt_str(&mut hasher, view.selected_entry_id.as_deref());
    for val in [
        view.summary.total_batches,
        view.summary.total_entries,
        view.summary.filtered_entries,
        view.summary.pending_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.deferred_count,
        view.summary.rolled_back_count,
        view.summary.ready_verdict_count,
        view.summary.needs_review_verdict_count,
        view.summary.blocked_verdict_count,
        view.summary.rollback_eligible_count,
        view.summary.annotated_entry_count,
    ] {
        hasher.write_bytes(&(val as u64).to_le_bytes());
    }
    hash_str(&mut hasher, &view.diff_summary.diff_digest_blake3);
    hasher.write_bytes(&(view.batches.len() as u64).to_le_bytes());
    for b in &view.batches {
        hash_str(&mut hasher, &b.batch_digest_blake3);
        for val in [
            b.total_entries,
            b.blocked_entries,
            b.warning_entries,
            b.approved_entries,
            b.rollback_eligible_entries,
        ] {
            hasher.write_bytes(&(val as u64).to_le_bytes());
        }
    }
    hasher.write_bytes(&(view.items.len() as u64).to_le_bytes());
    for item in &view.items {
        hash_str(&mut hasher, &item.item_digest_blake3);
    }
    hash_str(&mut hasher, view.decision_state.phase.as_str());
    hash_opt_str(&mut hasher, view.decision_state.target_entry_id.as_deref());
    hash_opt_str(
        &mut hasher,
        view.decision_state
            .target_decision
            .map(ModSandboxAttestationDeltaDecisionTarget::as_str),
    );
    hash_opt_str(&mut hasher, view.decision_state.expected_token.as_deref());
    hash_opt_u64(&mut hasher, view.decision_state.initiated_revision);
    hash_opt_str(&mut hasher, view.decision_state.reason.as_deref());

    hash_str(&mut hasher, view.batch_decision_state.phase.as_str());
    hasher.write_bytes(&(view.batch_decision_state.target_entry_ids.len() as u64).to_le_bytes());
    for id in &view.batch_decision_state.target_entry_ids {
        hash_str(&mut hasher, id);
    }
    hash_opt_str(
        &mut hasher,
        view.batch_decision_state
            .target_decision
            .map(ModSandboxAttestationDeltaDecisionTarget::as_str),
    );
    hash_opt_str(
        &mut hasher,
        view.batch_decision_state.expected_token.as_deref(),
    );
    hash_opt_u64(&mut hasher, view.batch_decision_state.initiated_revision);
    hash_opt_str(&mut hasher, view.batch_decision_state.reason.as_deref());

    hash_str(&mut hasher, &view.state_digest_blake3);
    hash_to_hex(&hasher.finalize())
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_bytes(&(value.len() as u64).to_le_bytes());
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        None => hasher.write_bytes(&[0]),
        Some(s) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, s);
        }
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        None => hasher.write_bytes(&[0]),
        Some(v) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&v.to_le_bytes());
        }
    }
}

fn hash_diff_line(hasher: &mut Blake3Hasher, line: &ModSandboxAttestationDiffLineView) {
    hash_str(hasher, &line.field);
    hash_str(hasher, line.kind.as_str());
    hash_opt_str(hasher, line.before.as_deref());
    hash_opt_str(hasher, line.after.as_deref());
}

fn hash_filter(hasher: &mut Blake3Hasher, filter: &ModSandboxAttestationDeltaFilter) {
    hash_opt_str(hasher, filter.patch_id.as_deref());
    hash_opt_str(
        hasher,
        filter
            .delta_kind
            .map(ModSandboxAttestationDeltaKind::as_str),
    );
    hash_opt_str(
        hasher,
        filter.op_kind.map(ModSandboxAttestationDeltaOpKind::as_str),
    );
    hash_opt_str(hasher, filter.anchor_id.as_deref());
    hash_opt_str(hasher, filter.mod_id.as_deref());
    hash_opt_str(hasher, filter.issuer_id.as_deref());
    hash_opt_str(
        hasher,
        filter
            .min_trust_tier
            .map(ModSandboxAttestationDeltaTrustTier::as_str),
    );
    hash_opt_str(
        hasher,
        filter
            .signature_policy
            .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
    );
    hash_opt_str(
        hasher,
        filter
            .lock_policy
            .map(ModSandboxAttestationDeltaLockPolicy::as_str),
    );
    hash_opt_str(
        hasher,
        filter
            .revocation_severity
            .map(ModSandboxAttestationDeltaRevocationSeverity::as_str),
    );
    hash_opt_str(
        hasher,
        filter
            .review_status
            .map(ModSandboxAttestationDeltaReviewStatus::as_str),
    );
    hash_opt_str(
        hasher,
        filter
            .verdict
            .map(ModSandboxAttestationDeltaReviewVerdict::as_str),
    );
    hash_opt_str(
        hasher,
        filter
            .min_risk_severity
            .map(ModSandboxAttestationDeltaRiskSeverity::as_str),
    );
    hasher.write_bytes(&[
        u8::from(filter.only_with_blocking_risks),
        u8::from(filter.only_unapproved_protected_or_downgrade),
        u8::from(filter.only_high_risk_revocations),
        u8::from(filter.only_rollback_eligible),
        u8::from(filter.only_annotated),
    ]);
    hash_opt_str(hasher, filter.search_query.as_deref());
}

// ============================================================================
// 确定性摘要 / JSON / RON 导出（支持缓冲复用）
// ============================================================================

/// 格式化人类可读确定性摘要文本（纯 LF）。
#[must_use]
pub fn format_mod_sandbox_attestation_delta_patch_summary(
    view: &ModSandboxAttestationDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_sandbox_attestation_delta_patch_summary_into(view, &mut out);
    out
}

/// 复用目标缓冲区写入确定性摘要文本（清空后覆写，纯 LF）。
pub fn format_mod_sandbox_attestation_delta_patch_summary_into(
    view: &ModSandboxAttestationDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    let _ = writeln!(
        out,
        "ModSandboxAttestationDeltaPatchView v{} rev={} batches={} entries={}/{} page={}/{}",
        view.schema_version,
        view.view_revision,
        view.summary.total_batches,
        view.summary.filtered_entries,
        view.summary.total_entries,
        view.pagination.page_index + 1,
        view.pagination.total_pages,
    );
    let _ = writeln!(
        out,
        "Status: pending={} approved={} rejected={} deferred={} rolled_back={}",
        view.summary.pending_count,
        view.summary.approved_count,
        view.summary.rejected_count,
        view.summary.deferred_count,
        view.summary.rolled_back_count,
    );
    let _ = writeln!(
        out,
        "Verdicts: ready={} needs_review={} blocked={} rollback_eligible={}",
        view.summary.ready_verdict_count,
        view.summary.needs_review_verdict_count,
        view.summary.blocked_verdict_count,
        view.summary.rollback_eligible_count,
    );
    let _ = writeln!(
        out,
        "Deltas: anchor={} attestation={} revocation={} policy={} (add={} update={} remove={}) unapproved_protected={} unapproved_downgrade={} digest_failures={}",
        view.diff_summary.trust_anchor_delta_count,
        view.diff_summary.attestation_delta_count,
        view.diff_summary.revocation_delta_count,
        view.diff_summary.baseline_policy_delta_count,
        view.diff_summary.add_count,
        view.diff_summary.update_count,
        view.diff_summary.remove_count,
        view.diff_summary.unapproved_protected_count,
        view.diff_summary.unapproved_downgrade_count,
        view.diff_summary.digest_integrity_failure_count,
    );
    let _ = writeln!(
        out,
        "Digests: state={} view={}",
        view.state_digest_blake3, view.view_digest_blake3
    );
}

/// 将视图快照编码为确定性规范 JSON 字符串（纯 LF）。
#[must_use]
pub fn format_mod_sandbox_attestation_delta_patch_view_json(
    view: &ModSandboxAttestationDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_sandbox_attestation_delta_patch_view_json_into(view, &mut out);
    out
}

/// 复用目标缓冲区编码规范 JSON（纯 LF）。
pub fn format_mod_sandbox_attestation_delta_patch_view_json_into(
    view: &ModSandboxAttestationDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", view.schema_version);
    let _ = writeln!(out, "  \"view_revision\": {},", view.view_revision);
    out.push_str("  \"filter\": ");
    write_filter_json(&view.filter, out);
    out.push_str(",\n");
    out.push_str("  \"sort_order\": ");
    write_json_str(view.sort_order.as_str(), out);
    out.push_str(",\n");
    out.push_str("  \"pagination\": ");
    write_pagination_json(&view.pagination, out);
    out.push_str(",\n");
    out.push_str("  \"selected_entry_id\": ");
    write_opt_json_str(view.selected_entry_id.as_deref(), out);
    out.push_str(",\n");
    out.push_str("  \"summary\": ");
    write_summary_json(&view.summary, out);
    out.push_str(",\n");
    out.push_str("  \"diff_summary\": ");
    write_diff_summary_json(&view.diff_summary, out);
    out.push_str(",\n");
    out.push_str("  \"batches\": [");
    for (idx, batch) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str("    ");
        write_batch_json(batch, out);
    }
    if !view.batches.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");
    out.push_str("  \"items\": [");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str("    ");
        write_item_json(item, out);
    }
    if !view.items.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");
    out.push_str("  \"decision_state\": ");
    write_decision_state_json(&view.decision_state, out);
    out.push_str(",\n");
    out.push_str("  \"batch_decision_state\": ");
    write_batch_decision_state_json(&view.batch_decision_state, out);
    out.push_str(",\n");
    out.push_str("  \"state_digest_blake3\": ");
    write_json_str(&view.state_digest_blake3, out);
    out.push_str(",\n");
    out.push_str("  \"view_digest_blake3\": ");
    write_json_str(&view.view_digest_blake3, out);
    out.push_str("\n}\n");
}

/// 将视图快照编码为确定性规范 RON 字符串（纯 LF）。
#[must_use]
pub fn format_mod_sandbox_attestation_delta_patch_view_ron(
    view: &ModSandboxAttestationDeltaPatchView,
) -> String {
    let mut out = String::new();
    format_mod_sandbox_attestation_delta_patch_view_ron_into(view, &mut out);
    out
}

/// 复用目标缓冲区编码规范 RON（纯 LF）。
pub fn format_mod_sandbox_attestation_delta_patch_view_ron_into(
    view: &ModSandboxAttestationDeltaPatchView,
    out: &mut String,
) {
    out.clear();
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", view.schema_version);
    let _ = writeln!(out, "    view_revision: {},", view.view_revision);
    out.push_str("    filter: ");
    write_filter_ron(&view.filter, out);
    out.push_str(",\n");
    out.push_str("    sort_order: ");
    write_json_str(view.sort_order.as_str(), out);
    out.push_str(",\n");
    out.push_str("    pagination: ");
    write_pagination_ron(&view.pagination, out);
    out.push_str(",\n");
    out.push_str("    selected_entry_id: ");
    write_opt_ron_str(view.selected_entry_id.as_deref(), out);
    out.push_str(",\n");
    out.push_str("    summary: ");
    write_summary_ron(&view.summary, out);
    out.push_str(",\n");
    out.push_str("    diff_summary: ");
    write_diff_summary_ron(&view.diff_summary, out);
    out.push_str(",\n");
    out.push_str("    batches: [");
    for (idx, batch) in view.batches.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str("        ");
        write_batch_ron(batch, out);
    }
    if !view.batches.is_empty() {
        out.push_str("\n    ");
    }
    out.push_str("],\n");
    out.push_str("    items: [");
    for (idx, item) in view.items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('\n');
        out.push_str("        ");
        write_item_ron(item, out);
    }
    if !view.items.is_empty() {
        out.push_str("\n    ");
    }
    out.push_str("],\n");
    out.push_str("    decision_state: ");
    write_decision_state_ron(&view.decision_state, out);
    out.push_str(",\n");
    out.push_str("    batch_decision_state: ");
    write_batch_decision_state_ron(&view.batch_decision_state, out);
    out.push_str(",\n");
    out.push_str("    state_digest_blake3: ");
    write_json_str(&view.state_digest_blake3, out);
    out.push_str(",\n");
    out.push_str("    view_digest_blake3: ");
    write_json_str(&view.view_digest_blake3, out);
    out.push_str(",\n)\n");
}

fn write_json_str(s: &str, out: &mut String) {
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

fn write_opt_json_str(v: Option<&str>, out: &mut String) {
    match v {
        None => out.push_str("null"),
        Some(s) => write_json_str(s, out),
    }
}

fn write_opt_ron_str(v: Option<&str>, out: &mut String) {
    match v {
        None => out.push_str("None"),
        Some(s) => {
            out.push_str("Some(");
            write_json_str(s, out);
            out.push(')');
        }
    }
}

fn write_opt_u64_json(v: Option<u64>, out: &mut String) {
    match v {
        None => out.push_str("null"),
        Some(n) => {
            let _ = write!(out, "{n}");
        }
    }
}

fn write_opt_u64_ron(v: Option<u64>, out: &mut String) {
    match v {
        None => out.push_str("None"),
        Some(n) => {
            let _ = write!(out, "Some({n})");
        }
    }
}

fn write_filter_json(f: &ModSandboxAttestationDeltaFilter, out: &mut String) {
    out.push('{');
    out.push_str("\"patch_id\":");
    write_opt_json_str(f.patch_id.as_deref(), out);
    out.push_str(",\"delta_kind\":");
    write_opt_json_str(
        f.delta_kind.map(ModSandboxAttestationDeltaKind::as_str),
        out,
    );
    out.push_str(",\"op_kind\":");
    write_opt_json_str(f.op_kind.map(ModSandboxAttestationDeltaOpKind::as_str), out);
    out.push_str(",\"anchor_id\":");
    write_opt_json_str(f.anchor_id.as_deref(), out);
    out.push_str(",\"mod_id\":");
    write_opt_json_str(f.mod_id.as_deref(), out);
    out.push_str(",\"issuer_id\":");
    write_opt_json_str(f.issuer_id.as_deref(), out);
    out.push_str(",\"min_trust_tier\":");
    write_opt_json_str(
        f.min_trust_tier
            .map(ModSandboxAttestationDeltaTrustTier::as_str),
        out,
    );
    out.push_str(",\"signature_policy\":");
    write_opt_json_str(
        f.signature_policy
            .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
        out,
    );
    out.push_str(",\"lock_policy\":");
    write_opt_json_str(
        f.lock_policy
            .map(ModSandboxAttestationDeltaLockPolicy::as_str),
        out,
    );
    out.push_str(",\"revocation_severity\":");
    write_opt_json_str(
        f.revocation_severity
            .map(ModSandboxAttestationDeltaRevocationSeverity::as_str),
        out,
    );
    out.push_str(",\"review_status\":");
    write_opt_json_str(
        f.review_status
            .map(ModSandboxAttestationDeltaReviewStatus::as_str),
        out,
    );
    out.push_str(",\"verdict\":");
    write_opt_json_str(
        f.verdict
            .map(ModSandboxAttestationDeltaReviewVerdict::as_str),
        out,
    );
    out.push_str(",\"min_risk_severity\":");
    write_opt_json_str(
        f.min_risk_severity
            .map(ModSandboxAttestationDeltaRiskSeverity::as_str),
        out,
    );
    let _ = write!(
        out,
        ",\"only_with_blocking_risks\":{},\"only_unapproved_protected_or_downgrade\":{},\"only_high_risk_revocations\":{},\"only_rollback_eligible\":{},\"only_annotated\":{}",
        f.only_with_blocking_risks,
        f.only_unapproved_protected_or_downgrade,
        f.only_high_risk_revocations,
        f.only_rollback_eligible,
        f.only_annotated,
    );
    out.push_str(",\"search_query\":");
    write_opt_json_str(f.search_query.as_deref(), out);
    out.push('}');
}

fn write_filter_ron(f: &ModSandboxAttestationDeltaFilter, out: &mut String) {
    out.push('(');
    out.push_str("patch_id:");
    write_opt_ron_str(f.patch_id.as_deref(), out);
    out.push_str(",delta_kind:");
    write_opt_ron_str(
        f.delta_kind.map(ModSandboxAttestationDeltaKind::as_str),
        out,
    );
    out.push_str(",op_kind:");
    write_opt_ron_str(f.op_kind.map(ModSandboxAttestationDeltaOpKind::as_str), out);
    out.push_str(",anchor_id:");
    write_opt_ron_str(f.anchor_id.as_deref(), out);
    out.push_str(",mod_id:");
    write_opt_ron_str(f.mod_id.as_deref(), out);
    out.push_str(",issuer_id:");
    write_opt_ron_str(f.issuer_id.as_deref(), out);
    out.push_str(",min_trust_tier:");
    write_opt_ron_str(
        f.min_trust_tier
            .map(ModSandboxAttestationDeltaTrustTier::as_str),
        out,
    );
    out.push_str(",signature_policy:");
    write_opt_ron_str(
        f.signature_policy
            .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
        out,
    );
    out.push_str(",lock_policy:");
    write_opt_ron_str(
        f.lock_policy
            .map(ModSandboxAttestationDeltaLockPolicy::as_str),
        out,
    );
    out.push_str(",revocation_severity:");
    write_opt_ron_str(
        f.revocation_severity
            .map(ModSandboxAttestationDeltaRevocationSeverity::as_str),
        out,
    );
    out.push_str(",review_status:");
    write_opt_ron_str(
        f.review_status
            .map(ModSandboxAttestationDeltaReviewStatus::as_str),
        out,
    );
    out.push_str(",verdict:");
    write_opt_ron_str(
        f.verdict
            .map(ModSandboxAttestationDeltaReviewVerdict::as_str),
        out,
    );
    out.push_str(",min_risk_severity:");
    write_opt_ron_str(
        f.min_risk_severity
            .map(ModSandboxAttestationDeltaRiskSeverity::as_str),
        out,
    );
    let _ = write!(
        out,
        ",only_with_blocking_risks:{},only_unapproved_protected_or_downgrade:{},only_high_risk_revocations:{},only_rollback_eligible:{},only_annotated:{}",
        f.only_with_blocking_risks,
        f.only_unapproved_protected_or_downgrade,
        f.only_high_risk_revocations,
        f.only_rollback_eligible,
        f.only_annotated,
    );
    out.push_str(",search_query:");
    write_opt_ron_str(f.search_query.as_deref(), out);
    out.push(')');
}

fn write_pagination_json(p: &ModSandboxAttestationDeltaPagination, out: &mut String) {
    let _ = write!(
        out,
        "{{\"page_index\":{},\"page_size\":{},\"total_items\":{},\"total_pages\":{},\"has_prev\":{},\"has_next\":{}}}",
        p.page_index, p.page_size, p.total_items, p.total_pages, p.has_prev, p.has_next,
    );
}

fn write_pagination_ron(p: &ModSandboxAttestationDeltaPagination, out: &mut String) {
    let _ = write!(
        out,
        "(page_index:{},page_size:{},total_items:{},total_pages:{},has_prev:{},has_next:{})",
        p.page_index, p.page_size, p.total_items, p.total_pages, p.has_prev, p.has_next,
    );
}

fn write_summary_json(s: &ModSandboxAttestationDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "{{\"total_batches\":{},\"total_entries\":{},\"filtered_entries\":{},\"pending_count\":{},\"approved_count\":{},\"rejected_count\":{},\"deferred_count\":{},\"rolled_back_count\":{},\"ready_verdict_count\":{},\"needs_review_verdict_count\":{},\"blocked_verdict_count\":{},\"rollback_eligible_count\":{},\"annotated_entry_count\":{}}}",
        s.total_batches,
        s.total_entries,
        s.filtered_entries,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.deferred_count,
        s.rolled_back_count,
        s.ready_verdict_count,
        s.needs_review_verdict_count,
        s.blocked_verdict_count,
        s.rollback_eligible_count,
        s.annotated_entry_count,
    );
}

fn write_summary_ron(s: &ModSandboxAttestationDeltaPatchSummary, out: &mut String) {
    let _ = write!(
        out,
        "(total_batches:{},total_entries:{},filtered_entries:{},pending_count:{},approved_count:{},rejected_count:{},deferred_count:{},rolled_back_count:{},ready_verdict_count:{},needs_review_verdict_count:{},blocked_verdict_count:{},rollback_eligible_count:{},annotated_entry_count:{})",
        s.total_batches,
        s.total_entries,
        s.filtered_entries,
        s.pending_count,
        s.approved_count,
        s.rejected_count,
        s.deferred_count,
        s.rolled_back_count,
        s.ready_verdict_count,
        s.needs_review_verdict_count,
        s.blocked_verdict_count,
        s.rollback_eligible_count,
        s.annotated_entry_count,
    );
}

fn write_diff_summary_json(d: &ModSandboxAttestationDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "{{\"trust_anchor_delta_count\":{},\"attestation_delta_count\":{},\"revocation_delta_count\":{},\"baseline_policy_delta_count\":{},\"add_count\":{},\"update_count\":{},\"remove_count\":{},\"unapproved_protected_count\":{},\"unapproved_downgrade_count\":{},\"digest_integrity_failure_count\":{},\"diff_digest_blake3\":",
        d.trust_anchor_delta_count,
        d.attestation_delta_count,
        d.revocation_delta_count,
        d.baseline_policy_delta_count,
        d.add_count,
        d.update_count,
        d.remove_count,
        d.unapproved_protected_count,
        d.unapproved_downgrade_count,
        d.digest_integrity_failure_count,
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push('}');
}

fn write_diff_summary_ron(d: &ModSandboxAttestationDeltaDiffSummaryView, out: &mut String) {
    let _ = write!(
        out,
        "(trust_anchor_delta_count:{},attestation_delta_count:{},revocation_delta_count:{},baseline_policy_delta_count:{},add_count:{},update_count:{},remove_count:{},unapproved_protected_count:{},unapproved_downgrade_count:{},digest_integrity_failure_count:{},diff_digest_blake3:",
        d.trust_anchor_delta_count,
        d.attestation_delta_count,
        d.revocation_delta_count,
        d.baseline_policy_delta_count,
        d.add_count,
        d.update_count,
        d.remove_count,
        d.unapproved_protected_count,
        d.unapproved_downgrade_count,
        d.digest_integrity_failure_count,
    );
    write_json_str(&d.diff_digest_blake3, out);
    out.push(')');
}

fn write_batch_json(b: &ModSandboxAttestationDeltaBatchSummaryView, out: &mut String) {
    out.push_str("{\"patch_id\":");
    write_json_str(&b.patch_id, out);
    let _ = write!(
        out,
        ",\"sequence\":{},\"logical_timestamp_ticks\":{},\"base_baseline_id\":",
        b.sequence, b.logical_timestamp_ticks
    );
    write_json_str(&b.base_baseline_id, out);
    let _ = write!(
        out,
        ",\"base_baseline_sequence\":{},\"target_baseline_sequence\":{},\"base_minimum_trust_tier\":",
        b.base_baseline_sequence, b.target_baseline_sequence
    );
    write_json_str(b.base_minimum_trust_tier.as_str(), out);
    out.push_str(",\"target_minimum_trust_tier\":");
    write_json_str(b.target_minimum_trust_tier.as_str(), out);
    out.push_str(",\"base_baseline_blake3_hex\":");
    write_json_str(&b.base_baseline_blake3_hex, out);
    out.push_str(",\"payload_blake3_hex\":");
    write_json_str(&b.payload_blake3_hex, out);
    out.push_str(",\"content_blake3_hex\":");
    write_json_str(&b.content_blake3_hex, out);
    let _ = write!(
        out,
        ",\"base_digest_drifted\":{},\"dual_digest_verified\":{},\"preflight_audit_status\":",
        b.base_digest_drifted, b.dual_digest_verified
    );
    write_json_str(b.preflight_audit_status.as_str(), out);
    let _ = write!(
        out,
        ",\"rollback_plan_available\":{},\"rollback_digest_blake3\":",
        b.rollback_plan_available
    );
    write_opt_json_str(b.rollback_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",\"applied_to_active\":{},\"total_entries\":{},\"blocked_entries\":{},\"warning_entries\":{},\"approved_entries\":{},\"rollback_eligible_entries\":{},\"tags\":[",
        b.applied_to_active,
        b.total_entries,
        b.blocked_entries,
        b.warning_entries,
        b.approved_entries,
        b.rollback_eligible_entries,
    );
    for (idx, tag) in b.tags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(tag, out);
    }
    out.push_str("],\"batch_digest_blake3\":");
    write_json_str(&b.batch_digest_blake3, out);
    out.push('}');
}

fn write_batch_ron(b: &ModSandboxAttestationDeltaBatchSummaryView, out: &mut String) {
    out.push_str("(patch_id:");
    write_json_str(&b.patch_id, out);
    let _ = write!(
        out,
        ",sequence:{},logical_timestamp_ticks:{},base_baseline_id:",
        b.sequence, b.logical_timestamp_ticks
    );
    write_json_str(&b.base_baseline_id, out);
    let _ = write!(
        out,
        ",base_baseline_sequence:{},target_baseline_sequence:{},base_minimum_trust_tier:",
        b.base_baseline_sequence, b.target_baseline_sequence
    );
    write_json_str(b.base_minimum_trust_tier.as_str(), out);
    out.push_str(",target_minimum_trust_tier:");
    write_json_str(b.target_minimum_trust_tier.as_str(), out);
    out.push_str(",base_baseline_blake3_hex:");
    write_json_str(&b.base_baseline_blake3_hex, out);
    out.push_str(",payload_blake3_hex:");
    write_json_str(&b.payload_blake3_hex, out);
    out.push_str(",content_blake3_hex:");
    write_json_str(&b.content_blake3_hex, out);
    let _ = write!(
        out,
        ",base_digest_drifted:{},dual_digest_verified:{},preflight_audit_status:",
        b.base_digest_drifted, b.dual_digest_verified
    );
    write_json_str(b.preflight_audit_status.as_str(), out);
    let _ = write!(
        out,
        ",rollback_plan_available:{},rollback_digest_blake3:",
        b.rollback_plan_available
    );
    write_opt_ron_str(b.rollback_digest_blake3.as_deref(), out);
    let _ = write!(
        out,
        ",applied_to_active:{},total_entries:{},blocked_entries:{},warning_entries:{},approved_entries:{},rollback_eligible_entries:{},tags:[",
        b.applied_to_active,
        b.total_entries,
        b.blocked_entries,
        b.warning_entries,
        b.approved_entries,
        b.rollback_eligible_entries,
    );
    for (idx, tag) in b.tags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(tag, out);
    }
    out.push_str("],batch_digest_blake3:");
    write_json_str(&b.batch_digest_blake3, out);
    out.push(')');
}

fn write_diff_line_json(line: &ModSandboxAttestationDiffLineView, out: &mut String) {
    out.push_str("{\"field\":");
    write_json_str(&line.field, out);
    out.push_str(",\"kind\":");
    write_json_str(line.kind.as_str(), out);
    out.push_str(",\"before\":");
    write_opt_json_str(line.before.as_deref(), out);
    out.push_str(",\"after\":");
    write_opt_json_str(line.after.as_deref(), out);
    out.push('}');
}

fn write_diff_line_ron(line: &ModSandboxAttestationDiffLineView, out: &mut String) {
    out.push_str("(field:");
    write_json_str(&line.field, out);
    out.push_str(",kind:");
    write_json_str(line.kind.as_str(), out);
    out.push_str(",before:");
    write_opt_ron_str(line.before.as_deref(), out);
    out.push_str(",after:");
    write_opt_ron_str(line.after.as_deref(), out);
    out.push(')');
}

fn write_item_json(item: &ModSandboxAttestationDeltaPatchItemView, out: &mut String) {
    out.push_str("{\"entry_id\":");
    write_json_str(&item.entry_id, out);
    out.push_str(",\"patch_id\":");
    write_json_str(&item.patch_id, out);
    let _ = write!(out, ",\"patch_sequence\":{}", item.patch_sequence);
    out.push_str(",\"anchor_key\":");
    write_json_str(&item.anchor_key, out);
    out.push_str(",\"delta_kind\":");
    write_json_str(item.delta_kind.as_str(), out);
    out.push_str(",\"op_kind\":");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",\"anchor_id\":");
    write_opt_json_str(item.anchor_id.as_deref(), out);
    out.push_str(",\"mod_id\":");
    write_opt_json_str(item.mod_id.as_deref(), out);
    out.push_str(",\"issuer_id\":");
    write_opt_json_str(item.issuer_id.as_deref(), out);
    out.push_str(",\"revocation_key\":");
    write_opt_json_str(item.revocation_key.as_deref(), out);
    out.push_str(",\"revocation_target_kind\":");
    write_opt_json_str(
        item.revocation_target_kind
            .map(ModSandboxAttestationDeltaRevocationTargetKind::as_str),
        out,
    );
    out.push_str(",\"effective_lock_policy\":");
    write_json_str(item.effective_lock_policy.as_str(), out);
    let _ = write!(
        out,
        ",\"lock_approval_satisfied\":{}",
        item.lock_approval_satisfied
    );
    out.push_str(",\"base_trust_tier\":");
    write_opt_json_str(
        item.base_trust_tier
            .map(ModSandboxAttestationDeltaTrustTier::as_str),
        out,
    );
    out.push_str(",\"target_trust_tier\":");
    write_opt_json_str(
        item.target_trust_tier
            .map(ModSandboxAttestationDeltaTrustTier::as_str),
        out,
    );
    out.push_str(",\"base_signature_policy\":");
    write_opt_json_str(
        item.base_signature_policy
            .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
        out,
    );
    out.push_str(",\"target_signature_policy\":");
    write_opt_json_str(
        item.target_signature_policy
            .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
        out,
    );
    out.push_str(",\"effective_revocation_severity\":");
    write_opt_json_str(
        item.effective_revocation_severity
            .map(ModSandboxAttestationDeltaRevocationSeverity::as_str),
        out,
    );
    out.push_str(",\"diff_lines\":[");
    for (idx, line) in item.diff_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_diff_line_json(line, out);
    }
    out.push_str("],\"rollback_preview\":{\"eligible\":");
    let _ = write!(out, "{},\"summary\":", item.rollback_preview.eligible);
    write_json_str(&item.rollback_preview.summary, out);
    out.push_str(",\"preview_lines\":[");
    for (idx, line) in item.rollback_preview.preview_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_diff_line_json(line, out);
    }
    out.push_str("]}");
    out.push_str(",\"reason\":");
    write_json_str(&item.reason, out);
    let _ = write!(out, ",\"applied_to_active\":{}", item.applied_to_active);
    out.push_str(",\"review_status\":");
    write_json_str(item.review_status.as_str(), out);
    out.push_str(",\"verdict\":");
    write_json_str(item.verdict.as_str(), out);
    out.push_str(",\"highest_risk_severity\":");
    write_opt_json_str(
        item.highest_risk_severity
            .map(ModSandboxAttestationDeltaRiskSeverity::as_str),
        out,
    );
    out.push_str(",\"risk_flags\":[");
    for (idx, rf) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"kind\":");
        write_json_str(rf.kind.as_str(), out);
        out.push_str(",\"severity\":");
        write_json_str(rf.severity.as_str(), out);
        out.push_str(",\"code\":");
        write_json_str(&rf.code, out);
        out.push_str(",\"message\":");
        write_json_str(&rf.message, out);
        out.push('}');
    }
    out.push_str("],\"annotations\":[");
    for (idx, ann) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"annotation_id\":");
        write_json_str(&ann.annotation_id, out);
        out.push_str(",\"author\":");
        write_json_str(&ann.author, out);
        out.push_str(",\"body\":");
        write_json_str(&ann.body, out);
        let _ = write!(out, ",\"revision\":{}}}", ann.revision);
    }
    out.push_str("],\"item_digest_blake3\":");
    write_json_str(&item.item_digest_blake3, out);
    out.push('}');
}

fn write_item_ron(item: &ModSandboxAttestationDeltaPatchItemView, out: &mut String) {
    out.push_str("(entry_id:");
    write_json_str(&item.entry_id, out);
    out.push_str(",patch_id:");
    write_json_str(&item.patch_id, out);
    let _ = write!(out, ",patch_sequence:{}", item.patch_sequence);
    out.push_str(",anchor_key:");
    write_json_str(&item.anchor_key, out);
    out.push_str(",delta_kind:");
    write_json_str(item.delta_kind.as_str(), out);
    out.push_str(",op_kind:");
    write_json_str(item.op_kind.as_str(), out);
    out.push_str(",anchor_id:");
    write_opt_ron_str(item.anchor_id.as_deref(), out);
    out.push_str(",mod_id:");
    write_opt_ron_str(item.mod_id.as_deref(), out);
    out.push_str(",issuer_id:");
    write_opt_ron_str(item.issuer_id.as_deref(), out);
    out.push_str(",revocation_key:");
    write_opt_ron_str(item.revocation_key.as_deref(), out);
    out.push_str(",revocation_target_kind:");
    write_opt_ron_str(
        item.revocation_target_kind
            .map(ModSandboxAttestationDeltaRevocationTargetKind::as_str),
        out,
    );
    out.push_str(",effective_lock_policy:");
    write_json_str(item.effective_lock_policy.as_str(), out);
    let _ = write!(
        out,
        ",lock_approval_satisfied:{}",
        item.lock_approval_satisfied
    );
    out.push_str(",base_trust_tier:");
    write_opt_ron_str(
        item.base_trust_tier
            .map(ModSandboxAttestationDeltaTrustTier::as_str),
        out,
    );
    out.push_str(",target_trust_tier:");
    write_opt_ron_str(
        item.target_trust_tier
            .map(ModSandboxAttestationDeltaTrustTier::as_str),
        out,
    );
    out.push_str(",base_signature_policy:");
    write_opt_ron_str(
        item.base_signature_policy
            .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
        out,
    );
    out.push_str(",target_signature_policy:");
    write_opt_ron_str(
        item.target_signature_policy
            .map(ModSandboxAttestationDeltaSignaturePolicy::as_str),
        out,
    );
    out.push_str(",effective_revocation_severity:");
    write_opt_ron_str(
        item.effective_revocation_severity
            .map(ModSandboxAttestationDeltaRevocationSeverity::as_str),
        out,
    );
    out.push_str(",diff_lines:[");
    for (idx, line) in item.diff_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_diff_line_ron(line, out);
    }
    out.push_str("],rollback_preview:(eligible:");
    let _ = write!(out, "{},summary:", item.rollback_preview.eligible);
    write_json_str(&item.rollback_preview.summary, out);
    out.push_str(",preview_lines:[");
    for (idx, line) in item.rollback_preview.preview_lines.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_diff_line_ron(line, out);
    }
    out.push_str("])");
    out.push_str(",reason:");
    write_json_str(&item.reason, out);
    let _ = write!(out, ",applied_to_active:{}", item.applied_to_active);
    out.push_str(",review_status:");
    write_json_str(item.review_status.as_str(), out);
    out.push_str(",verdict:");
    write_json_str(item.verdict.as_str(), out);
    out.push_str(",highest_risk_severity:");
    write_opt_ron_str(
        item.highest_risk_severity
            .map(ModSandboxAttestationDeltaRiskSeverity::as_str),
        out,
    );
    out.push_str(",risk_flags:[");
    for (idx, rf) in item.risk_flags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(kind:");
        write_json_str(rf.kind.as_str(), out);
        out.push_str(",severity:");
        write_json_str(rf.severity.as_str(), out);
        out.push_str(",code:");
        write_json_str(&rf.code, out);
        out.push_str(",message:");
        write_json_str(&rf.message, out);
        out.push(')');
    }
    out.push_str("],annotations:[");
    for (idx, ann) in item.annotations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("(annotation_id:");
        write_json_str(&ann.annotation_id, out);
        out.push_str(",author:");
        write_json_str(&ann.author, out);
        out.push_str(",body:");
        write_json_str(&ann.body, out);
        let _ = write!(out, ",revision:{})", ann.revision);
    }
    out.push_str("],item_digest_blake3:");
    write_json_str(&item.item_digest_blake3, out);
    out.push(')');
}

fn write_decision_state_json(d: &ModSandboxAttestationDeltaDecisionStateView, out: &mut String) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"target_entry_id\":");
    write_opt_json_str(d.target_entry_id.as_deref(), out);
    out.push_str(",\"target_decision\":");
    write_opt_json_str(
        d.target_decision
            .map(ModSandboxAttestationDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",\"expected_token\":");
    write_opt_json_str(d.expected_token.as_deref(), out);
    out.push_str(",\"initiated_revision\":");
    write_opt_u64_json(d.initiated_revision, out);
    out.push_str(",\"reason\":");
    write_opt_json_str(d.reason.as_deref(), out);
    out.push('}');
}

fn write_decision_state_ron(d: &ModSandboxAttestationDeltaDecisionStateView, out: &mut String) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",target_entry_id:");
    write_opt_ron_str(d.target_entry_id.as_deref(), out);
    out.push_str(",target_decision:");
    write_opt_ron_str(
        d.target_decision
            .map(ModSandboxAttestationDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",expected_token:");
    write_opt_ron_str(d.expected_token.as_deref(), out);
    out.push_str(",initiated_revision:");
    write_opt_u64_ron(d.initiated_revision, out);
    out.push_str(",reason:");
    write_opt_ron_str(d.reason.as_deref(), out);
    out.push(')');
}

fn write_batch_decision_state_json(
    d: &ModSandboxAttestationDeltaBatchDecisionStateView,
    out: &mut String,
) {
    out.push_str("{\"phase\":");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",\"target_entry_ids\":[");
    for (idx, id) in d.target_entry_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(id, out);
    }
    out.push_str("],\"target_decision\":");
    write_opt_json_str(
        d.target_decision
            .map(ModSandboxAttestationDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",\"expected_token\":");
    write_opt_json_str(d.expected_token.as_deref(), out);
    out.push_str(",\"initiated_revision\":");
    write_opt_u64_json(d.initiated_revision, out);
    out.push_str(",\"reason\":");
    write_opt_json_str(d.reason.as_deref(), out);
    out.push('}');
}

fn write_batch_decision_state_ron(
    d: &ModSandboxAttestationDeltaBatchDecisionStateView,
    out: &mut String,
) {
    out.push_str("(phase:");
    write_json_str(d.phase.as_str(), out);
    out.push_str(",target_entry_ids:[");
    for (idx, id) in d.target_entry_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(id, out);
    }
    out.push_str("],target_decision:");
    write_opt_ron_str(
        d.target_decision
            .map(ModSandboxAttestationDeltaDecisionTarget::as_str),
        out,
    );
    out.push_str(",expected_token:");
    write_opt_ron_str(d.expected_token.as_deref(), out);
    out.push_str(",initiated_revision:");
    write_opt_u64_ron(d.initiated_revision, out);
    out.push_str(",reason:");
    write_opt_ron_str(d.reason.as_deref(), out);
    out.push(')');
}

// ============================================================================
// 严格 JSON / RON 反序列化（拒绝未知字段、重复字段、缺失字段、浮点数与摘要篡改）
// ============================================================================

/// 严格解析 JSON 格式视图快照并校验 Schema 版本与 BLAKE3 摘要。
pub fn parse_mod_sandbox_attestation_delta_patch_view_json_strict(
    input: &str,
) -> Result<ModSandboxAttestationDeltaPatchView, ModSandboxAttestationDeltaPatchCodecError> {
    let mut parser = StrictCursor::new(input, CodecMode::Json);
    let root = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(&root)
}

/// 严格解析 RON 格式视图快照并校验 Schema 版本与 BLAKE3 摘要。
pub fn parse_mod_sandbox_attestation_delta_patch_view_ron_strict(
    input: &str,
) -> Result<ModSandboxAttestationDeltaPatchView, ModSandboxAttestationDeltaPatchCodecError> {
    let mut parser = StrictCursor::new(input, CodecMode::Ron);
    let root = parser.parse_value()?;
    parser.expect_eof()?;
    decode_view_strict(&root)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecMode {
    Json,
    Ron,
}

#[derive(Debug, Clone)]
enum ParsedValue {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Array(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

struct StrictCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    mode: CodecMode,
}

impl<'a> StrictCursor<'a> {
    const fn new(src: &'a str, mode: CodecMode) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            mode,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), ModSandboxAttestationDeltaPatchCodecError> {
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                format!("trailing token at byte {}", self.pos),
            ));
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ModSandboxAttestationDeltaPatchCodecError> {
        self.skip_ws();
        let Some(ch) = self.peek() else {
            return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                "unexpected EOF".to_string(),
            ));
        };
        match ch {
            b'{' if self.mode == CodecMode::Json => self.parse_object(b'}'),
            b'(' if self.mode == CodecMode::Ron => self.parse_object(b')'),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(ParsedValue::Str),
            b'0'..=b'9' | b'-' => self.parse_number(),
            _ => self.parse_keyword_or_option(),
        }
    }

    fn parse_object(
        &mut self,
        closing: u8,
    ) -> Result<ParsedValue, ModSandboxAttestationDeltaPatchCodecError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(closing) {
                self.pos += 1;
                return Ok(ParsedValue::Map(map));
            }
            let key = match self.mode {
                CodecMode::Json => self.parse_string()?,
                CodecMode::Ron => self.parse_ident()?,
            };
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                    format!("expected `:` after field `{key}` at byte {}", self.pos),
                ));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(ModSandboxAttestationDeltaPatchCodecError::DuplicateField(
                    key,
                ));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(closing) {
                        if self.mode == CodecMode::Json {
                            return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                                "trailing comma in JSON object".to_string(),
                            ));
                        }
                        self.pos += 1;
                        return Ok(ParsedValue::Map(map));
                    }
                }
                Some(c) if c == closing => {
                    self.pos += 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => {
                    return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                        format!("expected `,` or closing delimiter at byte {}", self.pos),
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<ParsedValue, ModSandboxAttestationDeltaPatchCodecError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(ParsedValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        if self.mode == CodecMode::Json {
                            return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                                "trailing comma in JSON array".to_string(),
                            ));
                        }
                        self.pos += 1;
                        return Ok(ParsedValue::Array(items));
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(ParsedValue::Array(items));
                }
                _ => {
                    return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                        format!("expected `,` or `]` at byte {}", self.pos),
                    ));
                }
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModSandboxAttestationDeltaPatchCodecError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                format!("expected identifier at byte {}", self.pos),
            ));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_string(&mut self) -> Result<String, ModSandboxAttestationDeltaPatchCodecError> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                format!("expected `\"` at byte {}", self.pos),
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                            "unterminated escape sequence".to_string(),
                        ));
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
                                return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                                    "incomplete \\uXXXX escape".to_string(),
                                ));
                            }
                            let hex = &self.src[self.pos..self.pos + 4];
                            let code = u32::from_str_radix(hex, 16).map_err(|_| {
                                ModSandboxAttestationDeltaPatchCodecError::ParseError(format!(
                                    "invalid unicode escape \\u{hex}"
                                ))
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModSandboxAttestationDeltaPatchCodecError::ParseError(format!(
                                    "invalid unicode scalar \\u{hex}"
                                ))
                            })?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        _ => {
                            return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                                format!("unsupported escape \\{}", esc as char),
                            ));
                        }
                    }
                }
                _ => {
                    let rest = &self.src[self.pos..];
                    let Some(ch) = rest.chars().next() else {
                        break;
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
            "unterminated string literal".to_string(),
        ))
    }

    fn parse_number(&mut self) -> Result<ParsedValue, ModSandboxAttestationDeltaPatchCodecError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let token = &self.src[start..self.pos];
        if token.contains('.') || token.contains('e') || token.contains('E') {
            return Err(ModSandboxAttestationDeltaPatchCodecError::FloatNotAllowed(
                token.to_string(),
            ));
        }
        let value = token.parse::<u64>().map_err(|_| {
            ModSandboxAttestationDeltaPatchCodecError::ParseError(format!(
                "invalid unsigned integer `{token}`"
            ))
        })?;
        Ok(ParsedValue::Uint(value))
    }

    fn parse_keyword_or_option(
        &mut self,
    ) -> Result<ParsedValue, ModSandboxAttestationDeltaPatchCodecError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(ParsedValue::Bool(true)),
            "false" => Ok(ParsedValue::Bool(false)),
            "null" if self.mode == CodecMode::Json => Ok(ParsedValue::Null),
            "None" if self.mode == CodecMode::Ron => Ok(ParsedValue::Null),
            "Some" if self.mode == CodecMode::Ron => {
                self.skip_ws();
                if self.peek() != Some(b'(') {
                    return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                        "expected `(` after `Some`".to_string(),
                    ));
                }
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                        "expected `)` closing `Some(...)`".to_string(),
                    ));
                }
                self.pos += 1;
                Ok(inner)
            }
            _ => Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
                format!("unexpected identifier `{ident}`"),
            )),
        }
    }
}

fn expect_map<'a>(
    v: &'a ParsedValue,
    allowed: &[&'static str],
) -> Result<&'a BTreeMap<String, ParsedValue>, ModSandboxAttestationDeltaPatchCodecError> {
    let ParsedValue::Map(map) = v else {
        return Err(ModSandboxAttestationDeltaPatchCodecError::ParseError(
            "expected object/struct".to_string(),
        ));
    };
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ModSandboxAttestationDeltaPatchCodecError::UnknownField(
                key.clone(),
            ));
        }
    }
    Ok(map)
}

fn get_req<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<&'a ParsedValue, ModSandboxAttestationDeltaPatchCodecError> {
    map.get(field)
        .ok_or(ModSandboxAttestationDeltaPatchCodecError::MissingField(
            field,
        ))
}

fn get_str(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<String, ModSandboxAttestationDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Str(s) => Ok(s.clone()),
        _ => Err(ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected string".to_string(),
        }),
    }
}

fn get_opt_str(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<Option<String>, ModSandboxAttestationDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected string or null/None".to_string(),
        }),
    }
}

fn get_bool(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<bool, ModSandboxAttestationDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Bool(b) => Ok(*b),
        _ => Err(ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected bool".to_string(),
        }),
    }
}

fn get_u64(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<u64, ModSandboxAttestationDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Uint(n) => Ok(*n),
        _ => Err(ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected unsigned integer".to_string(),
        }),
    }
}

fn get_opt_u64(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<Option<u64>, ModSandboxAttestationDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::Uint(n) => Ok(Some(*n)),
        _ => Err(ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected unsigned integer or null/None".to_string(),
        }),
    }
}

fn get_usize(
    map: &BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<usize, ModSandboxAttestationDeltaPatchCodecError> {
    let n = get_u64(map, field)?;
    usize::try_from(n).map_err(
        |_| ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
            field,
            detail: "usize overflow".to_string(),
        },
    )
}

fn get_array<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    field: &'static str,
) -> Result<&'a [ParsedValue], ModSandboxAttestationDeltaPatchCodecError> {
    match get_req(map, field)? {
        ParsedValue::Array(arr) => Ok(arr.as_slice()),
        _ => Err(ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
            field,
            detail: "expected array".to_string(),
        }),
    }
}

fn parse_enum<T>(
    raw: &str,
    field: &'static str,
    f: fn(&str) -> Option<T>,
) -> Result<T, ModSandboxAttestationDeltaPatchCodecError> {
    f(raw).ok_or_else(|| ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
        field,
        detail: format!("unknown variant `{raw}`"),
    })
}

fn parse_opt_enum<T>(
    raw: Option<String>,
    field: &'static str,
    f: fn(&str) -> Option<T>,
) -> Result<Option<T>, ModSandboxAttestationDeltaPatchCodecError> {
    match raw {
        None => Ok(None),
        Some(s) => parse_enum(&s, field, f).map(Some),
    }
}

fn decode_view_strict(
    root: &ParsedValue,
) -> Result<ModSandboxAttestationDeltaPatchView, ModSandboxAttestationDeltaPatchCodecError> {
    let map = expect_map(
        root,
        &[
            "schema_version",
            "view_revision",
            "filter",
            "sort_order",
            "pagination",
            "selected_entry_id",
            "summary",
            "diff_summary",
            "batches",
            "items",
            "decision_state",
            "batch_decision_state",
            "state_digest_blake3",
            "view_digest_blake3",
        ],
    )?;

    let schema_u64 = get_u64(map, "schema_version")?;
    let schema_version = u32::try_from(schema_u64).map_err(|_| {
        ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
            field: "schema_version",
            detail: "u32 overflow".to_string(),
        }
    })?;
    if schema_version != MOD_SANDBOX_ATTESTATION_DELTA_VIEW_SCHEMA_VERSION {
        return Err(
            ModSandboxAttestationDeltaPatchCodecError::SchemaVersionMismatch {
                expected: MOD_SANDBOX_ATTESTATION_DELTA_VIEW_SCHEMA_VERSION,
                actual: schema_version,
            },
        );
    }

    let view_revision = get_u64(map, "view_revision")?;
    let filter = decode_filter(get_req(map, "filter")?)?;
    let sort_order = parse_enum(
        &get_str(map, "sort_order")?,
        "sort_order",
        ModSandboxAttestationDeltaSortOrder::from_str_strict,
    )?;
    let pagination = decode_pagination(get_req(map, "pagination")?)?;
    let selected_entry_id = get_opt_str(map, "selected_entry_id")?;
    let summary = decode_summary(get_req(map, "summary")?)?;
    let diff_summary = decode_diff_summary(get_req(map, "diff_summary")?)?;

    let mut batches = Vec::new();
    for b in get_array(map, "batches")? {
        batches.push(decode_batch(b)?);
    }

    let mut items = Vec::new();
    for it in get_array(map, "items")? {
        items.push(decode_item(it)?);
    }

    let decision_state = decode_decision_state(get_req(map, "decision_state")?)?;
    let batch_decision_state = decode_batch_decision_state(get_req(map, "batch_decision_state")?)?;
    let state_digest_blake3 = get_str(map, "state_digest_blake3")?;
    let view_digest_blake3 = get_str(map, "view_digest_blake3")?;

    let view = ModSandboxAttestationDeltaPatchView {
        schema_version,
        view_revision,
        filter,
        sort_order,
        pagination,
        selected_entry_id,
        summary,
        diff_summary,
        batches,
        items,
        decision_state,
        batch_decision_state,
        state_digest_blake3,
        view_digest_blake3,
    };

    let recomputed = compute_view_digest(&view);
    if recomputed != view.view_digest_blake3 {
        return Err(
            ModSandboxAttestationDeltaPatchCodecError::ViewDigestMismatch {
                claimed: view.view_digest_blake3,
                computed: recomputed,
            },
        );
    }

    Ok(view)
}

fn decode_filter(
    v: &ParsedValue,
) -> Result<ModSandboxAttestationDeltaFilter, ModSandboxAttestationDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "patch_id",
            "delta_kind",
            "op_kind",
            "anchor_id",
            "mod_id",
            "issuer_id",
            "min_trust_tier",
            "signature_policy",
            "lock_policy",
            "revocation_severity",
            "review_status",
            "verdict",
            "min_risk_severity",
            "only_with_blocking_risks",
            "only_unapproved_protected_or_downgrade",
            "only_high_risk_revocations",
            "only_rollback_eligible",
            "only_annotated",
            "search_query",
        ],
    )?;
    Ok(ModSandboxAttestationDeltaFilter {
        patch_id: get_opt_str(map, "patch_id")?,
        delta_kind: parse_opt_enum(
            get_opt_str(map, "delta_kind")?,
            "delta_kind",
            ModSandboxAttestationDeltaKind::from_str_strict,
        )?,
        op_kind: parse_opt_enum(
            get_opt_str(map, "op_kind")?,
            "op_kind",
            ModSandboxAttestationDeltaOpKind::from_str_strict,
        )?,
        anchor_id: get_opt_str(map, "anchor_id")?,
        mod_id: get_opt_str(map, "mod_id")?,
        issuer_id: get_opt_str(map, "issuer_id")?,
        min_trust_tier: parse_opt_enum(
            get_opt_str(map, "min_trust_tier")?,
            "min_trust_tier",
            ModSandboxAttestationDeltaTrustTier::from_str_strict,
        )?,
        signature_policy: parse_opt_enum(
            get_opt_str(map, "signature_policy")?,
            "signature_policy",
            ModSandboxAttestationDeltaSignaturePolicy::from_str_strict,
        )?,
        lock_policy: parse_opt_enum(
            get_opt_str(map, "lock_policy")?,
            "lock_policy",
            ModSandboxAttestationDeltaLockPolicy::from_str_strict,
        )?,
        revocation_severity: parse_opt_enum(
            get_opt_str(map, "revocation_severity")?,
            "revocation_severity",
            ModSandboxAttestationDeltaRevocationSeverity::from_str_strict,
        )?,
        review_status: parse_opt_enum(
            get_opt_str(map, "review_status")?,
            "review_status",
            ModSandboxAttestationDeltaReviewStatus::from_str_strict,
        )?,
        verdict: parse_opt_enum(
            get_opt_str(map, "verdict")?,
            "verdict",
            ModSandboxAttestationDeltaReviewVerdict::from_str_strict,
        )?,
        min_risk_severity: parse_opt_enum(
            get_opt_str(map, "min_risk_severity")?,
            "min_risk_severity",
            ModSandboxAttestationDeltaRiskSeverity::from_str_strict,
        )?,
        only_with_blocking_risks: get_bool(map, "only_with_blocking_risks")?,
        only_unapproved_protected_or_downgrade: get_bool(
            map,
            "only_unapproved_protected_or_downgrade",
        )?,
        only_high_risk_revocations: get_bool(map, "only_high_risk_revocations")?,
        only_rollback_eligible: get_bool(map, "only_rollback_eligible")?,
        only_annotated: get_bool(map, "only_annotated")?,
        search_query: get_opt_str(map, "search_query")?,
    })
}

fn decode_pagination(
    v: &ParsedValue,
) -> Result<ModSandboxAttestationDeltaPagination, ModSandboxAttestationDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "page_index",
            "page_size",
            "total_items",
            "total_pages",
            "has_prev",
            "has_next",
        ],
    )?;
    Ok(ModSandboxAttestationDeltaPagination {
        page_index: get_usize(map, "page_index")?,
        page_size: get_usize(map, "page_size")?,
        total_items: get_usize(map, "total_items")?,
        total_pages: get_usize(map, "total_pages")?,
        has_prev: get_bool(map, "has_prev")?,
        has_next: get_bool(map, "has_next")?,
    })
}

fn decode_summary(
    v: &ParsedValue,
) -> Result<ModSandboxAttestationDeltaPatchSummary, ModSandboxAttestationDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "total_batches",
            "total_entries",
            "filtered_entries",
            "pending_count",
            "approved_count",
            "rejected_count",
            "deferred_count",
            "rolled_back_count",
            "ready_verdict_count",
            "needs_review_verdict_count",
            "blocked_verdict_count",
            "rollback_eligible_count",
            "annotated_entry_count",
        ],
    )?;
    Ok(ModSandboxAttestationDeltaPatchSummary {
        total_batches: get_usize(map, "total_batches")?,
        total_entries: get_usize(map, "total_entries")?,
        filtered_entries: get_usize(map, "filtered_entries")?,
        pending_count: get_usize(map, "pending_count")?,
        approved_count: get_usize(map, "approved_count")?,
        rejected_count: get_usize(map, "rejected_count")?,
        deferred_count: get_usize(map, "deferred_count")?,
        rolled_back_count: get_usize(map, "rolled_back_count")?,
        ready_verdict_count: get_usize(map, "ready_verdict_count")?,
        needs_review_verdict_count: get_usize(map, "needs_review_verdict_count")?,
        blocked_verdict_count: get_usize(map, "blocked_verdict_count")?,
        rollback_eligible_count: get_usize(map, "rollback_eligible_count")?,
        annotated_entry_count: get_usize(map, "annotated_entry_count")?,
    })
}

fn decode_diff_summary(
    v: &ParsedValue,
) -> Result<ModSandboxAttestationDeltaDiffSummaryView, ModSandboxAttestationDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "trust_anchor_delta_count",
            "attestation_delta_count",
            "revocation_delta_count",
            "baseline_policy_delta_count",
            "add_count",
            "update_count",
            "remove_count",
            "unapproved_protected_count",
            "unapproved_downgrade_count",
            "digest_integrity_failure_count",
            "diff_digest_blake3",
        ],
    )?;
    Ok(ModSandboxAttestationDeltaDiffSummaryView {
        trust_anchor_delta_count: get_usize(map, "trust_anchor_delta_count")?,
        attestation_delta_count: get_usize(map, "attestation_delta_count")?,
        revocation_delta_count: get_usize(map, "revocation_delta_count")?,
        baseline_policy_delta_count: get_usize(map, "baseline_policy_delta_count")?,
        add_count: get_usize(map, "add_count")?,
        update_count: get_usize(map, "update_count")?,
        remove_count: get_usize(map, "remove_count")?,
        unapproved_protected_count: get_usize(map, "unapproved_protected_count")?,
        unapproved_downgrade_count: get_usize(map, "unapproved_downgrade_count")?,
        digest_integrity_failure_count: get_usize(map, "digest_integrity_failure_count")?,
        diff_digest_blake3: get_str(map, "diff_digest_blake3")?,
    })
}

fn decode_batch(
    v: &ParsedValue,
) -> Result<ModSandboxAttestationDeltaBatchSummaryView, ModSandboxAttestationDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "patch_id",
            "sequence",
            "logical_timestamp_ticks",
            "base_baseline_id",
            "base_baseline_sequence",
            "target_baseline_sequence",
            "base_minimum_trust_tier",
            "target_minimum_trust_tier",
            "base_baseline_blake3_hex",
            "payload_blake3_hex",
            "content_blake3_hex",
            "base_digest_drifted",
            "dual_digest_verified",
            "preflight_audit_status",
            "rollback_plan_available",
            "rollback_digest_blake3",
            "applied_to_active",
            "total_entries",
            "blocked_entries",
            "warning_entries",
            "approved_entries",
            "rollback_eligible_entries",
            "tags",
            "batch_digest_blake3",
        ],
    )?;
    let mut tags = BTreeSet::new();
    for item in get_array(map, "tags")? {
        let ParsedValue::Str(s) = item else {
            return Err(ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
                field: "tags",
                detail: "expected string element".to_string(),
            });
        };
        tags.insert(s.clone());
    }
    Ok(ModSandboxAttestationDeltaBatchSummaryView {
        patch_id: get_str(map, "patch_id")?,
        sequence: get_u64(map, "sequence")?,
        logical_timestamp_ticks: get_u64(map, "logical_timestamp_ticks")?,
        base_baseline_id: get_str(map, "base_baseline_id")?,
        base_baseline_sequence: get_u64(map, "base_baseline_sequence")?,
        target_baseline_sequence: get_u64(map, "target_baseline_sequence")?,
        base_minimum_trust_tier: parse_enum(
            &get_str(map, "base_minimum_trust_tier")?,
            "base_minimum_trust_tier",
            ModSandboxAttestationDeltaTrustTier::from_str_strict,
        )?,
        target_minimum_trust_tier: parse_enum(
            &get_str(map, "target_minimum_trust_tier")?,
            "target_minimum_trust_tier",
            ModSandboxAttestationDeltaTrustTier::from_str_strict,
        )?,
        base_baseline_blake3_hex: get_str(map, "base_baseline_blake3_hex")?,
        payload_blake3_hex: get_str(map, "payload_blake3_hex")?,
        content_blake3_hex: get_str(map, "content_blake3_hex")?,
        base_digest_drifted: get_bool(map, "base_digest_drifted")?,
        dual_digest_verified: get_bool(map, "dual_digest_verified")?,
        preflight_audit_status: parse_enum(
            &get_str(map, "preflight_audit_status")?,
            "preflight_audit_status",
            ModSandboxAttestationDeltaAuditStatus::from_str_strict,
        )?,
        rollback_plan_available: get_bool(map, "rollback_plan_available")?,
        rollback_digest_blake3: get_opt_str(map, "rollback_digest_blake3")?,
        applied_to_active: get_bool(map, "applied_to_active")?,
        total_entries: get_usize(map, "total_entries")?,
        blocked_entries: get_usize(map, "blocked_entries")?,
        warning_entries: get_usize(map, "warning_entries")?,
        approved_entries: get_usize(map, "approved_entries")?,
        rollback_eligible_entries: get_usize(map, "rollback_eligible_entries")?,
        tags,
        batch_digest_blake3: get_str(map, "batch_digest_blake3")?,
    })
}

fn decode_diff_line(
    v: &ParsedValue,
) -> Result<ModSandboxAttestationDiffLineView, ModSandboxAttestationDeltaPatchCodecError> {
    let map = expect_map(v, &["field", "kind", "before", "after"])?;
    Ok(ModSandboxAttestationDiffLineView {
        field: get_str(map, "field")?,
        kind: parse_enum(
            &get_str(map, "kind")?,
            "kind",
            ModSandboxAttestationDiffLineKind::from_str_strict,
        )?,
        before: get_opt_str(map, "before")?,
        after: get_opt_str(map, "after")?,
    })
}

fn decode_item(
    v: &ParsedValue,
) -> Result<ModSandboxAttestationDeltaPatchItemView, ModSandboxAttestationDeltaPatchCodecError> {
    let map = expect_map(
        v,
        &[
            "entry_id",
            "patch_id",
            "patch_sequence",
            "anchor_key",
            "delta_kind",
            "op_kind",
            "anchor_id",
            "mod_id",
            "issuer_id",
            "revocation_key",
            "revocation_target_kind",
            "effective_lock_policy",
            "lock_approval_satisfied",
            "base_trust_tier",
            "target_trust_tier",
            "base_signature_policy",
            "target_signature_policy",
            "effective_revocation_severity",
            "diff_lines",
            "rollback_preview",
            "reason",
            "applied_to_active",
            "review_status",
            "verdict",
            "highest_risk_severity",
            "risk_flags",
            "annotations",
            "item_digest_blake3",
        ],
    )?;

    let mut diff_lines = Vec::new();
    for line in get_array(map, "diff_lines")? {
        diff_lines.push(decode_diff_line(line)?);
    }

    let rb_map = expect_map(
        get_req(map, "rollback_preview")?,
        &["eligible", "summary", "preview_lines"],
    )?;
    let mut rb_lines = Vec::new();
    for line in get_array(rb_map, "preview_lines")? {
        rb_lines.push(decode_diff_line(line)?);
    }
    let rollback_preview = ModSandboxAttestationRollbackPreviewView {
        eligible: get_bool(rb_map, "eligible")?,
        summary: get_str(rb_map, "summary")?,
        preview_lines: rb_lines,
    };

    let mut risk_flags = Vec::new();
    for rf in get_array(map, "risk_flags")? {
        let rf_map = expect_map(rf, &["kind", "severity", "code", "message"])?;
        risk_flags.push(ModSandboxAttestationDeltaRiskFlagView {
            kind: parse_enum(
                &get_str(rf_map, "kind")?,
                "kind",
                ModSandboxAttestationDeltaRiskKind::from_str_strict,
            )?,
            severity: parse_enum(
                &get_str(rf_map, "severity")?,
                "severity",
                ModSandboxAttestationDeltaRiskSeverity::from_str_strict,
            )?,
            code: get_str(rf_map, "code")?,
            message: get_str(rf_map, "message")?,
        });
    }

    let mut annotations = Vec::new();
    for ann in get_array(map, "annotations")? {
        let ann_map = expect_map(ann, &["annotation_id", "author", "body", "revision"])?;
        annotations.push(ModSandboxAttestationDeltaAnnotationView {
            annotation_id: get_str(ann_map, "annotation_id")?,
            author: get_str(ann_map, "author")?,
            body: get_str(ann_map, "body")?,
            revision: get_u64(ann_map, "revision")?,
        });
    }

    Ok(ModSandboxAttestationDeltaPatchItemView {
        entry_id: get_str(map, "entry_id")?,
        patch_id: get_str(map, "patch_id")?,
        patch_sequence: get_u64(map, "patch_sequence")?,
        anchor_key: get_str(map, "anchor_key")?,
        delta_kind: parse_enum(
            &get_str(map, "delta_kind")?,
            "delta_kind",
            ModSandboxAttestationDeltaKind::from_str_strict,
        )?,
        op_kind: parse_enum(
            &get_str(map, "op_kind")?,
            "op_kind",
            ModSandboxAttestationDeltaOpKind::from_str_strict,
        )?,
        anchor_id: get_opt_str(map, "anchor_id")?,
        mod_id: get_opt_str(map, "mod_id")?,
        issuer_id: get_opt_str(map, "issuer_id")?,
        revocation_key: get_opt_str(map, "revocation_key")?,
        revocation_target_kind: parse_opt_enum(
            get_opt_str(map, "revocation_target_kind")?,
            "revocation_target_kind",
            ModSandboxAttestationDeltaRevocationTargetKind::from_str_strict,
        )?,
        effective_lock_policy: parse_enum(
            &get_str(map, "effective_lock_policy")?,
            "effective_lock_policy",
            ModSandboxAttestationDeltaLockPolicy::from_str_strict,
        )?,
        lock_approval_satisfied: get_bool(map, "lock_approval_satisfied")?,
        base_trust_tier: parse_opt_enum(
            get_opt_str(map, "base_trust_tier")?,
            "base_trust_tier",
            ModSandboxAttestationDeltaTrustTier::from_str_strict,
        )?,
        target_trust_tier: parse_opt_enum(
            get_opt_str(map, "target_trust_tier")?,
            "target_trust_tier",
            ModSandboxAttestationDeltaTrustTier::from_str_strict,
        )?,
        base_signature_policy: parse_opt_enum(
            get_opt_str(map, "base_signature_policy")?,
            "base_signature_policy",
            ModSandboxAttestationDeltaSignaturePolicy::from_str_strict,
        )?,
        target_signature_policy: parse_opt_enum(
            get_opt_str(map, "target_signature_policy")?,
            "target_signature_policy",
            ModSandboxAttestationDeltaSignaturePolicy::from_str_strict,
        )?,
        effective_revocation_severity: parse_opt_enum(
            get_opt_str(map, "effective_revocation_severity")?,
            "effective_revocation_severity",
            ModSandboxAttestationDeltaRevocationSeverity::from_str_strict,
        )?,
        diff_lines,
        rollback_preview,
        reason: get_str(map, "reason")?,
        applied_to_active: get_bool(map, "applied_to_active")?,
        review_status: parse_enum(
            &get_str(map, "review_status")?,
            "review_status",
            ModSandboxAttestationDeltaReviewStatus::from_str_strict,
        )?,
        verdict: parse_enum(
            &get_str(map, "verdict")?,
            "verdict",
            ModSandboxAttestationDeltaReviewVerdict::from_str_strict,
        )?,
        highest_risk_severity: parse_opt_enum(
            get_opt_str(map, "highest_risk_severity")?,
            "highest_risk_severity",
            ModSandboxAttestationDeltaRiskSeverity::from_str_strict,
        )?,
        risk_flags,
        annotations,
        item_digest_blake3: get_str(map, "item_digest_blake3")?,
    })
}

fn decode_decision_state(
    v: &ParsedValue,
) -> Result<ModSandboxAttestationDeltaDecisionStateView, ModSandboxAttestationDeltaPatchCodecError>
{
    let map = expect_map(
        v,
        &[
            "phase",
            "target_entry_id",
            "target_decision",
            "expected_token",
            "initiated_revision",
            "reason",
        ],
    )?;
    Ok(ModSandboxAttestationDeltaDecisionStateView {
        phase: parse_enum(
            &get_str(map, "phase")?,
            "phase",
            ModSandboxAttestationDeltaReviewPhase::from_str_strict,
        )?,
        target_entry_id: get_opt_str(map, "target_entry_id")?,
        target_decision: parse_opt_enum(
            get_opt_str(map, "target_decision")?,
            "target_decision",
            ModSandboxAttestationDeltaDecisionTarget::from_str_strict,
        )?,
        expected_token: get_opt_str(map, "expected_token")?,
        initiated_revision: get_opt_u64(map, "initiated_revision")?,
        reason: get_opt_str(map, "reason")?,
    })
}

fn decode_batch_decision_state(
    v: &ParsedValue,
) -> Result<
    ModSandboxAttestationDeltaBatchDecisionStateView,
    ModSandboxAttestationDeltaPatchCodecError,
> {
    let map = expect_map(
        v,
        &[
            "phase",
            "target_entry_ids",
            "target_decision",
            "expected_token",
            "initiated_revision",
            "reason",
        ],
    )?;
    let mut target_entry_ids = Vec::new();
    for item in get_array(map, "target_entry_ids")? {
        let ParsedValue::Str(s) = item else {
            return Err(ModSandboxAttestationDeltaPatchCodecError::InvalidValue {
                field: "target_entry_ids",
                detail: "expected string element".to_string(),
            });
        };
        target_entry_ids.push(s.clone());
    }
    Ok(ModSandboxAttestationDeltaBatchDecisionStateView {
        phase: parse_enum(
            &get_str(map, "phase")?,
            "phase",
            ModSandboxAttestationDeltaReviewPhase::from_str_strict,
        )?,
        target_entry_ids,
        target_decision: parse_opt_enum(
            get_opt_str(map, "target_decision")?,
            "target_decision",
            ModSandboxAttestationDeltaDecisionTarget::from_str_strict,
        )?,
        expected_token: get_opt_str(map, "expected_token")?,
        initiated_revision: get_opt_u64(map, "initiated_revision")?,
        reason: get_opt_str(map, "reason")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_batch(patch_id: &str, seq: u64) -> ModSandboxAttestationDeltaBatchInput {
        ModSandboxAttestationDeltaBatchInput {
            patch_id: patch_id.to_string(),
            sequence: seq,
            logical_timestamp_ticks: 1000 + seq,
            base_baseline_id: "baseline-main".to_string(),
            base_baseline_sequence: 10,
            base_baseline_blake3_hex: hex64('a'),
            expected_base_baseline_blake3_hex: Some(hex64('a')),
            base_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Community,
            target_baseline_sequence: 11,
            target_minimum_trust_tier: ModSandboxAttestationDeltaTrustTier::Verified,
            payload_blake3_hex: hex64('b'),
            expected_payload_blake3_hex: Some(hex64('b')),
            content_blake3_hex: hex64('c'),
            expected_content_blake3_hex: Some(hex64('c')),
            preflight_audit_status: ModSandboxAttestationDeltaAuditStatus::Approved,
            rollback_plan_available: true,
            rollback_digest_blake3: Some(hex64('d')),
            applied_to_active: false,
            allow_sequence_regression: false,
            allow_trust_tier_downgrade: false,
            allow_signature_policy_downgrade: false,
            allow_protected_mutation: false,
            allow_immutable_mutation: false,
            allow_revocation_rollback: false,
            allow_high_risk_revocation_removal: false,
            approved_protected_anchors: BTreeSet::new(),
            approved_protected_mods: BTreeSet::new(),
            notes: "upgrade attestation trust".to_string(),
            tags: BTreeSet::from(["spec293".to_string()]),
            metadata: BTreeMap::new(),
        }
    }

    fn sample_attestation_entry(
        entry_id: &str,
        patch_id: &str,
        mod_id: &str,
    ) -> ModSandboxAttestationDeltaEntryInput {
        ModSandboxAttestationDeltaEntryInput {
            entry_id: entry_id.to_string(),
            patch_id: patch_id.to_string(),
            delta_kind: ModSandboxAttestationDeltaKind::AttestationRecord,
            op_kind: ModSandboxAttestationDeltaOpKind::Update,
            anchor_id: Some("anchor-official".to_string()),
            mod_id: Some(mod_id.to_string()),
            issuer_id: Some("issuer.unbound.official".to_string()),
            revocation_key: None,
            revocation_target_kind: None,
            revocation_target: None,
            effective_lock_policy: ModSandboxAttestationDeltaLockPolicy::Unlocked,
            base_lock_policy: Some(ModSandboxAttestationDeltaLockPolicy::Unlocked),
            target_lock_policy: Some(ModSandboxAttestationDeltaLockPolicy::Protected),
            base_trust_tier: Some(ModSandboxAttestationDeltaTrustTier::Community),
            target_trust_tier: Some(ModSandboxAttestationDeltaTrustTier::Verified),
            base_signature_policy: Some(ModSandboxAttestationDeltaSignaturePolicy::Ed25519),
            target_signature_policy: Some(
                ModSandboxAttestationDeltaSignaturePolicy::Ed25519MultiSig,
            ),
            base_max_chain_depth: None,
            target_max_chain_depth: None,
            base_public_key_digest_blake3_hex: None,
            target_public_key_digest_blake3_hex: None,
            base_allowed_mod_prefixes: BTreeSet::new(),
            target_allowed_mod_prefixes: BTreeSet::new(),
            base_attestation_digest_blake3_hex: Some(hex64('1')),
            target_attestation_digest_blake3_hex: Some(hex64('2')),
            base_package_digest_blake3_hex: Some(hex64('3')),
            target_package_digest_blake3_hex: Some(hex64('4')),
            base_policy_digest_blake3_hex: Some(hex64('5')),
            target_policy_digest_blake3_hex: Some(hex64('6')),
            base_issued_epoch: Some(100),
            target_issued_epoch: Some(200),
            base_valid_until_epoch: Some(500),
            target_valid_until_epoch: Some(800),
            base_revocation_severity: None,
            target_revocation_severity: None,
            base_revoked_at_epoch: None,
            target_revoked_at_epoch: None,
            base_baseline_sequence: None,
            target_baseline_sequence: None,
            base_notes: Some("old record".to_string()),
            target_notes: Some("upgraded record".to_string()),
            reason: "promote mod attestation".to_string(),
            override_approved: false,
            precondition_matched: true,
            rollback_supported: true,
            applied_to_active: false,
            initial_review_status: ModSandboxAttestationDeltaReviewStatus::Pending,
            extra_risks: Vec::new(),
            initial_annotations: Vec::new(),
        }
    }

    #[test]
    fn protected_downgrade_blocks_approval_and_reports_diagnostics() {
        let batch = sample_batch("patch-sec-01", 1);
        let mut entry = sample_attestation_entry("e1", "patch-sec-01", "mod.core.ui");
        entry.effective_lock_policy = ModSandboxAttestationDeltaLockPolicy::Protected;
        entry.base_trust_tier = Some(ModSandboxAttestationDeltaTrustTier::Official);
        entry.target_trust_tier = Some(ModSandboxAttestationDeltaTrustTier::Community);

        let mut vm = ModSandboxAttestationDeltaPatchViewModel::new(vec![batch], vec![entry]);
        let snap = vm.snapshot();
        assert_eq!(snap.items.len(), 1);
        let item = &snap.items[0];
        assert_eq!(
            item.verdict,
            ModSandboxAttestationDeltaReviewVerdict::Blocked
        );
        assert!(!item.lock_approval_satisfied);
        assert!(item.risk_flags.iter().any(|r| {
            r.kind == ModSandboxAttestationDeltaRiskKind::ProtectedMutationUnapproved
        }));
        assert!(item.risk_flags.iter().any(|r| {
            r.kind == ModSandboxAttestationDeltaRiskKind::TrustTierDowngradeUnapproved
        }));

        let err = vm
            .dispatch(ModSandboxAttestationDeltaPatchAction::BeginDecision {
                entry_id: "e1".to_string(),
                target: ModSandboxAttestationDeltaDecisionTarget::Approve,
                reason: "尝试跳过阻断门禁".to_string(),
            })
            .expect_err("blocked entry must reject approval");
        assert!(matches!(
            err,
            ModSandboxAttestationDeltaPatchError::BlockedByRiskFlags { .. }
        ));
    }

    #[test]
    fn json_and_ron_roundtrip_strict_and_reject_tamper_or_float() {
        let batch = sample_batch("patch-sec-02", 2);
        let entry = sample_attestation_entry("e1", "patch-sec-02", "mod.extra.pack");
        let vm = ModSandboxAttestationDeltaPatchViewModel::new(vec![batch], vec![entry]);
        let view = vm.snapshot();

        let json = format_mod_sandbox_attestation_delta_patch_view_json(&view);
        assert!(!json.contains('\r'));
        let parsed_json =
            parse_mod_sandbox_attestation_delta_patch_view_json_strict(&json).expect("valid json");
        assert_eq!(parsed_json, view);

        let ron = format_mod_sandbox_attestation_delta_patch_view_ron(&view);
        assert!(!ron.contains('\r'));
        let parsed_ron =
            parse_mod_sandbox_attestation_delta_patch_view_ron_strict(&ron).expect("valid ron");
        assert_eq!(parsed_ron, view);

        let tampered = json.replace(&view.view_digest_blake3, "0000deadbeef");
        assert!(matches!(
            parse_mod_sandbox_attestation_delta_patch_view_json_strict(&tampered),
            Err(ModSandboxAttestationDeltaPatchCodecError::ViewDigestMismatch { .. })
        ));

        let with_float = json.replace("\"view_revision\": 1,", "\"view_revision\": 1.5,");
        assert!(matches!(
            parse_mod_sandbox_attestation_delta_patch_view_json_strict(&with_float),
            Err(ModSandboxAttestationDeltaPatchCodecError::FloatNotAllowed(
                _
            ))
        ));
    }
}
