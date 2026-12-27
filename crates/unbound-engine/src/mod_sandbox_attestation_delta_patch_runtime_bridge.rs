//! Mod 沙箱安全证明与信任基线增量补丁运行时热切换与 PIE 隔离桥接器（Spec #293）。
//!
//! 本模块位于 `unbound-engine` Facade 层，桥接：
//! - `unbound_engine_assets::mod_sandbox_attestation_delta_patch`（资产层信任基线快照、增量补丁规划、预检、诊断、原子应用与逆补丁回滚）
//! - `unbound_engine_persist::mod_sandbox_attestation_delta_patch_store`（持久化层双层 BLAKE3 校验、预检审计、原子写入、历史回滚与损坏隔离恢复）
//! - `unbound_engine_core::PieParticipant`（PIE 会话快照捕获、重置与退出位级一致还原）
//!
//! 核心能力：
//! 1. **Strict / SafeRecover 双加载策略**：从 `ModSandboxAttestationDeltaPatchStore` 安全加载初始状态；
//!    `Strict` 下坏档、不兼容或门禁拒绝直接报错，`SafeRecover` 下从 `.bak` / 历史环自愈恢复，或在全部损坏时干净降级到基线证明信任集并记录结构化诊断与审计事件；
//! 2. **双层 BLAKE3 摘要校验与审批门禁**：校验持久化快照 `payload_blake3_hex` / `content_blake3_hex` 与资产补丁基线/目标摘要；
//!    结合受保护信任根/核心模组标识、签名吊销/降级风险阈值、沙箱安全等级放宽审批策略与审计状态门禁返回 `Allowed` / `ApprovalRequired` / `Blocked` 裁决；
//! 3. **热切换事务与原子回滚**：支持资产补丁、目标基线与持久化快照事务化热切换落盘；提供故障注入钩子
//!    （`FailBeforeCommit` / `FailDuringStorePersist`）验证失败时内存与持久层零污染；支持逆补丁回滚及按历史序号 `seq` / `patch_id` 确定性回滚；
//! 4. **`PieParticipant` 会话隔离与退出位级还原**：进入 PIE 捕获宿主快照并默认阻断落盘，允许内存沙箱试运行与重置，
//!    退出 PIE 时位级还原编辑器主状态（零事件/诊断/事务泄露）；
//! 5. **确定性与序列化往返**：零浮点、零墙钟、全量 `BTreeMap`/`BTreeSet`；提供规范 LF RON 与确定性 JSON 往返、
//!    `*_into` 缓冲复用、未知字段与重复键拒绝及自摘要篡改检测。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::ModId;
use unbound_engine_assets::mod_sandbox_attestation_delta_patch::{
    ModSandboxAttestationDeltaError, ModSandboxAttestationDeltaOpKind,
    ModSandboxAttestationDeltaPatch, ModSandboxAttestationDeltaPreflightOptions,
    ModSandboxAttestationDeltaRollbackPlan, ModSandboxAttestationDeltaVerificationReport,
    ModSandboxAttestationRecord, ModSandboxRevocationEntry, ModSandboxRevocationKey,
    ModSandboxRevocationSeverity, ModSandboxRevocationTargetKind, ModSandboxSignaturePolicy,
    ModSandboxTrustAnchor, ModSandboxTrustBaselineSnapshot, ModSandboxTrustTier,
    apply_mod_sandbox_attestation_delta_cloned_with_options,
    apply_mod_sandbox_attestation_delta_rollback_cloned,
    diagnose_mod_sandbox_attestation_delta_with_options, plan_mod_sandbox_attestation_delta,
    verify_mod_sandbox_attestation_delta_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};
use unbound_engine_persist::mod_sandbox_attestation_delta_patch_store::{
    ModSandboxAttestationBaselineSnapshot, ModSandboxAttestationDeltaApprovalOptions,
    ModSandboxAttestationDeltaAuditStatus, ModSandboxAttestationDeltaLockPolicy,
    ModSandboxAttestationDeltaOpKind as StoreDeltaOpKind,
    ModSandboxAttestationDeltaPatchBuildParams, ModSandboxAttestationDeltaPatchFaultInjection,
    ModSandboxAttestationDeltaPatchRecoverySource, ModSandboxAttestationDeltaPatchRollbackReport,
    ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationDeltaPatchStore,
    ModSandboxAttestationDeltaPatchStoreError, ModSandboxAttestationDeltaPreflightAudit,
    ModSandboxAttestationDeltaRecord, ModSandboxAttestationDeltaRecordDelta,
    ModSandboxAttestationDeltaRevocationDelta, ModSandboxAttestationDeltaRevocationEntry,
    ModSandboxAttestationDeltaRevocationKey, ModSandboxAttestationDeltaRevocationSeverity,
    ModSandboxAttestationDeltaRevocationTargetKind, ModSandboxAttestationDeltaSignaturePolicy,
    ModSandboxAttestationDeltaTrustAnchor, ModSandboxAttestationDeltaTrustAnchorDelta,
    ModSandboxAttestationDeltaTrustTier,
    apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options,
};

/// Mod 沙箱安全证明增量补丁运行时桥接快照 Schema 版本。
pub const MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者稳定名称。
pub const MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "mod_sandbox_attestation_delta_patch_runtime_bridge";
/// 运行时状态 BLAKE3 摘要域分隔前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-attestation-delta-patch-runtime-state:v1\0";
/// 运行时快照 BLAKE3 摘要域分隔前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-attestation-delta-patch-runtime-snapshot:v1\0";
/// 事务记录 BLAKE3 摘要域分隔前缀。
pub const MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-sandbox-attestation-delta-patch-runtime-tx:v1\0";

/// 默认历史事务环形缓冲上限。
pub const DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_HISTORY_LEN: usize = 64;
/// 默认诊断日志环形缓冲上限。
pub const DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_DIAGNOSTICS_LEN: usize = 128;
/// 默认审计事件环形缓冲上限。
pub const DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_EVENTS_LEN: usize = 128;
/// 默认本地逆补丁回滚栈深度上限。
pub const DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

/// 持久化快照预检审计门禁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModSandboxAttestationAuditGatePolicy {
    /// 仅放行 `Approved` 审计状态（`Warning` 触发需审批，`Blocked` 触发阻断）。
    StrictApprovedOnly,
    /// 放行 `Approved` 与 `Warning` 审计状态，阻断 `Blocked`（默认）。
    #[default]
    AllowWarning,
    /// 放行所有通过结构与双层摘要校验的审计状态（仍受独立阻断开关与保护门禁约束）。
    AllowAllValidated,
}

impl ModSandboxAttestationAuditGatePolicy {
    /// 返回稳定标识符字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictApprovedOnly => "strict_approved_only",
            Self::AllowWarning => "allow_warning",
            Self::AllowAllValidated => "allow_all_validated",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "strict_approved_only" => Some(Self::StrictApprovedOnly),
            "allow_warning" => Some(Self::AllowWarning),
            "allow_all_validated" => Some(Self::AllowAllValidated),
            _ => None,
        }
    }

    /// 检查给定预检审计状态是否被当前策略放行。
    #[must_use]
    pub const fn allows_audit_status(self, status: ModSandboxAttestationDeltaAuditStatus) -> bool {
        match self {
            Self::StrictApprovedOnly => {
                matches!(status, ModSandboxAttestationDeltaAuditStatus::Approved)
            }
            Self::AllowWarning => matches!(
                status,
                ModSandboxAttestationDeltaAuditStatus::Approved
                    | ModSandboxAttestationDeltaAuditStatus::Warning
            ),
            Self::AllowAllValidated => true,
        }
    }
}

/// 持久化存储加载策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModSandboxAttestationStoreLoadMode {
    /// 严格模式：坏档、摘要不匹配或门禁拒绝直接返回错误。
    Strict,
    /// 安全自愈模式：优先从 `.bak` / 历史环自愈恢复，全部损坏或门禁拒绝时干净降级到基线并记录结构化诊断与审计事件。
    #[default]
    SafeRecover,
}

impl ModSandboxAttestationStoreLoadMode {
    /// 返回稳定标识符字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }
}

/// 审批与安全门禁裁决结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationGateVerdict {
    /// 通过所有校验与策略门禁，可直接应用。
    Allowed,
    /// 命中需要显式审批的高风险策略（如受保护信任根/核心模组变更、安全等级/签名策略降级或撤销移除超阈值）。
    ApprovalRequired,
    /// 命中硬性安全阻断规则（如双层摘要不匹配、不可变条目篡改、审计状态阻断或高危降级超过阻断阈值）。
    Blocked,
}

impl ModSandboxAttestationGateVerdict {
    /// 返回稳定标识符字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::ApprovalRequired => "approval_required",
            Self::Blocked => "blocked",
        }
    }
}

/// 热切换故障注入钩子（用于验证失败时内存与持久层零污染）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModSandboxAttestationHotSwapFault {
    /// 不注入故障。
    #[default]
    None,
    /// 在内存状态提交前注入失败（校验通过但提交中断，内存与存储均零污染）。
    FailBeforeCommit,
    /// 在持久化落盘阶段注入指定存储故障（落盘失败后内存状态不提交且磁盘保持原状）。
    FailDuringStorePersist(ModSandboxAttestationDeltaPatchFaultInjection),
}

/// 热切换事务执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationTxStatus {
    /// 已提交内存状态并原子落盘。
    Committed,
    /// 仅提交内存状态（未配置持久层或 PIE 沙箱试运行）。
    CommittedInMemoryOnly,
    /// 无变更空补丁，跳过写盘。
    NoOp,
    /// 事务已回滚。
    RolledBack,
    /// 事务执行失败（内存与持久层保持事务前状态）。
    Failed,
}

impl ModSandboxAttestationTxStatus {
    /// 返回稳定标识符字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::CommittedInMemoryOnly => "committed_in_memory_only",
            Self::NoOp => "no_op",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "committed" => Some(Self::Committed),
            "committed_in_memory_only" => Some(Self::CommittedInMemoryOnly),
            "no_op" => Some(Self::NoOp),
            "rolled_back" => Some(Self::RolledBack),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// 审计事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationEventKind {
    LoadedFromStore,
    RecoveredFromStore,
    DegradedToBaseline,
    HotSwapped,
    HotSwapNoOp,
    HotSwapBlocked,
    HotSwapApprovalRequired,
    HotSwapFailed,
    RolledBackLocal,
    RolledBackToStoreSequence,
    RolledBackToStorePatchId,
    PieEntered,
    PieReset,
    PieExited,
}

impl ModSandboxAttestationEventKind {
    /// 返回稳定标识符字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoadedFromStore => "loaded_from_store",
            Self::RecoveredFromStore => "recovered_from_store",
            Self::DegradedToBaseline => "degraded_to_baseline",
            Self::HotSwapped => "hot_swapped",
            Self::HotSwapNoOp => "hot_swap_no_op",
            Self::HotSwapBlocked => "hot_swap_blocked",
            Self::HotSwapApprovalRequired => "hot_swap_approval_required",
            Self::HotSwapFailed => "hot_swap_failed",
            Self::RolledBackLocal => "rolled_back_local",
            Self::RolledBackToStoreSequence => "rolled_back_to_store_sequence",
            Self::RolledBackToStorePatchId => "rolled_back_to_store_patch_id",
            Self::PieEntered => "pie_entered",
            Self::PieReset => "pie_reset",
            Self::PieExited => "pie_exited",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "loaded_from_store" => Some(Self::LoadedFromStore),
            "recovered_from_store" => Some(Self::RecoveredFromStore),
            "degraded_to_baseline" => Some(Self::DegradedToBaseline),
            "hot_swapped" => Some(Self::HotSwapped),
            "hot_swap_no_op" => Some(Self::HotSwapNoOp),
            "hot_swap_blocked" => Some(Self::HotSwapBlocked),
            "hot_swap_approval_required" => Some(Self::HotSwapApprovalRequired),
            "hot_swap_failed" => Some(Self::HotSwapFailed),
            "rolled_back_local" => Some(Self::RolledBackLocal),
            "rolled_back_to_store_sequence" => Some(Self::RolledBackToStoreSequence),
            "rolled_back_to_store_patch_id" => Some(Self::RolledBackToStorePatchId),
            "pie_entered" => Some(Self::PieEntered),
            "pie_reset" => Some(Self::PieReset),
            "pie_exited" => Some(Self::PieExited),
            _ => None,
        }
    }
}

/// 诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModSandboxAttestationDiagnosticSeverity {
    /// 返回稳定标识符字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// 结构化诊断码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxAttestationDiagnosticCode {
    StoreEmptyBaselineActivated,
    StoreRecoveredFromBackup,
    StoreRecoveredFromHistory,
    StoreCorruptDegradedToBaseline,
    StoreSnapshotDigestMismatch,
    AssetPatchDigestMismatch,
    ProtectedTrustAnchorTouched,
    ProtectedCoreModTouched,
    ImmutableItemTouched,
    TrustTierDowngraded,
    SignaturePolicyDowngraded,
    RevocationRollbackDetected,
    HighRiskRevocationRemovalDetected,
    SequenceRegressionDetected,
    AuditStatusGateRejected,
    RiskThresholdExceeded,
    PiePersistenceBlocked,
    FaultInjectedRollback,
    RollbackApplied,
}

impl ModSandboxAttestationDiagnosticCode {
    /// 返回稳定标识符字符串。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreEmptyBaselineActivated => "store_empty_baseline_activated",
            Self::StoreRecoveredFromBackup => "store_recovered_from_backup",
            Self::StoreRecoveredFromHistory => "store_recovered_from_history",
            Self::StoreCorruptDegradedToBaseline => "store_corrupt_degraded_to_baseline",
            Self::StoreSnapshotDigestMismatch => "store_snapshot_digest_mismatch",
            Self::AssetPatchDigestMismatch => "asset_patch_digest_mismatch",
            Self::ProtectedTrustAnchorTouched => "protected_trust_anchor_touched",
            Self::ProtectedCoreModTouched => "protected_core_mod_touched",
            Self::ImmutableItemTouched => "immutable_item_touched",
            Self::TrustTierDowngraded => "trust_tier_downgraded",
            Self::SignaturePolicyDowngraded => "signature_policy_downgraded",
            Self::RevocationRollbackDetected => "revocation_rollback_detected",
            Self::HighRiskRevocationRemovalDetected => "high_risk_revocation_removal_detected",
            Self::SequenceRegressionDetected => "sequence_regression_detected",
            Self::AuditStatusGateRejected => "audit_status_gate_rejected",
            Self::RiskThresholdExceeded => "risk_threshold_exceeded",
            Self::PiePersistenceBlocked => "pie_persistence_blocked",
            Self::FaultInjectedRollback => "fault_injected_rollback",
            Self::RollbackApplied => "rollback_applied",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "store_empty_baseline_activated" => Some(Self::StoreEmptyBaselineActivated),
            "store_recovered_from_backup" => Some(Self::StoreRecoveredFromBackup),
            "store_recovered_from_history" => Some(Self::StoreRecoveredFromHistory),
            "store_corrupt_degraded_to_baseline" => Some(Self::StoreCorruptDegradedToBaseline),
            "store_snapshot_digest_mismatch" => Some(Self::StoreSnapshotDigestMismatch),
            "asset_patch_digest_mismatch" => Some(Self::AssetPatchDigestMismatch),
            "protected_trust_anchor_touched" => Some(Self::ProtectedTrustAnchorTouched),
            "protected_core_mod_touched" => Some(Self::ProtectedCoreModTouched),
            "immutable_item_touched" => Some(Self::ImmutableItemTouched),
            "trust_tier_downgraded" => Some(Self::TrustTierDowngraded),
            "signature_policy_downgraded" => Some(Self::SignaturePolicyDowngraded),
            "revocation_rollback_detected" => Some(Self::RevocationRollbackDetected),
            "high_risk_revocation_removal_detected" => {
                Some(Self::HighRiskRevocationRemovalDetected)
            }
            "sequence_regression_detected" => Some(Self::SequenceRegressionDetected),
            "audit_status_gate_rejected" => Some(Self::AuditStatusGateRejected),
            "risk_threshold_exceeded" => Some(Self::RiskThresholdExceeded),
            "pie_persistence_blocked" => Some(Self::PiePersistenceBlocked),
            "fault_injected_rollback" => Some(Self::FaultInjectedRollback),
            "rollback_applied" => Some(Self::RollbackApplied),
            _ => None,
        }
    }
}

/// 运行时门禁与环形缓冲策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaRuntimePolicy {
    /// 持久化预检审计门禁策略。
    pub audit_gate_policy: ModSandboxAttestationAuditGatePolicy,
    /// 额外受保护的信任锚 ID 集合。
    pub protected_anchors: BTreeSet<String>,
    /// 额外受保护的核心模组 ID 集合。
    pub protected_mods: BTreeSet<String>,
    /// 已审批放行的受保护信任锚 ID 集合。
    pub approved_protected_anchors: BTreeSet<String>,
    /// 已审批放行的受保护核心模组 ID 集合。
    pub approved_protected_mods: BTreeSet<String>,
    /// 是否全局允许变更受保护核心信任锚/证明。
    pub allow_protected_core_mutation: bool,
    /// 是否允许变更不可变（`Immutable`）锁定条目。
    pub allow_immutable_mutation: bool,
    /// 是否允许最低信任等级或条目信任等级降级。
    pub allow_trust_tier_downgrade: bool,
    /// 是否允许签名策略降级。
    pub allow_signature_policy_downgrade: bool,
    /// 是否允许撤销条目回滚/移除（低危 `Advisory`）。
    pub allow_revocation_rollback: bool,
    /// 是否允许移除或降级高危（`High`/`Critical`）撤销条目。
    pub allow_high_risk_revocation_removal: bool,
    /// 是否允许基线序号回退。
    pub allow_sequence_regression: bool,
    /// 触发需审批门禁前的低危撤销回滚计数阈值（超过即需审批，除非 `allow_revocation_rollback` 为真）。
    pub max_revocation_rollbacks_before_approval: u32,
    /// 触发硬阻断门禁前的降级总次数阈值（信任等级降级 + 签名策略降级，超过且未放行则直接 `Blocked`）。
    pub max_downgrades_before_block: u32,
    /// PIE 会话期间是否默认阻断写盘。
    pub block_persistence_during_pie: bool,
    /// 历史事务环形缓冲上限。
    pub max_history_len: usize,
    /// 诊断日志环形缓冲上限。
    pub max_diagnostics_len: usize,
    /// 审计事件环形缓冲上限。
    pub max_events_len: usize,
    /// 本地逆补丁回滚栈深度上限。
    pub max_rollback_stack_len: usize,
}

impl Default for ModSandboxAttestationDeltaRuntimePolicy {
    fn default() -> Self {
        Self {
            audit_gate_policy: ModSandboxAttestationAuditGatePolicy::AllowWarning,
            protected_anchors: BTreeSet::new(),
            protected_mods: BTreeSet::new(),
            approved_protected_anchors: BTreeSet::new(),
            approved_protected_mods: BTreeSet::new(),
            allow_protected_core_mutation: false,
            allow_immutable_mutation: false,
            allow_trust_tier_downgrade: false,
            allow_signature_policy_downgrade: false,
            allow_revocation_rollback: false,
            allow_high_risk_revocation_removal: false,
            allow_sequence_regression: false,
            max_revocation_rollbacks_before_approval: 0,
            max_downgrades_before_block: 2,
            block_persistence_during_pie: true,
            max_history_len: DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_MOD_SANDBOX_ATTESTATION_ROLLBACK_STACK_LEN,
        }
    }
}

impl ModSandboxAttestationDeltaRuntimePolicy {
    /// 校验策略上限参数合法性。
    pub fn validate(&self) -> Result<(), ModSandboxAttestationBridgeError> {
        if self.max_history_len == 0
            || self.max_diagnostics_len == 0
            || self.max_events_len == 0
            || self.max_rollback_stack_len == 0
        {
            return Err(ModSandboxAttestationBridgeError::InvalidPolicy(
                String::from("ring buffer limits must all be >= 1"),
            ));
        }
        Ok(())
    }

    /// 转换为资产层预检审批选项。
    #[must_use]
    pub fn to_asset_preflight_options(&self) -> ModSandboxAttestationDeltaPreflightOptions {
        ModSandboxAttestationDeltaPreflightOptions {
            allow_trust_tier_downgrade: self.allow_trust_tier_downgrade,
            allow_signature_policy_downgrade: self.allow_signature_policy_downgrade,
            allow_protected_core_mutation: self.allow_protected_core_mutation,
            approved_protected_anchors: self.approved_protected_anchors.clone(),
            approved_protected_mods: self
                .approved_protected_mods
                .iter()
                .filter_map(|id| ModId::parse(id).ok())
                .collect(),
            allow_revocation_rollback: self.allow_revocation_rollback,
            allow_high_risk_revocation_removal: self.allow_high_risk_revocation_removal,
            allow_sequence_regression: self.allow_sequence_regression,
            extra_protected_anchors: self.protected_anchors.clone(),
            extra_protected_mods: self
                .protected_mods
                .iter()
                .filter_map(|id| ModId::parse(id).ok())
                .collect(),
        }
    }

    /// 转换为持久化层审批放行选项。
    #[must_use]
    pub fn to_store_approval_options(&self) -> ModSandboxAttestationDeltaApprovalOptions {
        ModSandboxAttestationDeltaApprovalOptions {
            allow_sequence_regression: self.allow_sequence_regression,
            allow_trust_tier_downgrade: self.allow_trust_tier_downgrade,
            allow_signature_policy_downgrade: self.allow_signature_policy_downgrade,
            allow_protected_mutation: self.allow_protected_core_mutation,
            allow_immutable_mutation: self.allow_immutable_mutation,
            allow_revocation_rollback: self.allow_revocation_rollback,
            allow_high_risk_revocation_removal: self.allow_high_risk_revocation_removal,
            approved_protected_anchors: self.approved_protected_anchors.clone(),
            approved_protected_mods: self.approved_protected_mods.clone(),
        }
    }
}

/// 结构化运行时诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDiagnostic {
    pub seq: u64,
    pub logical_tick: u64,
    pub severity: ModSandboxAttestationDiagnosticSeverity,
    pub code: ModSandboxAttestationDiagnosticCode,
    pub target_id: String,
    pub message: String,
}

/// 结构化运行时审计事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaAuditEvent {
    pub seq: u64,
    pub logical_tick: u64,
    pub kind: ModSandboxAttestationEventKind,
    pub patch_id: Option<String>,
    pub store_sequence: Option<u64>,
    pub tx_id: Option<u64>,
    pub details: String,
}

/// 门禁裁决详细报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationGateDecision {
    pub verdict: ModSandboxAttestationGateVerdict,
    pub reasons: Vec<String>,
    pub protected_anchors_touched: BTreeSet<String>,
    pub protected_mods_touched: BTreeSet<String>,
    pub immutable_items_touched: u32,
    pub trust_tier_downgrades: u32,
    pub signature_policy_downgrades: u32,
    pub revocation_rollbacks: u32,
    pub high_risk_revocation_removals: u32,
    pub sequence_regression: bool,
    pub audit_status: Option<ModSandboxAttestationDeltaAuditStatus>,
}

impl ModSandboxAttestationGateDecision {
    /// 是否放行。
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self.verdict, ModSandboxAttestationGateVerdict::Allowed)
    }
}

/// 热切换或回滚事务记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationTxRecord {
    pub tx_id: u64,
    pub logical_tick: u64,
    pub patch_id: String,
    pub store_sequence: Option<u64>,
    pub status: ModSandboxAttestationTxStatus,
    pub pre_baseline_digest_hex: String,
    pub post_baseline_digest_hex: String,
    pub patch_digest_hex: Option<String>,
    pub payload_blake3_hex: Option<String>,
    pub content_blake3_hex: Option<String>,
    pub persisted_to_store: bool,
    pub in_pie_session: bool,
    pub delta_count: u32,
    pub summary: String,
    pub tx_digest_hex: String,
}

impl ModSandboxAttestationTxRecord {
    /// 重新计算事务记录自身的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_tx_digest_hex(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
        h.write_u64(self.tx_id);
        h.write_u64(self.logical_tick);
        hash_str(&mut h, &self.patch_id);
        hash_opt_u64(&mut h, self.store_sequence);
        hash_str(&mut h, self.status.as_str());
        hash_str(&mut h, &self.pre_baseline_digest_hex);
        hash_str(&mut h, &self.post_baseline_digest_hex);
        hash_opt_str(&mut h, self.patch_digest_hex.as_deref());
        hash_opt_str(&mut h, self.payload_blake3_hex.as_deref());
        hash_opt_str(&mut h, self.content_blake3_hex.as_deref());
        h.write_bytes(&[
            u8::from(self.persisted_to_store),
            u8::from(self.in_pie_session),
        ]);
        h.write_u32(self.delta_count);
        hash_str(&mut h, &self.summary);
        hash_to_hex(&h.finalize())
    }

    /// 校验事务记录自摘要是否完整。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_tx_digest_hex() == self.tx_digest_hex
    }
}

/// 存储加载结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationStoreLoadOutcome {
    pub mode: ModSandboxAttestationStoreLoadMode,
    pub loaded_snapshot_seq: Option<u64>,
    pub loaded_patch_id: Option<String>,
    pub recovery_source: Option<ModSandboxAttestationDeltaPatchRecoverySource>,
    pub degraded_to_baseline: bool,
    pub quarantined_count: usize,
    pub cleaned_temp_files: usize,
    pub gate_decision: Option<ModSandboxAttestationGateDecision>,
    pub active_baseline_digest_hex: String,
}

/// 热切换结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationHotSwapOutcome {
    pub tx: ModSandboxAttestationTxRecord,
    pub gate_decision: ModSandboxAttestationGateDecision,
    pub asset_verification: Option<ModSandboxAttestationDeltaVerificationReport>,
    pub rollback_plan_digest_hex: Option<String>,
    pub active_baseline_digest_hex: String,
}

/// 回滚结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationRollbackOutcome {
    pub tx: ModSandboxAttestationTxRecord,
    pub target_store_sequence: Option<u64>,
    pub target_patch_id: Option<String>,
    pub restored_baseline_digest_hex: String,
    pub store_rollback_report: Option<ModSandboxAttestationDeltaPatchRollbackReport>,
}

/// 运行时桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationBridgeError {
    /// 策略参数非法。
    InvalidPolicy(String),
    /// 基线快照不一致或校验失败。
    BaselineMismatch(String),
    /// 资产层补丁错误。
    AssetDeltaError(String),
    /// 持久化存储错误。
    StoreError {
        operation: &'static str,
        message: String,
    },
    /// 双层 BLAKE3 摘要校验不匹配。
    DigestMismatch {
        subject: &'static str,
        expected: String,
        actual: String,
    },
    /// 审批门禁要求人工显式审批。
    ApprovalRequired(ModSandboxAttestationGateDecision),
    /// 安全门禁硬阻断。
    GateBlocked(ModSandboxAttestationGateDecision),
    /// PIE 会话期间禁止持久化写入。
    PiePersistenceBlocked,
    /// 故障注入触发的原子失败。
    FaultInjected {
        stage: &'static str,
        message: String,
    },
    /// 本地回滚栈为空。
    EmptyRollbackStack,
    /// 序列化或反序列化错误。
    ParseError {
        format: &'static str,
        message: String,
    },
    /// 快照 Schema 版本不受支持。
    UnsupportedSchemaVersion { expected: u32, actual: u32 },
    /// 快照自摘要校验失败（检测到篡改）。
    TamperedSnapshot { expected: String, actual: String },
}

impl fmt::Display for ModSandboxAttestationBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "invalid runtime policy: {msg}"),
            Self::BaselineMismatch(msg) => write!(f, "baseline mismatch: {msg}"),
            Self::AssetDeltaError(msg) => write!(f, "asset delta error: {msg}"),
            Self::StoreError { operation, message } => {
                write!(f, "store error during {operation}: {message}")
            }
            Self::DigestMismatch {
                subject,
                expected,
                actual,
            } => write!(
                f,
                "BLAKE3 digest mismatch for {subject}: expected {expected}, actual {actual}"
            ),
            Self::ApprovalRequired(decision) => write!(
                f,
                "approval required by attestation gate: {}",
                decision.reasons.join("; ")
            ),
            Self::GateBlocked(decision) => write!(
                f,
                "blocked by attestation gate: {}",
                decision.reasons.join("; ")
            ),
            Self::PiePersistenceBlocked => {
                write!(
                    f,
                    "persistence writes are blocked during an active PIE session"
                )
            }
            Self::FaultInjected { stage, message } => {
                write!(f, "injected fault at {stage}: {message}")
            }
            Self::EmptyRollbackStack => write!(f, "local inverse-patch rollback stack is empty"),
            Self::ParseError { format, message } => {
                write!(f, "{format} parse error: {message}")
            }
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported runtime snapshot schema version: expected {expected}, actual {actual}"
            ),
            Self::TamperedSnapshot { expected, actual } => write!(
                f,
                "runtime snapshot self-digest mismatch (tampering detected): expected {expected}, actual {actual}"
            ),
        }
    }
}

impl std::error::Error for ModSandboxAttestationBridgeError {}

impl From<ModSandboxAttestationDeltaError> for ModSandboxAttestationBridgeError {
    fn from(err: ModSandboxAttestationDeltaError) -> Self {
        Self::AssetDeltaError(err.to_string())
    }
}

/// 可序列化、可验证自摘要的运行时快照（支持规范 LF RON 与确定性 JSON 往返）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDeltaRuntimeSnapshot {
    pub schema_version: u32,
    pub baseline_id: String,
    pub baseline_sequence: u64,
    pub minimum_trust_tier: String,
    pub active_baseline_digest_hex: String,
    pub anchor_count: u32,
    pub attestation_count: u32,
    pub revocation_count: u32,
    pub active_patch_id: Option<String>,
    pub active_store_sequence: Option<u64>,
    pub active_payload_blake3_hex: Option<String>,
    pub active_content_blake3_hex: Option<String>,
    pub in_pie_session: bool,
    pub logical_tick: u64,
    pub next_tx_id: u64,
    pub next_diag_seq: u64,
    pub next_event_seq: u64,
    pub rollback_stack_depth: u32,
    pub runtime_state_digest_hex: String,
    pub policy: ModSandboxAttestationDeltaRuntimePolicy,
    pub history: Vec<ModSandboxAttestationTxRecord>,
    pub diagnostics: Vec<ModSandboxAttestationDiagnostic>,
    pub events: Vec<ModSandboxAttestationDeltaAuditEvent>,
    pub snapshot_digest_hex: String,
}

impl ModSandboxAttestationDeltaRuntimeSnapshot {
    /// 计算快照自身的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_self_digest_hex(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        h.write_u32(self.schema_version);
        hash_str(&mut h, &self.baseline_id);
        h.write_u64(self.baseline_sequence);
        hash_str(&mut h, &self.minimum_trust_tier);
        hash_str(&mut h, &self.active_baseline_digest_hex);
        h.write_u32(self.anchor_count);
        h.write_u32(self.attestation_count);
        h.write_u32(self.revocation_count);
        hash_opt_str(&mut h, self.active_patch_id.as_deref());
        hash_opt_u64(&mut h, self.active_store_sequence);
        hash_opt_str(&mut h, self.active_payload_blake3_hex.as_deref());
        hash_opt_str(&mut h, self.active_content_blake3_hex.as_deref());
        h.write_bytes(&[u8::from(self.in_pie_session)]);
        h.write_u64(self.logical_tick);
        h.write_u64(self.next_tx_id);
        h.write_u64(self.next_diag_seq);
        h.write_u64(self.next_event_seq);
        h.write_u32(self.rollback_stack_depth);
        hash_str(&mut h, &self.runtime_state_digest_hex);
        hash_policy(&mut h, &self.policy);
        h.write_u64(self.history.len() as u64);
        for tx in &self.history {
            hash_str(&mut h, &tx.compute_tx_digest_hex());
            hash_str(&mut h, &tx.tx_digest_hex);
        }
        h.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            h.write_u64(diag.seq);
            h.write_u64(diag.logical_tick);
            hash_str(&mut h, diag.severity.as_str());
            hash_str(&mut h, diag.code.as_str());
            hash_str(&mut h, &diag.target_id);
            hash_str(&mut h, &diag.message);
        }
        h.write_u64(self.events.len() as u64);
        for ev in &self.events {
            h.write_u64(ev.seq);
            h.write_u64(ev.logical_tick);
            hash_str(&mut h, ev.kind.as_str());
            hash_opt_str(&mut h, ev.patch_id.as_deref());
            hash_opt_u64(&mut h, ev.store_sequence);
            hash_opt_u64(&mut h, ev.tx_id);
            hash_str(&mut h, &ev.details);
        }
        hash_to_hex(&h.finalize())
    }

    /// 校验快照及内部事务自摘要是否一致。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.history
            .iter()
            .all(ModSandboxAttestationTxRecord::verify_self_digest)
            && self.compute_self_digest_hex() == self.snapshot_digest_hex
    }

    /// 校验快照结构与自摘要完整性。
    pub fn validate_integrity(&self) -> Result<(), ModSandboxAttestationBridgeError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(ModSandboxAttestationBridgeError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        self.policy.validate()?;
        for tx in &self.history {
            let computed_tx = tx.compute_tx_digest_hex();
            if computed_tx != tx.tx_digest_hex {
                return Err(ModSandboxAttestationBridgeError::TamperedSnapshot {
                    expected: tx.tx_digest_hex.clone(),
                    actual: computed_tx,
                });
            }
        }
        let computed = self.compute_self_digest_hex();
        if computed != self.snapshot_digest_hex {
            return Err(ModSandboxAttestationBridgeError::TamperedSnapshot {
                expected: self.snapshot_digest_hex.clone(),
                actual: computed,
            });
        }
        Ok(())
    }

    /// 将快照编码为规范 LF 结尾的 RON 字符串，复用到 `out` 缓冲区。
    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        write_snapshot_ron(self, out);
    }

    /// 将快照编码为规范 LF 结尾的 RON 字符串。
    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out);
        out
    }

    /// 从 RON 字符串严格反序列化并验证未知字段、重复键与自摘要完整性。
    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxAttestationBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(ModSandboxAttestationBridgeError::ParseError {
                format: "RON",
                message: format!("payload exceeds maximum size of {MAX_SERIALIZED_BYTES} bytes"),
            });
        }
        let mut parser = RonParser::new(raw);
        let value = parser.parse_document().map_err(|message| {
            ModSandboxAttestationBridgeError::ParseError {
                format: "RON",
                message,
            }
        })?;
        let snapshot = decode_snapshot_value(&value).map_err(|message| {
            ModSandboxAttestationBridgeError::ParseError {
                format: "RON",
                message,
            }
        })?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    /// 将快照编码为规范 LF 结尾的确定性 JSON 字符串，复用到 `out` 缓冲区。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(self, &mut writer);
        writer.finish_lf();
    }

    /// 将快照编码为规范 LF 结尾的确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 字符串严格反序列化并验证未知字段、重复键与自摘要完整性。
    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxAttestationBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(ModSandboxAttestationBridgeError::ParseError {
                format: "JSON",
                message: format!("payload exceeds maximum size of {MAX_SERIALIZED_BYTES} bytes"),
            });
        }
        let mut parser = JsonParser::new(raw);
        let value = parser.parse_document().map_err(|message| {
            ModSandboxAttestationBridgeError::ParseError {
                format: "JSON",
                message,
            }
        })?;
        let snapshot = decode_snapshot_value(&value).map_err(|message| {
            ModSandboxAttestationBridgeError::ParseError {
                format: "JSON",
                message,
            }
        })?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalRollbackEntry {
    rollback_plan: ModSandboxAttestationDeltaRollbackPlan,
    previous_store_baseline: ModSandboxAttestationBaselineSnapshot,
    previous_patch_id: Option<String>,
    previous_store_sequence: Option<u64>,
    previous_payload_blake3_hex: Option<String>,
    previous_content_blake3_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PieHostSnapshot {
    active_asset: ModSandboxTrustBaselineSnapshot,
    active_store: ModSandboxAttestationBaselineSnapshot,
    active_patch_id: Option<String>,
    active_store_sequence: Option<u64>,
    active_payload_blake3_hex: Option<String>,
    active_content_blake3_hex: Option<String>,
    policy: ModSandboxAttestationDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_diag_seq: u64,
    next_event_seq: u64,
    history: Vec<ModSandboxAttestationTxRecord>,
    diagnostics: Vec<ModSandboxAttestationDiagnostic>,
    events: Vec<ModSandboxAttestationDeltaAuditEvent>,
    rollback_stack: Vec<LocalRollbackEntry>,
    state_digest_blake3: [u8; 32],
}

/// Mod 沙箱安全证明增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct ModSandboxAttestationDeltaPatchRuntimeBridge {
    baseline_asset: ModSandboxTrustBaselineSnapshot,
    baseline_store: ModSandboxAttestationBaselineSnapshot,
    active_asset: ModSandboxTrustBaselineSnapshot,
    active_store: ModSandboxAttestationBaselineSnapshot,
    active_patch_id: Option<String>,
    active_store_sequence: Option<u64>,
    active_payload_blake3_hex: Option<String>,
    active_content_blake3_hex: Option<String>,
    policy: ModSandboxAttestationDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_diag_seq: u64,
    next_event_seq: u64,
    history: Vec<ModSandboxAttestationTxRecord>,
    diagnostics: Vec<ModSandboxAttestationDiagnostic>,
    events: Vec<ModSandboxAttestationDeltaAuditEvent>,
    rollback_stack: Vec<LocalRollbackEntry>,
    pie_snapshot: Option<Box<PieHostSnapshot>>,
    state_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationDeltaPatchRuntimeBridge {
    /// 以资产层信任基线快照与策略初始化桥接器，并自动派生同构持久化基线快照。
    pub fn new(
        baseline_asset: ModSandboxTrustBaselineSnapshot,
        policy: ModSandboxAttestationDeltaRuntimePolicy,
    ) -> Result<Self, ModSandboxAttestationBridgeError> {
        policy.validate()?;
        baseline_asset.validate_integrity()?;
        let baseline_store = asset_baseline_to_store_baseline(&baseline_asset)?;
        Self::with_baseline_pair(baseline_asset, baseline_store, policy)
    }

    /// 以显式配对的资产层与持久化层信任基线初始化桥接器。
    pub fn with_baseline_pair(
        baseline_asset: ModSandboxTrustBaselineSnapshot,
        baseline_store: ModSandboxAttestationBaselineSnapshot,
        policy: ModSandboxAttestationDeltaRuntimePolicy,
    ) -> Result<Self, ModSandboxAttestationBridgeError> {
        policy.validate()?;
        baseline_asset.validate_integrity()?;
        baseline_store
            .validate()
            .map_err(|err| ModSandboxAttestationBridgeError::BaselineMismatch(err.to_string()))?;
        if baseline_asset.baseline_id != baseline_store.baseline_id {
            return Err(ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                "baseline_id mismatch: asset={} vs store={}",
                baseline_asset.baseline_id, baseline_store.baseline_id
            )));
        }
        if baseline_asset.baseline_sequence != baseline_store.sequence {
            return Err(ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                "baseline sequence mismatch: asset={} vs store={}",
                baseline_asset.baseline_sequence, baseline_store.sequence
            )));
        }
        let mut bridge = Self {
            active_asset: baseline_asset.clone(),
            active_store: baseline_store.clone(),
            baseline_asset,
            baseline_store,
            active_patch_id: None,
            active_store_sequence: None,
            active_payload_blake3_hex: None,
            active_content_blake3_hex: None,
            policy,
            logical_tick: 0,
            next_tx_id: 1,
            next_diag_seq: 1,
            next_event_seq: 1,
            history: Vec::new(),
            diagnostics: Vec::new(),
            events: Vec::new(),
            rollback_stack: Vec::new(),
            pie_snapshot: None,
            state_digest_blake3: [0_u8; 32],
        };
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    /// 推进确定性逻辑时钟（tick）。
    pub fn advance_logical_tick(&mut self, delta: u64) {
        self.logical_tick = self.logical_tick.saturating_add(delta);
        self.recompute_state_digest();
    }

    /// 返回当前逻辑时钟。
    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    /// 返回当前策略只读引用。
    #[must_use]
    pub const fn policy(&self) -> &ModSandboxAttestationDeltaRuntimePolicy {
        &self.policy
    }

    /// 更新运行时策略并刷新状态摘要。
    pub fn set_policy(
        &mut self,
        policy: ModSandboxAttestationDeltaRuntimePolicy,
    ) -> Result<(), ModSandboxAttestationBridgeError> {
        policy.validate()?;
        self.policy = policy;
        self.trim_rings();
        self.recompute_state_digest();
        Ok(())
    }

    /// 返回当前生效的资产层信任基线快照。
    #[must_use]
    pub const fn active_asset_baseline(&self) -> &ModSandboxTrustBaselineSnapshot {
        &self.active_asset
    }

    /// 返回当前生效的持久化层信任基线快照。
    #[must_use]
    pub const fn active_store_baseline(&self) -> &ModSandboxAttestationBaselineSnapshot {
        &self.active_store
    }

    /// 返回初始干净基线快照。
    #[must_use]
    pub const fn initial_asset_baseline(&self) -> &ModSandboxTrustBaselineSnapshot {
        &self.baseline_asset
    }

    /// 返回当前生效的补丁标识。
    #[must_use]
    pub fn active_patch_id(&self) -> Option<&str> {
        self.active_patch_id.as_deref()
    }

    /// 返回当前生效的持久化存储序号。
    #[must_use]
    pub const fn active_store_sequence(&self) -> Option<u64> {
        self.active_store_sequence
    }

    /// 返回当前生效的持久化内层载荷摘要。
    #[must_use]
    pub fn active_payload_blake3_hex(&self) -> Option<&str> {
        self.active_payload_blake3_hex.as_deref()
    }

    /// 返回当前生效的持久化外层封装摘要。
    #[must_use]
    pub fn active_content_blake3_hex(&self) -> Option<&str> {
        self.active_content_blake3_hex.as_deref()
    }

    /// 返回历史事务记录切片。
    #[must_use]
    pub fn history(&self) -> &[ModSandboxAttestationTxRecord] {
        &self.history
    }

    /// 返回结构化诊断切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[ModSandboxAttestationDiagnostic] {
        &self.diagnostics
    }

    /// 返回审计事件切片。
    #[must_use]
    pub fn events(&self) -> &[ModSandboxAttestationDeltaAuditEvent] {
        &self.events
    }

    /// 返回当前本地逆补丁回滚栈深度。
    #[must_use]
    pub fn rollback_depth(&self) -> usize {
        self.rollback_stack.len()
    }

    /// 返回当前是否处于 PIE 会话中。
    #[must_use]
    pub const fn is_in_pie_session(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    /// 返回当前运行时状态 32 字节 BLAKE3 摘要。
    #[must_use]
    pub const fn runtime_state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    /// 返回当前运行时状态 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn runtime_state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    /// 捕获可序列化且带自摘要的运行时快照。
    #[must_use]
    pub fn capture_runtime_snapshot(&self) -> ModSandboxAttestationDeltaRuntimeSnapshot {
        let mut snap = ModSandboxAttestationDeltaRuntimeSnapshot {
            schema_version: MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_SCHEMA_VERSION,
            baseline_id: self.active_asset.baseline_id.clone(),
            baseline_sequence: self.active_asset.baseline_sequence,
            minimum_trust_tier: asset_trust_tier_to_str(self.active_asset.minimum_trust_tier)
                .to_owned(),
            active_baseline_digest_hex: self.active_asset.baseline_digest_hex(),
            anchor_count: self.active_asset.trust_anchors.len() as u32,
            attestation_count: self.active_asset.attestation_records.len() as u32,
            revocation_count: self.active_asset.revocations.len() as u32,
            active_patch_id: self.active_patch_id.clone(),
            active_store_sequence: self.active_store_sequence,
            active_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            in_pie_session: self.is_in_pie_session(),
            logical_tick: self.logical_tick,
            next_tx_id: self.next_tx_id,
            next_diag_seq: self.next_diag_seq,
            next_event_seq: self.next_event_seq,
            rollback_stack_depth: self.rollback_stack.len() as u32,
            runtime_state_digest_hex: self.runtime_state_digest_hex(),
            policy: self.policy.clone(),
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            events: self.events.clone(),
            snapshot_digest_hex: String::new(),
        };
        snap.snapshot_digest_hex = snap.compute_self_digest_hex();
        snap
    }

    /// 从持久化存储加载最新安全证明补丁状态（支持 `Strict` 与 `SafeRecover` 双策略）。
    pub fn load_from_store(
        &mut self,
        store: &ModSandboxAttestationDeltaPatchStore,
        mode: ModSandboxAttestationStoreLoadMode,
    ) -> Result<ModSandboxAttestationStoreLoadOutcome, ModSandboxAttestationBridgeError> {
        match mode {
            ModSandboxAttestationStoreLoadMode::Strict => self.load_from_store_strict(store),
            ModSandboxAttestationStoreLoadMode::SafeRecover => {
                self.load_from_store_safe_recover(store)
            }
        }
    }

    fn load_from_store_strict(
        &mut self,
        store: &ModSandboxAttestationDeltaPatchStore,
    ) -> Result<ModSandboxAttestationStoreLoadOutcome, ModSandboxAttestationBridgeError> {
        match store.load_active() {
            Ok(snapshot) => {
                let gate =
                    self.evaluate_store_snapshot_gate_against(&self.baseline_store, &snapshot)?;
                self.enforce_gate_decision(&gate, &snapshot.patch_id, Some(snapshot.sequence))?;
                let applied_store =
                    apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
                        &self.baseline_store,
                        &snapshot,
                        &self.policy.to_store_approval_options(),
                    )
                    .map_err(|err| {
                        ModSandboxAttestationBridgeError::StoreError {
                            operation: "apply_active_snapshot_strict",
                            message: err.to_string(),
                        }
                    })?;
                let applied_asset = store_baseline_to_asset_baseline(&applied_store)?;
                self.active_store = applied_store;
                self.active_asset = applied_asset;
                self.active_patch_id = Some(snapshot.patch_id.clone());
                self.active_store_sequence = Some(snapshot.sequence);
                self.active_payload_blake3_hex = Some(snapshot.payload_blake3_hex.clone());
                self.active_content_blake3_hex = Some(snapshot.content_blake3_hex.clone());
                self.rollback_stack.clear();
                self.record_event(
                    ModSandboxAttestationEventKind::LoadedFromStore,
                    Some(snapshot.patch_id.clone()),
                    Some(snapshot.sequence),
                    None,
                    String::from("loaded active attestation delta patch snapshot in strict mode"),
                );
                self.recompute_state_digest();
                Ok(ModSandboxAttestationStoreLoadOutcome {
                    mode: ModSandboxAttestationStoreLoadMode::Strict,
                    loaded_snapshot_seq: Some(snapshot.sequence),
                    loaded_patch_id: Some(snapshot.patch_id),
                    recovery_source: Some(ModSandboxAttestationDeltaPatchRecoverySource::Active),
                    degraded_to_baseline: false,
                    quarantined_count: 0,
                    cleaned_temp_files: 0,
                    gate_decision: Some(gate),
                    active_baseline_digest_hex: self.active_asset.baseline_digest_hex(),
                })
            }
            Err(ModSandboxAttestationDeltaPatchStoreError::ActiveSnapshotNotFound { .. }) => {
                self.activate_clean_baseline();
                self.record_diagnostic(
                    ModSandboxAttestationDiagnosticSeverity::Info,
                    ModSandboxAttestationDiagnosticCode::StoreEmptyBaselineActivated,
                    self.baseline_asset.baseline_id.clone(),
                    String::from("store has no active snapshot; clean baseline activated"),
                );
                self.record_event(
                    ModSandboxAttestationEventKind::LoadedFromStore,
                    None,
                    None,
                    None,
                    String::from("empty store; activated clean baseline in strict mode"),
                );
                self.recompute_state_digest();
                Ok(ModSandboxAttestationStoreLoadOutcome {
                    mode: ModSandboxAttestationStoreLoadMode::Strict,
                    loaded_snapshot_seq: None,
                    loaded_patch_id: None,
                    recovery_source: None,
                    degraded_to_baseline: false,
                    quarantined_count: 0,
                    cleaned_temp_files: 0,
                    gate_decision: None,
                    active_baseline_digest_hex: self.active_asset.baseline_digest_hex(),
                })
            }
            Err(err) => Err(ModSandboxAttestationBridgeError::StoreError {
                operation: "load_active_strict",
                message: err.to_string(),
            }),
        }
    }

    fn load_from_store_safe_recover(
        &mut self,
        store: &ModSandboxAttestationDeltaPatchStore,
    ) -> Result<ModSandboxAttestationStoreLoadOutcome, ModSandboxAttestationBridgeError> {
        let report =
            store
                .recover()
                .map_err(|err| ModSandboxAttestationBridgeError::StoreError {
                    operation: "recover_safe",
                    message: err.to_string(),
                })?;
        let quarantined_count = report.quarantined_files.len();
        let cleaned_temp_files = report.cleaned_temp_files;

        let Some(snapshot) = report.recovered_snapshot else {
            self.activate_clean_baseline();
            let degraded = quarantined_count > 0;
            if degraded {
                self.record_diagnostic(
                    ModSandboxAttestationDiagnosticSeverity::Warning,
                    ModSandboxAttestationDiagnosticCode::StoreCorruptDegradedToBaseline,
                    self.baseline_asset.baseline_id.clone(),
                    format!(
                        "all store snapshots corrupt ({quarantined_count} quarantined); degraded cleanly to baseline"
                    ),
                );
                self.record_event(
                    ModSandboxAttestationEventKind::DegradedToBaseline,
                    None,
                    None,
                    None,
                    format!(
                        "degraded cleanly to baseline after quarantining {quarantined_count} corrupt files"
                    ),
                );
            } else {
                self.record_diagnostic(
                    ModSandboxAttestationDiagnosticSeverity::Info,
                    ModSandboxAttestationDiagnosticCode::StoreEmptyBaselineActivated,
                    self.baseline_asset.baseline_id.clone(),
                    String::from("store is empty; clean baseline activated"),
                );
                self.record_event(
                    ModSandboxAttestationEventKind::LoadedFromStore,
                    None,
                    None,
                    None,
                    String::from("empty store; activated clean baseline in safe-recover mode"),
                );
            }
            self.recompute_state_digest();
            return Ok(ModSandboxAttestationStoreLoadOutcome {
                mode: ModSandboxAttestationStoreLoadMode::SafeRecover,
                loaded_snapshot_seq: None,
                loaded_patch_id: None,
                recovery_source: None,
                degraded_to_baseline: degraded,
                quarantined_count,
                cleaned_temp_files,
                gate_decision: None,
                active_baseline_digest_hex: self.active_asset.baseline_digest_hex(),
            });
        };

        let gate_res = self.evaluate_store_snapshot_gate_against(&self.baseline_store, &snapshot);
        let applied_res = match &gate_res {
            Ok(gate) if gate.is_allowed() => {
                apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
                    &self.baseline_store,
                    &snapshot,
                    &self.policy.to_store_approval_options(),
                )
                .map_err(|err| err.to_string())
                .and_then(|st| {
                    store_baseline_to_asset_baseline(&st)
                        .map(|asst| (st, asst))
                        .map_err(|err| err.to_string())
                })
            }
            Ok(gate) => Err(format!(
                "gate verdict {:?}: {}",
                gate.verdict,
                gate.reasons.join("; ")
            )),
            Err(err) => Err(err.to_string()),
        };

        match applied_res {
            Ok((applied_store, applied_asset)) => {
                let gate = gate_res.ok();
                self.active_store = applied_store;
                self.active_asset = applied_asset;
                self.active_patch_id = Some(snapshot.patch_id.clone());
                self.active_store_sequence = Some(snapshot.sequence);
                self.active_payload_blake3_hex = Some(snapshot.payload_blake3_hex.clone());
                self.active_content_blake3_hex = Some(snapshot.content_blake3_hex.clone());
                self.rollback_stack.clear();

                match report.source {
                    Some(ModSandboxAttestationDeltaPatchRecoverySource::Backup) => {
                        self.record_diagnostic(
                            ModSandboxAttestationDiagnosticSeverity::Warning,
                            ModSandboxAttestationDiagnosticCode::StoreRecoveredFromBackup,
                            snapshot.patch_id.clone(),
                            format!(
                                "recovered snapshot seq={} from backup ({quarantined_count} quarantined)",
                                snapshot.sequence
                            ),
                        );
                        self.record_event(
                            ModSandboxAttestationEventKind::RecoveredFromStore,
                            Some(snapshot.patch_id.clone()),
                            Some(snapshot.sequence),
                            None,
                            String::from("recovered active attestation snapshot from .bak"),
                        );
                    }
                    Some(ModSandboxAttestationDeltaPatchRecoverySource::History) => {
                        self.record_diagnostic(
                            ModSandboxAttestationDiagnosticSeverity::Warning,
                            ModSandboxAttestationDiagnosticCode::StoreRecoveredFromHistory,
                            snapshot.patch_id.clone(),
                            format!(
                                "recovered snapshot seq={} from history ring ({quarantined_count} quarantined)",
                                snapshot.sequence
                            ),
                        );
                        self.record_event(
                            ModSandboxAttestationEventKind::RecoveredFromStore,
                            Some(snapshot.patch_id.clone()),
                            Some(snapshot.sequence),
                            None,
                            String::from("recovered active attestation snapshot from history ring"),
                        );
                    }
                    _ => {
                        self.record_event(
                            ModSandboxAttestationEventKind::LoadedFromStore,
                            Some(snapshot.patch_id.clone()),
                            Some(snapshot.sequence),
                            None,
                            String::from("loaded active attestation snapshot in safe-recover mode"),
                        );
                    }
                }
                self.recompute_state_digest();
                Ok(ModSandboxAttestationStoreLoadOutcome {
                    mode: ModSandboxAttestationStoreLoadMode::SafeRecover,
                    loaded_snapshot_seq: Some(snapshot.sequence),
                    loaded_patch_id: Some(snapshot.patch_id),
                    recovery_source: report.source,
                    degraded_to_baseline: false,
                    quarantined_count,
                    cleaned_temp_files,
                    gate_decision: gate,
                    active_baseline_digest_hex: self.active_asset.baseline_digest_hex(),
                })
            }
            Err(reason) => {
                self.activate_clean_baseline();
                self.record_diagnostic(
                    ModSandboxAttestationDiagnosticSeverity::Warning,
                    ModSandboxAttestationDiagnosticCode::StoreCorruptDegradedToBaseline,
                    snapshot.patch_id.clone(),
                    format!("recovered snapshot rejected ({reason}); degraded cleanly to baseline"),
                );
                self.record_event(
                    ModSandboxAttestationEventKind::DegradedToBaseline,
                    Some(snapshot.patch_id),
                    Some(snapshot.sequence),
                    None,
                    format!("degraded to baseline because recovered snapshot failed gate/apply: {reason}"),
                );
                self.recompute_state_digest();
                Ok(ModSandboxAttestationStoreLoadOutcome {
                    mode: ModSandboxAttestationStoreLoadMode::SafeRecover,
                    loaded_snapshot_seq: None,
                    loaded_patch_id: None,
                    recovery_source: report.source,
                    degraded_to_baseline: true,
                    quarantined_count,
                    cleaned_temp_files,
                    gate_decision: gate_res.ok(),
                    active_baseline_digest_hex: self.active_asset.baseline_digest_hex(),
                })
            }
        }
    }

    /// 评估资产层增量补丁的安全与审批门禁裁决（含自摘要与基线摘要校验）。
    pub fn evaluate_asset_patch_gate(
        &self,
        patch: &ModSandboxAttestationDeltaPatch,
    ) -> Result<ModSandboxAttestationGateDecision, ModSandboxAttestationBridgeError> {
        patch.validate_integrity()?;
        let active_digest = self.active_asset.baseline_digest_blake3;
        if patch.base_baseline_digest_blake3 != active_digest {
            return Err(ModSandboxAttestationBridgeError::DigestMismatch {
                subject: "asset patch base_baseline_digest_blake3",
                expected: hash_to_hex(&active_digest),
                actual: patch.base_baseline_digest_hex(),
            });
        }
        if !patch.verify_self_digest() {
            return Err(ModSandboxAttestationBridgeError::DigestMismatch {
                subject: "asset patch self digest",
                expected: patch.patch_digest_hex(),
                actual: String::from("<recomputed-mismatch>"),
            });
        }

        let mut protected_anchors_touched = BTreeSet::new();
        let mut protected_mods_touched = BTreeSet::new();
        let mut trust_tier_downgrades = 0_u32;
        let mut signature_policy_downgrades = 0_u32;
        let mut revocation_rollbacks = 0_u32;
        let mut high_risk_revocation_removals = 0_u32;

        let sequence_regression = patch.target_sequence < patch.base_sequence;
        if patch.target_minimum_trust_tier < patch.base_minimum_trust_tier {
            trust_tier_downgrades = trust_tier_downgrades.saturating_add(1);
        }

        for delta in &patch.anchor_deltas {
            let is_protected = self.policy.protected_anchors.contains(&delta.anchor_id)
                || delta.base_anchor.as_ref().is_some_and(|a| a.protected_core)
                || delta
                    .target_anchor
                    .as_ref()
                    .is_some_and(|a| a.protected_core);
            if is_protected {
                protected_anchors_touched.insert(delta.anchor_id.clone());
            }
            if let (Some(before), Some(after)) = (&delta.base_anchor, &delta.target_anchor) {
                if after.trust_tier < before.trust_tier {
                    trust_tier_downgrades = trust_tier_downgrades.saturating_add(1);
                }
                if after.signature_policy < before.signature_policy {
                    signature_policy_downgrades = signature_policy_downgrades.saturating_add(1);
                }
            }
        }

        for delta in &patch.attestation_deltas {
            let mod_id_str = delta.mod_id.as_str().to_owned();
            let is_protected = self.policy.protected_mods.contains(&mod_id_str)
                || delta.base_record.as_ref().is_some_and(|r| r.protected_core)
                || delta
                    .target_record
                    .as_ref()
                    .is_some_and(|r| r.protected_core);
            if is_protected {
                protected_mods_touched.insert(mod_id_str);
            }
            if let (Some(before), Some(after)) = (&delta.base_record, &delta.target_record) {
                if after.trust_tier < before.trust_tier {
                    trust_tier_downgrades = trust_tier_downgrades.saturating_add(1);
                }
                if after.signature_policy < before.signature_policy {
                    signature_policy_downgrades = signature_policy_downgrades.saturating_add(1);
                }
            }
        }

        for delta in &patch.revocation_deltas {
            match delta.op {
                ModSandboxAttestationDeltaOpKind::Remove => {
                    if let Some(before) = &delta.base_entry {
                        if before.severity.is_high_risk() {
                            high_risk_revocation_removals =
                                high_risk_revocation_removals.saturating_add(1);
                        } else {
                            revocation_rollbacks = revocation_rollbacks.saturating_add(1);
                        }
                    }
                }
                ModSandboxAttestationDeltaOpKind::Modify => {
                    if let (Some(before), Some(after)) = (&delta.base_entry, &delta.target_entry) {
                        if before.severity.is_high_risk() && after.severity < before.severity {
                            high_risk_revocation_removals =
                                high_risk_revocation_removals.saturating_add(1);
                        } else if after.severity < before.severity
                            || after.revoked_at_epoch < before.revoked_at_epoch
                        {
                            revocation_rollbacks = revocation_rollbacks.saturating_add(1);
                        }
                    }
                }
                ModSandboxAttestationDeltaOpKind::Add => {}
            }
        }

        // 同时运行资产层诊断，若存在阻断型结构错误则直接归入 Blocked。
        let diag_report = diagnose_mod_sandbox_attestation_delta_with_options(
            &self.active_asset,
            patch,
            &self.policy.to_asset_preflight_options(),
        );
        let asset_has_hard_errors = diag_report.summary.error_count > 0;

        let mut decision = self.classify_gate_metrics(
            protected_anchors_touched,
            protected_mods_touched,
            0,
            trust_tier_downgrades,
            signature_policy_downgrades,
            revocation_rollbacks,
            high_risk_revocation_removals,
            sequence_regression,
            None,
        );

        if asset_has_hard_errors && decision.verdict == ModSandboxAttestationGateVerdict::Allowed {
            decision.verdict = ModSandboxAttestationGateVerdict::Blocked;
            decision.reasons.push(format!(
                "asset delta diagnostic reported {} blocking error(s)",
                diag_report.summary.error_count
            ));
        }

        Ok(decision)
    }

    /// 评估持久化补丁快照的双层 BLAKE3 摘要与审批门禁裁决（基于当前生效的持久化基线）。
    pub fn evaluate_store_snapshot_gate(
        &self,
        snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
    ) -> Result<ModSandboxAttestationGateDecision, ModSandboxAttestationBridgeError> {
        self.evaluate_store_snapshot_gate_against(&self.active_store, snapshot)
    }

    fn evaluate_store_snapshot_gate_against(
        &self,
        base_store: &ModSandboxAttestationBaselineSnapshot,
        snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
    ) -> Result<ModSandboxAttestationGateDecision, ModSandboxAttestationBridgeError> {
        let computed_payload = snapshot.compute_payload_blake3_hex();
        if computed_payload != snapshot.payload_blake3_hex {
            return Err(ModSandboxAttestationBridgeError::DigestMismatch {
                subject: "store snapshot payload_blake3_hex",
                expected: snapshot.payload_blake3_hex.clone(),
                actual: computed_payload,
            });
        }
        let computed_content = snapshot.compute_content_blake3_hex();
        if computed_content != snapshot.content_blake3_hex {
            return Err(ModSandboxAttestationBridgeError::DigestMismatch {
                subject: "store snapshot content_blake3_hex",
                expected: snapshot.content_blake3_hex.clone(),
                actual: computed_content,
            });
        }
        snapshot
            .validate()
            .map_err(|err| ModSandboxAttestationBridgeError::StoreError {
                operation: "validate_store_snapshot",
                message: err.to_string(),
            })?;
        if snapshot.base_baseline_id != base_store.baseline_id {
            return Err(ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                "snapshot base_baseline_id={} != active={}",
                snapshot.base_baseline_id, base_store.baseline_id
            )));
        }
        if snapshot.base_baseline_blake3_hex != base_store.baseline_blake3_hex {
            return Err(ModSandboxAttestationBridgeError::DigestMismatch {
                subject: "store snapshot base_baseline_blake3_hex",
                expected: base_store.baseline_blake3_hex.clone(),
                actual: snapshot.base_baseline_blake3_hex.clone(),
            });
        }

        let mut protected_anchors_touched = BTreeSet::new();
        let mut protected_mods_touched = BTreeSet::new();
        let mut immutable_items_touched = snapshot.preflight_audit.immutable_items_touched;
        let mut trust_tier_downgrades = 0_u32;
        let mut signature_policy_downgrades = 0_u32;
        let mut revocation_rollbacks = 0_u32;
        let mut high_risk_revocation_removals = 0_u32;

        let sequence_regression =
            snapshot.target_baseline_sequence < snapshot.base_baseline_sequence;
        if snapshot.target_minimum_trust_tier < snapshot.base_minimum_trust_tier {
            trust_tier_downgrades = trust_tier_downgrades.saturating_add(1);
        }

        for (anchor_id, delta) in &snapshot.anchor_deltas {
            let lock = delta
                .before_anchor
                .as_ref()
                .map(|a| a.lock_policy)
                .or_else(|| delta.after_anchor.as_ref().map(|a| a.lock_policy))
                .unwrap_or(ModSandboxAttestationDeltaLockPolicy::Unlocked);
            if lock == ModSandboxAttestationDeltaLockPolicy::Immutable {
                immutable_items_touched = immutable_items_touched.max(1);
            }
            if lock != ModSandboxAttestationDeltaLockPolicy::Unlocked
                || self.policy.protected_anchors.contains(anchor_id)
            {
                protected_anchors_touched.insert(anchor_id.clone());
            }
            if let (Some(before), Some(after)) = (&delta.before_anchor, &delta.after_anchor) {
                if after.trust_tier < before.trust_tier {
                    trust_tier_downgrades = trust_tier_downgrades.saturating_add(1);
                }
                if after.signature_policy < before.signature_policy {
                    signature_policy_downgrades = signature_policy_downgrades.saturating_add(1);
                }
            }
        }

        for (mod_id, delta) in &snapshot.attestation_deltas {
            let lock = delta
                .before_record
                .as_ref()
                .map(|r| r.lock_policy)
                .or_else(|| delta.after_record.as_ref().map(|r| r.lock_policy))
                .unwrap_or(ModSandboxAttestationDeltaLockPolicy::Unlocked);
            if lock == ModSandboxAttestationDeltaLockPolicy::Immutable {
                immutable_items_touched = immutable_items_touched.max(1);
            }
            if lock != ModSandboxAttestationDeltaLockPolicy::Unlocked
                || self.policy.protected_mods.contains(mod_id)
            {
                protected_mods_touched.insert(mod_id.clone());
            }
            if let (Some(before), Some(after)) = (&delta.before_record, &delta.after_record) {
                if after.trust_tier < before.trust_tier {
                    trust_tier_downgrades = trust_tier_downgrades.saturating_add(1);
                }
                if after.signature_policy < before.signature_policy {
                    signature_policy_downgrades = signature_policy_downgrades.saturating_add(1);
                }
            }
        }

        for delta in snapshot.revocation_deltas.values() {
            match delta.op {
                StoreDeltaOpKind::Remove => {
                    if let Some(before) = &delta.before_entry {
                        if before.severity.is_high_risk() {
                            high_risk_revocation_removals =
                                high_risk_revocation_removals.saturating_add(1);
                        } else {
                            revocation_rollbacks = revocation_rollbacks.saturating_add(1);
                        }
                    }
                }
                StoreDeltaOpKind::Update => {
                    if let (Some(before), Some(after)) = (&delta.before_entry, &delta.after_entry) {
                        if before.severity.is_high_risk() && after.severity < before.severity {
                            high_risk_revocation_removals =
                                high_risk_revocation_removals.saturating_add(1);
                        } else if after.severity < before.severity
                            || after.revoked_at_epoch < before.revoked_at_epoch
                        {
                            revocation_rollbacks = revocation_rollbacks.saturating_add(1);
                        }
                    }
                }
                StoreDeltaOpKind::Add => {}
            }
        }

        // 取增量扫描结果与预检审计汇总的最大值以防止隐瞒。
        trust_tier_downgrades =
            trust_tier_downgrades.max(snapshot.preflight_audit.trust_tier_downgrades);
        signature_policy_downgrades =
            signature_policy_downgrades.max(snapshot.preflight_audit.signature_policy_downgrades);
        revocation_rollbacks =
            revocation_rollbacks.max(snapshot.preflight_audit.revocation_rollbacks);
        high_risk_revocation_removals = high_risk_revocation_removals
            .max(snapshot.preflight_audit.high_risk_revocation_removals);

        Ok(self.classify_gate_metrics(
            protected_anchors_touched,
            protected_mods_touched,
            immutable_items_touched,
            trust_tier_downgrades,
            signature_policy_downgrades,
            revocation_rollbacks,
            high_risk_revocation_removals,
            sequence_regression,
            Some(snapshot.preflight_audit.status),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn classify_gate_metrics(
        &self,
        protected_anchors_touched: BTreeSet<String>,
        protected_mods_touched: BTreeSet<String>,
        immutable_items_touched: u32,
        trust_tier_downgrades: u32,
        signature_policy_downgrades: u32,
        revocation_rollbacks: u32,
        high_risk_revocation_removals: u32,
        sequence_regression: bool,
        audit_status: Option<ModSandboxAttestationDeltaAuditStatus>,
    ) -> ModSandboxAttestationGateDecision {
        let mut verdict = ModSandboxAttestationGateVerdict::Allowed;
        let mut reasons = Vec::new();

        let promote = |current: &mut ModSandboxAttestationGateVerdict,
                       target: ModSandboxAttestationGateVerdict| {
            match (*current, target) {
                (_, ModSandboxAttestationGateVerdict::Blocked) => {
                    *current = ModSandboxAttestationGateVerdict::Blocked;
                }
                (
                    ModSandboxAttestationGateVerdict::Allowed,
                    ModSandboxAttestationGateVerdict::ApprovalRequired,
                ) => {
                    *current = ModSandboxAttestationGateVerdict::ApprovalRequired;
                }
                _ => {}
            }
        };

        if let Some(status) = audit_status
            && !self.policy.audit_gate_policy.allows_audit_status(status)
        {
            match status {
                ModSandboxAttestationDeltaAuditStatus::Blocked => {
                    promote(&mut verdict, ModSandboxAttestationGateVerdict::Blocked);
                    reasons.push(format!(
                        "preflight audit status Blocked rejected by policy {}",
                        self.policy.audit_gate_policy.as_str()
                    ));
                }
                ModSandboxAttestationDeltaAuditStatus::Warning => {
                    promote(
                        &mut verdict,
                        ModSandboxAttestationGateVerdict::ApprovalRequired,
                    );
                    reasons.push(format!(
                        "preflight audit status Warning requires approval under policy {}",
                        self.policy.audit_gate_policy.as_str()
                    ));
                }
                ModSandboxAttestationDeltaAuditStatus::Approved => {}
            }
        }

        if immutable_items_touched > 0 && !self.policy.allow_immutable_mutation {
            promote(&mut verdict, ModSandboxAttestationGateVerdict::Blocked);
            reasons.push(format!(
                "immutable attestation/anchor items touched ({immutable_items_touched})"
            ));
        }

        let unapproved_anchors: Vec<&String> = protected_anchors_touched
            .iter()
            .filter(|id| {
                !self.policy.allow_protected_core_mutation
                    && !self.policy.approved_protected_anchors.contains(*id)
            })
            .collect();
        if !unapproved_anchors.is_empty() {
            promote(
                &mut verdict,
                ModSandboxAttestationGateVerdict::ApprovalRequired,
            );
            reasons.push(format!(
                "protected trust anchor(s) mutated without approval: {}",
                unapproved_anchors
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let unapproved_mods: Vec<&String> = protected_mods_touched
            .iter()
            .filter(|id| {
                !self.policy.allow_protected_core_mutation
                    && !self.policy.approved_protected_mods.contains(*id)
            })
            .collect();
        if !unapproved_mods.is_empty() {
            promote(
                &mut verdict,
                ModSandboxAttestationGateVerdict::ApprovalRequired,
            );
            reasons.push(format!(
                "protected core mod(s) mutated without approval: {}",
                unapproved_mods
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let total_downgrades = trust_tier_downgrades.saturating_add(signature_policy_downgrades);
        let downgrade_unapproved = (trust_tier_downgrades > 0
            && !self.policy.allow_trust_tier_downgrade)
            || (signature_policy_downgrades > 0 && !self.policy.allow_signature_policy_downgrade);
        if downgrade_unapproved {
            if total_downgrades > self.policy.max_downgrades_before_block {
                promote(&mut verdict, ModSandboxAttestationGateVerdict::Blocked);
                reasons.push(format!(
                    "security downgrades ({total_downgrades}) exceed hard block threshold ({})",
                    self.policy.max_downgrades_before_block
                ));
            } else {
                promote(
                    &mut verdict,
                    ModSandboxAttestationGateVerdict::ApprovalRequired,
                );
                reasons.push(format!(
                    "security downgrade requires approval (trust_tier={trust_tier_downgrades}, signature_policy={signature_policy_downgrades})"
                ));
            }
        }

        if high_risk_revocation_removals > 0 && !self.policy.allow_high_risk_revocation_removal {
            promote(&mut verdict, ModSandboxAttestationGateVerdict::Blocked);
            reasons.push(format!(
                "high-risk revocation removal/downgrade blocked ({high_risk_revocation_removals})"
            ));
        }

        if revocation_rollbacks > self.policy.max_revocation_rollbacks_before_approval
            && !self.policy.allow_revocation_rollback
        {
            promote(
                &mut verdict,
                ModSandboxAttestationGateVerdict::ApprovalRequired,
            );
            reasons.push(format!(
                "revocation rollback count ({revocation_rollbacks}) exceeds threshold ({})",
                self.policy.max_revocation_rollbacks_before_approval
            ));
        }

        if sequence_regression && !self.policy.allow_sequence_regression {
            promote(
                &mut verdict,
                ModSandboxAttestationGateVerdict::ApprovalRequired,
            );
            reasons.push(String::from(
                "baseline sequence regression requires approval",
            ));
        }

        ModSandboxAttestationGateDecision {
            verdict,
            reasons,
            protected_anchors_touched,
            protected_mods_touched,
            immutable_items_touched,
            trust_tier_downgrades,
            signature_policy_downgrades,
            revocation_rollbacks,
            high_risk_revocation_removals,
            sequence_regression,
            audit_status,
        }
    }

    fn enforce_gate_decision(
        &mut self,
        decision: &ModSandboxAttestationGateDecision,
        patch_id: &str,
        store_sequence: Option<u64>,
    ) -> Result<(), ModSandboxAttestationBridgeError> {
        match decision.verdict {
            ModSandboxAttestationGateVerdict::Allowed => Ok(()),
            ModSandboxAttestationGateVerdict::ApprovalRequired => {
                self.record_gate_diagnostics(decision, patch_id);
                self.record_event(
                    ModSandboxAttestationEventKind::HotSwapApprovalRequired,
                    Some(patch_id.to_owned()),
                    store_sequence,
                    None,
                    decision.reasons.join("; "),
                );
                self.recompute_state_digest();
                Err(ModSandboxAttestationBridgeError::ApprovalRequired(
                    decision.clone(),
                ))
            }
            ModSandboxAttestationGateVerdict::Blocked => {
                self.record_gate_diagnostics(decision, patch_id);
                self.record_event(
                    ModSandboxAttestationEventKind::HotSwapBlocked,
                    Some(patch_id.to_owned()),
                    store_sequence,
                    None,
                    decision.reasons.join("; "),
                );
                self.recompute_state_digest();
                Err(ModSandboxAttestationBridgeError::GateBlocked(
                    decision.clone(),
                ))
            }
        }
    }

    fn record_gate_diagnostics(
        &mut self,
        decision: &ModSandboxAttestationGateDecision,
        target_id: &str,
    ) {
        let sev = if decision.verdict == ModSandboxAttestationGateVerdict::Blocked {
            ModSandboxAttestationDiagnosticSeverity::Error
        } else {
            ModSandboxAttestationDiagnosticSeverity::Warning
        };
        if !decision.protected_anchors_touched.is_empty() {
            self.record_diagnostic(
                sev,
                ModSandboxAttestationDiagnosticCode::ProtectedTrustAnchorTouched,
                target_id.to_owned(),
                format!(
                    "protected anchors touched: {}",
                    decision
                        .protected_anchors_touched
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            );
        }
        if !decision.protected_mods_touched.is_empty() {
            self.record_diagnostic(
                sev,
                ModSandboxAttestationDiagnosticCode::ProtectedCoreModTouched,
                target_id.to_owned(),
                format!(
                    "protected core mods touched: {}",
                    decision
                        .protected_mods_touched
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            );
        }
        if decision.immutable_items_touched > 0 {
            self.record_diagnostic(
                ModSandboxAttestationDiagnosticSeverity::Error,
                ModSandboxAttestationDiagnosticCode::ImmutableItemTouched,
                target_id.to_owned(),
                format!(
                    "immutable items touched: {}",
                    decision.immutable_items_touched
                ),
            );
        }
        if decision.trust_tier_downgrades > 0 {
            self.record_diagnostic(
                sev,
                ModSandboxAttestationDiagnosticCode::TrustTierDowngraded,
                target_id.to_owned(),
                format!("trust tier downgrades: {}", decision.trust_tier_downgrades),
            );
        }
        if decision.signature_policy_downgrades > 0 {
            self.record_diagnostic(
                sev,
                ModSandboxAttestationDiagnosticCode::SignaturePolicyDowngraded,
                target_id.to_owned(),
                format!(
                    "signature policy downgrades: {}",
                    decision.signature_policy_downgrades
                ),
            );
        }
        if decision.high_risk_revocation_removals > 0 {
            self.record_diagnostic(
                ModSandboxAttestationDiagnosticSeverity::Error,
                ModSandboxAttestationDiagnosticCode::HighRiskRevocationRemovalDetected,
                target_id.to_owned(),
                format!(
                    "high-risk revocation removals: {}",
                    decision.high_risk_revocation_removals
                ),
            );
        }
        if decision.revocation_rollbacks > 0 {
            self.record_diagnostic(
                sev,
                ModSandboxAttestationDiagnosticCode::RevocationRollbackDetected,
                target_id.to_owned(),
                format!("revocation rollbacks: {}", decision.revocation_rollbacks),
            );
        }
        if decision.sequence_regression {
            self.record_diagnostic(
                sev,
                ModSandboxAttestationDiagnosticCode::SequenceRegressionDetected,
                target_id.to_owned(),
                String::from("baseline sequence regression detected"),
            );
        }
        if let Some(status) = decision.audit_status
            && !self.policy.audit_gate_policy.allows_audit_status(status)
        {
            self.record_diagnostic(
                sev,
                ModSandboxAttestationDiagnosticCode::AuditStatusGateRejected,
                target_id.to_owned(),
                format!("preflight audit status {status:?} rejected"),
            );
        }
    }

    /// 事务化应用资产层增量补丁，可选同步落盘至持久化存储，支持故障注入验证零污染。
    pub fn apply_asset_patch(
        &mut self,
        patch: &ModSandboxAttestationDeltaPatch,
        persist_target: Option<(&ModSandboxAttestationDeltaPatchStore, &str, u64, &str)>,
        fault: ModSandboxAttestationHotSwapFault,
    ) -> Result<ModSandboxAttestationHotSwapOutcome, ModSandboxAttestationBridgeError> {
        if persist_target.is_some()
            && self.is_in_pie_session()
            && self.policy.block_persistence_during_pie
        {
            self.record_diagnostic(
                ModSandboxAttestationDiagnosticSeverity::Warning,
                ModSandboxAttestationDiagnosticCode::PiePersistenceBlocked,
                patch.target_baseline_id.clone(),
                String::from("blocked store write during active PIE session"),
            );
            self.recompute_state_digest();
            return Err(ModSandboxAttestationBridgeError::PiePersistenceBlocked);
        }

        let gate = self.evaluate_asset_patch_gate(patch)?;
        let patch_label = persist_target
            .map(|(_, pid, _, _)| pid.to_owned())
            .unwrap_or_else(|| format!("asset-patch-v{}", patch.logical_patch_version));
        let target_seq = persist_target.map(|(_, _, seq, _)| seq);
        self.enforce_gate_decision(&gate, &patch_label, target_seq)?;

        let pre_digest = self.active_asset.baseline_digest_hex();

        if patch.is_no_op() {
            let tx = self.build_tx_record(
                patch_label.clone(),
                self.active_store_sequence,
                ModSandboxAttestationTxStatus::NoOp,
                pre_digest.clone(),
                pre_digest.clone(),
                Some(patch.patch_digest_hex()),
                self.active_payload_blake3_hex.clone(),
                self.active_content_blake3_hex.clone(),
                false,
                0,
                String::from("no-op asset attestation delta patch"),
            );
            let tx_id = tx.tx_id;
            self.push_history(tx.clone());
            self.record_event(
                ModSandboxAttestationEventKind::HotSwapNoOp,
                Some(patch_label),
                self.active_store_sequence,
                Some(tx_id),
                String::from("skipped no-op attestation delta patch"),
            );
            self.recompute_state_digest();
            return Ok(ModSandboxAttestationHotSwapOutcome {
                tx,
                gate_decision: gate,
                asset_verification: None,
                rollback_plan_digest_hex: None,
                active_baseline_digest_hex: pre_digest,
            });
        }

        let opts = self.policy.to_asset_preflight_options();
        let verification =
            verify_mod_sandbox_attestation_delta_with_options(&self.active_asset, patch, &opts)?;
        let (next_asset, apply_outcome) = apply_mod_sandbox_attestation_delta_cloned_with_options(
            &self.active_asset,
            patch,
            &opts,
        )?;
        let next_store = asset_baseline_to_store_baseline(&next_asset)?;

        if matches!(fault, ModSandboxAttestationHotSwapFault::FailBeforeCommit) {
            return Err(ModSandboxAttestationBridgeError::FaultInjected {
                stage: "before_commit",
                message: String::from("injected FailBeforeCommit before memory/store commit"),
            });
        }

        let (persisted_to_store, store_seq, payload_hex, content_hex) =
            if let Some((store, patch_id, seq, notes)) = persist_target {
                let store_snap = build_store_snapshot_from_baselines(
                    &self.baseline_store,
                    &next_store,
                    patch_id,
                    seq,
                    self.logical_tick,
                    notes,
                )?;
                let store_fault = match fault {
                    ModSandboxAttestationHotSwapFault::FailDuringStorePersist(f) => f,
                    _ => ModSandboxAttestationDeltaPatchFaultInjection::None,
                };
                let save_report = store
                    .save_snapshot_with_fault(&store_snap, store_fault)
                    .map_err(|err| {
                        if store_fault != ModSandboxAttestationDeltaPatchFaultInjection::None {
                            ModSandboxAttestationBridgeError::FaultInjected {
                                stage: "store_persist",
                                message: err.to_string(),
                            }
                        } else {
                            ModSandboxAttestationBridgeError::StoreError {
                                operation: "save_snapshot_with_fault",
                                message: err.to_string(),
                            }
                        }
                    })?;
                (
                    true,
                    Some(save_report.sequence),
                    Some(save_report.payload_blake3_hex),
                    Some(save_report.content_blake3_hex),
                )
            } else {
                (
                    false,
                    self.active_store_sequence,
                    self.active_payload_blake3_hex.clone(),
                    self.active_content_blake3_hex.clone(),
                )
            };

        let rollback_digest_hex = apply_outcome.rollback.rollback_digest_hex();
        self.push_rollback_entry(LocalRollbackEntry {
            rollback_plan: apply_outcome.rollback,
            previous_store_baseline: self.active_store.clone(),
            previous_patch_id: self.active_patch_id.clone(),
            previous_store_sequence: self.active_store_sequence,
            previous_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            previous_content_blake3_hex: self.active_content_blake3_hex.clone(),
        });

        let post_digest = next_asset.baseline_digest_hex();
        self.active_asset = next_asset;
        self.active_store = next_store;
        self.active_patch_id = Some(patch_label.clone());
        self.active_store_sequence = store_seq;
        self.active_payload_blake3_hex = payload_hex.clone();
        self.active_content_blake3_hex = content_hex.clone();

        let delta_count = (patch.anchor_deltas.len()
            + patch.attestation_deltas.len()
            + patch.revocation_deltas.len()) as u32;
        let status = if persisted_to_store {
            ModSandboxAttestationTxStatus::Committed
        } else {
            ModSandboxAttestationTxStatus::CommittedInMemoryOnly
        };
        let tx = self.build_tx_record(
            patch_label.clone(),
            store_seq,
            status,
            pre_digest,
            post_digest.clone(),
            Some(patch.patch_digest_hex()),
            payload_hex,
            content_hex,
            persisted_to_store,
            delta_count,
            format!("applied asset delta patch ({delta_count} deltas)"),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_event(
            ModSandboxAttestationEventKind::HotSwapped,
            Some(patch_label),
            store_seq,
            Some(tx_id),
            format!("hot-swapped attestation baseline ({delta_count} deltas)"),
        );
        self.recompute_state_digest();

        Ok(ModSandboxAttestationHotSwapOutcome {
            tx,
            gate_decision: gate,
            asset_verification: Some(verification),
            rollback_plan_digest_hex: Some(rollback_digest_hex),
            active_baseline_digest_hex: post_digest,
        })
    }

    /// 规划并热切换至新的目标资产信任基线快照（自动生成确定性补丁并执行完整校验与门禁）。
    pub fn hot_swap_to_target_baseline(
        &mut self,
        target_asset: &ModSandboxTrustBaselineSnapshot,
        logical_patch_version: u64,
        persist_target: Option<(&ModSandboxAttestationDeltaPatchStore, &str, u64, &str)>,
        fault: ModSandboxAttestationHotSwapFault,
    ) -> Result<ModSandboxAttestationHotSwapOutcome, ModSandboxAttestationBridgeError> {
        let patch = plan_mod_sandbox_attestation_delta(
            &self.active_asset,
            target_asset,
            logical_patch_version,
        )?;
        self.apply_asset_patch(&patch, persist_target, fault)
    }

    /// 直接应用持久化补丁快照并可选原子落盘，验证双层 BLAKE3 摘要与审批门禁。
    pub fn apply_store_snapshot(
        &mut self,
        snapshot: &ModSandboxAttestationDeltaPatchSnapshot,
        persist_to: Option<&ModSandboxAttestationDeltaPatchStore>,
        fault: ModSandboxAttestationHotSwapFault,
    ) -> Result<ModSandboxAttestationHotSwapOutcome, ModSandboxAttestationBridgeError> {
        if persist_to.is_some()
            && self.is_in_pie_session()
            && self.policy.block_persistence_during_pie
        {
            self.record_diagnostic(
                ModSandboxAttestationDiagnosticSeverity::Warning,
                ModSandboxAttestationDiagnosticCode::PiePersistenceBlocked,
                snapshot.patch_id.clone(),
                String::from("blocked store snapshot write during active PIE session"),
            );
            self.recompute_state_digest();
            return Err(ModSandboxAttestationBridgeError::PiePersistenceBlocked);
        }

        let gate = self.evaluate_store_snapshot_gate(snapshot)?;
        self.enforce_gate_decision(&gate, &snapshot.patch_id, Some(snapshot.sequence))?;

        let pre_digest = self.active_asset.baseline_digest_hex();
        let next_store = apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
            &self.active_store,
            snapshot,
            &self.policy.to_store_approval_options(),
        )
        .map_err(|err| ModSandboxAttestationBridgeError::StoreError {
            operation: "apply_store_snapshot",
            message: err.to_string(),
        })?;
        let next_asset = store_baseline_to_asset_baseline(&next_store)?;
        let inverse_plan = plan_mod_sandbox_attestation_delta(
            &self.active_asset,
            &next_asset,
            snapshot.sequence.max(1),
        )
        .and_then(|fwd_patch| {
            apply_mod_sandbox_attestation_delta_cloned_with_options(
                &self.active_asset,
                &fwd_patch,
                &ModSandboxAttestationDeltaPreflightOptions::approved_security_changes(),
            )
            .map(|(_, outcome)| (fwd_patch, outcome))
        })?;

        if matches!(fault, ModSandboxAttestationHotSwapFault::FailBeforeCommit) {
            return Err(ModSandboxAttestationBridgeError::FaultInjected {
                stage: "before_commit",
                message: String::from("injected FailBeforeCommit before store snapshot commit"),
            });
        }

        let persisted_to_store = if let Some(store) = persist_to {
            let store_fault = match fault {
                ModSandboxAttestationHotSwapFault::FailDuringStorePersist(f) => f,
                _ => ModSandboxAttestationDeltaPatchFaultInjection::None,
            };
            store
                .save_snapshot_with_fault(snapshot, store_fault)
                .map_err(|err| {
                    if store_fault != ModSandboxAttestationDeltaPatchFaultInjection::None {
                        ModSandboxAttestationBridgeError::FaultInjected {
                            stage: "store_persist",
                            message: err.to_string(),
                        }
                    } else {
                        ModSandboxAttestationBridgeError::StoreError {
                            operation: "save_store_snapshot",
                            message: err.to_string(),
                        }
                    }
                })?;
            true
        } else {
            false
        };

        let (fwd_patch, apply_outcome) = inverse_plan;
        let rollback_digest_hex = apply_outcome.rollback.rollback_digest_hex();
        self.push_rollback_entry(LocalRollbackEntry {
            rollback_plan: apply_outcome.rollback,
            previous_store_baseline: self.active_store.clone(),
            previous_patch_id: self.active_patch_id.clone(),
            previous_store_sequence: self.active_store_sequence,
            previous_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            previous_content_blake3_hex: self.active_content_blake3_hex.clone(),
        });

        let post_digest = next_asset.baseline_digest_hex();
        self.active_asset = next_asset;
        self.active_store = next_store;
        self.active_patch_id = Some(snapshot.patch_id.clone());
        self.active_store_sequence = Some(snapshot.sequence);
        self.active_payload_blake3_hex = Some(snapshot.payload_blake3_hex.clone());
        self.active_content_blake3_hex = Some(snapshot.content_blake3_hex.clone());

        let status = if persisted_to_store {
            ModSandboxAttestationTxStatus::Committed
        } else {
            ModSandboxAttestationTxStatus::CommittedInMemoryOnly
        };
        let tx = self.build_tx_record(
            snapshot.patch_id.clone(),
            Some(snapshot.sequence),
            status,
            pre_digest,
            post_digest.clone(),
            Some(fwd_patch.patch_digest_hex()),
            Some(snapshot.payload_blake3_hex.clone()),
            Some(snapshot.content_blake3_hex.clone()),
            persisted_to_store,
            snapshot.stats.total_deltas,
            format!(
                "applied store snapshot seq={} ({} deltas)",
                snapshot.sequence, snapshot.stats.total_deltas
            ),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_event(
            ModSandboxAttestationEventKind::HotSwapped,
            Some(snapshot.patch_id.clone()),
            Some(snapshot.sequence),
            Some(tx_id),
            format!("applied store snapshot seq={}", snapshot.sequence),
        );
        self.recompute_state_digest();

        Ok(ModSandboxAttestationHotSwapOutcome {
            tx,
            gate_decision: gate,
            asset_verification: Some(apply_outcome.verification),
            rollback_plan_digest_hex: Some(rollback_digest_hex),
            active_baseline_digest_hex: post_digest,
        })
    }

    /// 使用本地逆补丁回滚栈执行单步原子逆向回滚。
    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<ModSandboxAttestationRollbackOutcome, ModSandboxAttestationBridgeError> {
        let entry = self
            .rollback_stack
            .pop()
            .ok_or(ModSandboxAttestationBridgeError::EmptyRollbackStack)?;
        let pre_digest = self.active_asset.baseline_digest_hex();
        let restored_asset = match apply_mod_sandbox_attestation_delta_rollback_cloned(
            &self.active_asset,
            &entry.rollback_plan,
        ) {
            Ok((asset, _)) => asset,
            Err(err) => {
                // 回滚失败时将条目放回栈顶，保证零污染。
                self.rollback_stack.push(entry);
                return Err(err.into());
            }
        };

        let post_digest = restored_asset.baseline_digest_hex();
        self.active_asset = restored_asset;
        self.active_store = entry.previous_store_baseline;
        self.active_patch_id = entry.previous_patch_id.clone();
        self.active_store_sequence = entry.previous_store_sequence;
        self.active_payload_blake3_hex = entry.previous_payload_blake3_hex.clone();
        self.active_content_blake3_hex = entry.previous_content_blake3_hex.clone();

        let patch_label = entry
            .previous_patch_id
            .clone()
            .unwrap_or_else(|| String::from("baseline"));
        let tx = self.build_tx_record(
            patch_label.clone(),
            entry.previous_store_sequence,
            ModSandboxAttestationTxStatus::RolledBack,
            pre_digest,
            post_digest.clone(),
            Some(entry.rollback_plan.inverse_patch.patch_digest_hex()),
            entry.previous_payload_blake3_hex,
            entry.previous_content_blake3_hex,
            false,
            0,
            String::from("rolled back last transaction via verified inverse patch"),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            ModSandboxAttestationDiagnosticSeverity::Info,
            ModSandboxAttestationDiagnosticCode::RollbackApplied,
            patch_label.clone(),
            String::from("local inverse-patch rollback applied"),
        );
        self.record_event(
            ModSandboxAttestationEventKind::RolledBackLocal,
            Some(patch_label),
            entry.previous_store_sequence,
            Some(tx_id),
            String::from("rolled back local attestation baseline via inverse patch"),
        );
        self.recompute_state_digest();

        Ok(ModSandboxAttestationRollbackOutcome {
            tx,
            target_store_sequence: entry.previous_store_sequence,
            target_patch_id: entry.previous_patch_id,
            restored_baseline_digest_hex: post_digest,
            store_rollback_report: None,
        })
    }

    /// 按持久化历史序号 `seq` 执行确定性回滚，同步更新活跃文件与内存信任基线。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &ModSandboxAttestationDeltaPatchStore,
        target_seq: u64,
    ) -> Result<ModSandboxAttestationRollbackOutcome, ModSandboxAttestationBridgeError> {
        if self.is_in_pie_session() && self.policy.block_persistence_during_pie {
            self.record_diagnostic(
                ModSandboxAttestationDiagnosticSeverity::Warning,
                ModSandboxAttestationDiagnosticCode::PiePersistenceBlocked,
                format!("seq:{target_seq}"),
                String::from("blocked store rollback by sequence during active PIE session"),
            );
            self.recompute_state_digest();
            return Err(ModSandboxAttestationBridgeError::PiePersistenceBlocked);
        }

        let target_snapshot = store.load_history_sequence(target_seq).map_err(|err| {
            ModSandboxAttestationBridgeError::StoreError {
                operation: "load_history_sequence",
                message: err.to_string(),
            }
        })?;
        let gate =
            self.evaluate_store_snapshot_gate_against(&self.baseline_store, &target_snapshot)?;
        self.enforce_gate_decision(
            &gate,
            &target_snapshot.patch_id,
            Some(target_snapshot.sequence),
        )?;

        let restored_store = apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
            &self.baseline_store,
            &target_snapshot,
            &self.policy.to_store_approval_options(),
        )
        .map_err(|err| ModSandboxAttestationBridgeError::StoreError {
            operation: "apply_rollback_target_seq",
            message: err.to_string(),
        })?;
        let restored_asset = store_baseline_to_asset_baseline(&restored_store)?;

        let report = store.rollback_to_sequence(target_seq).map_err(|err| {
            ModSandboxAttestationBridgeError::StoreError {
                operation: "rollback_to_sequence",
                message: err.to_string(),
            }
        })?;

        let pre_digest = self.active_asset.baseline_digest_hex();
        let post_digest = restored_asset.baseline_digest_hex();
        self.active_asset = restored_asset;
        self.active_store = restored_store;
        self.active_patch_id = Some(target_snapshot.patch_id.clone());
        self.active_store_sequence = Some(target_snapshot.sequence);
        self.active_payload_blake3_hex = Some(target_snapshot.payload_blake3_hex.clone());
        self.active_content_blake3_hex = Some(target_snapshot.content_blake3_hex.clone());
        self.rollback_stack.clear();

        let tx = self.build_tx_record(
            target_snapshot.patch_id.clone(),
            Some(target_snapshot.sequence),
            ModSandboxAttestationTxStatus::RolledBack,
            pre_digest,
            post_digest.clone(),
            None,
            Some(target_snapshot.payload_blake3_hex),
            Some(target_snapshot.content_blake3_hex),
            true,
            target_snapshot.stats.total_deltas,
            format!("rolled back store and runtime to seq={target_seq}"),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            ModSandboxAttestationDiagnosticSeverity::Info,
            ModSandboxAttestationDiagnosticCode::RollbackApplied,
            target_snapshot.patch_id.clone(),
            format!("rolled back to store seq={target_seq}"),
        );
        self.record_event(
            ModSandboxAttestationEventKind::RolledBackToStoreSequence,
            Some(target_snapshot.patch_id.clone()),
            Some(target_snapshot.sequence),
            Some(tx_id),
            format!("rolled back store and runtime to seq={target_seq}"),
        );
        self.recompute_state_digest();

        Ok(ModSandboxAttestationRollbackOutcome {
            tx,
            target_store_sequence: Some(target_snapshot.sequence),
            target_patch_id: Some(target_snapshot.patch_id),
            restored_baseline_digest_hex: post_digest,
            store_rollback_report: Some(report),
        })
    }

    /// 按持久化历史 `patch_id` 执行确定性回滚，同步更新活跃文件与内存信任基线。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &ModSandboxAttestationDeltaPatchStore,
        target_patch_id: &str,
    ) -> Result<ModSandboxAttestationRollbackOutcome, ModSandboxAttestationBridgeError> {
        if self.is_in_pie_session() && self.policy.block_persistence_during_pie {
            self.record_diagnostic(
                ModSandboxAttestationDiagnosticSeverity::Warning,
                ModSandboxAttestationDiagnosticCode::PiePersistenceBlocked,
                target_patch_id.to_owned(),
                String::from("blocked store rollback by patch_id during active PIE session"),
            );
            self.recompute_state_digest();
            return Err(ModSandboxAttestationBridgeError::PiePersistenceBlocked);
        }

        let target_snapshot = store.load_by_patch_id(target_patch_id).map_err(|err| {
            ModSandboxAttestationBridgeError::StoreError {
                operation: "load_by_patch_id",
                message: err.to_string(),
            }
        })?;
        let gate =
            self.evaluate_store_snapshot_gate_against(&self.baseline_store, &target_snapshot)?;
        self.enforce_gate_decision(
            &gate,
            &target_snapshot.patch_id,
            Some(target_snapshot.sequence),
        )?;

        let restored_store = apply_mod_sandbox_attestation_delta_patch_to_baseline_with_options(
            &self.baseline_store,
            &target_snapshot,
            &self.policy.to_store_approval_options(),
        )
        .map_err(|err| ModSandboxAttestationBridgeError::StoreError {
            operation: "apply_rollback_target_patch_id",
            message: err.to_string(),
        })?;
        let restored_asset = store_baseline_to_asset_baseline(&restored_store)?;

        let report = store.rollback_to_patch_id(target_patch_id).map_err(|err| {
            ModSandboxAttestationBridgeError::StoreError {
                operation: "rollback_to_patch_id",
                message: err.to_string(),
            }
        })?;

        let pre_digest = self.active_asset.baseline_digest_hex();
        let post_digest = restored_asset.baseline_digest_hex();
        self.active_asset = restored_asset;
        self.active_store = restored_store;
        self.active_patch_id = Some(target_snapshot.patch_id.clone());
        self.active_store_sequence = Some(target_snapshot.sequence);
        self.active_payload_blake3_hex = Some(target_snapshot.payload_blake3_hex.clone());
        self.active_content_blake3_hex = Some(target_snapshot.content_blake3_hex.clone());
        self.rollback_stack.clear();

        let tx = self.build_tx_record(
            target_snapshot.patch_id.clone(),
            Some(target_snapshot.sequence),
            ModSandboxAttestationTxStatus::RolledBack,
            pre_digest,
            post_digest.clone(),
            None,
            Some(target_snapshot.payload_blake3_hex),
            Some(target_snapshot.content_blake3_hex),
            true,
            target_snapshot.stats.total_deltas,
            format!("rolled back store and runtime to patch_id={target_patch_id}"),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            ModSandboxAttestationDiagnosticSeverity::Info,
            ModSandboxAttestationDiagnosticCode::RollbackApplied,
            target_snapshot.patch_id.clone(),
            format!("rolled back to store patch_id={target_patch_id}"),
        );
        self.record_event(
            ModSandboxAttestationEventKind::RolledBackToStorePatchId,
            Some(target_snapshot.patch_id.clone()),
            Some(target_snapshot.sequence),
            Some(tx_id),
            format!("rolled back store and runtime to patch_id={target_patch_id}"),
        );
        self.recompute_state_digest();

        Ok(ModSandboxAttestationRollbackOutcome {
            tx,
            target_store_sequence: Some(target_snapshot.sequence),
            target_patch_id: Some(target_snapshot.patch_id),
            restored_baseline_digest_hex: post_digest,
            store_rollback_report: Some(report),
        })
    }

    fn activate_clean_baseline(&mut self) {
        self.active_asset = self.baseline_asset.clone();
        self.active_store = self.baseline_store.clone();
        self.active_patch_id = None;
        self.active_store_sequence = None;
        self.active_payload_blake3_hex = None;
        self.active_content_blake3_hex = None;
        self.rollback_stack.clear();
    }

    #[allow(clippy::too_many_arguments)]
    fn build_tx_record(
        &mut self,
        patch_id: String,
        store_sequence: Option<u64>,
        status: ModSandboxAttestationTxStatus,
        pre_baseline_digest_hex: String,
        post_baseline_digest_hex: String,
        patch_digest_hex: Option<String>,
        payload_blake3_hex: Option<String>,
        content_blake3_hex: Option<String>,
        persisted_to_store: bool,
        delta_count: u32,
        summary: String,
    ) -> ModSandboxAttestationTxRecord {
        let tx_id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        let mut rec = ModSandboxAttestationTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            patch_id,
            store_sequence,
            status,
            pre_baseline_digest_hex,
            post_baseline_digest_hex,
            patch_digest_hex,
            payload_blake3_hex,
            content_blake3_hex,
            persisted_to_store,
            in_pie_session: self.is_in_pie_session(),
            delta_count,
            summary,
            tx_digest_hex: String::new(),
        };
        rec.tx_digest_hex = rec.compute_tx_digest_hex();
        rec
    }

    fn push_history(&mut self, record: ModSandboxAttestationTxRecord) {
        self.history.push(record);
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
    }

    fn push_rollback_entry(&mut self, entry: LocalRollbackEntry) {
        self.rollback_stack.push(entry);
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let overflow = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..overflow);
        }
    }

    fn record_diagnostic(
        &mut self,
        severity: ModSandboxAttestationDiagnosticSeverity,
        code: ModSandboxAttestationDiagnosticCode,
        target_id: String,
        message: String,
    ) {
        let seq = self.next_diag_seq;
        self.next_diag_seq = self.next_diag_seq.saturating_add(1);
        self.diagnostics.push(ModSandboxAttestationDiagnostic {
            seq,
            logical_tick: self.logical_tick,
            severity,
            code,
            target_id,
            message,
        });
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
    }

    fn record_event(
        &mut self,
        kind: ModSandboxAttestationEventKind,
        patch_id: Option<String>,
        store_sequence: Option<u64>,
        tx_id: Option<u64>,
        details: String,
    ) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.events.push(ModSandboxAttestationDeltaAuditEvent {
            seq,
            logical_tick: self.logical_tick,
            kind,
            patch_id,
            store_sequence,
            tx_id,
            details,
        });
        if self.events.len() > self.policy.max_events_len {
            let overflow = self.events.len() - self.policy.max_events_len;
            self.events.drain(0..overflow);
        }
    }

    fn trim_rings(&mut self) {
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
        if self.events.len() > self.policy.max_events_len {
            let overflow = self.events.len() - self.policy.max_events_len;
            self.events.drain(0..overflow);
        }
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let overflow = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..overflow);
        }
    }

    fn recompute_state_digest(&mut self) {
        let mut h = Blake3Hasher::new();
        h.write_bytes(MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        h.write_bytes(&self.active_asset.baseline_digest_blake3);
        hash_str(&mut h, &self.active_store.baseline_blake3_hex);
        hash_opt_str(&mut h, self.active_patch_id.as_deref());
        hash_opt_u64(&mut h, self.active_store_sequence);
        hash_opt_str(&mut h, self.active_payload_blake3_hex.as_deref());
        hash_opt_str(&mut h, self.active_content_blake3_hex.as_deref());
        h.write_u64(self.logical_tick);
        h.write_u64(self.next_tx_id);
        h.write_u64(self.next_diag_seq);
        h.write_u64(self.next_event_seq);
        hash_policy(&mut h, &self.policy);
        h.write_u64(self.history.len() as u64);
        for tx in &self.history {
            hash_str(&mut h, &tx.tx_digest_hex);
        }
        h.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            h.write_u64(diag.seq);
            hash_str(&mut h, diag.code.as_str());
            hash_str(&mut h, &diag.target_id);
            hash_str(&mut h, &diag.message);
        }
        h.write_u64(self.events.len() as u64);
        for ev in &self.events {
            h.write_u64(ev.seq);
            hash_str(&mut h, ev.kind.as_str());
            hash_opt_str(&mut h, ev.patch_id.as_deref());
            hash_opt_u64(&mut h, ev.store_sequence);
            hash_opt_u64(&mut h, ev.tx_id);
            hash_str(&mut h, &ev.details);
        }
        h.write_u64(self.rollback_stack.len() as u64);
        for rb in &self.rollback_stack {
            h.write_bytes(&rb.rollback_plan.rollback_digest_blake3);
        }
        self.state_digest_blake3 = h.finalize();
    }
}

impl PieParticipant for ModSandboxAttestationDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_SANDBOX_ATTESTATION_DELTA_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(PieHostSnapshot {
            active_asset: self.active_asset.clone(),
            active_store: self.active_store.clone(),
            active_patch_id: self.active_patch_id.clone(),
            active_store_sequence: self.active_store_sequence,
            active_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            policy: self.policy.clone(),
            logical_tick: self.logical_tick,
            next_tx_id: self.next_tx_id,
            next_diag_seq: self.next_diag_seq,
            next_event_seq: self.next_event_seq,
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            events: self.events.clone(),
            rollback_stack: self.rollback_stack.clone(),
            state_digest_blake3: self.state_digest_blake3,
        }));
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.as_ref() {
            self.active_asset = saved.active_asset.clone();
            self.active_store = saved.active_store.clone();
            self.active_patch_id = saved.active_patch_id.clone();
            self.active_store_sequence = saved.active_store_sequence;
            self.active_payload_blake3_hex = saved.active_payload_blake3_hex.clone();
            self.active_content_blake3_hex = saved.active_content_blake3_hex.clone();
            self.policy = saved.policy.clone();
            self.logical_tick = saved.logical_tick;
            self.next_tx_id = saved.next_tx_id;
            self.next_diag_seq = saved.next_diag_seq;
            self.next_event_seq = saved.next_event_seq;
            self.history = saved.history.clone();
            self.diagnostics = saved.diagnostics.clone();
            self.events = saved.events.clone();
            self.rollback_stack = saved.rollback_stack.clone();
            self.record_event(
                ModSandboxAttestationEventKind::PieReset,
                self.active_patch_id.clone(),
                self.active_store_sequence,
                None,
                String::from("reset PIE sandbox attestation state to captured host snapshot"),
            );
            self.recompute_state_digest();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            let saved = *saved;
            self.active_asset = saved.active_asset;
            self.active_store = saved.active_store;
            self.active_patch_id = saved.active_patch_id;
            self.active_store_sequence = saved.active_store_sequence;
            self.active_payload_blake3_hex = saved.active_payload_blake3_hex;
            self.active_content_blake3_hex = saved.active_content_blake3_hex;
            self.policy = saved.policy;
            self.logical_tick = saved.logical_tick;
            self.next_tx_id = saved.next_tx_id;
            self.next_diag_seq = saved.next_diag_seq;
            self.next_event_seq = saved.next_event_seq;
            self.history = saved.history;
            self.diagnostics = saved.diagnostics;
            self.events = saved.events;
            self.rollback_stack = saved.rollback_stack;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }
}

// ============================================================================
// 资产层 <-> 持久化层同构转换辅助函数
// ============================================================================

const fn asset_trust_tier_to_store(
    tier: ModSandboxTrustTier,
) -> ModSandboxAttestationDeltaTrustTier {
    match tier {
        ModSandboxTrustTier::Untrusted => ModSandboxAttestationDeltaTrustTier::Untrusted,
        ModSandboxTrustTier::Community => ModSandboxAttestationDeltaTrustTier::Community,
        ModSandboxTrustTier::Verified => ModSandboxAttestationDeltaTrustTier::Verified,
        ModSandboxTrustTier::Official => ModSandboxAttestationDeltaTrustTier::Official,
        ModSandboxTrustTier::CoreSystem => ModSandboxAttestationDeltaTrustTier::CoreSystem,
    }
}

const fn store_trust_tier_to_asset(
    tier: ModSandboxAttestationDeltaTrustTier,
) -> ModSandboxTrustTier {
    match tier {
        ModSandboxAttestationDeltaTrustTier::Untrusted => ModSandboxTrustTier::Untrusted,
        ModSandboxAttestationDeltaTrustTier::Community => ModSandboxTrustTier::Community,
        ModSandboxAttestationDeltaTrustTier::Verified => ModSandboxTrustTier::Verified,
        ModSandboxAttestationDeltaTrustTier::Official => ModSandboxTrustTier::Official,
        ModSandboxAttestationDeltaTrustTier::CoreSystem => ModSandboxTrustTier::CoreSystem,
    }
}

const fn asset_trust_tier_to_str(tier: ModSandboxTrustTier) -> &'static str {
    match tier {
        ModSandboxTrustTier::Untrusted => "untrusted",
        ModSandboxTrustTier::Community => "community",
        ModSandboxTrustTier::Verified => "verified",
        ModSandboxTrustTier::Official => "official",
        ModSandboxTrustTier::CoreSystem => "core_system",
    }
}

const fn asset_sig_policy_to_store(
    policy: ModSandboxSignaturePolicy,
) -> ModSandboxAttestationDeltaSignaturePolicy {
    match policy {
        ModSandboxSignaturePolicy::DigestOnly => {
            ModSandboxAttestationDeltaSignaturePolicy::DigestOnly
        }
        ModSandboxSignaturePolicy::Ed25519 => ModSandboxAttestationDeltaSignaturePolicy::Ed25519,
        ModSandboxSignaturePolicy::Ed25519MultiSig => {
            ModSandboxAttestationDeltaSignaturePolicy::Ed25519MultiSig
        }
        ModSandboxSignaturePolicy::HardwareRooted => {
            ModSandboxAttestationDeltaSignaturePolicy::HardwareRooted
        }
    }
}

const fn store_sig_policy_to_asset(
    policy: ModSandboxAttestationDeltaSignaturePolicy,
) -> ModSandboxSignaturePolicy {
    match policy {
        ModSandboxAttestationDeltaSignaturePolicy::DigestOnly => {
            ModSandboxSignaturePolicy::DigestOnly
        }
        ModSandboxAttestationDeltaSignaturePolicy::Ed25519 => ModSandboxSignaturePolicy::Ed25519,
        ModSandboxAttestationDeltaSignaturePolicy::Ed25519MultiSig => {
            ModSandboxSignaturePolicy::Ed25519MultiSig
        }
        ModSandboxAttestationDeltaSignaturePolicy::HardwareRooted => {
            ModSandboxSignaturePolicy::HardwareRooted
        }
    }
}

const fn asset_revocation_kind_to_store(
    kind: ModSandboxRevocationTargetKind,
) -> ModSandboxAttestationDeltaRevocationTargetKind {
    match kind {
        ModSandboxRevocationTargetKind::AttestationDigest => {
            ModSandboxAttestationDeltaRevocationTargetKind::AttestationDigest
        }
        ModSandboxRevocationTargetKind::PackageDigest => {
            ModSandboxAttestationDeltaRevocationTargetKind::PackageDigest
        }
        ModSandboxRevocationTargetKind::ModId => {
            ModSandboxAttestationDeltaRevocationTargetKind::ModId
        }
        ModSandboxRevocationTargetKind::IssuerId => {
            ModSandboxAttestationDeltaRevocationTargetKind::IssuerId
        }
    }
}

const fn store_revocation_kind_to_asset(
    kind: ModSandboxAttestationDeltaRevocationTargetKind,
) -> ModSandboxRevocationTargetKind {
    match kind {
        ModSandboxAttestationDeltaRevocationTargetKind::AttestationDigest => {
            ModSandboxRevocationTargetKind::AttestationDigest
        }
        ModSandboxAttestationDeltaRevocationTargetKind::PackageDigest => {
            ModSandboxRevocationTargetKind::PackageDigest
        }
        ModSandboxAttestationDeltaRevocationTargetKind::ModId => {
            ModSandboxRevocationTargetKind::ModId
        }
        ModSandboxAttestationDeltaRevocationTargetKind::IssuerId => {
            ModSandboxRevocationTargetKind::IssuerId
        }
    }
}

const fn asset_revocation_severity_to_store(
    severity: ModSandboxRevocationSeverity,
) -> ModSandboxAttestationDeltaRevocationSeverity {
    match severity {
        ModSandboxRevocationSeverity::Advisory => {
            ModSandboxAttestationDeltaRevocationSeverity::Advisory
        }
        ModSandboxRevocationSeverity::High => ModSandboxAttestationDeltaRevocationSeverity::High,
        ModSandboxRevocationSeverity::Critical => {
            ModSandboxAttestationDeltaRevocationSeverity::Critical
        }
    }
}

const fn store_revocation_severity_to_asset(
    severity: ModSandboxAttestationDeltaRevocationSeverity,
) -> ModSandboxRevocationSeverity {
    match severity {
        ModSandboxAttestationDeltaRevocationSeverity::Advisory => {
            ModSandboxRevocationSeverity::Advisory
        }
        ModSandboxAttestationDeltaRevocationSeverity::High => ModSandboxRevocationSeverity::High,
        ModSandboxAttestationDeltaRevocationSeverity::Critical => {
            ModSandboxRevocationSeverity::Critical
        }
    }
}

fn asset_baseline_to_store_baseline(
    asset: &ModSandboxTrustBaselineSnapshot,
) -> Result<ModSandboxAttestationBaselineSnapshot, ModSandboxAttestationBridgeError> {
    let mut trust_anchors = BTreeMap::new();
    for (id, anchor) in &asset.trust_anchors {
        let max_chain_depth = u8::try_from(anchor.max_chain_depth).map_err(|_| {
            ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                "anchor {id} max_chain_depth={} exceeds u8::MAX",
                anchor.max_chain_depth
            ))
        })?;
        trust_anchors.insert(
            id.clone(),
            ModSandboxAttestationDeltaTrustAnchor {
                anchor_id: anchor.anchor_id.clone(),
                issuer_id: anchor.issuer_id.clone(),
                public_key_digest_blake3_hex: hash_to_hex(&anchor.public_key_digest_blake3),
                trust_tier: asset_trust_tier_to_store(anchor.trust_tier),
                signature_policy: asset_sig_policy_to_store(anchor.signature_policy),
                max_chain_depth,
                lock_policy: if anchor.protected_core {
                    ModSandboxAttestationDeltaLockPolicy::Protected
                } else {
                    ModSandboxAttestationDeltaLockPolicy::Unlocked
                },
                allowed_mod_prefixes: anchor.allowed_mod_prefixes.clone(),
                notes: String::new(),
            },
        );
    }

    let mut attestations = BTreeMap::new();
    for (mod_id, rec) in &asset.attestation_records {
        attestations.insert(
            mod_id.as_str().to_owned(),
            ModSandboxAttestationDeltaRecord {
                mod_id: rec.mod_id.as_str().to_owned(),
                issuer_id: rec.issuer_id.clone(),
                anchor_id: rec.anchor_id.clone(),
                attestation_digest_blake3_hex: hash_to_hex(&rec.attestation_digest_blake3),
                package_digest_blake3_hex: hash_to_hex(&rec.package_digest_blake3),
                policy_digest_blake3_hex: hash_to_hex(&rec.policy_digest_blake3),
                issued_epoch: rec.issued_epoch,
                valid_until_epoch: rec.valid_until_epoch,
                trust_tier: asset_trust_tier_to_store(rec.trust_tier),
                signature_policy: asset_sig_policy_to_store(rec.signature_policy),
                lock_policy: if rec.protected_core {
                    ModSandboxAttestationDeltaLockPolicy::Protected
                } else {
                    ModSandboxAttestationDeltaLockPolicy::Unlocked
                },
                notes: String::new(),
            },
        );
    }

    let mut revocations = BTreeMap::new();
    for (key, entry) in &asset.revocations {
        let store_key = ModSandboxAttestationDeltaRevocationKey {
            kind: asset_revocation_kind_to_store(key.kind),
            target: key.target.clone(),
        };
        let canonical = store_key.canonical_key();
        revocations.insert(
            canonical,
            ModSandboxAttestationDeltaRevocationEntry {
                key: store_key,
                severity: asset_revocation_severity_to_store(entry.severity),
                revoked_at_epoch: entry.revoked_at_epoch,
                reason: entry.reason.clone(),
            },
        );
    }

    ModSandboxAttestationBaselineSnapshot::new(
        asset.baseline_id.clone(),
        asset.baseline_sequence,
        asset_trust_tier_to_store(asset.minimum_trust_tier),
        trust_anchors,
        attestations,
        revocations,
    )
    .map_err(|err| ModSandboxAttestationBridgeError::BaselineMismatch(err.to_string()))
}

fn store_baseline_to_asset_baseline(
    store: &ModSandboxAttestationBaselineSnapshot,
) -> Result<ModSandboxTrustBaselineSnapshot, ModSandboxAttestationBridgeError> {
    let mut builder = ModSandboxTrustBaselineSnapshot::builder()
        .with_baseline_id(store.baseline_id.clone())
        .with_baseline_sequence(store.sequence)
        .with_minimum_trust_tier(store_trust_tier_to_asset(store.minimum_trust_tier));

    for anchor in store.trust_anchors.values() {
        let public_key_digest_blake3 = hex_to_hash(&anchor.public_key_digest_blake3_hex)
            .ok_or_else(|| {
                ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                    "invalid anchor {} public_key_digest_blake3_hex",
                    anchor.anchor_id
                ))
            })?;
        builder = builder.add_trust_anchor(ModSandboxTrustAnchor {
            anchor_id: anchor.anchor_id.clone(),
            issuer_id: anchor.issuer_id.clone(),
            public_key_digest_blake3,
            trust_tier: store_trust_tier_to_asset(anchor.trust_tier),
            signature_policy: store_sig_policy_to_asset(anchor.signature_policy),
            max_chain_depth: u32::from(anchor.max_chain_depth),
            protected_core: anchor.lock_policy != ModSandboxAttestationDeltaLockPolicy::Unlocked,
            allowed_mod_prefixes: anchor.allowed_mod_prefixes.clone(),
        });
    }

    for rec in store.attestations.values() {
        let mod_id = ModId::parse(&rec.mod_id).map_err(|err| {
            ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                "invalid mod_id {}: {err}",
                rec.mod_id
            ))
        })?;
        let attestation_digest_blake3 = hex_to_hash(&rec.attestation_digest_blake3_hex)
            .ok_or_else(|| {
                ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                    "invalid attestation digest hex for {}",
                    rec.mod_id
                ))
            })?;
        let package_digest_blake3 =
            hex_to_hash(&rec.package_digest_blake3_hex).ok_or_else(|| {
                ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                    "invalid package digest hex for {}",
                    rec.mod_id
                ))
            })?;
        let policy_digest_blake3 = hex_to_hash(&rec.policy_digest_blake3_hex).ok_or_else(|| {
            ModSandboxAttestationBridgeError::BaselineMismatch(format!(
                "invalid policy digest hex for {}",
                rec.mod_id
            ))
        })?;
        builder = builder.add_attestation_record(ModSandboxAttestationRecord {
            mod_id,
            issuer_id: rec.issuer_id.clone(),
            anchor_id: rec.anchor_id.clone(),
            attestation_digest_blake3,
            package_digest_blake3,
            policy_digest_blake3,
            issued_epoch: rec.issued_epoch,
            valid_until_epoch: rec.valid_until_epoch,
            trust_tier: store_trust_tier_to_asset(rec.trust_tier),
            signature_policy: store_sig_policy_to_asset(rec.signature_policy),
            protected_core: rec.lock_policy != ModSandboxAttestationDeltaLockPolicy::Unlocked,
        });
    }

    for entry in store.revocations.values() {
        builder = builder.add_revocation(
            ModSandboxRevocationKey {
                kind: store_revocation_kind_to_asset(entry.key.kind),
                target: entry.key.target.clone(),
            },
            ModSandboxRevocationEntry {
                severity: store_revocation_severity_to_asset(entry.severity),
                revoked_at_epoch: entry.revoked_at_epoch,
                reason: entry.reason.clone(),
            },
        );
    }

    Ok(builder.build()?)
}

fn build_store_snapshot_from_baselines(
    base: &ModSandboxAttestationBaselineSnapshot,
    target: &ModSandboxAttestationBaselineSnapshot,
    patch_id: &str,
    sequence: u64,
    logical_timestamp_ticks: u64,
    notes: &str,
) -> Result<ModSandboxAttestationDeltaPatchSnapshot, ModSandboxAttestationBridgeError> {
    let mut anchor_deltas = BTreeMap::new();
    let all_anchor_ids: BTreeSet<&String> = base
        .trust_anchors
        .keys()
        .chain(target.trust_anchors.keys())
        .collect();
    for id in all_anchor_ids {
        match (base.trust_anchors.get(id), target.trust_anchors.get(id)) {
            (None, Some(after)) => {
                anchor_deltas.insert(
                    id.clone(),
                    ModSandboxAttestationDeltaTrustAnchorDelta {
                        anchor_id: id.clone(),
                        op: StoreDeltaOpKind::Add,
                        before_anchor: None,
                        after_anchor: Some(after.clone()),
                        reason: String::from("runtime bridge hot-swap add anchor"),
                    },
                );
            }
            (Some(before), None) => {
                anchor_deltas.insert(
                    id.clone(),
                    ModSandboxAttestationDeltaTrustAnchorDelta {
                        anchor_id: id.clone(),
                        op: StoreDeltaOpKind::Remove,
                        before_anchor: Some(before.clone()),
                        after_anchor: None,
                        reason: String::from("runtime bridge hot-swap remove anchor"),
                    },
                );
            }
            (Some(before), Some(after)) if before != after => {
                anchor_deltas.insert(
                    id.clone(),
                    ModSandboxAttestationDeltaTrustAnchorDelta {
                        anchor_id: id.clone(),
                        op: StoreDeltaOpKind::Update,
                        before_anchor: Some(before.clone()),
                        after_anchor: Some(after.clone()),
                        reason: String::from("runtime bridge hot-swap update anchor"),
                    },
                );
            }
            _ => {}
        }
    }

    let mut attestation_deltas = BTreeMap::new();
    let all_mod_ids: BTreeSet<&String> = base
        .attestations
        .keys()
        .chain(target.attestations.keys())
        .collect();
    for id in all_mod_ids {
        match (base.attestations.get(id), target.attestations.get(id)) {
            (None, Some(after)) => {
                attestation_deltas.insert(
                    id.clone(),
                    ModSandboxAttestationDeltaRecordDelta {
                        mod_id: id.clone(),
                        op: StoreDeltaOpKind::Add,
                        before_record: None,
                        after_record: Some(after.clone()),
                        reason: String::from("runtime bridge hot-swap add attestation"),
                    },
                );
            }
            (Some(before), None) => {
                attestation_deltas.insert(
                    id.clone(),
                    ModSandboxAttestationDeltaRecordDelta {
                        mod_id: id.clone(),
                        op: StoreDeltaOpKind::Remove,
                        before_record: Some(before.clone()),
                        after_record: None,
                        reason: String::from("runtime bridge hot-swap remove attestation"),
                    },
                );
            }
            (Some(before), Some(after)) if before != after => {
                attestation_deltas.insert(
                    id.clone(),
                    ModSandboxAttestationDeltaRecordDelta {
                        mod_id: id.clone(),
                        op: StoreDeltaOpKind::Update,
                        before_record: Some(before.clone()),
                        after_record: Some(after.clone()),
                        reason: String::from("runtime bridge hot-swap update attestation"),
                    },
                );
            }
            _ => {}
        }
    }

    let mut revocation_deltas = BTreeMap::new();
    let all_rev_keys: BTreeSet<&String> = base
        .revocations
        .keys()
        .chain(target.revocations.keys())
        .collect();
    for key in all_rev_keys {
        match (base.revocations.get(key), target.revocations.get(key)) {
            (None, Some(after)) => {
                revocation_deltas.insert(
                    key.clone(),
                    ModSandboxAttestationDeltaRevocationDelta {
                        revocation_key: key.clone(),
                        op: StoreDeltaOpKind::Add,
                        before_entry: None,
                        after_entry: Some(after.clone()),
                        reason: String::from("runtime bridge hot-swap add revocation"),
                    },
                );
            }
            (Some(before), None) => {
                revocation_deltas.insert(
                    key.clone(),
                    ModSandboxAttestationDeltaRevocationDelta {
                        revocation_key: key.clone(),
                        op: StoreDeltaOpKind::Remove,
                        before_entry: Some(before.clone()),
                        after_entry: None,
                        reason: String::from("runtime bridge hot-swap remove revocation"),
                    },
                );
            }
            (Some(before), Some(after)) if before != after => {
                revocation_deltas.insert(
                    key.clone(),
                    ModSandboxAttestationDeltaRevocationDelta {
                        revocation_key: key.clone(),
                        op: StoreDeltaOpKind::Update,
                        before_entry: Some(before.clone()),
                        after_entry: Some(after.clone()),
                        reason: String::from("runtime bridge hot-swap update revocation"),
                    },
                );
            }
            _ => {}
        }
    }

    ModSandboxAttestationDeltaPatchSnapshot::build(ModSandboxAttestationDeltaPatchBuildParams {
        patch_id: patch_id.to_owned(),
        sequence,
        logical_timestamp_ticks,
        base_baseline_id: base.baseline_id.clone(),
        base_baseline_sequence: base.sequence,
        base_baseline_blake3_hex: base.baseline_blake3_hex.clone(),
        base_minimum_trust_tier: base.minimum_trust_tier,
        target_baseline_sequence: target.sequence,
        target_minimum_trust_tier: target.minimum_trust_tier,
        anchor_deltas,
        attestation_deltas,
        revocation_deltas,
        preflight_audit: ModSandboxAttestationDeltaPreflightAudit::default(),
        notes: notes.to_owned(),
    })
    .map_err(|err| ModSandboxAttestationBridgeError::StoreError {
        operation: "build_store_snapshot",
        message: err.to_string(),
    })
}

// ============================================================================
// 确定性哈希辅助函数
// ============================================================================

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    h.write_u64(s.len() as u64);
    h.write_bytes(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, opt: Option<&str>) {
    match opt {
        Some(s) => {
            h.write_bytes(&[1]);
            hash_str(h, s);
        }
        None => h.write_bytes(&[0]),
    }
}

fn hash_opt_u64(h: &mut Blake3Hasher, opt: Option<u64>) {
    match opt {
        Some(v) => {
            h.write_bytes(&[1]);
            h.write_u64(v);
        }
        None => h.write_bytes(&[0]),
    }
}

fn hash_string_set(h: &mut Blake3Hasher, set: &BTreeSet<String>) {
    h.write_u64(set.len() as u64);
    for item in set {
        hash_str(h, item);
    }
}

fn hash_policy(h: &mut Blake3Hasher, policy: &ModSandboxAttestationDeltaRuntimePolicy) {
    hash_str(h, policy.audit_gate_policy.as_str());
    hash_string_set(h, &policy.protected_anchors);
    hash_string_set(h, &policy.protected_mods);
    hash_string_set(h, &policy.approved_protected_anchors);
    hash_string_set(h, &policy.approved_protected_mods);
    h.write_bytes(&[
        u8::from(policy.allow_protected_core_mutation),
        u8::from(policy.allow_immutable_mutation),
        u8::from(policy.allow_trust_tier_downgrade),
        u8::from(policy.allow_signature_policy_downgrade),
        u8::from(policy.allow_revocation_rollback),
        u8::from(policy.allow_high_risk_revocation_removal),
        u8::from(policy.allow_sequence_regression),
        u8::from(policy.block_persistence_during_pie),
    ]);
    h.write_u32(policy.max_revocation_rollbacks_before_approval);
    h.write_u32(policy.max_downgrades_before_block);
    h.write_u64(policy.max_history_len as u64);
    h.write_u64(policy.max_diagnostics_len as u64);
    h.write_u64(policy.max_events_len as u64);
    h.write_u64(policy.max_rollback_stack_len as u64);
}

// ============================================================================
// 规范 LF RON 与确定性 JSON 编码器 / 严格解析器（零浮点、拒绝未知字段与重复键）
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
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_ron_opt_str(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => {
            out.push_str("Some(");
            write_escaped_str(out, s);
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_ron_opt_u64(out: &mut String, opt: Option<u64>) {
    match opt {
        Some(v) => {
            let _ = write!(out, "Some({v})");
        }
        None => out.push_str("None"),
    }
}

fn write_ron_str_list(out: &mut String, set: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_escaped_str(out, item);
    }
    out.push(']');
}

fn write_snapshot_ron(snap: &ModSandboxAttestationDeltaRuntimeSnapshot, out: &mut String) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    out.push_str("    baseline_id: ");
    write_escaped_str(out, &snap.baseline_id);
    out.push_str(",\n");
    let _ = writeln!(out, "    baseline_sequence: {},", snap.baseline_sequence);
    out.push_str("    minimum_trust_tier: ");
    write_escaped_str(out, &snap.minimum_trust_tier);
    out.push_str(",\n");
    out.push_str("    active_baseline_digest_hex: ");
    write_escaped_str(out, &snap.active_baseline_digest_hex);
    out.push_str(",\n");
    let _ = writeln!(out, "    anchor_count: {},", snap.anchor_count);
    let _ = writeln!(out, "    attestation_count: {},", snap.attestation_count);
    let _ = writeln!(out, "    revocation_count: {},", snap.revocation_count);
    out.push_str("    active_patch_id: ");
    write_ron_opt_str(out, snap.active_patch_id.as_deref());
    out.push_str(",\n");
    out.push_str("    active_store_sequence: ");
    write_ron_opt_u64(out, snap.active_store_sequence);
    out.push_str(",\n");
    out.push_str("    active_payload_blake3_hex: ");
    write_ron_opt_str(out, snap.active_payload_blake3_hex.as_deref());
    out.push_str(",\n");
    out.push_str("    active_content_blake3_hex: ");
    write_ron_opt_str(out, snap.active_content_blake3_hex.as_deref());
    out.push_str(",\n");
    let _ = writeln!(out, "    in_pie_session: {},", snap.in_pie_session);
    let _ = writeln!(out, "    logical_tick: {},", snap.logical_tick);
    let _ = writeln!(out, "    next_tx_id: {},", snap.next_tx_id);
    let _ = writeln!(out, "    next_diag_seq: {},", snap.next_diag_seq);
    let _ = writeln!(out, "    next_event_seq: {},", snap.next_event_seq);
    let _ = writeln!(
        out,
        "    rollback_stack_depth: {},",
        snap.rollback_stack_depth
    );
    out.push_str("    runtime_state_digest_hex: ");
    write_escaped_str(out, &snap.runtime_state_digest_hex);
    out.push_str(",\n");

    // policy
    out.push_str("    policy: (\n");
    out.push_str("        audit_gate_policy: ");
    write_escaped_str(out, snap.policy.audit_gate_policy.as_str());
    out.push_str(",\n");
    out.push_str("        protected_anchors: ");
    write_ron_str_list(out, &snap.policy.protected_anchors);
    out.push_str(",\n");
    out.push_str("        protected_mods: ");
    write_ron_str_list(out, &snap.policy.protected_mods);
    out.push_str(",\n");
    out.push_str("        approved_protected_anchors: ");
    write_ron_str_list(out, &snap.policy.approved_protected_anchors);
    out.push_str(",\n");
    out.push_str("        approved_protected_mods: ");
    write_ron_str_list(out, &snap.policy.approved_protected_mods);
    out.push_str(",\n");
    let _ = writeln!(
        out,
        "        allow_protected_core_mutation: {},",
        snap.policy.allow_protected_core_mutation
    );
    let _ = writeln!(
        out,
        "        allow_immutable_mutation: {},",
        snap.policy.allow_immutable_mutation
    );
    let _ = writeln!(
        out,
        "        allow_trust_tier_downgrade: {},",
        snap.policy.allow_trust_tier_downgrade
    );
    let _ = writeln!(
        out,
        "        allow_signature_policy_downgrade: {},",
        snap.policy.allow_signature_policy_downgrade
    );
    let _ = writeln!(
        out,
        "        allow_revocation_rollback: {},",
        snap.policy.allow_revocation_rollback
    );
    let _ = writeln!(
        out,
        "        allow_high_risk_revocation_removal: {},",
        snap.policy.allow_high_risk_revocation_removal
    );
    let _ = writeln!(
        out,
        "        allow_sequence_regression: {},",
        snap.policy.allow_sequence_regression
    );
    let _ = writeln!(
        out,
        "        max_revocation_rollbacks_before_approval: {},",
        snap.policy.max_revocation_rollbacks_before_approval
    );
    let _ = writeln!(
        out,
        "        max_downgrades_before_block: {},",
        snap.policy.max_downgrades_before_block
    );
    let _ = writeln!(
        out,
        "        block_persistence_during_pie: {},",
        snap.policy.block_persistence_during_pie
    );
    let _ = writeln!(
        out,
        "        max_history_len: {},",
        snap.policy.max_history_len
    );
    let _ = writeln!(
        out,
        "        max_diagnostics_len: {},",
        snap.policy.max_diagnostics_len
    );
    let _ = writeln!(
        out,
        "        max_events_len: {},",
        snap.policy.max_events_len
    );
    let _ = writeln!(
        out,
        "        max_rollback_stack_len: {},",
        snap.policy.max_rollback_stack_len
    );
    out.push_str("    ),\n");

    // history
    out.push_str("    history: [\n");
    for tx in &snap.history {
        out.push_str("        (\n");
        let _ = writeln!(out, "            tx_id: {},", tx.tx_id);
        let _ = writeln!(out, "            logical_tick: {},", tx.logical_tick);
        out.push_str("            patch_id: ");
        write_escaped_str(out, &tx.patch_id);
        out.push_str(",\n");
        out.push_str("            store_sequence: ");
        write_ron_opt_u64(out, tx.store_sequence);
        out.push_str(",\n");
        out.push_str("            status: ");
        write_escaped_str(out, tx.status.as_str());
        out.push_str(",\n");
        out.push_str("            pre_baseline_digest_hex: ");
        write_escaped_str(out, &tx.pre_baseline_digest_hex);
        out.push_str(",\n");
        out.push_str("            post_baseline_digest_hex: ");
        write_escaped_str(out, &tx.post_baseline_digest_hex);
        out.push_str(",\n");
        out.push_str("            patch_digest_hex: ");
        write_ron_opt_str(out, tx.patch_digest_hex.as_deref());
        out.push_str(",\n");
        out.push_str("            payload_blake3_hex: ");
        write_ron_opt_str(out, tx.payload_blake3_hex.as_deref());
        out.push_str(",\n");
        out.push_str("            content_blake3_hex: ");
        write_ron_opt_str(out, tx.content_blake3_hex.as_deref());
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "            persisted_to_store: {},",
            tx.persisted_to_store
        );
        let _ = writeln!(out, "            in_pie_session: {},", tx.in_pie_session);
        let _ = writeln!(out, "            delta_count: {},", tx.delta_count);
        out.push_str("            summary: ");
        write_escaped_str(out, &tx.summary);
        out.push_str(",\n");
        out.push_str("            tx_digest_hex: ");
        write_escaped_str(out, &tx.tx_digest_hex);
        out.push_str(",\n");
        out.push_str("        ),\n");
    }
    out.push_str("    ],\n");

    // diagnostics
    out.push_str("    diagnostics: [\n");
    for diag in &snap.diagnostics {
        out.push_str("        (\n");
        let _ = writeln!(out, "            seq: {},", diag.seq);
        let _ = writeln!(out, "            logical_tick: {},", diag.logical_tick);
        out.push_str("            severity: ");
        write_escaped_str(out, diag.severity.as_str());
        out.push_str(",\n");
        out.push_str("            code: ");
        write_escaped_str(out, diag.code.as_str());
        out.push_str(",\n");
        out.push_str("            target_id: ");
        write_escaped_str(out, &diag.target_id);
        out.push_str(",\n");
        out.push_str("            message: ");
        write_escaped_str(out, &diag.message);
        out.push_str(",\n");
        out.push_str("        ),\n");
    }
    out.push_str("    ],\n");

    // events
    out.push_str("    events: [\n");
    for ev in &snap.events {
        out.push_str("        (\n");
        let _ = writeln!(out, "            seq: {},", ev.seq);
        let _ = writeln!(out, "            logical_tick: {},", ev.logical_tick);
        out.push_str("            kind: ");
        write_escaped_str(out, ev.kind.as_str());
        out.push_str(",\n");
        out.push_str("            patch_id: ");
        write_ron_opt_str(out, ev.patch_id.as_deref());
        out.push_str(",\n");
        out.push_str("            store_sequence: ");
        write_ron_opt_u64(out, ev.store_sequence);
        out.push_str(",\n");
        out.push_str("            tx_id: ");
        write_ron_opt_u64(out, ev.tx_id);
        out.push_str(",\n");
        out.push_str("            details: ");
        write_escaped_str(out, &ev.details);
        out.push_str(",\n");
        out.push_str("        ),\n");
    }
    out.push_str("    ],\n");

    out.push_str("    snapshot_digest_hex: ");
    write_escaped_str(out, &snap.snapshot_digest_hex);
    out.push_str(",\n");
    out.push_str(")\n");
}

struct JsonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
    indent: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String, pretty: bool) -> Self {
        Self {
            out,
            pretty,
            indent: 0,
        }
    }

    fn finish_lf(&mut self) {
        self.out.push('\n');
    }

    fn push_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn begin_object(&mut self) {
        self.out.push('{');
        self.indent += 1;
    }

    fn end_object(&mut self, non_empty: bool) {
        self.indent -= 1;
        if self.pretty && non_empty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push('}');
    }

    fn begin_array(&mut self) {
        self.out.push('[');
        self.indent += 1;
    }

    fn end_array(&mut self, non_empty: bool) {
        self.indent -= 1;
        if self.pretty && non_empty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push(']');
    }

    fn field(&mut self, first: &mut bool, key: &str) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        write_escaped_str(self.out, key);
        if self.pretty {
            self.out.push_str(": ");
        } else {
            self.out.push(':');
        }
    }

    fn elem(&mut self, first: &mut bool) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
    }

    fn write_str(&mut self, s: &str) {
        write_escaped_str(self.out, s);
    }

    fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(s) => write_escaped_str(self.out, s),
            None => self.out.push_str("null"),
        }
    }

    fn write_u64(&mut self, v: u64) {
        let _ = write!(self.out, "{v}");
    }

    fn write_opt_u64(&mut self, opt: Option<u64>) {
        match opt {
            Some(v) => self.write_u64(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, b: bool) {
        self.out.push_str(if b { "true" } else { "false" });
    }

    fn write_str_set(&mut self, set: &BTreeSet<String>) {
        self.begin_array();
        let mut first = true;
        for item in set {
            self.elem(&mut first);
            self.write_str(item);
        }
        self.end_array(!set.is_empty());
    }
}

fn write_snapshot_json(snap: &ModSandboxAttestationDeltaRuntimeSnapshot, w: &mut JsonWriter<'_>) {
    w.begin_object();
    let mut first = true;
    w.field(&mut first, "schema_version");
    w.write_u64(u64::from(snap.schema_version));
    w.field(&mut first, "baseline_id");
    w.write_str(&snap.baseline_id);
    w.field(&mut first, "baseline_sequence");
    w.write_u64(snap.baseline_sequence);
    w.field(&mut first, "minimum_trust_tier");
    w.write_str(&snap.minimum_trust_tier);
    w.field(&mut first, "active_baseline_digest_hex");
    w.write_str(&snap.active_baseline_digest_hex);
    w.field(&mut first, "anchor_count");
    w.write_u64(u64::from(snap.anchor_count));
    w.field(&mut first, "attestation_count");
    w.write_u64(u64::from(snap.attestation_count));
    w.field(&mut first, "revocation_count");
    w.write_u64(u64::from(snap.revocation_count));
    w.field(&mut first, "active_patch_id");
    w.write_opt_str(snap.active_patch_id.as_deref());
    w.field(&mut first, "active_store_sequence");
    w.write_opt_u64(snap.active_store_sequence);
    w.field(&mut first, "active_payload_blake3_hex");
    w.write_opt_str(snap.active_payload_blake3_hex.as_deref());
    w.field(&mut first, "active_content_blake3_hex");
    w.write_opt_str(snap.active_content_blake3_hex.as_deref());
    w.field(&mut first, "in_pie_session");
    w.write_bool(snap.in_pie_session);
    w.field(&mut first, "logical_tick");
    w.write_u64(snap.logical_tick);
    w.field(&mut first, "next_tx_id");
    w.write_u64(snap.next_tx_id);
    w.field(&mut first, "next_diag_seq");
    w.write_u64(snap.next_diag_seq);
    w.field(&mut first, "next_event_seq");
    w.write_u64(snap.next_event_seq);
    w.field(&mut first, "rollback_stack_depth");
    w.write_u64(u64::from(snap.rollback_stack_depth));
    w.field(&mut first, "runtime_state_digest_hex");
    w.write_str(&snap.runtime_state_digest_hex);

    w.field(&mut first, "policy");
    w.begin_object();
    let mut pf = true;
    w.field(&mut pf, "audit_gate_policy");
    w.write_str(snap.policy.audit_gate_policy.as_str());
    w.field(&mut pf, "protected_anchors");
    w.write_str_set(&snap.policy.protected_anchors);
    w.field(&mut pf, "protected_mods");
    w.write_str_set(&snap.policy.protected_mods);
    w.field(&mut pf, "approved_protected_anchors");
    w.write_str_set(&snap.policy.approved_protected_anchors);
    w.field(&mut pf, "approved_protected_mods");
    w.write_str_set(&snap.policy.approved_protected_mods);
    w.field(&mut pf, "allow_protected_core_mutation");
    w.write_bool(snap.policy.allow_protected_core_mutation);
    w.field(&mut pf, "allow_immutable_mutation");
    w.write_bool(snap.policy.allow_immutable_mutation);
    w.field(&mut pf, "allow_trust_tier_downgrade");
    w.write_bool(snap.policy.allow_trust_tier_downgrade);
    w.field(&mut pf, "allow_signature_policy_downgrade");
    w.write_bool(snap.policy.allow_signature_policy_downgrade);
    w.field(&mut pf, "allow_revocation_rollback");
    w.write_bool(snap.policy.allow_revocation_rollback);
    w.field(&mut pf, "allow_high_risk_revocation_removal");
    w.write_bool(snap.policy.allow_high_risk_revocation_removal);
    w.field(&mut pf, "allow_sequence_regression");
    w.write_bool(snap.policy.allow_sequence_regression);
    w.field(&mut pf, "max_revocation_rollbacks_before_approval");
    w.write_u64(u64::from(
        snap.policy.max_revocation_rollbacks_before_approval,
    ));
    w.field(&mut pf, "max_downgrades_before_block");
    w.write_u64(u64::from(snap.policy.max_downgrades_before_block));
    w.field(&mut pf, "block_persistence_during_pie");
    w.write_bool(snap.policy.block_persistence_during_pie);
    w.field(&mut pf, "max_history_len");
    w.write_u64(snap.policy.max_history_len as u64);
    w.field(&mut pf, "max_diagnostics_len");
    w.write_u64(snap.policy.max_diagnostics_len as u64);
    w.field(&mut pf, "max_events_len");
    w.write_u64(snap.policy.max_events_len as u64);
    w.field(&mut pf, "max_rollback_stack_len");
    w.write_u64(snap.policy.max_rollback_stack_len as u64);
    w.end_object(true);

    w.field(&mut first, "history");
    w.begin_array();
    let mut hf = true;
    for tx in &snap.history {
        w.elem(&mut hf);
        w.begin_object();
        let mut tf = true;
        w.field(&mut tf, "tx_id");
        w.write_u64(tx.tx_id);
        w.field(&mut tf, "logical_tick");
        w.write_u64(tx.logical_tick);
        w.field(&mut tf, "patch_id");
        w.write_str(&tx.patch_id);
        w.field(&mut tf, "store_sequence");
        w.write_opt_u64(tx.store_sequence);
        w.field(&mut tf, "status");
        w.write_str(tx.status.as_str());
        w.field(&mut tf, "pre_baseline_digest_hex");
        w.write_str(&tx.pre_baseline_digest_hex);
        w.field(&mut tf, "post_baseline_digest_hex");
        w.write_str(&tx.post_baseline_digest_hex);
        w.field(&mut tf, "patch_digest_hex");
        w.write_opt_str(tx.patch_digest_hex.as_deref());
        w.field(&mut tf, "payload_blake3_hex");
        w.write_opt_str(tx.payload_blake3_hex.as_deref());
        w.field(&mut tf, "content_blake3_hex");
        w.write_opt_str(tx.content_blake3_hex.as_deref());
        w.field(&mut tf, "persisted_to_store");
        w.write_bool(tx.persisted_to_store);
        w.field(&mut tf, "in_pie_session");
        w.write_bool(tx.in_pie_session);
        w.field(&mut tf, "delta_count");
        w.write_u64(u64::from(tx.delta_count));
        w.field(&mut tf, "summary");
        w.write_str(&tx.summary);
        w.field(&mut tf, "tx_digest_hex");
        w.write_str(&tx.tx_digest_hex);
        w.end_object(true);
    }
    w.end_array(!snap.history.is_empty());

    w.field(&mut first, "diagnostics");
    w.begin_array();
    let mut df = true;
    for diag in &snap.diagnostics {
        w.elem(&mut df);
        w.begin_object();
        let mut ef = true;
        w.field(&mut ef, "seq");
        w.write_u64(diag.seq);
        w.field(&mut ef, "logical_tick");
        w.write_u64(diag.logical_tick);
        w.field(&mut ef, "severity");
        w.write_str(diag.severity.as_str());
        w.field(&mut ef, "code");
        w.write_str(diag.code.as_str());
        w.field(&mut ef, "target_id");
        w.write_str(&diag.target_id);
        w.field(&mut ef, "message");
        w.write_str(&diag.message);
        w.end_object(true);
    }
    w.end_array(!snap.diagnostics.is_empty());

    w.field(&mut first, "events");
    w.begin_array();
    let mut evf = true;
    for ev in &snap.events {
        w.elem(&mut evf);
        w.begin_object();
        let mut ff = true;
        w.field(&mut ff, "seq");
        w.write_u64(ev.seq);
        w.field(&mut ff, "logical_tick");
        w.write_u64(ev.logical_tick);
        w.field(&mut ff, "kind");
        w.write_str(ev.kind.as_str());
        w.field(&mut ff, "patch_id");
        w.write_opt_str(ev.patch_id.as_deref());
        w.field(&mut ff, "store_sequence");
        w.write_opt_u64(ev.store_sequence);
        w.field(&mut ff, "tx_id");
        w.write_opt_u64(ev.tx_id);
        w.field(&mut ff, "details");
        w.write_str(&ev.details);
        w.end_object(true);
    }
    w.end_array(!snap.events.is_empty());

    w.field(&mut first, "snapshot_digest_hex");
    w.write_str(&snap.snapshot_digest_hex);
    w.end_object(true);
}

#[derive(Debug)]
enum DocValue {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Array(Vec<DocValue>),
    Object(BTreeMap<String, DocValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn parse_document(&mut self) -> Result<DocValue, String> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("unexpected trailing bytes at offset {}", self.pos));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<DocValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(DocValue::Str),
            Some(b't') => self.expect_lit(b"true").map(|()| DocValue::Bool(true)),
            Some(b'f') => self.expect_lit(b"false").map(|()| DocValue::Bool(false)),
            Some(b'n') => self.expect_lit(b"null").map(|()| DocValue::Null),
            Some(b'0'..=b'9') => self.parse_u64().map(DocValue::U64),
            Some(ch) => Err(format!(
                "unexpected byte '{}' at offset {}",
                ch as char, self.pos
            )),
            None => Err(String::from("unexpected end of JSON input")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!(
                "floating-point literals are forbidden at offset {}",
                self.pos
            ));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("invalid utf8 number: {e}"))?;
        s.parse::<u64>()
            .map_err(|e| format!("invalid u64 `{s}`: {e}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(String::from("unterminated escape sequence"));
                    }
                    let esc = self.bytes[self.pos];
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
                                return Err(String::from("incomplete \\uXXXX escape"));
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|e| format!("invalid unicode escape: {e}"))?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|e| format!("invalid hex in \\u{hex}: {e}"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("invalid unicode scalar U+{code:04X}"))?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => return Err(format!("unsupported escape \\{}", other as char)),
                    }
                }
                c if c < 0x20 => {
                    return Err(format!("unescaped control byte 0x{c:02x} in string"));
                }
                _ => {
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|e| format!("invalid utf8 in string: {e}"))?;
                    let ch = s
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("eof in utf8"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated string literal"))
    }

    fn parse_array(&mut self) -> Result<DocValue, String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(format!("nesting depth exceeds {MAX_PARSE_DEPTH}"));
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(DocValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(DocValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<DocValue, String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(format!("nesting depth exceeds {MAX_PARSE_DEPTH}"));
        }
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(DocValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after key `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate key `{key}` in JSON object"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(DocValue::Object(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn parse_document(&mut self) -> Result<DocValue, String> {
        self.skip_ws();
        let val = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(format!("unexpected trailing bytes at offset {}", self.pos));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            if matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else if self.bytes[self.pos..].starts_with(b"//") {
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<DocValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'(') => self.parse_struct(),
            Some(b'[') => self.parse_list(),
            Some(b'"') => self.parse_string().map(DocValue::Str),
            Some(b'0'..=b'9') => self.parse_u64().map(DocValue::U64),
            Some(b'a'..=b'z' | b'A'..=b'Z' | b'_') => {
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(DocValue::Bool(true)),
                    "false" => Ok(DocValue::Bool(false)),
                    "None" => Ok(DocValue::Null),
                    "Some" => {
                        self.skip_ws();
                        if self.peek() != Some(b'(') {
                            return Err(format!("expected '(' after Some at offset {}", self.pos));
                        }
                        self.pos += 1;
                        let inner = self.parse_value()?;
                        self.skip_ws();
                        if self.peek() != Some(b')') {
                            return Err(format!(
                                "expected ')' after Some(...) at offset {}",
                                self.pos
                            ));
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    other => Err(format!("unexpected RON identifier `{other}`")),
                }
            }
            Some(ch) => Err(format!(
                "unexpected byte '{}' at offset {}",
                ch as char, self.pos
            )),
            None => Err(String::from("unexpected end of RON input")),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_') = self.peek() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|e| format!("invalid utf8 ident: {e}"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(format!(
                "floating-point literals are forbidden at offset {}",
                self.pos
            ));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("invalid utf8 number: {e}"))?;
        s.parse::<u64>()
            .map_err(|e| format!("invalid u64 `{s}`: {e}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        let mut jp = JsonParser {
            bytes: self.bytes,
            pos: self.pos,
            depth: self.depth,
        };
        let s = jp.parse_string()?;
        self.pos = jp.pos;
        Ok(s)
    }

    fn parse_list(&mut self) -> Result<DocValue, String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(format!("nesting depth exceeds {MAX_PARSE_DEPTH}"));
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(DocValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(DocValue::Array(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_struct(&mut self) -> Result<DocValue, String> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(format!("nesting depth exceeds {MAX_PARSE_DEPTH}"));
        }
        self.pos += 1; // '('
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(DocValue::Object(map));
            }
            let key = self.parse_ident()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after field `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate field `{key}` in RON struct"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b')') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(DocValue::Object(map));
                }
                _ => return Err(format!("expected ',' or ')' at offset {}", self.pos)),
            }
        }
    }
}

fn expect_obj<'a>(val: &'a DocValue, ctx: &str) -> Result<&'a BTreeMap<String, DocValue>, String> {
    match val {
        DocValue::Object(map) => Ok(map),
        _ => Err(format!("expected object for {ctx}")),
    }
}

fn check_allowed_keys(
    map: &BTreeMap<String, DocValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in {ctx}"));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, DocValue>,
    key: &str,
    ctx: &str,
) -> Result<&'a DocValue, String> {
    map.get(key)
        .ok_or_else(|| format!("missing required field `{key}` in {ctx}"))
}

fn as_str(val: &DocValue, key: &str) -> Result<String, String> {
    match val {
        DocValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("field `{key}` must be a string")),
    }
}

fn as_opt_str(val: &DocValue, key: &str) -> Result<Option<String>, String> {
    match val {
        DocValue::Null => Ok(None),
        DocValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(format!("field `{key}` must be a string or null/None")),
    }
}

fn as_bool(val: &DocValue, key: &str) -> Result<bool, String> {
    match val {
        DocValue::Bool(b) => Ok(*b),
        _ => Err(format!("field `{key}` must be a bool")),
    }
}

fn as_u64(val: &DocValue, key: &str) -> Result<u64, String> {
    match val {
        DocValue::U64(n) => Ok(*n),
        _ => Err(format!("field `{key}` must be an unsigned integer")),
    }
}

fn as_u32(val: &DocValue, key: &str) -> Result<u32, String> {
    let n = as_u64(val, key)?;
    u32::try_from(n).map_err(|_| format!("field `{key}` value {n} overflows u32"))
}

fn as_usize(val: &DocValue, key: &str) -> Result<usize, String> {
    let n = as_u64(val, key)?;
    usize::try_from(n).map_err(|_| format!("field `{key}` value {n} overflows usize"))
}

fn as_opt_u64(val: &DocValue, key: &str) -> Result<Option<u64>, String> {
    match val {
        DocValue::Null => Ok(None),
        DocValue::U64(n) => Ok(Some(*n)),
        _ => Err(format!("field `{key}` must be an integer or null/None")),
    }
}

fn as_str_set(val: &DocValue, key: &str) -> Result<BTreeSet<String>, String> {
    match val {
        DocValue::Array(items) => {
            let mut set = BTreeSet::new();
            for item in items {
                set.insert(as_str(item, key)?);
            }
            Ok(set)
        }
        _ => Err(format!("field `{key}` must be a string array")),
    }
}

fn decode_policy_value(val: &DocValue) -> Result<ModSandboxAttestationDeltaRuntimePolicy, String> {
    let map = expect_obj(val, "policy")?;
    const ALLOWED: &[&str] = &[
        "audit_gate_policy",
        "protected_anchors",
        "protected_mods",
        "approved_protected_anchors",
        "approved_protected_mods",
        "allow_protected_core_mutation",
        "allow_immutable_mutation",
        "allow_trust_tier_downgrade",
        "allow_signature_policy_downgrade",
        "allow_revocation_rollback",
        "allow_high_risk_revocation_removal",
        "allow_sequence_regression",
        "max_revocation_rollbacks_before_approval",
        "max_downgrades_before_block",
        "block_persistence_during_pie",
        "max_history_len",
        "max_diagnostics_len",
        "max_events_len",
        "max_rollback_stack_len",
    ];
    check_allowed_keys(map, ALLOWED, "policy")?;

    let audit_str = as_str(
        req_field(map, "audit_gate_policy", "policy")?,
        "audit_gate_policy",
    )?;
    let audit_gate_policy = ModSandboxAttestationAuditGatePolicy::parse_str(&audit_str)
        .ok_or_else(|| format!("unknown audit_gate_policy `{audit_str}`"))?;

    Ok(ModSandboxAttestationDeltaRuntimePolicy {
        audit_gate_policy,
        protected_anchors: as_str_set(
            req_field(map, "protected_anchors", "policy")?,
            "protected_anchors",
        )?,
        protected_mods: as_str_set(
            req_field(map, "protected_mods", "policy")?,
            "protected_mods",
        )?,
        approved_protected_anchors: as_str_set(
            req_field(map, "approved_protected_anchors", "policy")?,
            "approved_protected_anchors",
        )?,
        approved_protected_mods: as_str_set(
            req_field(map, "approved_protected_mods", "policy")?,
            "approved_protected_mods",
        )?,
        allow_protected_core_mutation: as_bool(
            req_field(map, "allow_protected_core_mutation", "policy")?,
            "allow_protected_core_mutation",
        )?,
        allow_immutable_mutation: as_bool(
            req_field(map, "allow_immutable_mutation", "policy")?,
            "allow_immutable_mutation",
        )?,
        allow_trust_tier_downgrade: as_bool(
            req_field(map, "allow_trust_tier_downgrade", "policy")?,
            "allow_trust_tier_downgrade",
        )?,
        allow_signature_policy_downgrade: as_bool(
            req_field(map, "allow_signature_policy_downgrade", "policy")?,
            "allow_signature_policy_downgrade",
        )?,
        allow_revocation_rollback: as_bool(
            req_field(map, "allow_revocation_rollback", "policy")?,
            "allow_revocation_rollback",
        )?,
        allow_high_risk_revocation_removal: as_bool(
            req_field(map, "allow_high_risk_revocation_removal", "policy")?,
            "allow_high_risk_revocation_removal",
        )?,
        allow_sequence_regression: as_bool(
            req_field(map, "allow_sequence_regression", "policy")?,
            "allow_sequence_regression",
        )?,
        max_revocation_rollbacks_before_approval: as_u32(
            req_field(map, "max_revocation_rollbacks_before_approval", "policy")?,
            "max_revocation_rollbacks_before_approval",
        )?,
        max_downgrades_before_block: as_u32(
            req_field(map, "max_downgrades_before_block", "policy")?,
            "max_downgrades_before_block",
        )?,
        block_persistence_during_pie: as_bool(
            req_field(map, "block_persistence_during_pie", "policy")?,
            "block_persistence_during_pie",
        )?,
        max_history_len: as_usize(
            req_field(map, "max_history_len", "policy")?,
            "max_history_len",
        )?,
        max_diagnostics_len: as_usize(
            req_field(map, "max_diagnostics_len", "policy")?,
            "max_diagnostics_len",
        )?,
        max_events_len: as_usize(
            req_field(map, "max_events_len", "policy")?,
            "max_events_len",
        )?,
        max_rollback_stack_len: as_usize(
            req_field(map, "max_rollback_stack_len", "policy")?,
            "max_rollback_stack_len",
        )?,
    })
}

fn decode_tx_value(val: &DocValue) -> Result<ModSandboxAttestationTxRecord, String> {
    let map = expect_obj(val, "tx_record")?;
    const ALLOWED: &[&str] = &[
        "tx_id",
        "logical_tick",
        "patch_id",
        "store_sequence",
        "status",
        "pre_baseline_digest_hex",
        "post_baseline_digest_hex",
        "patch_digest_hex",
        "payload_blake3_hex",
        "content_blake3_hex",
        "persisted_to_store",
        "in_pie_session",
        "delta_count",
        "summary",
        "tx_digest_hex",
    ];
    check_allowed_keys(map, ALLOWED, "tx_record")?;
    let status_str = as_str(req_field(map, "status", "tx_record")?, "status")?;
    let status = ModSandboxAttestationTxStatus::parse_str(&status_str)
        .ok_or_else(|| format!("unknown tx status `{status_str}`"))?;
    Ok(ModSandboxAttestationTxRecord {
        tx_id: as_u64(req_field(map, "tx_id", "tx_record")?, "tx_id")?,
        logical_tick: as_u64(req_field(map, "logical_tick", "tx_record")?, "logical_tick")?,
        patch_id: as_str(req_field(map, "patch_id", "tx_record")?, "patch_id")?,
        store_sequence: as_opt_u64(
            req_field(map, "store_sequence", "tx_record")?,
            "store_sequence",
        )?,
        status,
        pre_baseline_digest_hex: as_str(
            req_field(map, "pre_baseline_digest_hex", "tx_record")?,
            "pre_baseline_digest_hex",
        )?,
        post_baseline_digest_hex: as_str(
            req_field(map, "post_baseline_digest_hex", "tx_record")?,
            "post_baseline_digest_hex",
        )?,
        patch_digest_hex: as_opt_str(
            req_field(map, "patch_digest_hex", "tx_record")?,
            "patch_digest_hex",
        )?,
        payload_blake3_hex: as_opt_str(
            req_field(map, "payload_blake3_hex", "tx_record")?,
            "payload_blake3_hex",
        )?,
        content_blake3_hex: as_opt_str(
            req_field(map, "content_blake3_hex", "tx_record")?,
            "content_blake3_hex",
        )?,
        persisted_to_store: as_bool(
            req_field(map, "persisted_to_store", "tx_record")?,
            "persisted_to_store",
        )?,
        in_pie_session: as_bool(
            req_field(map, "in_pie_session", "tx_record")?,
            "in_pie_session",
        )?,
        delta_count: as_u32(req_field(map, "delta_count", "tx_record")?, "delta_count")?,
        summary: as_str(req_field(map, "summary", "tx_record")?, "summary")?,
        tx_digest_hex: as_str(
            req_field(map, "tx_digest_hex", "tx_record")?,
            "tx_digest_hex",
        )?,
    })
}

fn decode_diag_value(val: &DocValue) -> Result<ModSandboxAttestationDiagnostic, String> {
    let map = expect_obj(val, "diagnostic")?;
    const ALLOWED: &[&str] = &[
        "seq",
        "logical_tick",
        "severity",
        "code",
        "target_id",
        "message",
    ];
    check_allowed_keys(map, ALLOWED, "diagnostic")?;
    let sev_str = as_str(req_field(map, "severity", "diagnostic")?, "severity")?;
    let severity = ModSandboxAttestationDiagnosticSeverity::parse_str(&sev_str)
        .ok_or_else(|| format!("unknown diagnostic severity `{sev_str}`"))?;
    let code_str = as_str(req_field(map, "code", "diagnostic")?, "code")?;
    let code = ModSandboxAttestationDiagnosticCode::parse_str(&code_str)
        .ok_or_else(|| format!("unknown diagnostic code `{code_str}`"))?;
    Ok(ModSandboxAttestationDiagnostic {
        seq: as_u64(req_field(map, "seq", "diagnostic")?, "seq")?,
        logical_tick: as_u64(
            req_field(map, "logical_tick", "diagnostic")?,
            "logical_tick",
        )?,
        severity,
        code,
        target_id: as_str(req_field(map, "target_id", "diagnostic")?, "target_id")?,
        message: as_str(req_field(map, "message", "diagnostic")?, "message")?,
    })
}

fn decode_event_value(val: &DocValue) -> Result<ModSandboxAttestationDeltaAuditEvent, String> {
    let map = expect_obj(val, "event")?;
    const ALLOWED: &[&str] = &[
        "seq",
        "logical_tick",
        "kind",
        "patch_id",
        "store_sequence",
        "tx_id",
        "details",
    ];
    check_allowed_keys(map, ALLOWED, "event")?;
    let kind_str = as_str(req_field(map, "kind", "event")?, "kind")?;
    let kind = ModSandboxAttestationEventKind::parse_str(&kind_str)
        .ok_or_else(|| format!("unknown event kind `{kind_str}`"))?;
    Ok(ModSandboxAttestationDeltaAuditEvent {
        seq: as_u64(req_field(map, "seq", "event")?, "seq")?,
        logical_tick: as_u64(req_field(map, "logical_tick", "event")?, "logical_tick")?,
        kind,
        patch_id: as_opt_str(req_field(map, "patch_id", "event")?, "patch_id")?,
        store_sequence: as_opt_u64(req_field(map, "store_sequence", "event")?, "store_sequence")?,
        tx_id: as_opt_u64(req_field(map, "tx_id", "event")?, "tx_id")?,
        details: as_str(req_field(map, "details", "event")?, "details")?,
    })
}

fn decode_snapshot_value(
    val: &DocValue,
) -> Result<ModSandboxAttestationDeltaRuntimeSnapshot, String> {
    let map = expect_obj(val, "runtime_snapshot")?;
    const ALLOWED: &[&str] = &[
        "schema_version",
        "baseline_id",
        "baseline_sequence",
        "minimum_trust_tier",
        "active_baseline_digest_hex",
        "anchor_count",
        "attestation_count",
        "revocation_count",
        "active_patch_id",
        "active_store_sequence",
        "active_payload_blake3_hex",
        "active_content_blake3_hex",
        "in_pie_session",
        "logical_tick",
        "next_tx_id",
        "next_diag_seq",
        "next_event_seq",
        "rollback_stack_depth",
        "runtime_state_digest_hex",
        "policy",
        "history",
        "diagnostics",
        "events",
        "snapshot_digest_hex",
    ];
    check_allowed_keys(map, ALLOWED, "runtime_snapshot")?;

    let history_vals = match req_field(map, "history", "runtime_snapshot")? {
        DocValue::Array(items) => items,
        _ => return Err(String::from("field `history` must be an array")),
    };
    let mut history = Vec::with_capacity(history_vals.len());
    for item in history_vals {
        history.push(decode_tx_value(item)?);
    }

    let diag_vals = match req_field(map, "diagnostics", "runtime_snapshot")? {
        DocValue::Array(items) => items,
        _ => return Err(String::from("field `diagnostics` must be an array")),
    };
    let mut diagnostics = Vec::with_capacity(diag_vals.len());
    for item in diag_vals {
        diagnostics.push(decode_diag_value(item)?);
    }

    let event_vals = match req_field(map, "events", "runtime_snapshot")? {
        DocValue::Array(items) => items,
        _ => return Err(String::from("field `events` must be an array")),
    };
    let mut events = Vec::with_capacity(event_vals.len());
    for item in event_vals {
        events.push(decode_event_value(item)?);
    }

    Ok(ModSandboxAttestationDeltaRuntimeSnapshot {
        schema_version: as_u32(
            req_field(map, "schema_version", "runtime_snapshot")?,
            "schema_version",
        )?,
        baseline_id: as_str(
            req_field(map, "baseline_id", "runtime_snapshot")?,
            "baseline_id",
        )?,
        baseline_sequence: as_u64(
            req_field(map, "baseline_sequence", "runtime_snapshot")?,
            "baseline_sequence",
        )?,
        minimum_trust_tier: as_str(
            req_field(map, "minimum_trust_tier", "runtime_snapshot")?,
            "minimum_trust_tier",
        )?,
        active_baseline_digest_hex: as_str(
            req_field(map, "active_baseline_digest_hex", "runtime_snapshot")?,
            "active_baseline_digest_hex",
        )?,
        anchor_count: as_u32(
            req_field(map, "anchor_count", "runtime_snapshot")?,
            "anchor_count",
        )?,
        attestation_count: as_u32(
            req_field(map, "attestation_count", "runtime_snapshot")?,
            "attestation_count",
        )?,
        revocation_count: as_u32(
            req_field(map, "revocation_count", "runtime_snapshot")?,
            "revocation_count",
        )?,
        active_patch_id: as_opt_str(
            req_field(map, "active_patch_id", "runtime_snapshot")?,
            "active_patch_id",
        )?,
        active_store_sequence: as_opt_u64(
            req_field(map, "active_store_sequence", "runtime_snapshot")?,
            "active_store_sequence",
        )?,
        active_payload_blake3_hex: as_opt_str(
            req_field(map, "active_payload_blake3_hex", "runtime_snapshot")?,
            "active_payload_blake3_hex",
        )?,
        active_content_blake3_hex: as_opt_str(
            req_field(map, "active_content_blake3_hex", "runtime_snapshot")?,
            "active_content_blake3_hex",
        )?,
        in_pie_session: as_bool(
            req_field(map, "in_pie_session", "runtime_snapshot")?,
            "in_pie_session",
        )?,
        logical_tick: as_u64(
            req_field(map, "logical_tick", "runtime_snapshot")?,
            "logical_tick",
        )?,
        next_tx_id: as_u64(
            req_field(map, "next_tx_id", "runtime_snapshot")?,
            "next_tx_id",
        )?,
        next_diag_seq: as_u64(
            req_field(map, "next_diag_seq", "runtime_snapshot")?,
            "next_diag_seq",
        )?,
        next_event_seq: as_u64(
            req_field(map, "next_event_seq", "runtime_snapshot")?,
            "next_event_seq",
        )?,
        rollback_stack_depth: as_u32(
            req_field(map, "rollback_stack_depth", "runtime_snapshot")?,
            "rollback_stack_depth",
        )?,
        runtime_state_digest_hex: as_str(
            req_field(map, "runtime_state_digest_hex", "runtime_snapshot")?,
            "runtime_state_digest_hex",
        )?,
        policy: decode_policy_value(req_field(map, "policy", "runtime_snapshot")?)?,
        history,
        diagnostics,
        events,
        snapshot_digest_hex: as_str(
            req_field(map, "snapshot_digest_hex", "runtime_snapshot")?,
            "snapshot_digest_hex",
        )?,
    })
}
