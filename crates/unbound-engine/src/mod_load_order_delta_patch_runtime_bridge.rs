//! Mod 加载顺序增量补丁运行时热切换与 PIE 隔离桥接器（Spec #293）。
//!
//! 本模块位于 `unbound-engine` Facade 层，桥接：
//! - `unbound_engine_assets::mod_load_order_delta_patch`（资产层加载顺序清单、补丁规划、预检、诊断、应用与逆补丁回滚）
//! - `unbound_engine_persist::mod_load_order_delta_patch_store`（持久化层双层 BLAKE3 校验、冲突审计、原子写入、历史回滚与损坏隔离恢复）
//! - `unbound_engine_core::PieParticipant`（PIE 会话快照捕获、重置与位级一致还原）
//!
//! 核心能力：
//! 1. **Strict / SafeRecover 双加载策略**：从 `ModLoadOrderDeltaPatchStore` 安全加载初始状态，坏档或不兼容时在
//!    `SafeRecover` 下自愈恢复或回退到干净默认基线并记录诊断审计事件；
//! 2. **双层 BLAKE3 摘要与审批门禁**：校验持久化快照 `payload_blake3_hex` / `content_blake3_hex` 与资产补丁基线/目标摘要，
//!    结合冲突检测、核心 Mod 保护与高风险重排/覆盖域审批门禁决定放行、需审批或阻断；
//! 3. **热切换事务与原子回滚**：支持事务化应用增量补丁、目标清单与持久层快照；内置故障注入钩子
//!    （`FailBeforeCommit` / `FailDuringStorePersist`）验证失败时不污染内存与持久层；支持按最近事务、历史序号与
//!    `patch_id` 确定性回滚；
//! 4. **`PieParticipant` 会话隔离与退出位级还原**：进入 PIE 时捕获宿主快照，PIE 内热切换仅作用于会话沙箱并默认阻断落盘，
//!    退出 PIE 时位级还原编辑器主状态且不泄露事务或审计污染；
//! 5. **规范 LF RON/JSON 往返与 `*_into` 缓冲复用**：提供确定性序列化/反序列化往返与零额外分配缓冲复用接口，
//!    全程仅使用 `BTreeMap` / `BTreeSet`，零墙钟时间依赖。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::mod_load_order_delta_patch::{
    ModLoadOrderDeltaApplyOutcome, ModLoadOrderDeltaDiagnosticReport, ModLoadOrderDeltaError,
    ModLoadOrderDeltaPatch, ModLoadOrderDeltaPreflightOptions, ModLoadOrderDeltaRollbackPlan,
    ModLoadOrderDeltaVerificationReport, ModLoadOrderEntry, ModLoadOrderManifest,
    ModLoadOrderPinPolicy, ModOverrideConflictPolicy,
    apply_mod_load_order_delta_cloned_with_options, apply_mod_load_order_delta_rollback_cloned,
    diagnose_mod_load_order_delta_with_options, plan_mod_load_order_delta,
    verify_mod_load_order_delta_with_options,
};
use unbound_engine_assets::mod_manifest::ModId;
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};
use unbound_engine_persist::mod_load_order_delta_patch_store::{
    ModLoadOrderApprovalVerdict, ModLoadOrderDeltaOpKind as StoreModLoadOrderDeltaOpKind,
    ModLoadOrderDeltaPatchFaultInjection, ModLoadOrderDeltaPatchRecoveryReport,
    ModLoadOrderDeltaPatchRecoverySource, ModLoadOrderDeltaPatchRollbackReport,
    ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStore, ModLoadOrderDeltaPatchStoreError,
    ModLoadOrderEntry as StoreModLoadOrderEntry, ModLoadOrderRiskLevel, audit_load_order_conflicts,
};

/// Mod 加载顺序增量补丁运行时桥接快照 Schema 版本。
pub const MOD_LOAD_ORDER_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者稳定名称。
pub const MOD_LOAD_ORDER_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "mod_load_order_delta_patch_runtime_bridge";
/// 运行时状态 BLAKE3 摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-load-order-delta-patch-runtime-state:v1\0";
/// 运行时快照 BLAKE3 摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-load-order-delta-patch-runtime-snapshot:v1\0";
/// 单笔热切换事务 BLAKE3 摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-load-order-delta-patch-runtime-tx:v1\0";

/// 默认事务历史环形保留上限。
pub const DEFAULT_MAX_MOD_LOAD_ORDER_HISTORY_LEN: usize = 64;
/// 默认诊断日志环形保留上限。
pub const DEFAULT_MAX_MOD_LOAD_ORDER_DIAGNOSTICS_LEN: usize = 128;
/// 默认事件日志环形保留上限。
pub const DEFAULT_MAX_MOD_LOAD_ORDER_EVENTS_LEN: usize = 128;
/// 默认本地回滚栈深度上限。
pub const DEFAULT_MAX_MOD_LOAD_ORDER_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

/// 持久化快照审批门禁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModLoadOrderApprovalGatePolicy {
    /// 仅放行 `Approved`（无冲突覆盖审批）快照。
    StrictApprovedOnly,
    /// 放行 `Approved` 与 `ApprovedWithConflictOverride` 快照（默认）。
    #[default]
    AllowApprovedWithConflictOverride,
    /// 额外放行 `PendingReview` 快照（仍受阻断风险/阻断发现约束）。
    AllowPendingReview,
    /// 放行所有通过结构与双层摘要校验的审批状态（仍受独立阻断开关约束）。
    AllowAllValidated,
}

impl ModLoadOrderApprovalGatePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictApprovedOnly => "strict_approved_only",
            Self::AllowApprovedWithConflictOverride => "allow_approved_with_conflict_override",
            Self::AllowPendingReview => "allow_pending_review",
            Self::AllowAllValidated => "allow_all_validated",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "strict_approved_only" => Some(Self::StrictApprovedOnly),
            "allow_approved_with_conflict_override" => {
                Some(Self::AllowApprovedWithConflictOverride)
            }
            "allow_pending_review" => Some(Self::AllowPendingReview),
            "allow_all_validated" => Some(Self::AllowAllValidated),
            _ => None,
        }
    }

    #[must_use]
    pub const fn allows_verdict(self, verdict: ModLoadOrderApprovalVerdict) -> bool {
        match self {
            Self::StrictApprovedOnly => matches!(verdict, ModLoadOrderApprovalVerdict::Approved),
            Self::AllowApprovedWithConflictOverride => matches!(
                verdict,
                ModLoadOrderApprovalVerdict::Approved
                    | ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride
            ),
            Self::AllowPendingReview => matches!(
                verdict,
                ModLoadOrderApprovalVerdict::Approved
                    | ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride
                    | ModLoadOrderApprovalVerdict::PendingReview
            ),
            Self::AllowAllValidated => true,
        }
    }
}

/// 持久化存储加载策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModLoadOrderStoreLoadMode {
    /// 严格模式：主文件缺失校验、损坏、双层摘要失配或门禁拒绝时直接报错。
    Strict,
    /// 安全恢复模式（默认）：尝试 `.bak` / 历史环自愈，若仍损坏或不兼容则干净回退到默认基线并记录审计诊断。
    #[default]
    SafeRecover,
}

impl ModLoadOrderStoreLoadMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "strict" => Some(Self::Strict),
            "safe_recover" => Some(Self::SafeRecover),
            _ => None,
        }
    }
}

/// 热切换故障注入钩子（用于验证事务失败时内存与持久层零污染）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModLoadOrderHotSwapFault {
    #[default]
    None,
    /// 在内存提交前注入故障（验证状态零污染）。
    FailBeforeCommit,
    /// 在持久层写入阶段注入故障（验证持久层原子回滚与内存零污染）。
    FailDuringStorePersist(ModLoadOrderDeltaPatchFaultInjection),
}

/// 持久化快照预检门禁裁决。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderGateVerdict {
    /// 校验与门禁全部通过，允许应用。
    Allowed,
    /// 摘要与结构有效，但触发高风险重排/核心 Mod 保护/未授权覆盖域/待审批状态，需显式审批。
    ApprovalRequired,
    /// 双层摘要失配、结构非法、存在阻断级冲突或被拒绝，强制阻断。
    Blocked,
}

impl ModLoadOrderGateVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::ApprovalRequired => "approval_required",
            Self::Blocked => "blocked",
        }
    }
}

/// 持久化快照预检评估报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderStorePreflightReport {
    pub patch_id: String,
    pub snapshot_seq: u64,
    pub verdict: ModLoadOrderGateVerdict,
    pub payload_digest_valid: bool,
    pub content_digest_valid: bool,
    pub risk_level: ModLoadOrderRiskLevel,
    pub approval_verdict: ModLoadOrderApprovalVerdict,
    pub live_blocking_conflict_count: usize,
    pub unapproved_protected_mods: BTreeSet<String>,
    pub unapproved_override_domains: BTreeSet<String>,
    pub reasons: Vec<String>,
}

/// 运行时热切换与门禁策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderRuntimePolicy {
    /// 是否允许对受保护（`PinnedOrder` / `CoreBaseLocked`）Mod 进行优先级重排。
    pub allow_protected_reorder: bool,
    /// 是否允许对受保护 Mod 进行禁用或移除。
    pub allow_protected_disable_or_remove: bool,
    /// 经审批豁免变更的受保护 Mod 白名单（确定性有序）。
    pub approved_protected_mod_ids: BTreeSet<ModId>,
    /// 是否强制校验冲突覆盖域白名单。
    pub enforce_override_domain_allowlist: bool,
    /// 经审批允许冲突覆盖的域白名单（确定性有序）。
    pub approved_override_domains: BTreeSet<String>,
    /// 持久化快照审批门禁级别。
    pub approval_gate_policy: ModLoadOrderApprovalGatePolicy,
    /// 是否阻断 `ModLoadOrderRiskLevel::Blocked` 快照。
    pub reject_blocked_risk: bool,
    /// 是否阻断存在阻塞级冲突发现的快照。
    pub reject_blocking_findings: bool,
    /// 是否要求资产层增量补丁诊断零错误。
    pub enforce_patch_diagnostic_clean: bool,
    /// 应用持久化快照时是否要求其 `base_order_blake3_hex` 与当前生效存储目标摘要匹配（当已有活跃存储快照时）。
    pub require_store_base_order_match: bool,
    /// 是否允许空操作（No-op）补丁提交。
    pub allow_noop_commits: bool,
    /// PIE 会话期间是否阻断任何落盘操作（默认 `true`）。
    pub reject_store_writes_during_pie: bool,
    /// 初始加载或重载存储时的容错策略。
    pub store_load_mode: ModLoadOrderStoreLoadMode,
    /// 事务历史环形缓冲上限。
    pub max_history_len: usize,
    /// 诊断日志环形缓冲上限。
    pub max_diagnostics_len: usize,
    /// 审计事件环形缓冲上限。
    pub max_events_len: usize,
    /// 本地回滚栈最大深度。
    pub max_rollback_stack_len: usize,
}

impl Default for ModLoadOrderRuntimePolicy {
    fn default() -> Self {
        Self {
            allow_protected_reorder: false,
            allow_protected_disable_or_remove: false,
            approved_protected_mod_ids: BTreeSet::new(),
            enforce_override_domain_allowlist: false,
            approved_override_domains: BTreeSet::new(),
            approval_gate_policy: ModLoadOrderApprovalGatePolicy::AllowApprovedWithConflictOverride,
            reject_blocked_risk: true,
            reject_blocking_findings: true,
            enforce_patch_diagnostic_clean: true,
            require_store_base_order_match: false,
            allow_noop_commits: true,
            reject_store_writes_during_pie: true,
            store_load_mode: ModLoadOrderStoreLoadMode::SafeRecover,
            max_history_len: DEFAULT_MAX_MOD_LOAD_ORDER_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_MOD_LOAD_ORDER_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_MOD_LOAD_ORDER_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_MOD_LOAD_ORDER_ROLLBACK_STACK_LEN,
        }
    }
}

impl ModLoadOrderRuntimePolicy {
    #[must_use]
    pub fn with_store_load_mode(mut self, mode: ModLoadOrderStoreLoadMode) -> Self {
        self.store_load_mode = mode;
        self
    }

    #[must_use]
    pub fn with_approval_gate_policy(mut self, policy: ModLoadOrderApprovalGatePolicy) -> Self {
        self.approval_gate_policy = policy;
        self
    }

    #[must_use]
    pub fn with_approved_protected_mods(
        mut self,
        mod_ids: impl IntoIterator<Item = ModId>,
    ) -> Self {
        self.approved_protected_mod_ids = mod_ids.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_approved_override_domains(
        mut self,
        domains: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.approved_override_domains = domains.into_iter().map(Into::into).collect();
        self.enforce_override_domain_allowlist = true;
        self
    }

    #[must_use]
    pub fn with_protected_mutation_flags(
        mut self,
        allow_reorder: bool,
        allow_disable_or_remove: bool,
    ) -> Self {
        self.allow_protected_reorder = allow_reorder;
        self.allow_protected_disable_or_remove = allow_disable_or_remove;
        self
    }

    #[must_use]
    pub fn with_reject_store_writes_during_pie(mut self, reject: bool) -> Self {
        self.reject_store_writes_during_pie = reject;
        self
    }

    #[must_use]
    pub fn with_require_store_base_order_match(mut self, require: bool) -> Self {
        self.require_store_base_order_match = require;
        self
    }

    #[must_use]
    pub fn to_preflight_options(&self) -> ModLoadOrderDeltaPreflightOptions {
        ModLoadOrderDeltaPreflightOptions {
            allow_protected_reorder: self.allow_protected_reorder,
            allow_protected_disable_or_remove: self.allow_protected_disable_or_remove,
            approved_protected_mod_ids: self.approved_protected_mod_ids.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), ModLoadOrderRuntimeBridgeError> {
        if self.max_history_len == 0 {
            return Err(ModLoadOrderRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_history_len must be greater than 0"),
            });
        }
        if self.max_diagnostics_len == 0 {
            return Err(ModLoadOrderRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_diagnostics_len must be greater than 0"),
            });
        }
        if self.max_events_len == 0 {
            return Err(ModLoadOrderRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_events_len must be greater than 0"),
            });
        }
        if self.max_rollback_stack_len == 0 {
            return Err(ModLoadOrderRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_rollback_stack_len must be greater than 0"),
            });
        }
        Ok(())
    }
}

/// 事务类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderTxKind {
    Bootstrap,
    LoadFromStore,
    HotSwapPatch,
    HotSwapTargetManifest,
    HotSwapStoreSnapshot,
    RollbackLastTx,
    RollbackToStoreSequence,
    RollbackToStorePatchId,
    PolicyUpdate,
}

impl ModLoadOrderTxKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap",
            Self::LoadFromStore => "load_from_store",
            Self::HotSwapPatch => "hot_swap_patch",
            Self::HotSwapTargetManifest => "hot_swap_target_manifest",
            Self::HotSwapStoreSnapshot => "hot_swap_store_snapshot",
            Self::RollbackLastTx => "rollback_last_tx",
            Self::RollbackToStoreSequence => "rollback_to_store_sequence",
            Self::RollbackToStorePatchId => "rollback_to_store_patch_id",
            Self::PolicyUpdate => "policy_update",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "bootstrap" => Some(Self::Bootstrap),
            "load_from_store" => Some(Self::LoadFromStore),
            "hot_swap_patch" => Some(Self::HotSwapPatch),
            "hot_swap_target_manifest" => Some(Self::HotSwapTargetManifest),
            "hot_swap_store_snapshot" => Some(Self::HotSwapStoreSnapshot),
            "rollback_last_tx" => Some(Self::RollbackLastTx),
            "rollback_to_store_sequence" => Some(Self::RollbackToStoreSequence),
            "rollback_to_store_patch_id" => Some(Self::RollbackToStorePatchId),
            "policy_update" => Some(Self::PolicyUpdate),
            _ => None,
        }
    }
}

/// 事务最终状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderTxStatus {
    Committed,
    NoOp,
    Rejected,
    RolledBack,
    Recovered,
}

impl ModLoadOrderTxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::NoOp => "no_op",
            Self::Rejected => "rejected",
            Self::RolledBack => "rolled_back",
            Self::Recovered => "recovered",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "committed" => Some(Self::Committed),
            "no_op" => Some(Self::NoOp),
            "rejected" => Some(Self::Rejected),
            "rolled_back" => Some(Self::RolledBack),
            "recovered" => Some(Self::Recovered),
            _ => None,
        }
    }
}

/// 运行时审计事件类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderEventKind {
    Bootstrapped,
    StoreLoaded,
    StoreRecovered,
    StoreDegradedToBaseline,
    HotSwapCommitted,
    HotSwapNoOp,
    HotSwapRejected,
    HotSwapRolledBack,
    RollbackCommitted,
    PolicyUpdated,
    PieEntered,
    PieReset,
    PieExited,
}

impl ModLoadOrderEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrapped => "bootstrapped",
            Self::StoreLoaded => "store_loaded",
            Self::StoreRecovered => "store_recovered",
            Self::StoreDegradedToBaseline => "store_degraded_to_baseline",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::HotSwapNoOp => "hot_swap_no_op",
            Self::HotSwapRejected => "hot_swap_rejected",
            Self::HotSwapRolledBack => "hot_swap_rolled_back",
            Self::RollbackCommitted => "rollback_committed",
            Self::PolicyUpdated => "policy_updated",
            Self::PieEntered => "pie_entered",
            Self::PieReset => "pie_reset",
            Self::PieExited => "pie_exited",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "bootstrapped" => Some(Self::Bootstrapped),
            "store_loaded" => Some(Self::StoreLoaded),
            "store_recovered" => Some(Self::StoreRecovered),
            "store_degraded_to_baseline" => Some(Self::StoreDegradedToBaseline),
            "hot_swap_committed" => Some(Self::HotSwapCommitted),
            "hot_swap_no_op" => Some(Self::HotSwapNoOp),
            "hot_swap_rejected" => Some(Self::HotSwapRejected),
            "hot_swap_rolled_back" => Some(Self::HotSwapRolledBack),
            "rollback_committed" => Some(Self::RollbackCommitted),
            "policy_updated" => Some(Self::PolicyUpdated),
            "pie_entered" => Some(Self::PieEntered),
            "pie_reset" => Some(Self::PieReset),
            "pie_exited" => Some(Self::PieExited),
            _ => None,
        }
    }
}

/// 诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModLoadOrderDiagnosticSeverity {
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

/// 运行时桥接诊断码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModLoadOrderDiagnosticCode {
    StoreRecoveredFromBackupOrHistory,
    StoreDegradedToBaseline,
    DualLayerDigestMismatch,
    BaseOrderDigestMismatch,
    ApprovalGateRejected,
    ProtectedModApprovalRequired,
    OverrideDomainApprovalRequired,
    ConflictAuditBlocked,
    PatchDiagnosticBlocked,
    FaultInjectedBeforeCommit,
    FaultInjectedDuringStorePersist,
    PieStoreWriteBlocked,
    RollbackStackEmpty,
    StoreSequenceOrPatchNotFound,
}

impl ModLoadOrderDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreRecoveredFromBackupOrHistory => "store_recovered_from_backup_or_history",
            Self::StoreDegradedToBaseline => "store_degraded_to_baseline",
            Self::DualLayerDigestMismatch => "dual_layer_digest_mismatch",
            Self::BaseOrderDigestMismatch => "base_order_digest_mismatch",
            Self::ApprovalGateRejected => "approval_gate_rejected",
            Self::ProtectedModApprovalRequired => "protected_mod_approval_required",
            Self::OverrideDomainApprovalRequired => "override_domain_approval_required",
            Self::ConflictAuditBlocked => "conflict_audit_blocked",
            Self::PatchDiagnosticBlocked => "patch_diagnostic_blocked",
            Self::FaultInjectedBeforeCommit => "fault_injected_before_commit",
            Self::FaultInjectedDuringStorePersist => "fault_injected_during_store_persist",
            Self::PieStoreWriteBlocked => "pie_store_write_blocked",
            Self::RollbackStackEmpty => "rollback_stack_empty",
            Self::StoreSequenceOrPatchNotFound => "store_sequence_or_patch_not_found",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "store_recovered_from_backup_or_history" => {
                Some(Self::StoreRecoveredFromBackupOrHistory)
            }
            "store_degraded_to_baseline" => Some(Self::StoreDegradedToBaseline),
            "dual_layer_digest_mismatch" => Some(Self::DualLayerDigestMismatch),
            "base_order_digest_mismatch" => Some(Self::BaseOrderDigestMismatch),
            "approval_gate_rejected" => Some(Self::ApprovalGateRejected),
            "protected_mod_approval_required" => Some(Self::ProtectedModApprovalRequired),
            "override_domain_approval_required" => Some(Self::OverrideDomainApprovalRequired),
            "conflict_audit_blocked" => Some(Self::ConflictAuditBlocked),
            "patch_diagnostic_blocked" => Some(Self::PatchDiagnosticBlocked),
            "fault_injected_before_commit" => Some(Self::FaultInjectedBeforeCommit),
            "fault_injected_during_store_persist" => Some(Self::FaultInjectedDuringStorePersist),
            "pie_store_write_blocked" => Some(Self::PieStoreWriteBlocked),
            "rollback_stack_empty" => Some(Self::RollbackStackEmpty),
            "store_sequence_or_patch_not_found" => Some(Self::StoreSequenceOrPatchNotFound),
            _ => None,
        }
    }
}

/// 运行时审计事件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderRuntimeEvent {
    pub event_seq: u64,
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: ModLoadOrderEventKind,
    pub pie_session_active: bool,
    pub patch_id: Option<String>,
    pub detail: String,
}

/// 运行时结构化诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderRuntimeDiagnostic {
    pub diagnostic_seq: u64,
    pub tx_seq: u64,
    pub severity: ModLoadOrderDiagnosticSeverity,
    pub code: ModLoadOrderDiagnosticCode,
    pub mod_id: Option<String>,
    pub detail: String,
}

/// 单笔热切换事务历史记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderTxHistoryEntry {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: ModLoadOrderTxKind,
    pub status: ModLoadOrderTxStatus,
    pub pie_session_active: bool,
    pub patch_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub previous_manifest_digest_hex: String,
    pub new_manifest_digest_hex: String,
    pub enabled_mod_count: usize,
    pub detail: String,
    pub tx_digest_blake3: [u8; 32],
}

impl ModLoadOrderTxHistoryEntry {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

/// 单次事务执行回执。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderTxOutcome {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: ModLoadOrderTxKind,
    pub status: ModLoadOrderTxStatus,
    pub patch_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub previous_manifest_digest_hex: String,
    pub new_manifest_digest_hex: String,
    pub resolved_enabled_load_order: Vec<ModId>,
    pub state_digest_blake3: [u8; 32],
    pub tx_digest_blake3: [u8; 32],
    pub store_rollback_report: Option<ModLoadOrderDeltaPatchRollbackReport>,
    pub recovery_report: Option<ModLoadOrderDeltaPatchRecoveryReport>,
}

impl ModLoadOrderTxOutcome {
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

/// 运行时累积统计计数器。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModLoadOrderRuntimeStats {
    pub total_transactions: u64,
    pub committed_hot_swaps: u64,
    pub noop_hot_swaps: u64,
    pub rejected_transactions: u64,
    pub rolled_back_transactions: u64,
    pub store_loads: u64,
    pub store_recoveries: u64,
    pub store_degradations: u64,
    pub store_persists: u64,
    pub pie_sessions_entered: u64,
    pub pie_sessions_exited: u64,
    pub pie_resets: u64,
}

/// 激活清单中单条 Mod 的轻量摘要（用于运行时快照确定性序列化）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderActiveModSummary {
    pub mod_id: String,
    pub priority_slot: u32,
    pub enabled: bool,
    pub pin_policy: ModLoadOrderPinPolicy,
    pub override_policy: ModOverrideConflictPolicy,
    pub load_before: BTreeSet<String>,
    pub load_after: BTreeSet<String>,
}

/// 运行时桥接器可序列化、带自检 BLAKE3 摘要的完整快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub tx_sequence: u64,
    pub event_sequence: u64,
    pub diagnostic_sequence: u64,
    pub pie_session_active: bool,
    pub active_profile_id: String,
    pub active_default_override_policy: ModOverrideConflictPolicy,
    pub active_manifest_digest_hex: String,
    pub active_store_snapshot_seq: Option<u64>,
    pub active_store_patch_id: Option<String>,
    pub active_store_content_digest_hex: Option<String>,
    pub resolved_enabled_load_order: Vec<String>,
    pub active_mods: BTreeMap<String, ModLoadOrderActiveModSummary>,
    pub rollback_stack_depth: usize,
    pub policy: ModLoadOrderRuntimePolicy,
    pub stats: ModLoadOrderRuntimeStats,
    pub history: Vec<ModLoadOrderTxHistoryEntry>,
    pub events: Vec<ModLoadOrderRuntimeEvent>,
    pub diagnostics: Vec<ModLoadOrderRuntimeDiagnostic>,
    pub state_digest_blake3: [u8; 32],
    pub snapshot_digest_blake3: [u8; 32],
}

impl ModLoadOrderRuntimeSnapshot {
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_digest_blake3() == self.snapshot_digest_blake3
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        hash_to_hex(&self.snapshot_digest_blake3)
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    /// 复用调用方 `String` 缓冲区输出规范 LF RON（零额外顶层分配）。
    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let mut writer = RonWriter { out, indent: 0 };
        write_snapshot_ron(&mut writer, self);
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(2048);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModLoadOrderRuntimeBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(ModLoadOrderRuntimeBridgeError::Serialization {
                reason: format!(
                    "RON payload exceeds maximum allowed size ({MAX_SERIALIZED_BYTES} bytes)"
                ),
            });
        }
        let mut parser = RonParser::new(raw);
        let snap = parser.parse_snapshot()?;
        parser.skip_ws_and_comments();
        if !parser.is_eof() {
            return Err(ModLoadOrderRuntimeBridgeError::Serialization {
                reason: String::from("unexpected trailing tokens in RON snapshot"),
            });
        }
        snap.verify_after_parse()?;
        Ok(snap)
    }

    /// 复用调用方 `String` 缓冲区输出确定性 LF JSON（零额外顶层分配）。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter {
            out,
            pretty,
            indent: 0,
        };
        write_snapshot_json(&mut writer, self);
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(2048);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModLoadOrderRuntimeBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(ModLoadOrderRuntimeBridgeError::Serialization {
                reason: format!(
                    "JSON payload exceeds maximum allowed size ({MAX_SERIALIZED_BYTES} bytes)"
                ),
            });
        }
        let mut parser = JsonParser::new(raw);
        let snap = parser.parse_snapshot()?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(ModLoadOrderRuntimeBridgeError::Serialization {
                reason: String::from("unexpected trailing tokens in JSON snapshot"),
            });
        }
        snap.verify_after_parse()?;
        Ok(snap)
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_LOAD_ORDER_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.diagnostic_sequence);
        hasher.write_bool(self.pie_session_active);
        hasher.write_str(&self.active_profile_id);
        hasher.write_str(self.active_default_override_policy.as_str());
        hasher.write_str(&self.active_manifest_digest_hex);
        hash_opt_u64(&mut hasher, self.active_store_snapshot_seq);
        hash_opt_str(&mut hasher, self.active_store_patch_id.as_deref());
        hash_opt_str(&mut hasher, self.active_store_content_digest_hex.as_deref());
        hasher.write_u64(self.resolved_enabled_load_order.len() as u64);
        for mod_id in &self.resolved_enabled_load_order {
            hasher.write_str(mod_id);
        }
        hasher.write_u64(self.active_mods.len() as u64);
        for (mod_id, summary) in &self.active_mods {
            hasher.write_str(mod_id);
            hash_active_mod_summary(&mut hasher, summary);
        }
        hasher.write_u64(self.rollback_stack_depth as u64);
        hash_policy(&mut hasher, &self.policy);
        hash_stats(&mut hasher, &self.stats);
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hash_history_entry(&mut hasher, entry);
        }
        hasher.write_u64(self.events.len() as u64);
        for event in &self.events {
            hash_event(&mut hasher, event);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_diagnostic(&mut hasher, diag);
        }
        hasher.write_bytes(&self.state_digest_blake3);
        hasher.finalize()
    }

    fn verify_after_parse(&self) -> Result<(), ModLoadOrderRuntimeBridgeError> {
        if self.schema_version != MOD_LOAD_ORDER_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(ModLoadOrderRuntimeBridgeError::UnsupportedSchemaVersion {
                found: self.schema_version,
                expected: MOD_LOAD_ORDER_DELTA_BRIDGE_SCHEMA_VERSION,
            });
        }
        self.policy.validate()?;
        let computed = self.compute_digest_blake3();
        if computed != self.snapshot_digest_blake3 {
            return Err(ModLoadOrderRuntimeBridgeError::SnapshotDigestMismatch {
                expected_hex: hash_to_hex(&self.snapshot_digest_blake3),
                actual_hex: hash_to_hex(&computed),
            });
        }
        Ok(())
    }
}

/// 运行时桥接器结构化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModLoadOrderRuntimeBridgeError {
    InvalidPolicy {
        reason: String,
    },
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    AssetDelta(ModLoadOrderDeltaError),
    Store(ModLoadOrderDeltaPatchStoreError),
    DualLayerDigestMismatch {
        layer: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    BaseOrderDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    ApprovalGateRejected {
        verdict: ModLoadOrderApprovalVerdict,
        policy: ModLoadOrderApprovalGatePolicy,
    },
    ProtectedModApprovalRequired {
        mod_id: String,
        detail: String,
    },
    OverrideDomainApprovalRequired {
        domain: String,
    },
    ConflictAuditBlocked {
        risk_level: ModLoadOrderRiskLevel,
        blocking_count: usize,
        detail: String,
    },
    PatchDiagnosticBlocked {
        error_count: usize,
        report_digest_hex: String,
    },
    NoOpCommitRejected,
    FaultInjectedBeforeCommit,
    PieStoreWriteBlocked,
    RollbackStackEmpty,
    StoreConversionFailed {
        reason: String,
    },
    SnapshotDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    Serialization {
        reason: String,
    },
}

impl ModLoadOrderRuntimeBridgeError {
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "MOD_LOAD_ORDER_BRIDGE_INVALID_POLICY",
            Self::UnsupportedSchemaVersion { .. } => "MOD_LOAD_ORDER_BRIDGE_UNSUPPORTED_SCHEMA",
            Self::AssetDelta(_) => "MOD_LOAD_ORDER_BRIDGE_ASSET_DELTA",
            Self::Store(_) => "MOD_LOAD_ORDER_BRIDGE_STORE",
            Self::DualLayerDigestMismatch { .. } => "MOD_LOAD_ORDER_BRIDGE_DUAL_DIGEST_MISMATCH",
            Self::BaseOrderDigestMismatch { .. } => "MOD_LOAD_ORDER_BRIDGE_BASE_ORDER_MISMATCH",
            Self::ApprovalGateRejected { .. } => "MOD_LOAD_ORDER_BRIDGE_APPROVAL_GATE_REJECTED",
            Self::ProtectedModApprovalRequired { .. } => {
                "MOD_LOAD_ORDER_BRIDGE_PROTECTED_MOD_APPROVAL_REQUIRED"
            }
            Self::OverrideDomainApprovalRequired { .. } => {
                "MOD_LOAD_ORDER_BRIDGE_OVERRIDE_DOMAIN_APPROVAL_REQUIRED"
            }
            Self::ConflictAuditBlocked { .. } => "MOD_LOAD_ORDER_BRIDGE_CONFLICT_AUDIT_BLOCKED",
            Self::PatchDiagnosticBlocked { .. } => "MOD_LOAD_ORDER_BRIDGE_PATCH_DIAGNOSTIC_BLOCKED",
            Self::NoOpCommitRejected => "MOD_LOAD_ORDER_BRIDGE_NOOP_REJECTED",
            Self::FaultInjectedBeforeCommit => "MOD_LOAD_ORDER_BRIDGE_FAULT_BEFORE_COMMIT",
            Self::PieStoreWriteBlocked => "MOD_LOAD_ORDER_BRIDGE_PIE_STORE_WRITE_BLOCKED",
            Self::RollbackStackEmpty => "MOD_LOAD_ORDER_BRIDGE_ROLLBACK_STACK_EMPTY",
            Self::StoreConversionFailed { .. } => "MOD_LOAD_ORDER_BRIDGE_STORE_CONVERSION_FAILED",
            Self::SnapshotDigestMismatch { .. } => "MOD_LOAD_ORDER_BRIDGE_SNAPSHOT_DIGEST_MISMATCH",
            Self::Serialization { .. } => "MOD_LOAD_ORDER_BRIDGE_SERIALIZATION",
        }
    }
}

impl fmt::Display for ModLoadOrderRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => write!(f, "invalid runtime policy: {reason}"),
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported snapshot schema version {found} (expected {expected})"
                )
            }
            Self::AssetDelta(err) => write!(f, "asset load order delta error: {err}"),
            Self::Store(err) => write!(f, "load order delta patch store error: {err}"),
            Self::DualLayerDigestMismatch {
                layer,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "store snapshot {layer} BLAKE3 digest mismatch: expected {expected_hex}, got {actual_hex}"
            ),
            Self::BaseOrderDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "store snapshot base order BLAKE3 mismatch: expected {expected_hex}, got {actual_hex}"
            ),
            Self::ApprovalGateRejected { verdict, policy } => write!(
                f,
                "approval gate rejected snapshot verdict '{}' under policy '{}'",
                verdict.as_str(),
                policy.as_str()
            ),
            Self::ProtectedModApprovalRequired { mod_id, detail } => write!(
                f,
                "protected mod '{mod_id}' mutation requires approval: {detail}"
            ),
            Self::OverrideDomainApprovalRequired { domain } => {
                write!(f, "override domain '{domain}' is not in approved allowlist")
            }
            Self::ConflictAuditBlocked {
                risk_level,
                blocking_count,
                detail,
            } => write!(
                f,
                "conflict audit blocked snapshot (risk='{}', blocking_count={blocking_count}): {detail}",
                risk_level.as_str()
            ),
            Self::PatchDiagnosticBlocked {
                error_count,
                report_digest_hex,
            } => write!(
                f,
                "delta patch diagnostic blocked hot-swap ({error_count} error(s), report={report_digest_hex})"
            ),
            Self::NoOpCommitRejected => write!(f, "no-op hot-swap commit rejected by policy"),
            Self::FaultInjectedBeforeCommit => {
                write!(
                    f,
                    "fault injected before commit; transaction aborted cleanly"
                )
            }
            Self::PieStoreWriteBlocked => {
                write!(
                    f,
                    "persistent store writes are blocked while PIE session is active"
                )
            }
            Self::RollbackStackEmpty => write!(f, "no local transaction available to roll back"),
            Self::StoreConversionFailed { reason } => {
                write!(
                    f,
                    "failed to project store snapshot into runtime manifest: {reason}"
                )
            }
            Self::SnapshotDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "runtime snapshot self-digest mismatch: expected {expected_hex}, got {actual_hex}"
            ),
            Self::Serialization { reason } => write!(f, "serialization error: {reason}"),
        }
    }
}

impl std::error::Error for ModLoadOrderRuntimeBridgeError {}

impl From<ModLoadOrderDeltaError> for ModLoadOrderRuntimeBridgeError {
    fn from(value: ModLoadOrderDeltaError) -> Self {
        Self::AssetDelta(value)
    }
}

impl From<ModLoadOrderDeltaPatchStoreError> for ModLoadOrderRuntimeBridgeError {
    fn from(value: ModLoadOrderDeltaPatchStoreError) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug, Clone)]
struct LocalRollbackRecord {
    tx_seq: u64,
    patch_id: Option<String>,
    rollback_plan: ModLoadOrderDeltaRollbackPlan,
    previous_store_snapshot: Option<ModLoadOrderDeltaPatchSnapshot>,
}

#[derive(Debug, Clone)]
struct ModLoadOrderPieSnapshot {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: ModLoadOrderRuntimePolicy,
    active_manifest: ModLoadOrderManifest,
    active_store_snapshot: Option<ModLoadOrderDeltaPatchSnapshot>,
    rollback_stack: Vec<LocalRollbackRecord>,
    stats: ModLoadOrderRuntimeStats,
    history: Vec<ModLoadOrderTxHistoryEntry>,
    events: Vec<ModLoadOrderRuntimeEvent>,
    diagnostics: Vec<ModLoadOrderRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
}

struct HistoryRecordInput<'a> {
    tx_seq: u64,
    kind: ModLoadOrderTxKind,
    status: ModLoadOrderTxStatus,
    patch_id: Option<String>,
    store_snapshot_seq: Option<u64>,
    previous_manifest_digest_hex: &'a str,
    new_manifest_digest_hex: &'a str,
    detail: String,
}

/// Mod 加载顺序增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct ModLoadOrderDeltaPatchRuntimeBridge {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: ModLoadOrderRuntimePolicy,
    baseline_manifest: ModLoadOrderManifest,
    active_manifest: ModLoadOrderManifest,
    active_store_snapshot: Option<ModLoadOrderDeltaPatchSnapshot>,
    rollback_stack: Vec<LocalRollbackRecord>,
    stats: ModLoadOrderRuntimeStats,
    history: Vec<ModLoadOrderTxHistoryEntry>,
    events: Vec<ModLoadOrderRuntimeEvent>,
    diagnostics: Vec<ModLoadOrderRuntimeDiagnostic>,
    pie_snapshot: Option<ModLoadOrderPieSnapshot>,
    state_digest_blake3: [u8; 32],
}

impl ModLoadOrderDeltaPatchRuntimeBridge {
    /// 使用指定初始清单与策略构造运行时桥接器。
    pub fn new(
        initial_manifest: ModLoadOrderManifest,
        policy: ModLoadOrderRuntimePolicy,
    ) -> Result<Self, ModLoadOrderRuntimeBridgeError> {
        policy.validate()?;
        initial_manifest.validate_integrity()?;

        let mut bridge = Self {
            runtime_generation: 0,
            tx_sequence: 0,
            event_sequence: 0,
            diagnostic_sequence: 0,
            policy,
            baseline_manifest: initial_manifest.clone(),
            active_manifest: initial_manifest,
            active_store_snapshot: None,
            rollback_stack: Vec::new(),
            stats: ModLoadOrderRuntimeStats::default(),
            history: Vec::new(),
            events: Vec::new(),
            diagnostics: Vec::new(),
            pie_snapshot: None,
            state_digest_blake3: [0_u8; 32],
        };
        let digest_hex = bridge.active_manifest.manifest_digest_hex();
        let tx_seq = bridge.next_tx_seq();
        bridge.stats.total_transactions = bridge.stats.total_transactions.saturating_add(1);
        bridge.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModLoadOrderTxKind::Bootstrap,
            status: ModLoadOrderTxStatus::Committed,
            patch_id: None,
            store_snapshot_seq: None,
            previous_manifest_digest_hex: &digest_hex,
            new_manifest_digest_hex: &digest_hex,
            detail: format!(
                "bootstrapped load order bridge (profile='{}', mods={})",
                bridge.active_manifest.profile_id,
                bridge.active_manifest.entries.len()
            ),
        });
        bridge.record_event(
            tx_seq,
            ModLoadOrderEventKind::Bootstrapped,
            None,
            format!(
                "bootstrapped profile '{}' with {} mod(s)",
                bridge.active_manifest.profile_id,
                bridge.active_manifest.entries.len()
            ),
        );
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    /// 构造默认空加载顺序基线桥接器。
    pub fn empty(
        policy: ModLoadOrderRuntimePolicy,
    ) -> Result<Self, ModLoadOrderRuntimeBridgeError> {
        let manifest = default_clean_manifest()?;
        Self::new(manifest, policy)
    }

    /// 使用默认空基线从 `ModLoadOrderDeltaPatchStore` 初始化桥接器。
    pub fn from_store(
        store: &ModLoadOrderDeltaPatchStore,
        policy: ModLoadOrderRuntimePolicy,
    ) -> Result<(Self, ModLoadOrderTxOutcome), ModLoadOrderRuntimeBridgeError> {
        let baseline = default_clean_manifest()?;
        Self::from_store_with_baseline(baseline, store, policy)
    }

    /// 使用指定默认基线从 `ModLoadOrderDeltaPatchStore` 初始化桥接器。
    pub fn from_store_with_baseline(
        baseline_manifest: ModLoadOrderManifest,
        store: &ModLoadOrderDeltaPatchStore,
        policy: ModLoadOrderRuntimePolicy,
    ) -> Result<(Self, ModLoadOrderTxOutcome), ModLoadOrderRuntimeBridgeError> {
        let mut bridge = Self::new(baseline_manifest, policy)?;
        let outcome = bridge.load_from_store(store)?;
        Ok((bridge, outcome))
    }

    /// 按当前 `policy.store_load_mode`（`Strict` / `SafeRecover`）从持久化存储加载并激活状态。
    pub fn load_from_store(
        &mut self,
        store: &ModLoadOrderDeltaPatchStore,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        self.stats.store_loads = self.stats.store_loads.saturating_add(1);

        match self.policy.store_load_mode {
            ModLoadOrderStoreLoadMode::Strict => {
                let maybe_snapshot = store.load_active()?;
                match maybe_snapshot {
                    None => {
                        let tx_seq = self.next_tx_seq();
                        self.stats.total_transactions =
                            self.stats.total_transactions.saturating_add(1);
                        let new_digest_hex = self.active_manifest.manifest_digest_hex();
                        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
                            tx_seq,
                            kind: ModLoadOrderTxKind::LoadFromStore,
                            status: ModLoadOrderTxStatus::NoOp,
                            patch_id: None,
                            store_snapshot_seq: None,
                            previous_manifest_digest_hex: &prev_digest_hex,
                            new_manifest_digest_hex: &new_digest_hex,
                            detail: String::from("strict load: store has no active snapshot"),
                        });
                        self.record_event(
                            tx_seq,
                            ModLoadOrderEventKind::StoreLoaded,
                            None,
                            String::from("strict load: store empty, keeping active baseline"),
                        );
                        self.recompute_state_digest();
                        Ok(ModLoadOrderTxOutcome {
                            tx_seq,
                            runtime_generation: self.runtime_generation,
                            kind: ModLoadOrderTxKind::LoadFromStore,
                            status: ModLoadOrderTxStatus::NoOp,
                            patch_id: None,
                            store_snapshot_seq: None,
                            previous_manifest_digest_hex: prev_digest_hex,
                            new_manifest_digest_hex: new_digest_hex,
                            resolved_enabled_load_order: self
                                .active_manifest
                                .resolved_enabled_load_order(),
                            state_digest_blake3: self.state_digest_blake3,
                            tx_digest_blake3,
                            store_rollback_report: None,
                            recovery_report: None,
                        })
                    }
                    Some(snapshot) => {
                        let next_manifest = self.validate_and_project_store_snapshot(
                            &snapshot,
                            &self.active_manifest,
                            false,
                        )?;
                        let tx_seq = self.next_tx_seq();
                        self.stats.total_transactions =
                            self.stats.total_transactions.saturating_add(1);
                        self.runtime_generation = self.runtime_generation.saturating_add(1);
                        self.active_manifest = next_manifest;
                        self.active_store_snapshot = Some(snapshot.clone());
                        let new_digest_hex = self.active_manifest.manifest_digest_hex();
                        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
                            tx_seq,
                            kind: ModLoadOrderTxKind::LoadFromStore,
                            status: ModLoadOrderTxStatus::Committed,
                            patch_id: Some(snapshot.patch_id.clone()),
                            store_snapshot_seq: Some(snapshot.snapshot_seq),
                            previous_manifest_digest_hex: &prev_digest_hex,
                            new_manifest_digest_hex: &new_digest_hex,
                            detail: format!(
                                "strict loaded store snapshot seq={} patch_id='{}'",
                                snapshot.snapshot_seq, snapshot.patch_id
                            ),
                        });
                        self.record_event(
                            tx_seq,
                            ModLoadOrderEventKind::StoreLoaded,
                            Some(snapshot.patch_id.clone()),
                            format!(
                                "strict loaded seq={} ({} enabled mods)",
                                snapshot.snapshot_seq,
                                self.active_manifest.enabled_mod_count()
                            ),
                        );
                        self.recompute_state_digest();
                        Ok(ModLoadOrderTxOutcome {
                            tx_seq,
                            runtime_generation: self.runtime_generation,
                            kind: ModLoadOrderTxKind::LoadFromStore,
                            status: ModLoadOrderTxStatus::Committed,
                            patch_id: Some(snapshot.patch_id),
                            store_snapshot_seq: Some(snapshot.snapshot_seq),
                            previous_manifest_digest_hex: prev_digest_hex,
                            new_manifest_digest_hex: new_digest_hex,
                            resolved_enabled_load_order: self
                                .active_manifest
                                .resolved_enabled_load_order(),
                            state_digest_blake3: self.state_digest_blake3,
                            tx_digest_blake3,
                            store_rollback_report: None,
                            recovery_report: None,
                        })
                    }
                }
            }
            ModLoadOrderStoreLoadMode::SafeRecover => match store.load_active_safe() {
                Ok(safe_outcome) => {
                    let recovery_report = safe_outcome.recovery_report;
                    let had_recovery = recovery_report
                        .as_ref()
                        .is_some_and(ModLoadOrderDeltaPatchRecoveryReport::had_recovery_actions);
                    match safe_outcome.snapshot {
                        None => {
                            let degraded = recovery_report.as_ref().is_some_and(|r| {
                                r.active_recovery_source
                                    == ModLoadOrderDeltaPatchRecoverySource::DegradedToEmpty
                            });
                            if degraded {
                                Ok(self.degrade_to_clean_baseline(
                                        &prev_digest_hex,
                                        "safe_recover: store degraded to empty after corruption quarantine",
                                        recovery_report,
                                    ))
                            } else {
                                let tx_seq = self.next_tx_seq();
                                self.stats.total_transactions =
                                    self.stats.total_transactions.saturating_add(1);
                                if had_recovery {
                                    self.stats.store_recoveries =
                                        self.stats.store_recoveries.saturating_add(1);
                                    self.record_diagnostic(
                                            tx_seq,
                                            ModLoadOrderDiagnosticSeverity::Warning,
                                            ModLoadOrderDiagnosticCode::StoreRecoveredFromBackupOrHistory,
                                            None,
                                            String::from(
                                                "safe_recover cleaned residual temp/corrupt artifacts on empty store",
                                            ),
                                        );
                                }
                                let new_digest_hex = self.active_manifest.manifest_digest_hex();
                                let tx_digest_blake3 = self.record_history(HistoryRecordInput {
                                    tx_seq,
                                    kind: ModLoadOrderTxKind::LoadFromStore,
                                    status: if had_recovery {
                                        ModLoadOrderTxStatus::Recovered
                                    } else {
                                        ModLoadOrderTxStatus::NoOp
                                    },
                                    patch_id: None,
                                    store_snapshot_seq: None,
                                    previous_manifest_digest_hex: &prev_digest_hex,
                                    new_manifest_digest_hex: &new_digest_hex,
                                    detail: String::from(
                                        "safe_recover: store has no active snapshot",
                                    ),
                                });
                                self.record_event(
                                    tx_seq,
                                    if had_recovery {
                                        ModLoadOrderEventKind::StoreRecovered
                                    } else {
                                        ModLoadOrderEventKind::StoreLoaded
                                    },
                                    None,
                                    String::from(
                                        "safe_recover: empty store, keeping active baseline",
                                    ),
                                );
                                self.recompute_state_digest();
                                Ok(ModLoadOrderTxOutcome {
                                    tx_seq,
                                    runtime_generation: self.runtime_generation,
                                    kind: ModLoadOrderTxKind::LoadFromStore,
                                    status: if had_recovery {
                                        ModLoadOrderTxStatus::Recovered
                                    } else {
                                        ModLoadOrderTxStatus::NoOp
                                    },
                                    patch_id: None,
                                    store_snapshot_seq: None,
                                    previous_manifest_digest_hex: prev_digest_hex,
                                    new_manifest_digest_hex: new_digest_hex,
                                    resolved_enabled_load_order: self
                                        .active_manifest
                                        .resolved_enabled_load_order(),
                                    state_digest_blake3: self.state_digest_blake3,
                                    tx_digest_blake3,
                                    store_rollback_report: None,
                                    recovery_report,
                                })
                            }
                        }
                        Some(snapshot) => {
                            match self.validate_and_project_store_snapshot(
                                    &snapshot,
                                    &self.active_manifest,
                                    false,
                                ) {
                                    Ok(next_manifest) => {
                                        let tx_seq = self.next_tx_seq();
                                        self.stats.total_transactions =
                                            self.stats.total_transactions.saturating_add(1);
                                        self.runtime_generation =
                                            self.runtime_generation.saturating_add(1);
                                        if had_recovery {
                                            self.stats.store_recoveries =
                                                self.stats.store_recoveries.saturating_add(1);
                                            self.record_diagnostic(
                                                tx_seq,
                                                ModLoadOrderDiagnosticSeverity::Warning,
                                                ModLoadOrderDiagnosticCode::StoreRecoveredFromBackupOrHistory,
                                                None,
                                                format!(
                                                    "safe_recover restored snapshot seq={} patch_id='{}'",
                                                    snapshot.snapshot_seq, snapshot.patch_id
                                                ),
                                            );
                                        }
                                        self.active_manifest = next_manifest;
                                        self.active_store_snapshot = Some(snapshot.clone());
                                        let new_digest_hex =
                                            self.active_manifest.manifest_digest_hex();
                                        let status = if had_recovery {
                                            ModLoadOrderTxStatus::Recovered
                                        } else {
                                            ModLoadOrderTxStatus::Committed
                                        };
                                        let tx_digest_blake3 =
                                            self.record_history(HistoryRecordInput {
                                                tx_seq,
                                                kind: ModLoadOrderTxKind::LoadFromStore,
                                                status,
                                                patch_id: Some(snapshot.patch_id.clone()),
                                                store_snapshot_seq: Some(snapshot.snapshot_seq),
                                                previous_manifest_digest_hex: &prev_digest_hex,
                                                new_manifest_digest_hex: &new_digest_hex,
                                                detail: format!(
                                                    "safe_recover loaded seq={} patch_id='{}' (recovered={had_recovery})",
                                                    snapshot.snapshot_seq, snapshot.patch_id
                                                ),
                                            });
                                        self.record_event(
                                            tx_seq,
                                            if had_recovery {
                                                ModLoadOrderEventKind::StoreRecovered
                                            } else {
                                                ModLoadOrderEventKind::StoreLoaded
                                            },
                                            Some(snapshot.patch_id.clone()),
                                            format!(
                                                "safe_recover activated seq={} ({} enabled mods)",
                                                snapshot.snapshot_seq,
                                                self.active_manifest.enabled_mod_count()
                                            ),
                                        );
                                        self.recompute_state_digest();
                                        Ok(ModLoadOrderTxOutcome {
                                            tx_seq,
                                            runtime_generation: self.runtime_generation,
                                            kind: ModLoadOrderTxKind::LoadFromStore,
                                            status,
                                            patch_id: Some(snapshot.patch_id),
                                            store_snapshot_seq: Some(snapshot.snapshot_seq),
                                            previous_manifest_digest_hex: prev_digest_hex,
                                            new_manifest_digest_hex: new_digest_hex,
                                            resolved_enabled_load_order: self
                                                .active_manifest
                                                .resolved_enabled_load_order(),
                                            state_digest_blake3: self.state_digest_blake3,
                                            tx_digest_blake3,
                                            store_rollback_report: None,
                                            recovery_report,
                                        })
                                    }
                                    Err(err) => Ok(self.degrade_to_clean_baseline(
                                        &prev_digest_hex,
                                        &format!(
                                            "safe_recover degraded incompatible snapshot seq={} patch_id='{}': {err}",
                                            snapshot.snapshot_seq, snapshot.patch_id
                                        ),
                                        recovery_report,
                                    )),
                                }
                        }
                    }
                }
                Err(err) => Ok(self.degrade_to_clean_baseline(
                    &prev_digest_hex,
                    &format!("safe_recover degraded after store error: {err}"),
                    None,
                )),
            },
        }
    }

    /// 热更新运行时策略。
    pub fn update_policy(
        &mut self,
        new_policy: ModLoadOrderRuntimePolicy,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        new_policy.validate()?;
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.policy = new_policy;
        self.trim_buffers_to_policy();
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModLoadOrderTxKind::PolicyUpdate,
            status: ModLoadOrderTxStatus::Committed,
            patch_id: None,
            store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
            previous_manifest_digest_hex: &prev_digest_hex,
            new_manifest_digest_hex: &prev_digest_hex,
            detail: format!(
                "updated runtime policy (gate='{}', load_mode='{}')",
                self.policy.approval_gate_policy.as_str(),
                self.policy.store_load_mode.as_str()
            ),
        });
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::PolicyUpdated,
            None,
            format!(
                "policy updated (gate='{}', load_mode='{}')",
                self.policy.approval_gate_policy.as_str(),
                self.policy.store_load_mode.as_str()
            ),
        );
        self.recompute_state_digest();
        Ok(ModLoadOrderTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModLoadOrderTxKind::PolicyUpdate,
            status: ModLoadOrderTxStatus::Committed,
            patch_id: None,
            store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
            previous_manifest_digest_hex: prev_digest_hex.clone(),
            new_manifest_digest_hex: prev_digest_hex,
            resolved_enabled_load_order: self.active_manifest.resolved_enabled_load_order(),
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3,
            store_rollback_report: None,
            recovery_report: None,
        })
    }

    /// 对资产层增量补丁执行只读诊断（使用当前运行时门禁选项）。
    #[must_use]
    pub fn diagnose_delta_patch(
        &self,
        patch: &ModLoadOrderDeltaPatch,
    ) -> ModLoadOrderDeltaDiagnosticReport {
        let options = self.policy.to_preflight_options();
        diagnose_mod_load_order_delta_with_options(&self.active_manifest, patch, &options)
    }

    /// 对资产层增量补丁执行只读预检校验。
    pub fn verify_delta_patch(
        &self,
        patch: &ModLoadOrderDeltaPatch,
    ) -> Result<ModLoadOrderDeltaVerificationReport, ModLoadOrderRuntimeBridgeError> {
        let options = self.policy.to_preflight_options();
        Ok(verify_mod_load_order_delta_with_options(
            &self.active_manifest,
            patch,
            &options,
        )?)
    }

    /// 对持久化快照执行只读双层 BLAKE3 摘要、冲突与审批门禁预检（返回放行 / 需审批 / 阻断）。
    #[must_use]
    pub fn preflight_store_snapshot(
        &self,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
    ) -> ModLoadOrderStorePreflightReport {
        let computed_payload = snapshot.compute_payload_blake3_hex();
        let payload_digest_valid = computed_payload == snapshot.payload_blake3_hex;
        let computed_content = snapshot.compute_content_blake3_hex();
        let content_digest_valid = computed_content == snapshot.content_blake3_hex;

        let mut reasons = Vec::new();
        let mut blocked = false;
        let mut approval_required = false;

        if !payload_digest_valid {
            blocked = true;
            reasons.push(format!(
                "payload_blake3_hex mismatch (expected {}, computed {})",
                snapshot.payload_blake3_hex, computed_payload
            ));
        }
        if !content_digest_valid {
            blocked = true;
            reasons.push(format!(
                "content_blake3_hex mismatch (expected {}, computed {})",
                snapshot.content_blake3_hex, computed_content
            ));
        }
        if let Err(err) = snapshot.validate() {
            blocked = true;
            reasons.push(format!("snapshot structural validation failed: {err}"));
        }

        if self.policy.require_store_base_order_match
            && let Some(active_snap) = self.active_store_snapshot.as_ref()
            && snapshot.base_order_blake3_hex != active_snap.target_order_blake3_hex
        {
            blocked = true;
            reasons.push(format!(
                "base_order_blake3_hex mismatch (expected {}, got {})",
                active_snap.target_order_blake3_hex, snapshot.base_order_blake3_hex
            ));
        }

        let live_blocking_conflict_count = match snapshot.preview_resulting_load_order() {
            Ok(resulting) => audit_load_order_conflicts(&resulting)
                .into_iter()
                .filter(|finding| finding.blocking)
                .count(),
            Err(err) => {
                blocked = true;
                reasons.push(format!("preview resulting load order failed: {err}"));
                0
            }
        };

        if self.policy.reject_blocked_risk
            && snapshot.preflight_audit.risk_level == ModLoadOrderRiskLevel::Blocked
        {
            blocked = true;
            reasons.push(String::from("preflight audit risk_level is blocked"));
        }

        let reported_blocking = (snapshot.preflight_audit.blocking_count as usize)
            + snapshot
                .preflight_audit
                .findings
                .iter()
                .filter(|f| f.blocking)
                .count();
        if self.policy.reject_blocking_findings
            && (reported_blocking > 0 || live_blocking_conflict_count > 0)
        {
            blocked = true;
            reasons.push(format!(
                "blocking conflicts detected (audit_blocking={}, live_blocking={})",
                snapshot.preflight_audit.blocking_count, live_blocking_conflict_count
            ));
        }

        let verdict = snapshot.preflight_audit.approval_verdict;
        if !self.policy.approval_gate_policy.allows_verdict(verdict) {
            match verdict {
                ModLoadOrderApprovalVerdict::Rejected => {
                    blocked = true;
                }
                ModLoadOrderApprovalVerdict::PendingReview
                | ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride
                | ModLoadOrderApprovalVerdict::Approved => {
                    approval_required = true;
                }
            }
            reasons.push(format!(
                "approval verdict '{}' not permitted by gate '{}'",
                verdict.as_str(),
                self.policy.approval_gate_policy.as_str()
            ));
        }

        let unapproved_protected_mods = self.find_unapproved_protected_store_ops(snapshot);
        if !unapproved_protected_mods.is_empty() {
            approval_required = true;
            reasons.push(format!(
                "protected/core mod mutation requires approval: {}",
                unapproved_protected_mods
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let unapproved_override_domains = self.find_unapproved_override_domains(snapshot);
        if !unapproved_override_domains.is_empty() {
            approval_required = true;
            reasons.push(format!(
                "override domains not in allowlist: {}",
                unapproved_override_domains
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let gate_verdict = if blocked {
            ModLoadOrderGateVerdict::Blocked
        } else if approval_required {
            ModLoadOrderGateVerdict::ApprovalRequired
        } else {
            ModLoadOrderGateVerdict::Allowed
        };

        ModLoadOrderStorePreflightReport {
            patch_id: snapshot.patch_id.clone(),
            snapshot_seq: snapshot.snapshot_seq,
            verdict: gate_verdict,
            payload_digest_valid,
            content_digest_valid,
            risk_level: snapshot.preflight_audit.risk_level,
            approval_verdict: snapshot.preflight_audit.approval_verdict,
            live_blocking_conflict_count,
            unapproved_protected_mods,
            unapproved_override_domains,
            reasons,
        }
    }

    /// 事务化应用资产层增量补丁。
    pub fn apply_delta_patch(
        &mut self,
        patch: &ModLoadOrderDeltaPatch,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.apply_delta_patch_with_fault(patch, ModLoadOrderHotSwapFault::None)
    }

    /// 带故障注入钩子事务化应用资产层增量补丁。
    pub fn apply_delta_patch_with_fault(
        &mut self,
        patch: &ModLoadOrderDeltaPatch,
        fault: ModLoadOrderHotSwapFault,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let patch_label = format!(
            "delta-v{}-{}",
            patch.logical_patch_version,
            &patch.patch_digest_hex()[..12]
        );

        if self.policy.enforce_patch_diagnostic_clean {
            let diag_report = self.diagnose_delta_patch(patch);
            if diag_report.has_errors() {
                let err = ModLoadOrderRuntimeBridgeError::PatchDiagnosticBlocked {
                    error_count: diag_report.summary.error_count,
                    report_digest_hex: diag_report.report_digest_hex(),
                };
                self.record_rejected_tx(
                    ModLoadOrderTxKind::HotSwapPatch,
                    Some(patch_label),
                    None,
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::PatchDiagnosticBlocked,
                    None,
                    &err,
                );
                return Err(err);
            }
        }

        let options = self.policy.to_preflight_options();
        let (next_manifest, apply_outcome) = match apply_mod_load_order_delta_cloned_with_options(
            &self.active_manifest,
            patch,
            &options,
        ) {
            Ok(res) => res,
            Err(err) => {
                let wrapped = ModLoadOrderRuntimeBridgeError::AssetDelta(err);
                self.record_rejected_tx(
                    ModLoadOrderTxKind::HotSwapPatch,
                    Some(patch_label),
                    None,
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::PatchDiagnosticBlocked,
                    None,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        if patch.is_no_op() {
            if !self.policy.allow_noop_commits {
                let err = ModLoadOrderRuntimeBridgeError::NoOpCommitRejected;
                self.record_rejected_tx(
                    ModLoadOrderTxKind::HotSwapPatch,
                    Some(patch_label),
                    None,
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::PatchDiagnosticBlocked,
                    None,
                    &err,
                );
                return Err(err);
            }
            return Ok(self.commit_noop_tx(
                ModLoadOrderTxKind::HotSwapPatch,
                Some(patch_label),
                None,
                &prev_digest_hex,
                "delta patch is a verified no-op",
            ));
        }

        if matches!(fault, ModLoadOrderHotSwapFault::FailBeforeCommit) {
            let err = ModLoadOrderRuntimeBridgeError::FaultInjectedBeforeCommit;
            self.record_fault_rollback_tx(
                ModLoadOrderTxKind::HotSwapPatch,
                Some(patch_label),
                None,
                &prev_digest_hex,
                ModLoadOrderDiagnosticCode::FaultInjectedBeforeCommit,
                &err,
            );
            return Err(err);
        }

        Ok(self.commit_manifest_change(
            ModLoadOrderTxKind::HotSwapPatch,
            Some(patch_label),
            next_manifest,
            apply_outcome,
            None,
            &prev_digest_hex,
            "committed asset load order delta patch",
        ))
    }

    /// 通过与当前激活清单自动规划增量补丁并事务化热切换至目标清单。
    pub fn apply_target_manifest(
        &mut self,
        target: &ModLoadOrderManifest,
        logical_patch_version: u64,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.apply_target_manifest_with_fault(
            target,
            logical_patch_version,
            ModLoadOrderHotSwapFault::None,
        )
    }

    /// 带故障注入钩子事务化热切换至目标清单。
    pub fn apply_target_manifest_with_fault(
        &mut self,
        target: &ModLoadOrderManifest,
        logical_patch_version: u64,
        fault: ModLoadOrderHotSwapFault,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let patch =
            match plan_mod_load_order_delta(&self.active_manifest, target, logical_patch_version) {
                Ok(p) => p,
                Err(err) => {
                    let wrapped = ModLoadOrderRuntimeBridgeError::AssetDelta(err);
                    self.record_rejected_tx(
                        ModLoadOrderTxKind::HotSwapTargetManifest,
                        None,
                        None,
                        &prev_digest_hex,
                        ModLoadOrderDiagnosticCode::PatchDiagnosticBlocked,
                        None,
                        &wrapped,
                    );
                    return Err(wrapped);
                }
            };

        let patch_label = format!(
            "target-v{}-{}",
            logical_patch_version,
            &patch.patch_digest_hex()[..12]
        );
        let options = self.policy.to_preflight_options();
        let (next_manifest, apply_outcome) = match apply_mod_load_order_delta_cloned_with_options(
            &self.active_manifest,
            &patch,
            &options,
        ) {
            Ok(res) => res,
            Err(err) => {
                let wrapped = ModLoadOrderRuntimeBridgeError::AssetDelta(err);
                self.record_rejected_tx(
                    ModLoadOrderTxKind::HotSwapTargetManifest,
                    Some(patch_label),
                    None,
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::ProtectedModApprovalRequired,
                    None,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        if patch.is_no_op() {
            if !self.policy.allow_noop_commits {
                let err = ModLoadOrderRuntimeBridgeError::NoOpCommitRejected;
                self.record_rejected_tx(
                    ModLoadOrderTxKind::HotSwapTargetManifest,
                    Some(patch_label),
                    None,
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::PatchDiagnosticBlocked,
                    None,
                    &err,
                );
                return Err(err);
            }
            return Ok(self.commit_noop_tx(
                ModLoadOrderTxKind::HotSwapTargetManifest,
                Some(patch_label),
                None,
                &prev_digest_hex,
                "target manifest matches active manifest (no-op)",
            ));
        }

        if matches!(fault, ModLoadOrderHotSwapFault::FailBeforeCommit) {
            let err = ModLoadOrderRuntimeBridgeError::FaultInjectedBeforeCommit;
            self.record_fault_rollback_tx(
                ModLoadOrderTxKind::HotSwapTargetManifest,
                Some(patch_label),
                None,
                &prev_digest_hex,
                ModLoadOrderDiagnosticCode::FaultInjectedBeforeCommit,
                &err,
            );
            return Err(err);
        }

        Ok(self.commit_manifest_change(
            ModLoadOrderTxKind::HotSwapTargetManifest,
            Some(patch_label),
            next_manifest,
            apply_outcome,
            None,
            &prev_digest_hex,
            "committed target load order manifest",
        ))
    }

    /// 仅在内存中验证并应用持久化层快照（不写盘，PIE 会话中同样安全可用）。
    pub fn apply_store_snapshot(
        &mut self,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.apply_store_snapshot_with_fault(snapshot, ModLoadOrderHotSwapFault::None)
    }

    /// 带故障注入钩子仅在内存中应用持久化层快照。
    pub fn apply_store_snapshot_with_fault(
        &mut self,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
        fault: ModLoadOrderHotSwapFault,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.apply_store_snapshot_inner(None, snapshot, fault)
    }

    /// 先通过双层摘要与审批门禁校验，再原子持久化到 `ModLoadOrderDeltaPatchStore` 并提交至运行时内存。
    pub fn persist_and_apply_store_snapshot(
        &mut self,
        store: &ModLoadOrderDeltaPatchStore,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.persist_and_apply_store_snapshot_with_fault(
            store,
            snapshot,
            ModLoadOrderHotSwapFault::None,
        )
    }

    /// 带故障注入钩子执行「校验 -> 原子落盘 -> 内存提交」全流程，任何阶段失败均保证内存与持久层零污染。
    pub fn persist_and_apply_store_snapshot_with_fault(
        &mut self,
        store: &ModLoadOrderDeltaPatchStore,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
        fault: ModLoadOrderHotSwapFault,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let prev_digest_hex = self.active_manifest.manifest_digest_hex();
            let err = ModLoadOrderRuntimeBridgeError::PieStoreWriteBlocked;
            self.record_rejected_tx(
                ModLoadOrderTxKind::HotSwapStoreSnapshot,
                Some(snapshot.patch_id.clone()),
                Some(snapshot.snapshot_seq),
                &prev_digest_hex,
                ModLoadOrderDiagnosticCode::PieStoreWriteBlocked,
                None,
                &err,
            );
            return Err(err);
        }
        self.apply_store_snapshot_inner(Some(store), snapshot, fault)
    }

    /// 通过逆向补丁（`ModLoadOrderDeltaRollbackPlan`）原子回滚最近一次本地热切换事务。
    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let Some(record) = self.rollback_stack.last().cloned() else {
            let err = ModLoadOrderRuntimeBridgeError::RollbackStackEmpty;
            self.record_rejected_tx(
                ModLoadOrderTxKind::RollbackLastTx,
                None,
                None,
                &prev_digest_hex,
                ModLoadOrderDiagnosticCode::RollbackStackEmpty,
                None,
                &err,
            );
            return Err(err);
        };

        let (restored_manifest, _verification) = apply_mod_load_order_delta_rollback_cloned(
            &self.active_manifest,
            &record.rollback_plan,
        )?;

        self.rollback_stack.pop();
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.rolled_back_transactions = self.stats.rolled_back_transactions.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = restored_manifest;
        self.active_store_snapshot = record.previous_store_snapshot;

        let new_digest_hex = self.active_manifest.manifest_digest_hex();
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModLoadOrderTxKind::RollbackLastTx,
            status: ModLoadOrderTxStatus::RolledBack,
            patch_id: record.patch_id.clone(),
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: &prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: format!("rolled back local tx_seq={}", record.tx_seq),
        });
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::RollbackCommitted,
            record.patch_id.clone(),
            format!("rolled back local tx_seq={}", record.tx_seq),
        );
        self.recompute_state_digest();
        Ok(ModLoadOrderTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModLoadOrderTxKind::RollbackLastTx,
            status: ModLoadOrderTxStatus::RolledBack,
            patch_id: record.patch_id,
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: new_digest_hex,
            resolved_enabled_load_order: self.active_manifest.resolved_enabled_load_order(),
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3,
            store_rollback_report: None,
            recovery_report: None,
        })
    }

    /// 按持久化历史序号原子回滚存储与运行时状态。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &ModLoadOrderDeltaPatchStore,
        target_seq: u64,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.rollback_to_store_sequence_with_fault(
            store,
            target_seq,
            ModLoadOrderHotSwapFault::None,
        )
    }

    /// 带故障注入钩子按持久化历史序号原子回滚存储与运行时状态。
    pub fn rollback_to_store_sequence_with_fault(
        &mut self,
        store: &ModLoadOrderDeltaPatchStore,
        target_seq: u64,
        fault: ModLoadOrderHotSwapFault,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.rollback_store_inner(
            store,
            StoreRollbackTarget::Sequence(target_seq),
            ModLoadOrderTxKind::RollbackToStoreSequence,
            fault,
        )
    }

    /// 按 `patch_id` 原子回滚存储与运行时状态。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &ModLoadOrderDeltaPatchStore,
        patch_id: &str,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.rollback_to_store_patch_id_with_fault(store, patch_id, ModLoadOrderHotSwapFault::None)
    }

    /// 带故障注入钩子按 `patch_id` 原子回滚存储与运行时状态。
    pub fn rollback_to_store_patch_id_with_fault(
        &mut self,
        store: &ModLoadOrderDeltaPatchStore,
        patch_id: &str,
        fault: ModLoadOrderHotSwapFault,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        self.rollback_store_inner(
            store,
            StoreRollbackTarget::PatchId(patch_id),
            ModLoadOrderTxKind::RollbackToStorePatchId,
            fault,
        )
    }

    /// 显式进入 PIE 会话（捕获编辑器主状态快照并开启隔离沙箱）。
    pub fn enter_pie_session(&mut self) {
        if self.pie_snapshot.is_some() {
            return;
        }
        self.capture_pie_snapshot();
        self.stats.pie_sessions_entered = self.stats.pie_sessions_entered.saturating_add(1);
        let tx_seq = self.tx_sequence;
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::PieEntered,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            String::from("entered PIE isolated session"),
        );
        self.recompute_state_digest();
    }

    /// 显式退出 PIE 会话并位级还原编辑器主状态（不泄露任何 PIE 内部事务、事件或诊断污染）。
    pub fn exit_pie_session(&mut self) {
        if self.pie_snapshot.is_none() {
            return;
        }
        self.restore_pie_snapshot();
    }

    /// 捕获带自检 BLAKE3 摘要的完整运行时快照。
    #[must_use]
    pub fn capture_snapshot(&self) -> ModLoadOrderRuntimeSnapshot {
        let mut active_mods = BTreeMap::new();
        for (mod_id, entry) in &self.active_manifest.entries {
            active_mods.insert(
                mod_id.as_str().to_owned(),
                ModLoadOrderActiveModSummary {
                    mod_id: mod_id.as_str().to_owned(),
                    priority_slot: entry.priority_slot,
                    enabled: entry.enabled,
                    pin_policy: entry.pin_policy,
                    override_policy: entry.override_policy,
                    load_before: entry
                        .load_before
                        .iter()
                        .map(|m| m.as_str().to_owned())
                        .collect(),
                    load_after: entry
                        .load_after
                        .iter()
                        .map(|m| m.as_str().to_owned())
                        .collect(),
                },
            );
        }

        let mut snapshot = ModLoadOrderRuntimeSnapshot {
            schema_version: MOD_LOAD_ORDER_DELTA_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            pie_session_active: self.is_pie_session_active(),
            active_profile_id: self.active_manifest.profile_id.clone(),
            active_default_override_policy: self.active_manifest.default_override_policy,
            active_manifest_digest_hex: self.active_manifest.manifest_digest_hex(),
            active_store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
            active_store_patch_id: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            active_store_content_digest_hex: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.clone()),
            resolved_enabled_load_order: self
                .active_manifest
                .resolved_enabled_load_order()
                .into_iter()
                .map(|m| m.as_str().to_owned())
                .collect(),
            active_mods,
            rollback_stack_depth: self.rollback_stack.len(),
            policy: self.policy.clone(),
            stats: self.stats,
            history: self.history.clone(),
            events: self.events.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
            snapshot_digest_blake3: [0_u8; 32],
        };
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_blake3();
        snapshot
    }

    // --- 只读查询接口 ---

    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    #[must_use]
    pub const fn tx_sequence(&self) -> u64 {
        self.tx_sequence
    }

    #[must_use]
    pub const fn is_pie_session_active(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    #[must_use]
    pub const fn policy(&self) -> &ModLoadOrderRuntimePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn active_manifest(&self) -> &ModLoadOrderManifest {
        &self.active_manifest
    }

    #[must_use]
    pub const fn baseline_manifest(&self) -> &ModLoadOrderManifest {
        &self.baseline_manifest
    }

    #[must_use]
    pub const fn active_store_snapshot(&self) -> Option<&ModLoadOrderDeltaPatchSnapshot> {
        self.active_store_snapshot.as_ref()
    }

    #[must_use]
    pub fn resolved_enabled_load_order(&self) -> Vec<ModId> {
        self.active_manifest.resolved_enabled_load_order()
    }

    #[must_use]
    pub fn active_mod_entry(&self, mod_id: &ModId) -> Option<&ModLoadOrderEntry> {
        self.active_manifest.entries.get(mod_id)
    }

    #[must_use]
    pub const fn rollback_stack_depth(&self) -> usize {
        self.rollback_stack.len()
    }

    #[must_use]
    pub const fn stats(&self) -> &ModLoadOrderRuntimeStats {
        &self.stats
    }

    #[must_use]
    pub fn history(&self) -> &[ModLoadOrderTxHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub fn events(&self) -> &[ModLoadOrderRuntimeEvent] {
        &self.events
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[ModLoadOrderRuntimeDiagnostic] {
        &self.diagnostics
    }

    #[must_use]
    pub const fn state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    // --- 内部核心辅助逻辑 ---

    fn apply_store_snapshot_inner(
        &mut self,
        store: Option<&ModLoadOrderDeltaPatchStore>,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
        fault: ModLoadOrderHotSwapFault,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let next_manifest =
            match self.validate_and_project_store_snapshot(snapshot, &self.active_manifest, true) {
                Ok(m) => m,
                Err(err) => {
                    let diag_code = diagnostic_code_for_error(&err);
                    self.record_rejected_tx(
                        ModLoadOrderTxKind::HotSwapStoreSnapshot,
                        Some(snapshot.patch_id.clone()),
                        Some(snapshot.snapshot_seq),
                        &prev_digest_hex,
                        diag_code,
                        None,
                        &err,
                    );
                    return Err(err);
                }
            };

        let patch = match plan_mod_load_order_delta(
            &self.active_manifest,
            &next_manifest,
            snapshot.logical_patch_version,
        ) {
            Ok(p) => p,
            Err(err) => {
                let wrapped = ModLoadOrderRuntimeBridgeError::AssetDelta(err);
                self.record_rejected_tx(
                    ModLoadOrderTxKind::HotSwapStoreSnapshot,
                    Some(snapshot.patch_id.clone()),
                    Some(snapshot.snapshot_seq),
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::PatchDiagnosticBlocked,
                    None,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let options = self.policy.to_preflight_options();
        let (verified_manifest, apply_outcome) =
            match apply_mod_load_order_delta_cloned_with_options(
                &self.active_manifest,
                &patch,
                &options,
            ) {
                Ok(res) => res,
                Err(err) => {
                    let wrapped = ModLoadOrderRuntimeBridgeError::AssetDelta(err);
                    self.record_rejected_tx(
                        ModLoadOrderTxKind::HotSwapStoreSnapshot,
                        Some(snapshot.patch_id.clone()),
                        Some(snapshot.snapshot_seq),
                        &prev_digest_hex,
                        ModLoadOrderDiagnosticCode::ProtectedModApprovalRequired,
                        None,
                        &wrapped,
                    );
                    return Err(wrapped);
                }
            };

        if matches!(fault, ModLoadOrderHotSwapFault::FailBeforeCommit) {
            let err = ModLoadOrderRuntimeBridgeError::FaultInjectedBeforeCommit;
            self.record_fault_rollback_tx(
                ModLoadOrderTxKind::HotSwapStoreSnapshot,
                Some(snapshot.patch_id.clone()),
                Some(snapshot.snapshot_seq),
                &prev_digest_hex,
                ModLoadOrderDiagnosticCode::FaultInjectedBeforeCommit,
                &err,
            );
            return Err(err);
        }

        if let Some(store_ref) = store {
            let store_fault = match fault {
                ModLoadOrderHotSwapFault::FailDuringStorePersist(f) => f,
                _ => ModLoadOrderDeltaPatchFaultInjection::None,
            };
            if let Err(err) = store_ref.save_snapshot_with_fault(snapshot, store_fault) {
                let wrapped = ModLoadOrderRuntimeBridgeError::Store(err);
                self.record_fault_rollback_tx(
                    ModLoadOrderTxKind::HotSwapStoreSnapshot,
                    Some(snapshot.patch_id.clone()),
                    Some(snapshot.snapshot_seq),
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::FaultInjectedDuringStorePersist,
                    &wrapped,
                );
                return Err(wrapped);
            }
            self.stats.store_persists = self.stats.store_persists.saturating_add(1);
        }

        Ok(self.commit_manifest_change(
            ModLoadOrderTxKind::HotSwapStoreSnapshot,
            Some(snapshot.patch_id.clone()),
            verified_manifest,
            apply_outcome,
            Some(snapshot.clone()),
            &prev_digest_hex,
            &format!(
                "committed store snapshot seq={} patch_id='{}'",
                snapshot.snapshot_seq, snapshot.patch_id
            ),
        ))
    }

    fn rollback_store_inner(
        &mut self,
        store: &ModLoadOrderDeltaPatchStore,
        target: StoreRollbackTarget<'_>,
        kind: ModLoadOrderTxKind,
        fault: ModLoadOrderHotSwapFault,
    ) -> Result<ModLoadOrderTxOutcome, ModLoadOrderRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let (target_seq_hint, target_patch_hint) = match target {
            StoreRollbackTarget::Sequence(seq) => (Some(seq), None),
            StoreRollbackTarget::PatchId(id) => (None, Some(id.to_owned())),
        };

        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let err = ModLoadOrderRuntimeBridgeError::PieStoreWriteBlocked;
            self.record_rejected_tx(
                kind,
                target_patch_hint,
                target_seq_hint,
                &prev_digest_hex,
                ModLoadOrderDiagnosticCode::PieStoreWriteBlocked,
                None,
                &err,
            );
            return Err(err);
        }

        // 先在只读阶段读取并校验目标历史快照，确保目标有效且可投影，避免无效回滚污染持久层
        let target_snapshot = match target {
            StoreRollbackTarget::Sequence(seq) => store.load_history_sequence(seq),
            StoreRollbackTarget::PatchId(id) => store.load_history_by_patch_id(id),
        };
        let target_snapshot = match target_snapshot {
            Ok(snap) => snap,
            Err(err) => {
                let wrapped = ModLoadOrderRuntimeBridgeError::Store(err);
                self.record_rejected_tx(
                    kind,
                    target_patch_hint,
                    target_seq_hint,
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::StoreSequenceOrPatchNotFound,
                    None,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let restored_manifest = match self.validate_and_project_store_snapshot(
            &target_snapshot,
            &self.active_manifest,
            false,
        ) {
            Ok(m) => m,
            Err(err) => {
                let diag_code = diagnostic_code_for_error(&err);
                self.record_rejected_tx(
                    kind,
                    Some(target_snapshot.patch_id.clone()),
                    Some(target_snapshot.snapshot_seq),
                    &prev_digest_hex,
                    diag_code,
                    None,
                    &err,
                );
                return Err(err);
            }
        };

        if matches!(fault, ModLoadOrderHotSwapFault::FailBeforeCommit) {
            let err = ModLoadOrderRuntimeBridgeError::FaultInjectedBeforeCommit;
            self.record_fault_rollback_tx(
                kind,
                Some(target_snapshot.patch_id.clone()),
                Some(target_snapshot.snapshot_seq),
                &prev_digest_hex,
                ModLoadOrderDiagnosticCode::FaultInjectedBeforeCommit,
                &err,
            );
            return Err(err);
        }

        let store_fault = match fault {
            ModLoadOrderHotSwapFault::FailDuringStorePersist(f) => f,
            _ => ModLoadOrderDeltaPatchFaultInjection::None,
        };
        let rollback_report = match target {
            StoreRollbackTarget::Sequence(seq) => {
                store.rollback_to_sequence_with_fault(seq, store_fault)
            }
            StoreRollbackTarget::PatchId(id) => {
                store.rollback_to_patch_id_with_fault(id, store_fault)
            }
        };
        let rollback_report = match rollback_report {
            Ok(rep) => rep,
            Err(err) => {
                let wrapped = ModLoadOrderRuntimeBridgeError::Store(err);
                self.record_fault_rollback_tx(
                    kind,
                    Some(target_snapshot.patch_id.clone()),
                    Some(target_snapshot.snapshot_seq),
                    &prev_digest_hex,
                    ModLoadOrderDiagnosticCode::FaultInjectedDuringStorePersist,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.rolled_back_transactions = self.stats.rolled_back_transactions.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = restored_manifest;
        self.active_store_snapshot = Some(target_snapshot.clone());

        let new_digest_hex = self.active_manifest.manifest_digest_hex();
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModLoadOrderTxStatus::RolledBack,
            patch_id: Some(target_snapshot.patch_id.clone()),
            store_snapshot_seq: Some(target_snapshot.snapshot_seq),
            previous_manifest_digest_hex: &prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: format!(
                "rolled back store to seq={} patch_id='{}'",
                rollback_report.restored_seq, rollback_report.restored_patch_id
            ),
        });
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::RollbackCommitted,
            Some(target_snapshot.patch_id.clone()),
            format!(
                "rolled back store to seq={} patch_id='{}'",
                rollback_report.restored_seq, rollback_report.restored_patch_id
            ),
        );
        self.recompute_state_digest();

        Ok(ModLoadOrderTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: ModLoadOrderTxStatus::RolledBack,
            patch_id: Some(target_snapshot.patch_id),
            store_snapshot_seq: Some(target_snapshot.snapshot_seq),
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: new_digest_hex,
            resolved_enabled_load_order: self.active_manifest.resolved_enabled_load_order(),
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3,
            store_rollback_report: Some(rollback_report),
            recovery_report: None,
        })
    }

    fn validate_and_project_store_snapshot(
        &self,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
        current_manifest: &ModLoadOrderManifest,
        enforce_base_order_match: bool,
    ) -> Result<ModLoadOrderManifest, ModLoadOrderRuntimeBridgeError> {
        // 1. 双层 BLAKE3 摘要校验
        let computed_payload = snapshot.compute_payload_blake3_hex();
        if computed_payload != snapshot.payload_blake3_hex {
            return Err(ModLoadOrderRuntimeBridgeError::DualLayerDigestMismatch {
                layer: "payload",
                expected_hex: snapshot.payload_blake3_hex.clone(),
                actual_hex: computed_payload,
            });
        }
        let computed_content = snapshot.compute_content_blake3_hex();
        if computed_content != snapshot.content_blake3_hex {
            return Err(ModLoadOrderRuntimeBridgeError::DualLayerDigestMismatch {
                layer: "content",
                expected_hex: snapshot.content_blake3_hex.clone(),
                actual_hex: computed_content,
            });
        }
        snapshot.validate()?;

        // 2. 基线摘要连续性校验（可选策略）
        if enforce_base_order_match
            && self.policy.require_store_base_order_match
            && let Some(active_snap) = self.active_store_snapshot.as_ref()
            && snapshot.base_order_blake3_hex != active_snap.target_order_blake3_hex
        {
            return Err(ModLoadOrderRuntimeBridgeError::BaseOrderDigestMismatch {
                expected_hex: active_snap.target_order_blake3_hex.clone(),
                actual_hex: snapshot.base_order_blake3_hex.clone(),
            });
        }

        // 3. 风险级别与冲突审计阻断门禁
        if self.policy.reject_blocked_risk
            && snapshot.preflight_audit.risk_level == ModLoadOrderRiskLevel::Blocked
        {
            return Err(ModLoadOrderRuntimeBridgeError::ConflictAuditBlocked {
                risk_level: snapshot.preflight_audit.risk_level,
                blocking_count: snapshot.preflight_audit.blocking_count as usize,
                detail: String::from("snapshot preflight audit risk_level is blocked"),
            });
        }

        let resulting_entries = snapshot.preview_resulting_load_order()?;
        let live_findings = audit_load_order_conflicts(&resulting_entries);
        let live_blocking = live_findings.iter().filter(|f| f.blocking).count();
        let audit_blocking = (snapshot.preflight_audit.blocking_count as usize).max(
            snapshot
                .preflight_audit
                .findings
                .iter()
                .filter(|f| f.blocking)
                .count(),
        );
        if self.policy.reject_blocking_findings && (audit_blocking > 0 || live_blocking > 0) {
            return Err(ModLoadOrderRuntimeBridgeError::ConflictAuditBlocked {
                risk_level: snapshot.preflight_audit.risk_level,
                blocking_count: audit_blocking.max(live_blocking),
                detail: format!(
                    "blocking conflict findings present (audit={audit_blocking}, live={live_blocking})"
                ),
            });
        }

        // 4. 审批状态门禁
        let verdict = snapshot.preflight_audit.approval_verdict;
        if !self.policy.approval_gate_policy.allows_verdict(verdict) {
            return Err(ModLoadOrderRuntimeBridgeError::ApprovalGateRejected {
                verdict,
                policy: self.policy.approval_gate_policy,
            });
        }

        // 5. 核心/锁定 Mod 保护审批门禁
        if let Some(mod_id) = self
            .find_unapproved_protected_store_ops(snapshot)
            .into_iter()
            .next()
        {
            return Err(
                ModLoadOrderRuntimeBridgeError::ProtectedModApprovalRequired {
                    mod_id,
                    detail: String::from(
                        "store operation mutates locked/protected mod without approval",
                    ),
                },
            );
        }

        // 6. 覆盖域白名单门禁
        if let Some(domain) = self
            .find_unapproved_override_domains(snapshot)
            .into_iter()
            .next()
        {
            return Err(ModLoadOrderRuntimeBridgeError::OverrideDomainApprovalRequired { domain });
        }

        // 7. 投影为资产层 `ModLoadOrderManifest` 并校验拓扑完整性
        project_store_entries_to_manifest(&resulting_entries, current_manifest)
    }

    fn find_unapproved_protected_store_ops(
        &self,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
    ) -> BTreeSet<String> {
        let mut unapproved = BTreeSet::new();
        for op in &snapshot.operations {
            let baseline_locked = snapshot
                .baseline_entries
                .get(&op.mod_id)
                .is_some_and(|e| e.locked);
            let active_protected = ModId::parse(&op.mod_id)
                .ok()
                .and_then(|id| self.active_manifest.entries.get(&id))
                .is_some_and(|e| e.pin_policy.is_protected());
            if !baseline_locked && !active_protected {
                continue;
            }
            let is_approved_id = ModId::parse(&op.mod_id)
                .ok()
                .is_some_and(|id| self.policy.approved_protected_mod_ids.contains(&id));
            if is_approved_id {
                continue;
            }
            let requires_approval = match op.op_kind {
                StoreModLoadOrderDeltaOpKind::Reorder | StoreModLoadOrderDeltaOpKind::PinTop => {
                    !self.policy.allow_protected_reorder
                }
                StoreModLoadOrderDeltaOpKind::Disable | StoreModLoadOrderDeltaOpKind::Remove => {
                    !self.policy.allow_protected_disable_or_remove
                }
                StoreModLoadOrderDeltaOpKind::Insert
                | StoreModLoadOrderDeltaOpKind::ConflictOverride => false,
            };
            if requires_approval {
                unapproved.insert(op.mod_id.clone());
            }
        }
        unapproved
    }

    fn find_unapproved_override_domains(
        &self,
        snapshot: &ModLoadOrderDeltaPatchSnapshot,
    ) -> BTreeSet<String> {
        if !self.policy.enforce_override_domain_allowlist {
            return BTreeSet::new();
        }
        let mut unapproved = BTreeSet::new();
        for domain in &snapshot.preflight_audit.approved_override_domains {
            if !self.policy.approved_override_domains.contains(domain) {
                unapproved.insert(domain.clone());
            }
        }
        for op in &snapshot.operations {
            if op.op_kind == StoreModLoadOrderDeltaOpKind::ConflictOverride {
                if let Some(domain) = op.conflict_resolution_domain.as_ref()
                    && !self.policy.approved_override_domains.contains(domain)
                {
                    unapproved.insert(domain.clone());
                }
                for domain in &op.added_override_domains {
                    if !self.policy.approved_override_domains.contains(domain) {
                        unapproved.insert(domain.clone());
                    }
                }
            }
        }
        unapproved
    }

    fn degrade_to_clean_baseline(
        &mut self,
        prev_digest_hex: &str,
        reason: &str,
        recovery_report: Option<ModLoadOrderDeltaPatchRecoveryReport>,
    ) -> ModLoadOrderTxOutcome {
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.store_recoveries = self.stats.store_recoveries.saturating_add(1);
        self.stats.store_degradations = self.stats.store_degradations.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = self.baseline_manifest.clone();
        self.active_store_snapshot = None;

        self.record_diagnostic(
            tx_seq,
            ModLoadOrderDiagnosticSeverity::Warning,
            ModLoadOrderDiagnosticCode::StoreDegradedToBaseline,
            None,
            reason.to_owned(),
        );
        let new_digest_hex = self.active_manifest.manifest_digest_hex();
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModLoadOrderTxKind::LoadFromStore,
            status: ModLoadOrderTxStatus::Recovered,
            patch_id: None,
            store_snapshot_seq: None,
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: reason.to_owned(),
        });
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::StoreDegradedToBaseline,
            None,
            reason.to_owned(),
        );
        self.recompute_state_digest();
        ModLoadOrderTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModLoadOrderTxKind::LoadFromStore,
            status: ModLoadOrderTxStatus::Recovered,
            patch_id: None,
            store_snapshot_seq: None,
            previous_manifest_digest_hex: prev_digest_hex.to_owned(),
            new_manifest_digest_hex: new_digest_hex,
            resolved_enabled_load_order: self.active_manifest.resolved_enabled_load_order(),
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3,
            store_rollback_report: None,
            recovery_report,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_manifest_change(
        &mut self,
        kind: ModLoadOrderTxKind,
        patch_id: Option<String>,
        next_manifest: ModLoadOrderManifest,
        apply_outcome: ModLoadOrderDeltaApplyOutcome,
        next_store_snapshot: Option<ModLoadOrderDeltaPatchSnapshot>,
        prev_digest_hex: &str,
        detail: &str,
    ) -> ModLoadOrderTxOutcome {
        let tx_seq = self.next_tx_seq();
        let previous_store_snapshot = self.active_store_snapshot.clone();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.committed_hot_swaps = self.stats.committed_hot_swaps.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = next_manifest;
        if let Some(snap) = next_store_snapshot {
            self.active_store_snapshot = Some(snap);
        }

        self.rollback_stack.push(LocalRollbackRecord {
            tx_seq,
            patch_id: patch_id.clone(),
            rollback_plan: apply_outcome.rollback,
            previous_store_snapshot,
        });
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let overflow = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..overflow);
        }

        let new_digest_hex = self.active_manifest.manifest_digest_hex();
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModLoadOrderTxStatus::Committed,
            patch_id: patch_id.clone(),
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: detail.to_owned(),
        });
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::HotSwapCommitted,
            patch_id.clone(),
            detail.to_owned(),
        );
        self.recompute_state_digest();

        ModLoadOrderTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: ModLoadOrderTxStatus::Committed,
            patch_id,
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: prev_digest_hex.to_owned(),
            new_manifest_digest_hex: new_digest_hex,
            resolved_enabled_load_order: self.active_manifest.resolved_enabled_load_order(),
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3,
            store_rollback_report: None,
            recovery_report: None,
        }
    }

    fn commit_noop_tx(
        &mut self,
        kind: ModLoadOrderTxKind,
        patch_id: Option<String>,
        store_snapshot_seq: Option<u64>,
        prev_digest_hex: &str,
        detail: &str,
    ) -> ModLoadOrderTxOutcome {
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.noop_hot_swaps = self.stats.noop_hot_swaps.saturating_add(1);
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModLoadOrderTxStatus::NoOp,
            patch_id: patch_id.clone(),
            store_snapshot_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: prev_digest_hex,
            detail: detail.to_owned(),
        });
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::HotSwapNoOp,
            patch_id.clone(),
            detail.to_owned(),
        );
        self.recompute_state_digest();
        ModLoadOrderTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: ModLoadOrderTxStatus::NoOp,
            patch_id,
            store_snapshot_seq,
            previous_manifest_digest_hex: prev_digest_hex.to_owned(),
            new_manifest_digest_hex: prev_digest_hex.to_owned(),
            resolved_enabled_load_order: self.active_manifest.resolved_enabled_load_order(),
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3,
            store_rollback_report: None,
            recovery_report: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_rejected_tx(
        &mut self,
        kind: ModLoadOrderTxKind,
        patch_id: Option<String>,
        store_snapshot_seq: Option<u64>,
        prev_digest_hex: &str,
        diag_code: ModLoadOrderDiagnosticCode,
        mod_id: Option<String>,
        err: &ModLoadOrderRuntimeBridgeError,
    ) {
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.rejected_transactions = self.stats.rejected_transactions.saturating_add(1);
        self.record_diagnostic(
            tx_seq,
            ModLoadOrderDiagnosticSeverity::Error,
            diag_code,
            mod_id,
            err.to_string(),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModLoadOrderTxStatus::Rejected,
            patch_id: patch_id.clone(),
            store_snapshot_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: prev_digest_hex,
            detail: err.to_string(),
        });
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::HotSwapRejected,
            patch_id,
            err.to_string(),
        );
        self.recompute_state_digest();
    }

    fn record_fault_rollback_tx(
        &mut self,
        kind: ModLoadOrderTxKind,
        patch_id: Option<String>,
        store_snapshot_seq: Option<u64>,
        prev_digest_hex: &str,
        diag_code: ModLoadOrderDiagnosticCode,
        err: &ModLoadOrderRuntimeBridgeError,
    ) {
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.rolled_back_transactions = self.stats.rolled_back_transactions.saturating_add(1);
        self.record_diagnostic(
            tx_seq,
            ModLoadOrderDiagnosticSeverity::Error,
            diag_code,
            None,
            err.to_string(),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModLoadOrderTxStatus::RolledBack,
            patch_id: patch_id.clone(),
            store_snapshot_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: prev_digest_hex,
            detail: err.to_string(),
        });
        self.record_event(
            tx_seq,
            ModLoadOrderEventKind::HotSwapRolledBack,
            patch_id,
            err.to_string(),
        );
        self.recompute_state_digest();
    }

    fn next_tx_seq(&mut self) -> u64 {
        self.tx_sequence = self.tx_sequence.saturating_add(1);
        self.tx_sequence
    }

    fn record_history(&mut self, input: HistoryRecordInput<'_>) -> [u8; 32] {
        let enabled_mod_count = self.active_manifest.enabled_mod_count();
        let pie_active = self.is_pie_session_active();
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_LOAD_ORDER_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
        hasher.write_u64(input.tx_seq);
        hasher.write_u64(self.runtime_generation);
        hasher.write_str(input.kind.as_str());
        hasher.write_str(input.status.as_str());
        hasher.write_bool(pie_active);
        hash_opt_str(&mut hasher, input.patch_id.as_deref());
        hash_opt_u64(&mut hasher, input.store_snapshot_seq);
        hasher.write_str(input.previous_manifest_digest_hex);
        hasher.write_str(input.new_manifest_digest_hex);
        hasher.write_u64(enabled_mod_count as u64);
        hasher.write_str(&input.detail);
        let tx_digest_blake3 = hasher.finalize();

        self.history.push(ModLoadOrderTxHistoryEntry {
            tx_seq: input.tx_seq,
            runtime_generation: self.runtime_generation,
            kind: input.kind,
            status: input.status,
            pie_session_active: pie_active,
            patch_id: input.patch_id,
            store_snapshot_seq: input.store_snapshot_seq,
            previous_manifest_digest_hex: input.previous_manifest_digest_hex.to_owned(),
            new_manifest_digest_hex: input.new_manifest_digest_hex.to_owned(),
            enabled_mod_count,
            detail: input.detail,
            tx_digest_blake3,
        });
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
        tx_digest_blake3
    }

    fn record_event(
        &mut self,
        tx_seq: u64,
        kind: ModLoadOrderEventKind,
        patch_id: Option<String>,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.events.push(ModLoadOrderRuntimeEvent {
            event_seq: self.event_sequence,
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            pie_session_active: self.is_pie_session_active(),
            patch_id,
            detail,
        });
        if self.events.len() > self.policy.max_events_len {
            let overflow = self.events.len() - self.policy.max_events_len;
            self.events.drain(0..overflow);
        }
    }

    fn record_diagnostic(
        &mut self,
        tx_seq: u64,
        severity: ModLoadOrderDiagnosticSeverity,
        code: ModLoadOrderDiagnosticCode,
        mod_id: Option<String>,
        detail: String,
    ) {
        self.diagnostic_sequence = self.diagnostic_sequence.saturating_add(1);
        self.diagnostics.push(ModLoadOrderRuntimeDiagnostic {
            diagnostic_seq: self.diagnostic_sequence,
            tx_seq,
            severity,
            code,
            mod_id,
            detail,
        });
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
    }

    fn trim_buffers_to_policy(&mut self) {
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
        if self.events.len() > self.policy.max_events_len {
            let overflow = self.events.len() - self.policy.max_events_len;
            self.events.drain(0..overflow);
        }
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let overflow = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..overflow);
        }
    }

    fn recompute_state_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_LOAD_ORDER_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        hasher.write_u32(MOD_LOAD_ORDER_DELTA_BRIDGE_SCHEMA_VERSION);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.diagnostic_sequence);
        hasher.write_bool(self.is_pie_session_active());
        hasher.write_bytes(&self.active_manifest.manifest_digest_blake3);
        hash_opt_u64(
            &mut hasher,
            self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
        );
        hash_opt_str(
            &mut hasher,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.as_str()),
        );
        hash_opt_str(
            &mut hasher,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.as_str()),
        );
        hasher.write_u64(self.rollback_stack.len() as u64);
        for rec in &self.rollback_stack {
            hasher.write_u64(rec.tx_seq);
            hasher.write_bytes(&rec.rollback_plan.rollback_digest_blake3);
        }
        hash_policy(&mut hasher, &self.policy);
        hash_stats(&mut hasher, &self.stats);
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hash_history_entry(&mut hasher, entry);
        }
        hasher.write_u64(self.events.len() as u64);
        for event in &self.events {
            hash_event(&mut hasher, event);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_diagnostic(&mut hasher, diag);
        }
        self.state_digest_blake3 = hasher.finalize();
    }
}

impl PieParticipant for ModLoadOrderDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_LOAD_ORDER_DELTA_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ModLoadOrderPieSnapshot {
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            policy: self.policy.clone(),
            active_manifest: self.active_manifest.clone(),
            active_store_snapshot: self.active_store_snapshot.clone(),
            rollback_stack: self.rollback_stack.clone(),
            stats: self.stats,
            history: self.history.clone(),
            events: self.events.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
        });
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.as_ref() {
            self.runtime_generation = saved.runtime_generation;
            self.tx_sequence = saved.tx_sequence;
            self.event_sequence = saved.event_sequence;
            self.diagnostic_sequence = saved.diagnostic_sequence;
            self.policy = saved.policy.clone();
            self.active_manifest = saved.active_manifest.clone();
            self.active_store_snapshot = saved.active_store_snapshot.clone();
            self.rollback_stack = saved.rollback_stack.clone();
            self.stats = saved.stats;
            self.history = saved.history.clone();
            self.events = saved.events.clone();
            self.diagnostics = saved.diagnostics.clone();
            self.stats.pie_resets = self.stats.pie_resets.saturating_add(1);
            let tx_seq = self.tx_sequence;
            self.record_event(
                tx_seq,
                ModLoadOrderEventKind::PieReset,
                self.active_store_snapshot
                    .as_ref()
                    .map(|s| s.patch_id.clone()),
                String::from("reset PIE session state to captured host snapshot"),
            );
            self.recompute_state_digest();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.runtime_generation = saved.runtime_generation;
            self.tx_sequence = saved.tx_sequence;
            self.event_sequence = saved.event_sequence;
            self.diagnostic_sequence = saved.diagnostic_sequence;
            self.policy = saved.policy;
            self.active_manifest = saved.active_manifest;
            self.active_store_snapshot = saved.active_store_snapshot;
            self.rollback_stack = saved.rollback_stack;
            self.stats = saved.stats;
            self.history = saved.history;
            self.events = saved.events;
            self.diagnostics = saved.diagnostics;
            self.state_digest_blake3 = saved.state_digest_blake3;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3
    }
}

#[derive(Debug, Clone, Copy)]
enum StoreRollbackTarget<'a> {
    Sequence(u64),
    PatchId(&'a str),
}

fn default_clean_manifest() -> Result<ModLoadOrderManifest, ModLoadOrderRuntimeBridgeError> {
    Ok(ModLoadOrderManifest::builder()
        .with_profile_id("default")
        .with_default_override_policy(ModOverrideConflictPolicy::LastWins)
        .build()?)
}

fn project_store_entries_to_manifest(
    entries: &BTreeMap<String, StoreModLoadOrderEntry>,
    reference_manifest: &ModLoadOrderManifest,
) -> Result<ModLoadOrderManifest, ModLoadOrderRuntimeBridgeError> {
    let mut builder = ModLoadOrderManifest::builder()
        .with_profile_id(reference_manifest.profile_id.clone())
        .with_default_override_policy(reference_manifest.default_override_policy);

    for store_entry in entries.values() {
        let mod_id = ModId::parse(&store_entry.mod_id).map_err(|reason| {
            ModLoadOrderRuntimeBridgeError::StoreConversionFailed {
                reason: format!("invalid mod_id '{}': {reason}", store_entry.mod_id),
            }
        })?;
        let existing = reference_manifest.entries.get(&mod_id);
        let pin_policy = if store_entry.locked {
            match existing.map(|e| e.pin_policy) {
                Some(ModLoadOrderPinPolicy::CoreBaseLocked) => {
                    ModLoadOrderPinPolicy::CoreBaseLocked
                }
                _ => ModLoadOrderPinPolicy::PinnedOrder,
            }
        } else {
            ModLoadOrderPinPolicy::Unpinned
        };
        let override_policy = existing
            .map(|e| e.override_policy)
            .unwrap_or(reference_manifest.default_override_policy);

        let mut load_before = BTreeSet::new();
        for dep in &store_entry.load_before {
            let dep_id = ModId::parse(dep).map_err(|reason| {
                ModLoadOrderRuntimeBridgeError::StoreConversionFailed {
                    reason: format!("invalid load_before mod_id '{dep}': {reason}"),
                }
            })?;
            load_before.insert(dep_id);
        }
        let mut load_after = BTreeSet::new();
        for dep in &store_entry.load_after {
            let dep_id = ModId::parse(dep).map_err(|reason| {
                ModLoadOrderRuntimeBridgeError::StoreConversionFailed {
                    reason: format!("invalid load_after mod_id '{dep}': {reason}"),
                }
            })?;
            load_after.insert(dep_id);
        }

        let notes = existing.map(|e| e.notes.clone()).unwrap_or_default();
        let entry = ModLoadOrderEntry::new(
            mod_id,
            store_entry.priority_slot,
            store_entry.enabled,
            pin_policy,
            override_policy,
            load_before,
            load_after,
            notes,
        )?;
        builder = builder.add_entry(entry);
    }

    Ok(builder.build()?)
}

const fn diagnostic_code_for_error(
    err: &ModLoadOrderRuntimeBridgeError,
) -> ModLoadOrderDiagnosticCode {
    match err {
        ModLoadOrderRuntimeBridgeError::DualLayerDigestMismatch { .. } => {
            ModLoadOrderDiagnosticCode::DualLayerDigestMismatch
        }
        ModLoadOrderRuntimeBridgeError::BaseOrderDigestMismatch { .. } => {
            ModLoadOrderDiagnosticCode::BaseOrderDigestMismatch
        }
        ModLoadOrderRuntimeBridgeError::ApprovalGateRejected { .. } => {
            ModLoadOrderDiagnosticCode::ApprovalGateRejected
        }
        ModLoadOrderRuntimeBridgeError::ProtectedModApprovalRequired { .. } => {
            ModLoadOrderDiagnosticCode::ProtectedModApprovalRequired
        }
        ModLoadOrderRuntimeBridgeError::OverrideDomainApprovalRequired { .. } => {
            ModLoadOrderDiagnosticCode::OverrideDomainApprovalRequired
        }
        ModLoadOrderRuntimeBridgeError::ConflictAuditBlocked { .. } => {
            ModLoadOrderDiagnosticCode::ConflictAuditBlocked
        }
        ModLoadOrderRuntimeBridgeError::PieStoreWriteBlocked => {
            ModLoadOrderDiagnosticCode::PieStoreWriteBlocked
        }
        ModLoadOrderRuntimeBridgeError::FaultInjectedBeforeCommit => {
            ModLoadOrderDiagnosticCode::FaultInjectedBeforeCommit
        }
        ModLoadOrderRuntimeBridgeError::RollbackStackEmpty => {
            ModLoadOrderDiagnosticCode::RollbackStackEmpty
        }
        _ => ModLoadOrderDiagnosticCode::PatchDiagnosticBlocked,
    }
}

// ============================================================================
// 确定性 BLAKE3 哈希辅助函数
// ============================================================================

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_str(v);
        }
        None => hasher.write_bool(false),
    }
}

fn hash_policy(hasher: &mut Blake3Hasher, policy: &ModLoadOrderRuntimePolicy) {
    hasher.write_bool(policy.allow_protected_reorder);
    hasher.write_bool(policy.allow_protected_disable_or_remove);
    hasher.write_u64(policy.approved_protected_mod_ids.len() as u64);
    for id in &policy.approved_protected_mod_ids {
        hasher.write_str(id.as_str());
    }
    hasher.write_bool(policy.enforce_override_domain_allowlist);
    hasher.write_u64(policy.approved_override_domains.len() as u64);
    for domain in &policy.approved_override_domains {
        hasher.write_str(domain);
    }
    hasher.write_str(policy.approval_gate_policy.as_str());
    hasher.write_bool(policy.reject_blocked_risk);
    hasher.write_bool(policy.reject_blocking_findings);
    hasher.write_bool(policy.enforce_patch_diagnostic_clean);
    hasher.write_bool(policy.require_store_base_order_match);
    hasher.write_bool(policy.allow_noop_commits);
    hasher.write_bool(policy.reject_store_writes_during_pie);
    hasher.write_str(policy.store_load_mode.as_str());
    hasher.write_u64(policy.max_history_len as u64);
    hasher.write_u64(policy.max_diagnostics_len as u64);
    hasher.write_u64(policy.max_events_len as u64);
    hasher.write_u64(policy.max_rollback_stack_len as u64);
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &ModLoadOrderRuntimeStats) {
    hasher.write_u64(stats.total_transactions);
    hasher.write_u64(stats.committed_hot_swaps);
    hasher.write_u64(stats.noop_hot_swaps);
    hasher.write_u64(stats.rejected_transactions);
    hasher.write_u64(stats.rolled_back_transactions);
    hasher.write_u64(stats.store_loads);
    hasher.write_u64(stats.store_recoveries);
    hasher.write_u64(stats.store_degradations);
    hasher.write_u64(stats.store_persists);
    hasher.write_u64(stats.pie_sessions_entered);
    hasher.write_u64(stats.pie_sessions_exited);
    hasher.write_u64(stats.pie_resets);
}

fn hash_active_mod_summary(hasher: &mut Blake3Hasher, summary: &ModLoadOrderActiveModSummary) {
    hasher.write_str(&summary.mod_id);
    hasher.write_u32(summary.priority_slot);
    hasher.write_bool(summary.enabled);
    hasher.write_str(summary.pin_policy.as_str());
    hasher.write_str(summary.override_policy.as_str());
    hasher.write_u64(summary.load_before.len() as u64);
    for dep in &summary.load_before {
        hasher.write_str(dep);
    }
    hasher.write_u64(summary.load_after.len() as u64);
    for dep in &summary.load_after {
        hasher.write_str(dep);
    }
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &ModLoadOrderTxHistoryEntry) {
    hasher.write_u64(entry.tx_seq);
    hasher.write_u64(entry.runtime_generation);
    hasher.write_str(entry.kind.as_str());
    hasher.write_str(entry.status.as_str());
    hasher.write_bool(entry.pie_session_active);
    hash_opt_str(hasher, entry.patch_id.as_deref());
    hash_opt_u64(hasher, entry.store_snapshot_seq);
    hasher.write_str(&entry.previous_manifest_digest_hex);
    hasher.write_str(&entry.new_manifest_digest_hex);
    hasher.write_u64(entry.enabled_mod_count as u64);
    hasher.write_str(&entry.detail);
    hasher.write_bytes(&entry.tx_digest_blake3);
}

fn hash_event(hasher: &mut Blake3Hasher, event: &ModLoadOrderRuntimeEvent) {
    hasher.write_u64(event.event_seq);
    hasher.write_u64(event.tx_seq);
    hasher.write_u64(event.runtime_generation);
    hasher.write_str(event.kind.as_str());
    hasher.write_bool(event.pie_session_active);
    hash_opt_str(hasher, event.patch_id.as_deref());
    hasher.write_str(&event.detail);
}

fn hash_diagnostic(hasher: &mut Blake3Hasher, diag: &ModLoadOrderRuntimeDiagnostic) {
    hasher.write_u64(diag.diagnostic_seq);
    hasher.write_u64(diag.tx_seq);
    hasher.write_str(diag.severity.as_str());
    hasher.write_str(diag.code.as_str());
    hash_opt_str(hasher, diag.mod_id.as_deref());
    hasher.write_str(&diag.detail);
}

fn parse_pin_policy(raw: &str) -> Option<ModLoadOrderPinPolicy> {
    match raw {
        "Unpinned" => Some(ModLoadOrderPinPolicy::Unpinned),
        "PinnedOrder" => Some(ModLoadOrderPinPolicy::PinnedOrder),
        "CoreBaseLocked" => Some(ModLoadOrderPinPolicy::CoreBaseLocked),
        _ => None,
    }
}

fn parse_override_policy(raw: &str) -> Option<ModOverrideConflictPolicy> {
    match raw {
        "LastWins" => Some(ModOverrideConflictPolicy::LastWins),
        "FirstWins" => Some(ModOverrideConflictPolicy::FirstWins),
        "MergePreferHigher" => Some(ModOverrideConflictPolicy::MergePreferHigher),
        "StrictFail" => Some(ModOverrideConflictPolicy::StrictFail),
        _ => None,
    }
}

fn parse_hash_hex(raw: &str) -> Result<[u8; 32], ModLoadOrderRuntimeBridgeError> {
    hex_to_hash(raw).ok_or_else(|| ModLoadOrderRuntimeBridgeError::Serialization {
        reason: format!("invalid 64-char BLAKE3 hex digest: '{raw}'"),
    })
}

// ============================================================================
// 规范 LF RON 序列化与解析（零外部依赖，确定性顺序）
// ============================================================================

struct RonWriter<'a> {
    out: &'a mut String,
    indent: usize,
}

impl RonWriter<'_> {
    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn write_escaped_str(&mut self, value: &str) {
        self.out.push('"');
        for ch in value.chars() {
            match ch {
                '\\' => self.out.push_str("\\\\"),
                '"' => self.out.push_str("\\\""),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{{{:x}}}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }
}

fn write_ron_field_u64(w: &mut RonWriter<'_>, name: &str, value: u64) {
    w.write_indent();
    let _ = writeln!(w.out, "{name}: {value},");
}

fn write_ron_field_bool(w: &mut RonWriter<'_>, name: &str, value: bool) {
    w.write_indent();
    let _ = writeln!(w.out, "{name}: {value},");
}

fn write_ron_field_str(w: &mut RonWriter<'_>, name: &str, value: &str) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": ");
    w.write_escaped_str(value);
    w.out.push_str(",\n");
}

fn write_ron_field_opt_u64(w: &mut RonWriter<'_>, name: &str, value: Option<u64>) {
    w.write_indent();
    match value {
        Some(v) => {
            let _ = writeln!(w.out, "{name}: Some({v}),");
        }
        None => {
            let _ = writeln!(w.out, "{name}: None,");
        }
    }
}

fn write_ron_field_opt_str(w: &mut RonWriter<'_>, name: &str, value: Option<&str>) {
    w.write_indent();
    w.out.push_str(name);
    match value {
        Some(v) => {
            w.out.push_str(": Some(");
            w.write_escaped_str(v);
            w.out.push_str("),\n");
        }
        None => w.out.push_str(": None,\n"),
    }
}

fn write_ron_field_str_list<'a>(
    w: &mut RonWriter<'_>,
    name: &str,
    items: impl IntoIterator<Item = &'a str>,
) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": [");
    let mut first = true;
    for item in items {
        if !first {
            w.out.push_str(", ");
        }
        first = false;
        w.write_escaped_str(item);
    }
    w.out.push_str("],\n");
}

fn write_snapshot_ron(w: &mut RonWriter<'_>, snap: &ModLoadOrderRuntimeSnapshot) {
    w.out.push_str("(\n");
    w.indent += 1;

    write_ron_field_u64(w, "schema_version", u64::from(snap.schema_version));
    write_ron_field_u64(w, "runtime_generation", snap.runtime_generation);
    write_ron_field_u64(w, "tx_sequence", snap.tx_sequence);
    write_ron_field_u64(w, "event_sequence", snap.event_sequence);
    write_ron_field_u64(w, "diagnostic_sequence", snap.diagnostic_sequence);
    write_ron_field_bool(w, "pie_session_active", snap.pie_session_active);
    write_ron_field_str(w, "active_profile_id", &snap.active_profile_id);
    write_ron_field_str(
        w,
        "active_default_override_policy",
        snap.active_default_override_policy.as_str(),
    );
    write_ron_field_str(
        w,
        "active_manifest_digest_hex",
        &snap.active_manifest_digest_hex,
    );
    write_ron_field_opt_u64(
        w,
        "active_store_snapshot_seq",
        snap.active_store_snapshot_seq,
    );
    write_ron_field_opt_str(
        w,
        "active_store_patch_id",
        snap.active_store_patch_id.as_deref(),
    );
    write_ron_field_opt_str(
        w,
        "active_store_content_digest_hex",
        snap.active_store_content_digest_hex.as_deref(),
    );
    write_ron_field_str_list(
        w,
        "resolved_enabled_load_order",
        snap.resolved_enabled_load_order.iter().map(String::as_str),
    );

    w.write_indent();
    w.out.push_str("active_mods: {\n");
    w.indent += 1;
    for (mod_id, summary) in &snap.active_mods {
        w.write_indent();
        w.write_escaped_str(mod_id);
        w.out.push_str(": (\n");
        w.indent += 1;
        write_ron_field_str(w, "mod_id", &summary.mod_id);
        write_ron_field_u64(w, "priority_slot", u64::from(summary.priority_slot));
        write_ron_field_bool(w, "enabled", summary.enabled);
        write_ron_field_str(w, "pin_policy", summary.pin_policy.as_str());
        write_ron_field_str(w, "override_policy", summary.override_policy.as_str());
        write_ron_field_str_list(
            w,
            "load_before",
            summary.load_before.iter().map(String::as_str),
        );
        write_ron_field_str_list(
            w,
            "load_after",
            summary.load_after.iter().map(String::as_str),
        );
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("),\n");
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("},\n");

    write_ron_field_u64(w, "rollback_stack_depth", snap.rollback_stack_depth as u64);

    // policy
    w.write_indent();
    w.out.push_str("policy: (\n");
    w.indent += 1;
    write_ron_field_bool(
        w,
        "allow_protected_reorder",
        snap.policy.allow_protected_reorder,
    );
    write_ron_field_bool(
        w,
        "allow_protected_disable_or_remove",
        snap.policy.allow_protected_disable_or_remove,
    );
    write_ron_field_str_list(
        w,
        "approved_protected_mod_ids",
        snap.policy
            .approved_protected_mod_ids
            .iter()
            .map(ModId::as_str),
    );
    write_ron_field_bool(
        w,
        "enforce_override_domain_allowlist",
        snap.policy.enforce_override_domain_allowlist,
    );
    write_ron_field_str_list(
        w,
        "approved_override_domains",
        snap.policy
            .approved_override_domains
            .iter()
            .map(String::as_str),
    );
    write_ron_field_str(
        w,
        "approval_gate_policy",
        snap.policy.approval_gate_policy.as_str(),
    );
    write_ron_field_bool(w, "reject_blocked_risk", snap.policy.reject_blocked_risk);
    write_ron_field_bool(
        w,
        "reject_blocking_findings",
        snap.policy.reject_blocking_findings,
    );
    write_ron_field_bool(
        w,
        "enforce_patch_diagnostic_clean",
        snap.policy.enforce_patch_diagnostic_clean,
    );
    write_ron_field_bool(
        w,
        "require_store_base_order_match",
        snap.policy.require_store_base_order_match,
    );
    write_ron_field_bool(w, "allow_noop_commits", snap.policy.allow_noop_commits);
    write_ron_field_bool(
        w,
        "reject_store_writes_during_pie",
        snap.policy.reject_store_writes_during_pie,
    );
    write_ron_field_str(w, "store_load_mode", snap.policy.store_load_mode.as_str());
    write_ron_field_u64(w, "max_history_len", snap.policy.max_history_len as u64);
    write_ron_field_u64(
        w,
        "max_diagnostics_len",
        snap.policy.max_diagnostics_len as u64,
    );
    write_ron_field_u64(w, "max_events_len", snap.policy.max_events_len as u64);
    write_ron_field_u64(
        w,
        "max_rollback_stack_len",
        snap.policy.max_rollback_stack_len as u64,
    );
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("),\n");

    // stats
    w.write_indent();
    w.out.push_str("stats: (\n");
    w.indent += 1;
    write_ron_field_u64(w, "total_transactions", snap.stats.total_transactions);
    write_ron_field_u64(w, "committed_hot_swaps", snap.stats.committed_hot_swaps);
    write_ron_field_u64(w, "noop_hot_swaps", snap.stats.noop_hot_swaps);
    write_ron_field_u64(w, "rejected_transactions", snap.stats.rejected_transactions);
    write_ron_field_u64(
        w,
        "rolled_back_transactions",
        snap.stats.rolled_back_transactions,
    );
    write_ron_field_u64(w, "store_loads", snap.stats.store_loads);
    write_ron_field_u64(w, "store_recoveries", snap.stats.store_recoveries);
    write_ron_field_u64(w, "store_degradations", snap.stats.store_degradations);
    write_ron_field_u64(w, "store_persists", snap.stats.store_persists);
    write_ron_field_u64(w, "pie_sessions_entered", snap.stats.pie_sessions_entered);
    write_ron_field_u64(w, "pie_sessions_exited", snap.stats.pie_sessions_exited);
    write_ron_field_u64(w, "pie_resets", snap.stats.pie_resets);
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("),\n");

    // history
    w.write_indent();
    w.out.push_str("history: [\n");
    w.indent += 1;
    for entry in &snap.history {
        w.write_indent();
        w.out.push_str("(\n");
        w.indent += 1;
        write_ron_field_u64(w, "tx_seq", entry.tx_seq);
        write_ron_field_u64(w, "runtime_generation", entry.runtime_generation);
        write_ron_field_str(w, "kind", entry.kind.as_str());
        write_ron_field_str(w, "status", entry.status.as_str());
        write_ron_field_bool(w, "pie_session_active", entry.pie_session_active);
        write_ron_field_opt_str(w, "patch_id", entry.patch_id.as_deref());
        write_ron_field_opt_u64(w, "store_snapshot_seq", entry.store_snapshot_seq);
        write_ron_field_str(
            w,
            "previous_manifest_digest_hex",
            &entry.previous_manifest_digest_hex,
        );
        write_ron_field_str(w, "new_manifest_digest_hex", &entry.new_manifest_digest_hex);
        write_ron_field_u64(w, "enabled_mod_count", entry.enabled_mod_count as u64);
        write_ron_field_str(w, "detail", &entry.detail);
        write_ron_field_str(w, "tx_digest_blake3_hex", &entry.tx_digest_hex());
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("),\n");
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("],\n");

    // events
    w.write_indent();
    w.out.push_str("events: [\n");
    w.indent += 1;
    for event in &snap.events {
        w.write_indent();
        w.out.push_str("(\n");
        w.indent += 1;
        write_ron_field_u64(w, "event_seq", event.event_seq);
        write_ron_field_u64(w, "tx_seq", event.tx_seq);
        write_ron_field_u64(w, "runtime_generation", event.runtime_generation);
        write_ron_field_str(w, "kind", event.kind.as_str());
        write_ron_field_bool(w, "pie_session_active", event.pie_session_active);
        write_ron_field_opt_str(w, "patch_id", event.patch_id.as_deref());
        write_ron_field_str(w, "detail", &event.detail);
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("),\n");
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("],\n");

    // diagnostics
    w.write_indent();
    w.out.push_str("diagnostics: [\n");
    w.indent += 1;
    for diag in &snap.diagnostics {
        w.write_indent();
        w.out.push_str("(\n");
        w.indent += 1;
        write_ron_field_u64(w, "diagnostic_seq", diag.diagnostic_seq);
        write_ron_field_u64(w, "tx_seq", diag.tx_seq);
        write_ron_field_str(w, "severity", diag.severity.as_str());
        write_ron_field_str(w, "code", diag.code.as_str());
        write_ron_field_opt_str(w, "mod_id", diag.mod_id.as_deref());
        write_ron_field_str(w, "detail", &diag.detail);
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("),\n");
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("],\n");

    write_ron_field_str(w, "state_digest_blake3_hex", &snap.state_digest_hex());
    write_ron_field_str(w, "snapshot_digest_blake3_hex", &snap.snapshot_digest_hex());

    w.indent -= 1;
    w.out.push_str(")\n");
}

// ============================================================================
// 确定性 JSON 序列化与解析（零外部依赖，确定性顺序）
// ============================================================================

struct JsonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
    indent: usize,
}

impl JsonWriter<'_> {
    fn write_newline_indent(&mut self) {
        if self.pretty {
            self.out.push('\n');
            for _ in 0..self.indent {
                self.out.push_str("  ");
            }
        }
    }

    fn write_escaped_str(&mut self, value: &str) {
        self.out.push('"');
        for ch in value.chars() {
            match ch {
                '\\' => self.out.push_str("\\\\"),
                '"' => self.out.push_str("\\\""),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_key(&mut self, key: &str, first: &mut bool) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        self.write_newline_indent();
        self.write_escaped_str(key);
        if self.pretty {
            self.out.push_str(": ");
        } else {
            self.out.push(':');
        }
    }
}

fn write_json_str_array<'a>(w: &mut JsonWriter<'_>, items: impl IntoIterator<Item = &'a str>) {
    w.out.push('[');
    let mut first = true;
    for item in items {
        if !first {
            w.out.push(',');
            if w.pretty {
                w.out.push(' ');
            }
        }
        first = false;
        w.write_escaped_str(item);
    }
    w.out.push(']');
}

fn write_json_opt_u64(w: &mut JsonWriter<'_>, value: Option<u64>) {
    match value {
        Some(v) => {
            let _ = write!(w.out, "{v}");
        }
        None => w.out.push_str("null"),
    }
}

fn write_json_opt_str(w: &mut JsonWriter<'_>, value: Option<&str>) {
    match value {
        Some(v) => w.write_escaped_str(v),
        None => w.out.push_str("null"),
    }
}

fn write_snapshot_json(w: &mut JsonWriter<'_>, snap: &ModLoadOrderRuntimeSnapshot) {
    w.out.push('{');
    w.indent += 1;
    let mut first = true;

    w.write_key("schema_version", &mut first);
    let _ = write!(w.out, "{}", snap.schema_version);
    w.write_key("runtime_generation", &mut first);
    let _ = write!(w.out, "{}", snap.runtime_generation);
    w.write_key("tx_sequence", &mut first);
    let _ = write!(w.out, "{}", snap.tx_sequence);
    w.write_key("event_sequence", &mut first);
    let _ = write!(w.out, "{}", snap.event_sequence);
    w.write_key("diagnostic_sequence", &mut first);
    let _ = write!(w.out, "{}", snap.diagnostic_sequence);
    w.write_key("pie_session_active", &mut first);
    let _ = write!(w.out, "{}", snap.pie_session_active);
    w.write_key("active_profile_id", &mut first);
    w.write_escaped_str(&snap.active_profile_id);
    w.write_key("active_default_override_policy", &mut first);
    w.write_escaped_str(snap.active_default_override_policy.as_str());
    w.write_key("active_manifest_digest_hex", &mut first);
    w.write_escaped_str(&snap.active_manifest_digest_hex);
    w.write_key("active_store_snapshot_seq", &mut first);
    write_json_opt_u64(w, snap.active_store_snapshot_seq);
    w.write_key("active_store_patch_id", &mut first);
    write_json_opt_str(w, snap.active_store_patch_id.as_deref());
    w.write_key("active_store_content_digest_hex", &mut first);
    write_json_opt_str(w, snap.active_store_content_digest_hex.as_deref());
    w.write_key("resolved_enabled_load_order", &mut first);
    write_json_str_array(
        w,
        snap.resolved_enabled_load_order.iter().map(String::as_str),
    );

    // active_mods
    w.write_key("active_mods", &mut first);
    w.out.push('{');
    w.indent += 1;
    let mut mod_first = true;
    for (mod_id, summary) in &snap.active_mods {
        w.write_key(mod_id, &mut mod_first);
        w.out.push('{');
        w.indent += 1;
        let mut f = true;
        w.write_key("mod_id", &mut f);
        w.write_escaped_str(&summary.mod_id);
        w.write_key("priority_slot", &mut f);
        let _ = write!(w.out, "{}", summary.priority_slot);
        w.write_key("enabled", &mut f);
        let _ = write!(w.out, "{}", summary.enabled);
        w.write_key("pin_policy", &mut f);
        w.write_escaped_str(summary.pin_policy.as_str());
        w.write_key("override_policy", &mut f);
        w.write_escaped_str(summary.override_policy.as_str());
        w.write_key("load_before", &mut f);
        write_json_str_array(w, summary.load_before.iter().map(String::as_str));
        w.write_key("load_after", &mut f);
        write_json_str_array(w, summary.load_after.iter().map(String::as_str));
        w.indent -= 1;
        w.write_newline_indent();
        w.out.push('}');
    }
    w.indent -= 1;
    if !snap.active_mods.is_empty() {
        w.write_newline_indent();
    }
    w.out.push('}');

    w.write_key("rollback_stack_depth", &mut first);
    let _ = write!(w.out, "{}", snap.rollback_stack_depth);

    // policy
    w.write_key("policy", &mut first);
    w.out.push('{');
    w.indent += 1;
    let mut pf = true;
    w.write_key("allow_protected_reorder", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.allow_protected_reorder);
    w.write_key("allow_protected_disable_or_remove", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.allow_protected_disable_or_remove);
    w.write_key("approved_protected_mod_ids", &mut pf);
    write_json_str_array(
        w,
        snap.policy
            .approved_protected_mod_ids
            .iter()
            .map(ModId::as_str),
    );
    w.write_key("enforce_override_domain_allowlist", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.enforce_override_domain_allowlist);
    w.write_key("approved_override_domains", &mut pf);
    write_json_str_array(
        w,
        snap.policy
            .approved_override_domains
            .iter()
            .map(String::as_str),
    );
    w.write_key("approval_gate_policy", &mut pf);
    w.write_escaped_str(snap.policy.approval_gate_policy.as_str());
    w.write_key("reject_blocked_risk", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_blocked_risk);
    w.write_key("reject_blocking_findings", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_blocking_findings);
    w.write_key("enforce_patch_diagnostic_clean", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.enforce_patch_diagnostic_clean);
    w.write_key("require_store_base_order_match", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.require_store_base_order_match);
    w.write_key("allow_noop_commits", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.allow_noop_commits);
    w.write_key("reject_store_writes_during_pie", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_store_writes_during_pie);
    w.write_key("store_load_mode", &mut pf);
    w.write_escaped_str(snap.policy.store_load_mode.as_str());
    w.write_key("max_history_len", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_history_len);
    w.write_key("max_diagnostics_len", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_diagnostics_len);
    w.write_key("max_events_len", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_events_len);
    w.write_key("max_rollback_stack_len", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_rollback_stack_len);
    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');

    // stats
    w.write_key("stats", &mut first);
    w.out.push('{');
    w.indent += 1;
    let mut sf = true;
    w.write_key("total_transactions", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.total_transactions);
    w.write_key("committed_hot_swaps", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.committed_hot_swaps);
    w.write_key("noop_hot_swaps", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.noop_hot_swaps);
    w.write_key("rejected_transactions", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.rejected_transactions);
    w.write_key("rolled_back_transactions", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.rolled_back_transactions);
    w.write_key("store_loads", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.store_loads);
    w.write_key("store_recoveries", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.store_recoveries);
    w.write_key("store_degradations", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.store_degradations);
    w.write_key("store_persists", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.store_persists);
    w.write_key("pie_sessions_entered", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_sessions_entered);
    w.write_key("pie_sessions_exited", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_sessions_exited);
    w.write_key("pie_resets", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_resets);
    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');

    // history
    w.write_key("history", &mut first);
    w.out.push('[');
    w.indent += 1;
    for (idx, entry) in snap.history.iter().enumerate() {
        if idx > 0 {
            w.out.push(',');
        }
        w.write_newline_indent();
        w.out.push('{');
        w.indent += 1;
        let mut f = true;
        w.write_key("tx_seq", &mut f);
        let _ = write!(w.out, "{}", entry.tx_seq);
        w.write_key("runtime_generation", &mut f);
        let _ = write!(w.out, "{}", entry.runtime_generation);
        w.write_key("kind", &mut f);
        w.write_escaped_str(entry.kind.as_str());
        w.write_key("status", &mut f);
        w.write_escaped_str(entry.status.as_str());
        w.write_key("pie_session_active", &mut f);
        let _ = write!(w.out, "{}", entry.pie_session_active);
        w.write_key("patch_id", &mut f);
        write_json_opt_str(w, entry.patch_id.as_deref());
        w.write_key("store_snapshot_seq", &mut f);
        write_json_opt_u64(w, entry.store_snapshot_seq);
        w.write_key("previous_manifest_digest_hex", &mut f);
        w.write_escaped_str(&entry.previous_manifest_digest_hex);
        w.write_key("new_manifest_digest_hex", &mut f);
        w.write_escaped_str(&entry.new_manifest_digest_hex);
        w.write_key("enabled_mod_count", &mut f);
        let _ = write!(w.out, "{}", entry.enabled_mod_count);
        w.write_key("detail", &mut f);
        w.write_escaped_str(&entry.detail);
        w.write_key("tx_digest_blake3_hex", &mut f);
        w.write_escaped_str(&entry.tx_digest_hex());
        w.indent -= 1;
        w.write_newline_indent();
        w.out.push('}');
    }
    w.indent -= 1;
    if !snap.history.is_empty() {
        w.write_newline_indent();
    }
    w.out.push(']');

    // events
    w.write_key("events", &mut first);
    w.out.push('[');
    w.indent += 1;
    for (idx, event) in snap.events.iter().enumerate() {
        if idx > 0 {
            w.out.push(',');
        }
        w.write_newline_indent();
        w.out.push('{');
        w.indent += 1;
        let mut f = true;
        w.write_key("event_seq", &mut f);
        let _ = write!(w.out, "{}", event.event_seq);
        w.write_key("tx_seq", &mut f);
        let _ = write!(w.out, "{}", event.tx_seq);
        w.write_key("runtime_generation", &mut f);
        let _ = write!(w.out, "{}", event.runtime_generation);
        w.write_key("kind", &mut f);
        w.write_escaped_str(event.kind.as_str());
        w.write_key("pie_session_active", &mut f);
        let _ = write!(w.out, "{}", event.pie_session_active);
        w.write_key("patch_id", &mut f);
        write_json_opt_str(w, event.patch_id.as_deref());
        w.write_key("detail", &mut f);
        w.write_escaped_str(&event.detail);
        w.indent -= 1;
        w.write_newline_indent();
        w.out.push('}');
    }
    w.indent -= 1;
    if !snap.events.is_empty() {
        w.write_newline_indent();
    }
    w.out.push(']');

    // diagnostics
    w.write_key("diagnostics", &mut first);
    w.out.push('[');
    w.indent += 1;
    for (idx, diag) in snap.diagnostics.iter().enumerate() {
        if idx > 0 {
            w.out.push(',');
        }
        w.write_newline_indent();
        w.out.push('{');
        w.indent += 1;
        let mut f = true;
        w.write_key("diagnostic_seq", &mut f);
        let _ = write!(w.out, "{}", diag.diagnostic_seq);
        w.write_key("tx_seq", &mut f);
        let _ = write!(w.out, "{}", diag.tx_seq);
        w.write_key("severity", &mut f);
        w.write_escaped_str(diag.severity.as_str());
        w.write_key("code", &mut f);
        w.write_escaped_str(diag.code.as_str());
        w.write_key("mod_id", &mut f);
        write_json_opt_str(w, diag.mod_id.as_deref());
        w.write_key("detail", &mut f);
        w.write_escaped_str(&diag.detail);
        w.indent -= 1;
        w.write_newline_indent();
        w.out.push('}');
    }
    w.indent -= 1;
    if !snap.diagnostics.is_empty() {
        w.write_newline_indent();
    }
    w.out.push(']');

    w.write_key("state_digest_blake3_hex", &mut first);
    w.write_escaped_str(&snap.state_digest_hex());
    w.write_key("snapshot_digest_blake3_hex", &mut first);
    w.write_escaped_str(&snap.snapshot_digest_hex());

    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');
    if w.pretty {
        w.out.push('\n');
    }
}

// ============================================================================
// 通用轻量值树与 RON / JSON 解析器（确定性，带深度限制）
// ============================================================================

#[derive(Debug, Clone)]
enum ParsedValue {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Array(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

impl ParsedValue {
    fn as_map(
        &self,
        ctx: &str,
    ) -> Result<&BTreeMap<String, ParsedValue>, ModLoadOrderRuntimeBridgeError> {
        match self {
            Self::Map(m) => Ok(m),
            _ => Err(ser_err(format!("expected map/struct for {ctx}"))),
        }
    }

    fn as_array(&self, ctx: &str) -> Result<&[ParsedValue], ModLoadOrderRuntimeBridgeError> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err(ser_err(format!("expected array for {ctx}"))),
        }
    }

    fn as_str(&self, ctx: &str) -> Result<&str, ModLoadOrderRuntimeBridgeError> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err(ser_err(format!("expected string for {ctx}"))),
        }
    }

    fn as_u64(&self, ctx: &str) -> Result<u64, ModLoadOrderRuntimeBridgeError> {
        match self {
            Self::U64(v) => Ok(*v),
            _ => Err(ser_err(format!("expected unsigned integer for {ctx}"))),
        }
    }

    fn as_bool(&self, ctx: &str) -> Result<bool, ModLoadOrderRuntimeBridgeError> {
        match self {
            Self::Bool(v) => Ok(*v),
            _ => Err(ser_err(format!("expected bool for {ctx}"))),
        }
    }

    fn as_opt_u64(&self, ctx: &str) -> Result<Option<u64>, ModLoadOrderRuntimeBridgeError> {
        match self {
            Self::Null => Ok(None),
            Self::U64(v) => Ok(Some(*v)),
            _ => Err(ser_err(format!("expected optional u64 for {ctx}"))),
        }
    }

    fn as_opt_str(&self, ctx: &str) -> Result<Option<String>, ModLoadOrderRuntimeBridgeError> {
        match self {
            Self::Null => Ok(None),
            Self::Str(s) => Ok(Some(s.clone())),
            _ => Err(ser_err(format!("expected optional string for {ctx}"))),
        }
    }
}

fn ser_err(reason: impl Into<String>) -> ModLoadOrderRuntimeBridgeError {
    ModLoadOrderRuntimeBridgeError::Serialization {
        reason: reason.into(),
    }
}

fn req_field<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    key: &str,
) -> Result<&'a ParsedValue, ModLoadOrderRuntimeBridgeError> {
    map.get(key)
        .ok_or_else(|| ser_err(format!("missing required field '{key}'")))
}

fn decode_snapshot_value(
    root: &ParsedValue,
) -> Result<ModLoadOrderRuntimeSnapshot, ModLoadOrderRuntimeBridgeError> {
    let m = root.as_map("snapshot")?;
    let schema_version = u32::try_from(req_field(m, "schema_version")?.as_u64("schema_version")?)
        .map_err(|_| ser_err("schema_version out of u32 range"))?;
    let runtime_generation = req_field(m, "runtime_generation")?.as_u64("runtime_generation")?;
    let tx_sequence = req_field(m, "tx_sequence")?.as_u64("tx_sequence")?;
    let event_sequence = req_field(m, "event_sequence")?.as_u64("event_sequence")?;
    let diagnostic_sequence = req_field(m, "diagnostic_sequence")?.as_u64("diagnostic_sequence")?;
    let pie_session_active = req_field(m, "pie_session_active")?.as_bool("pie_session_active")?;
    let active_profile_id = req_field(m, "active_profile_id")?
        .as_str("active_profile_id")?
        .to_owned();
    let active_default_override_policy = parse_override_policy(
        req_field(m, "active_default_override_policy")?.as_str("active_default_override_policy")?,
    )
    .ok_or_else(|| ser_err("invalid active_default_override_policy"))?;
    let active_manifest_digest_hex = req_field(m, "active_manifest_digest_hex")?
        .as_str("active_manifest_digest_hex")?
        .to_owned();
    let active_store_snapshot_seq =
        req_field(m, "active_store_snapshot_seq")?.as_opt_u64("active_store_snapshot_seq")?;
    let active_store_patch_id =
        req_field(m, "active_store_patch_id")?.as_opt_str("active_store_patch_id")?;
    let active_store_content_digest_hex = req_field(m, "active_store_content_digest_hex")?
        .as_opt_str("active_store_content_digest_hex")?;

    let mut resolved_enabled_load_order = Vec::new();
    for item in
        req_field(m, "resolved_enabled_load_order")?.as_array("resolved_enabled_load_order")?
    {
        resolved_enabled_load_order.push(item.as_str("resolved_enabled_load_order[]")?.to_owned());
    }

    let mut active_mods = BTreeMap::new();
    for (k, v) in req_field(m, "active_mods")?.as_map("active_mods")? {
        let sm = v.as_map("active_mods[]")?;
        let mod_id = req_field(sm, "mod_id")?.as_str("mod_id")?.to_owned();
        let priority_slot = u32::try_from(req_field(sm, "priority_slot")?.as_u64("priority_slot")?)
            .map_err(|_| ser_err("priority_slot out of u32 range"))?;
        let enabled = req_field(sm, "enabled")?.as_bool("enabled")?;
        let pin_policy = parse_pin_policy(req_field(sm, "pin_policy")?.as_str("pin_policy")?)
            .ok_or_else(|| ser_err("invalid pin_policy"))?;
        let override_policy =
            parse_override_policy(req_field(sm, "override_policy")?.as_str("override_policy")?)
                .ok_or_else(|| ser_err("invalid override_policy"))?;
        let mut load_before = BTreeSet::new();
        for item in req_field(sm, "load_before")?.as_array("load_before")? {
            load_before.insert(item.as_str("load_before[]")?.to_owned());
        }
        let mut load_after = BTreeSet::new();
        for item in req_field(sm, "load_after")?.as_array("load_after")? {
            load_after.insert(item.as_str("load_after[]")?.to_owned());
        }
        active_mods.insert(
            k.clone(),
            ModLoadOrderActiveModSummary {
                mod_id,
                priority_slot,
                enabled,
                pin_policy,
                override_policy,
                load_before,
                load_after,
            },
        );
    }

    let rollback_stack_depth =
        usize::try_from(req_field(m, "rollback_stack_depth")?.as_u64("rollback_stack_depth")?)
            .map_err(|_| ser_err("rollback_stack_depth out of usize range"))?;

    let pm = req_field(m, "policy")?.as_map("policy")?;
    let mut approved_protected_mod_ids = BTreeSet::new();
    for item in
        req_field(pm, "approved_protected_mod_ids")?.as_array("approved_protected_mod_ids")?
    {
        let raw = item.as_str("approved_protected_mod_ids[]")?;
        let mod_id =
            ModId::parse(raw).map_err(|e| ser_err(format!("invalid ModId '{raw}': {e}")))?;
        approved_protected_mod_ids.insert(mod_id);
    }
    let mut approved_override_domains = BTreeSet::new();
    for item in req_field(pm, "approved_override_domains")?.as_array("approved_override_domains")? {
        approved_override_domains.insert(item.as_str("approved_override_domains[]")?.to_owned());
    }
    let policy = ModLoadOrderRuntimePolicy {
        allow_protected_reorder: req_field(pm, "allow_protected_reorder")?
            .as_bool("allow_protected_reorder")?,
        allow_protected_disable_or_remove: req_field(pm, "allow_protected_disable_or_remove")?
            .as_bool("allow_protected_disable_or_remove")?,
        approved_protected_mod_ids,
        enforce_override_domain_allowlist: req_field(pm, "enforce_override_domain_allowlist")?
            .as_bool("enforce_override_domain_allowlist")?,
        approved_override_domains,
        approval_gate_policy: ModLoadOrderApprovalGatePolicy::parse_str(
            req_field(pm, "approval_gate_policy")?.as_str("approval_gate_policy")?,
        )
        .ok_or_else(|| ser_err("invalid approval_gate_policy"))?,
        reject_blocked_risk: req_field(pm, "reject_blocked_risk")?
            .as_bool("reject_blocked_risk")?,
        reject_blocking_findings: req_field(pm, "reject_blocking_findings")?
            .as_bool("reject_blocking_findings")?,
        enforce_patch_diagnostic_clean: req_field(pm, "enforce_patch_diagnostic_clean")?
            .as_bool("enforce_patch_diagnostic_clean")?,
        require_store_base_order_match: req_field(pm, "require_store_base_order_match")?
            .as_bool("require_store_base_order_match")?,
        allow_noop_commits: req_field(pm, "allow_noop_commits")?.as_bool("allow_noop_commits")?,
        reject_store_writes_during_pie: req_field(pm, "reject_store_writes_during_pie")?
            .as_bool("reject_store_writes_during_pie")?,
        store_load_mode: ModLoadOrderStoreLoadMode::parse_str(
            req_field(pm, "store_load_mode")?.as_str("store_load_mode")?,
        )
        .ok_or_else(|| ser_err("invalid store_load_mode"))?,
        max_history_len: usize::try_from(
            req_field(pm, "max_history_len")?.as_u64("max_history_len")?,
        )
        .map_err(|_| ser_err("max_history_len out of usize range"))?,
        max_diagnostics_len: usize::try_from(
            req_field(pm, "max_diagnostics_len")?.as_u64("max_diagnostics_len")?,
        )
        .map_err(|_| ser_err("max_diagnostics_len out of usize range"))?,
        max_events_len: usize::try_from(req_field(pm, "max_events_len")?.as_u64("max_events_len")?)
            .map_err(|_| ser_err("max_events_len out of usize range"))?,
        max_rollback_stack_len: usize::try_from(
            req_field(pm, "max_rollback_stack_len")?.as_u64("max_rollback_stack_len")?,
        )
        .map_err(|_| ser_err("max_rollback_stack_len out of usize range"))?,
    };

    let sm = req_field(m, "stats")?.as_map("stats")?;
    let stats = ModLoadOrderRuntimeStats {
        total_transactions: req_field(sm, "total_transactions")?.as_u64("total_transactions")?,
        committed_hot_swaps: req_field(sm, "committed_hot_swaps")?.as_u64("committed_hot_swaps")?,
        noop_hot_swaps: req_field(sm, "noop_hot_swaps")?.as_u64("noop_hot_swaps")?,
        rejected_transactions: req_field(sm, "rejected_transactions")?
            .as_u64("rejected_transactions")?,
        rolled_back_transactions: req_field(sm, "rolled_back_transactions")?
            .as_u64("rolled_back_transactions")?,
        store_loads: req_field(sm, "store_loads")?.as_u64("store_loads")?,
        store_recoveries: req_field(sm, "store_recoveries")?.as_u64("store_recoveries")?,
        store_degradations: req_field(sm, "store_degradations")?.as_u64("store_degradations")?,
        store_persists: req_field(sm, "store_persists")?.as_u64("store_persists")?,
        pie_sessions_entered: req_field(sm, "pie_sessions_entered")?
            .as_u64("pie_sessions_entered")?,
        pie_sessions_exited: req_field(sm, "pie_sessions_exited")?.as_u64("pie_sessions_exited")?,
        pie_resets: req_field(sm, "pie_resets")?.as_u64("pie_resets")?,
    };

    let mut history = Vec::new();
    for item in req_field(m, "history")?.as_array("history")? {
        let hm = item.as_map("history[]")?;
        history.push(ModLoadOrderTxHistoryEntry {
            tx_seq: req_field(hm, "tx_seq")?.as_u64("tx_seq")?,
            runtime_generation: req_field(hm, "runtime_generation")?
                .as_u64("runtime_generation")?,
            kind: ModLoadOrderTxKind::parse_str(req_field(hm, "kind")?.as_str("kind")?)
                .ok_or_else(|| ser_err("invalid history kind"))?,
            status: ModLoadOrderTxStatus::parse_str(req_field(hm, "status")?.as_str("status")?)
                .ok_or_else(|| ser_err("invalid history status"))?,
            pie_session_active: req_field(hm, "pie_session_active")?
                .as_bool("pie_session_active")?,
            patch_id: req_field(hm, "patch_id")?.as_opt_str("patch_id")?,
            store_snapshot_seq: req_field(hm, "store_snapshot_seq")?
                .as_opt_u64("store_snapshot_seq")?,
            previous_manifest_digest_hex: req_field(hm, "previous_manifest_digest_hex")?
                .as_str("previous_manifest_digest_hex")?
                .to_owned(),
            new_manifest_digest_hex: req_field(hm, "new_manifest_digest_hex")?
                .as_str("new_manifest_digest_hex")?
                .to_owned(),
            enabled_mod_count: usize::try_from(
                req_field(hm, "enabled_mod_count")?.as_u64("enabled_mod_count")?,
            )
            .map_err(|_| ser_err("enabled_mod_count out of usize range"))?,
            detail: req_field(hm, "detail")?.as_str("detail")?.to_owned(),
            tx_digest_blake3: parse_hash_hex(
                req_field(hm, "tx_digest_blake3_hex")?.as_str("tx_digest_blake3_hex")?,
            )?,
        });
    }

    let mut events = Vec::new();
    for item in req_field(m, "events")?.as_array("events")? {
        let em = item.as_map("events[]")?;
        events.push(ModLoadOrderRuntimeEvent {
            event_seq: req_field(em, "event_seq")?.as_u64("event_seq")?,
            tx_seq: req_field(em, "tx_seq")?.as_u64("tx_seq")?,
            runtime_generation: req_field(em, "runtime_generation")?
                .as_u64("runtime_generation")?,
            kind: ModLoadOrderEventKind::parse_str(req_field(em, "kind")?.as_str("kind")?)
                .ok_or_else(|| ser_err("invalid event kind"))?,
            pie_session_active: req_field(em, "pie_session_active")?
                .as_bool("pie_session_active")?,
            patch_id: req_field(em, "patch_id")?.as_opt_str("patch_id")?,
            detail: req_field(em, "detail")?.as_str("detail")?.to_owned(),
        });
    }

    let mut diagnostics = Vec::new();
    for item in req_field(m, "diagnostics")?.as_array("diagnostics")? {
        let dm = item.as_map("diagnostics[]")?;
        diagnostics.push(ModLoadOrderRuntimeDiagnostic {
            diagnostic_seq: req_field(dm, "diagnostic_seq")?.as_u64("diagnostic_seq")?,
            tx_seq: req_field(dm, "tx_seq")?.as_u64("tx_seq")?,
            severity: ModLoadOrderDiagnosticSeverity::parse_str(
                req_field(dm, "severity")?.as_str("severity")?,
            )
            .ok_or_else(|| ser_err("invalid diagnostic severity"))?,
            code: ModLoadOrderDiagnosticCode::parse_str(req_field(dm, "code")?.as_str("code")?)
                .ok_or_else(|| ser_err("invalid diagnostic code"))?,
            mod_id: req_field(dm, "mod_id")?.as_opt_str("mod_id")?,
            detail: req_field(dm, "detail")?.as_str("detail")?.to_owned(),
        });
    }

    let state_digest_blake3 = parse_hash_hex(
        req_field(m, "state_digest_blake3_hex")?.as_str("state_digest_blake3_hex")?,
    )?;
    let snapshot_digest_blake3 = parse_hash_hex(
        req_field(m, "snapshot_digest_blake3_hex")?.as_str("snapshot_digest_blake3_hex")?,
    )?;

    Ok(ModLoadOrderRuntimeSnapshot {
        schema_version,
        runtime_generation,
        tx_sequence,
        event_sequence,
        diagnostic_sequence,
        pie_session_active,
        active_profile_id,
        active_default_override_policy,
        active_manifest_digest_hex,
        active_store_snapshot_seq,
        active_store_patch_id,
        active_store_content_digest_hex,
        resolved_enabled_load_order,
        active_mods,
        rollback_stack_depth,
        policy,
        stats,
        history,
        events,
        diagnostics,
        state_digest_blake3,
        snapshot_digest_blake3,
    })
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            src: raw.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'/'
            {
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModLoadOrderRuntimeBridgeError> {
        self.skip_ws_and_comments();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(ser_err(format!(
                "RON parse error at byte {}: expected '{}', found {:?}",
                self.pos, expected as char, other
            ))),
        }
    }

    fn parse_snapshot(
        &mut self,
    ) -> Result<ModLoadOrderRuntimeSnapshot, ModLoadOrderRuntimeBridgeError> {
        let val = self.parse_value()?;
        decode_snapshot_value(&val)
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ModLoadOrderRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ser_err("RON nesting depth exceeded"));
        }
        self.skip_ws_and_comments();
        let res = match self.peek() {
            Some(b'(') => self.parse_struct(),
            Some(b'{') => self.parse_map(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(ParsedValue::Str),
            Some(b'0'..=b'9') => self.parse_u64().map(ParsedValue::U64),
            Some(_) => {
                let ident = self.parse_ident()?;
                match ident.as_str() {
                    "true" => Ok(ParsedValue::Bool(true)),
                    "false" => Ok(ParsedValue::Bool(false)),
                    "None" => Ok(ParsedValue::Null),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        let inner = self.parse_value()?;
                        self.expect_byte(b')')?;
                        Ok(inner)
                    }
                    other => Err(ser_err(format!("unexpected RON identifier '{other}'"))),
                }
            }
            None => Err(ser_err("unexpected EOF in RON value")),
        };
        self.depth -= 1;
        res
    }

    fn parse_struct(&mut self) -> Result<ParsedValue, ModLoadOrderRuntimeBridgeError> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            } else {
                return Err(ser_err(format!(
                    "expected ',' or ')' in RON struct at byte {}",
                    self.pos
                )));
            }
        }
        Ok(ParsedValue::Map(map))
    }

    fn parse_map(&mut self) -> Result<ParsedValue, ModLoadOrderRuntimeBridgeError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            } else {
                return Err(ser_err(format!(
                    "expected ',' or '}}' in RON map at byte {}",
                    self.pos
                )));
            }
        }
        Ok(ParsedValue::Map(map))
    }

    fn parse_array(&mut self) -> Result<ParsedValue, ModLoadOrderRuntimeBridgeError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            } else {
                return Err(ser_err(format!(
                    "expected ',' or ']' in RON array at byte {}",
                    self.pos
                )));
            }
        }
        Ok(ParsedValue::Array(items))
    }

    fn parse_ident(&mut self) -> Result<String, ModLoadOrderRuntimeBridgeError> {
        self.skip_ws_and_comments();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ser_err(format!(
                "expected RON identifier at byte {}",
                self.pos
            )));
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| ser_err(format!("invalid UTF-8 in RON identifier: {e}")))?;
        Ok(s.to_owned())
    }

    fn parse_u64(&mut self) -> Result<u64, ModLoadOrderRuntimeBridgeError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| ser_err(format!("invalid UTF-8 in RON number: {e}")))?;
        s.parse::<u64>()
            .map_err(|e| ser_err(format!("invalid u64 '{s}': {e}")))
    }

    fn parse_string(&mut self) -> Result<String, ModLoadOrderRuntimeBridgeError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err(ser_err("unterminated RON escape"));
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        self.expect_byte(b'{')?;
                        let start = self.pos;
                        while let Some(hb) = self.peek() {
                            if hb == b'}' {
                                break;
                            }
                            self.pos += 1;
                        }
                        let hex = std::str::from_utf8(&self.src[start..self.pos])
                            .map_err(|e| ser_err(format!("invalid RON unicode escape: {e}")))?;
                        self.expect_byte(b'}')?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|e| ser_err(format!("invalid RON unicode hex: {e}")))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| ser_err("invalid RON unicode scalar"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(ser_err(format!(
                            "unsupported RON escape '\\{}'",
                            other as char
                        )));
                    }
                }
            } else {
                let rest = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|e| ser_err(format!("invalid UTF-8 in RON string: {e}")))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| ser_err("unterminated RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(ser_err("unterminated RON string"))
    }
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            src: raw.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModLoadOrderRuntimeBridgeError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(ser_err(format!(
                "JSON parse error at byte {}: expected '{}', found {:?}",
                self.pos, expected as char, other
            ))),
        }
    }

    fn parse_snapshot(
        &mut self,
    ) -> Result<ModLoadOrderRuntimeSnapshot, ModLoadOrderRuntimeBridgeError> {
        let val = self.parse_value()?;
        decode_snapshot_value(&val)
    }

    fn parse_value(&mut self) -> Result<ParsedValue, ModLoadOrderRuntimeBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(ser_err("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        let res = match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(ParsedValue::Str),
            Some(b'0'..=b'9') => self.parse_u64().map(ParsedValue::U64),
            Some(b't') => self
                .expect_literal(b"true")
                .map(|()| ParsedValue::Bool(true)),
            Some(b'f') => self
                .expect_literal(b"false")
                .map(|()| ParsedValue::Bool(false)),
            Some(b'n') => self.expect_literal(b"null").map(|()| ParsedValue::Null),
            other => Err(ser_err(format!(
                "unexpected JSON token at byte {}: {:?}",
                self.pos, other
            ))),
        };
        self.depth -= 1;
        res
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ModLoadOrderRuntimeBridgeError> {
        if self.src.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(ser_err(format!(
                "JSON expected literal at byte {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self) -> Result<ParsedValue, ModLoadOrderRuntimeBridgeError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(ser_err(format!(
                        "expected ',' or '}}' in JSON object at byte {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(ParsedValue::Map(map))
    }

    fn parse_array(&mut self) -> Result<ParsedValue, ModLoadOrderRuntimeBridgeError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(ParsedValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(ser_err(format!(
                        "expected ',' or ']' in JSON array at byte {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(ParsedValue::Array(items))
    }

    fn parse_u64(&mut self) -> Result<u64, ModLoadOrderRuntimeBridgeError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|e| ser_err(format!("invalid UTF-8 in JSON number: {e}")))?;
        s.parse::<u64>()
            .map_err(|e| ser_err(format!("invalid JSON u64 '{s}': {e}")))
    }

    fn parse_string(&mut self) -> Result<String, ModLoadOrderRuntimeBridgeError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err(ser_err("unterminated JSON escape"));
                }
                let esc = self.src[self.pos];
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
                        if self.pos + 4 > self.src.len() {
                            return Err(ser_err("truncated JSON \\uXXXX escape"));
                        }
                        let hex = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
                            .map_err(|e| ser_err(format!("invalid JSON unicode escape: {e}")))?;
                        self.pos += 4;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|e| ser_err(format!("invalid JSON unicode hex: {e}")))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| ser_err("invalid JSON unicode scalar"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(ser_err(format!(
                            "unsupported JSON escape '\\{}'",
                            other as char
                        )));
                    }
                }
            } else {
                let rest = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|e| ser_err(format!("invalid UTF-8 in JSON string: {e}")))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| ser_err("unterminated JSON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(ser_err("unterminated JSON string"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use unbound_engine_persist::mod_load_order_delta_patch_store::{
        ModLoadOrderDeltaOp, ModLoadOrderPreflightAudit,
    };

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_store_dir(tag: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "unbound_engine_mod_load_order_bridge_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn mod_id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn sample_manifest_v1() -> ModLoadOrderManifest {
        let core = ModLoadOrderEntry::new(
            mod_id("core.base"),
            0,
            true,
            ModLoadOrderPinPolicy::CoreBaseLocked,
            ModOverrideConflictPolicy::StrictFail,
            [],
            [],
            "core base",
        )
        .expect("core entry");
        let ui = ModLoadOrderEntry::new(
            mod_id("mod.ui_theme"),
            10,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            [],
            [mod_id("core.base")],
            "ui theme",
        )
        .expect("ui entry");
        ModLoadOrderManifest::builder()
            .with_profile_id("campaign_default")
            .add_entries([core, ui])
            .build()
            .expect("v1 manifest")
    }

    fn sample_manifest_v2() -> ModLoadOrderManifest {
        let core = ModLoadOrderEntry::new(
            mod_id("core.base"),
            0,
            true,
            ModLoadOrderPinPolicy::CoreBaseLocked,
            ModOverrideConflictPolicy::StrictFail,
            [],
            [],
            "core base",
        )
        .expect("core entry");
        let ui = ModLoadOrderEntry::new(
            mod_id("mod.ui_theme"),
            10,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            [],
            [mod_id("core.base")],
            "ui theme",
        )
        .expect("ui entry");
        let combat = ModLoadOrderEntry::new(
            mod_id("mod.combat_balance"),
            20,
            true,
            ModLoadOrderPinPolicy::Unpinned,
            ModOverrideConflictPolicy::LastWins,
            [],
            [mod_id("core.base")],
            "combat",
        )
        .expect("combat entry");
        ModLoadOrderManifest::builder()
            .with_profile_id("campaign_default")
            .add_entries([core, ui, combat])
            .build()
            .expect("v2 manifest")
    }

    fn sample_store_snapshot(
        seq: u64,
        patch_id: &str,
        verdict: ModLoadOrderApprovalVerdict,
    ) -> ModLoadOrderDeltaPatchSnapshot {
        let mut baseline = BTreeMap::new();
        baseline.insert(
            String::from("core.base"),
            StoreModLoadOrderEntry::new("core.base", 0, true, true),
        );
        let ops = vec![ModLoadOrderDeltaOp::insert(
            StoreModLoadOrderEntry::new("mod.weather", 15, true, false),
            "add weather mod",
        )];
        let audit = ModLoadOrderPreflightAudit::from_operations(
            "auditor.ci",
            seq,
            &ops,
            BTreeSet::new(),
            Vec::new(),
            Vec::new(),
            verdict,
        )
        .expect("preflight audit");
        ModLoadOrderDeltaPatchSnapshot::new(
            seq,
            seq,
            patch_id,
            "a".repeat(64),
            "b".repeat(64),
            baseline,
            ops,
            audit,
        )
        .expect("store snapshot")
    }

    #[test]
    fn hot_swap_delta_patch_fault_before_commit_and_rollback_last_tx() {
        let v1 = sample_manifest_v1();
        let v2 = sample_manifest_v2();
        let patch = plan_mod_load_order_delta(&v1, &v2, 1).expect("plan delta");

        let mut bridge = ModLoadOrderDeltaPatchRuntimeBridge::new(
            v1.clone(),
            ModLoadOrderRuntimePolicy::default(),
        )
        .expect("bridge");

        // 故障注入：提交前失败不得污染 active_manifest 与 generation
        let err = bridge
            .apply_delta_patch_with_fault(&patch, ModLoadOrderHotSwapFault::FailBeforeCommit)
            .expect_err("must fail before commit");
        assert_eq!(
            err.error_code(),
            "MOD_LOAD_ORDER_BRIDGE_FAULT_BEFORE_COMMIT"
        );
        assert_eq!(bridge.active_manifest(), &v1);
        assert_eq!(bridge.runtime_generation(), 0);
        assert_eq!(bridge.rollback_stack_depth(), 0);

        // 正常提交
        let outcome = bridge.apply_delta_patch(&patch).expect("apply patch");
        assert_eq!(outcome.status, ModLoadOrderTxStatus::Committed);
        assert_eq!(bridge.active_manifest(), &v2);
        assert_eq!(bridge.runtime_generation(), 1);
        assert_eq!(
            bridge.resolved_enabled_load_order(),
            vec![
                mod_id("core.base"),
                mod_id("mod.ui_theme"),
                mod_id("mod.combat_balance")
            ]
        );

        // 逆补丁回滚
        let rb = bridge.rollback_last_transaction().expect("rollback");
        assert_eq!(rb.status, ModLoadOrderTxStatus::RolledBack);
        assert_eq!(bridge.active_manifest(), &v1);
        assert_eq!(bridge.rollback_stack_depth(), 0);
    }

    #[test]
    fn dual_layer_digest_and_approval_gate_block_unapproved_or_tampered_snapshots() {
        let bridge = ModLoadOrderDeltaPatchRuntimeBridge::empty(
            ModLoadOrderRuntimePolicy::default()
                .with_approval_gate_policy(ModLoadOrderApprovalGatePolicy::StrictApprovedOnly),
        )
        .expect("bridge");

        // 待审批快照被识别为 ApprovalRequired 并被拒绝
        let pending = sample_store_snapshot(
            1,
            "patch-pending",
            ModLoadOrderApprovalVerdict::PendingReview,
        );
        let preflight = bridge.preflight_store_snapshot(&pending);
        assert_eq!(preflight.verdict, ModLoadOrderGateVerdict::ApprovalRequired);

        // 篡改 payload_blake3_hex 被识别为 Blocked
        let mut tampered =
            sample_store_snapshot(2, "patch-tampered", ModLoadOrderApprovalVerdict::Approved);
        tampered.payload_blake3_hex = "0".repeat(64);
        let preflight_tampered = bridge.preflight_store_snapshot(&tampered);
        assert_eq!(preflight_tampered.verdict, ModLoadOrderGateVerdict::Blocked);
        assert!(!preflight_tampered.payload_digest_valid);
    }

    #[test]
    fn strict_vs_safe_recover_on_corrupted_active_file() {
        let dir = temp_store_dir("strict_safe");
        let store = ModLoadOrderDeltaPatchStore::new(&dir);
        let snap = sample_store_snapshot(1, "patch-v1", ModLoadOrderApprovalVerdict::Approved);
        store.save_snapshot(&snap).expect("save v1");

        // 破坏主文件与备份文件
        std::fs::write(store.active_snapshot_path(), b"{corrupted").expect("corrupt active");
        let _ = std::fs::remove_file(store.active_backup_path());
        let _ = std::fs::remove_dir_all(store.history_dir());

        // Strict 模式必须报错
        let strict_err = ModLoadOrderDeltaPatchRuntimeBridge::from_store(
            &store,
            ModLoadOrderRuntimePolicy::default()
                .with_store_load_mode(ModLoadOrderStoreLoadMode::Strict),
        )
        .expect_err("strict must fail");
        assert_eq!(strict_err.error_code(), "MOD_LOAD_ORDER_BRIDGE_STORE");

        // SafeRecover 模式干净回退到默认基线并记录诊断与审计事件
        let baseline = sample_manifest_v1();
        let (safe_bridge, outcome) = ModLoadOrderDeltaPatchRuntimeBridge::from_store_with_baseline(
            baseline.clone(),
            &store,
            ModLoadOrderRuntimePolicy::default()
                .with_store_load_mode(ModLoadOrderStoreLoadMode::SafeRecover),
        )
        .expect("safe recover must succeed");
        assert_eq!(outcome.status, ModLoadOrderTxStatus::Recovered);
        assert_eq!(safe_bridge.active_manifest(), &baseline);
        assert_eq!(safe_bridge.stats().store_degradations, 1);
        assert!(
            safe_bridge
                .diagnostics()
                .iter()
                .any(|d| d.code == ModLoadOrderDiagnosticCode::StoreDegradedToBaseline)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pie_session_isolation_and_bit_exact_restore() {
        let v1 = sample_manifest_v1();
        let v2 = sample_manifest_v2();
        let mut bridge = ModLoadOrderDeltaPatchRuntimeBridge::new(
            v1.clone(),
            ModLoadOrderRuntimePolicy::default(),
        )
        .expect("bridge");
        let host_hash_before = bridge.state_hash();
        let host_snap_before = bridge.capture_snapshot();

        bridge.enter_pie_session();
        assert!(bridge.is_pie_session_active());

        // PIE 内部热切换仅作用于会话沙箱
        bridge.apply_target_manifest(&v2, 1).expect("pie hot swap");
        assert_eq!(bridge.active_manifest(), &v2);
        assert_ne!(bridge.state_hash(), host_hash_before);

        // 退出 PIE 位级还原
        bridge.exit_pie_session();
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.active_manifest(), &v1);
        assert_eq!(bridge.state_hash(), host_hash_before);
        assert_eq!(bridge.capture_snapshot(), host_snap_before);
    }

    #[test]
    fn canonical_ron_and_json_roundtrip_with_buffer_reuse() {
        let v1 = sample_manifest_v1();
        let v2 = sample_manifest_v2();
        let mut bridge =
            ModLoadOrderDeltaPatchRuntimeBridge::new(v1, ModLoadOrderRuntimePolicy::default())
                .expect("bridge");
        bridge.apply_target_manifest(&v2, 1).expect("apply v2");
        let snap = bridge.capture_snapshot();
        assert!(snap.verify_self_digest());

        let mut buf = String::with_capacity(4096);
        snap.to_canonical_ron_into(&mut buf);
        assert!(!buf.contains('\r'));
        let ron_parsed = ModLoadOrderRuntimeSnapshot::from_ron_str(&buf).expect("parse ron");
        assert_eq!(ron_parsed, snap);

        snap.to_deterministic_json_into(&mut buf, true);
        assert!(!buf.contains('\r'));
        let json_parsed = ModLoadOrderRuntimeSnapshot::from_json_str(&buf).expect("parse json");
        assert_eq!(json_parsed, snap);
    }
}
