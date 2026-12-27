//! Mod 能力权限策略运行时热切换与 PIE 隔离桥接器。
//!
//! 本模块位于 `unbound-engine` Facade 层，桥接：
//! - `unbound_engine_assets::mod_capability_policy_patch`（资产层能力策略清单、补丁规划、预检、应用与逆补丁回滚）
//! - `unbound_engine_persist::mod_capability_policy_patch_store`（持久化层双层 BLAKE3 校验、原子写入与损坏隔离恢复）
//! - `unbound_engine_core::PieParticipant`（PIE 会话快照捕获、重置与位级一致还原）

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION, ModCapabilityPolicyEntry,
    ModCapabilityPolicyManifest, ModCapabilityPolicyPatch, ModCapabilityPolicyPatchError,
    ModCapabilityPolicyPreflightOptions, ModCapabilityPolicyPreflightReport,
    ModCapabilityPolicyRollbackPlan, ModHostApiCapability, ModId, ModPolicyPatchDiagnosticCode,
    ModPolicyPatchDiagnosticSeverity, ModScriptBudgetPolicy,
    apply_mod_capability_policy_patch_cloned, apply_mod_capability_policy_rollback_cloned,
    plan_mod_capability_policy_patch, preflight_mod_capability_policy_patch_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};
use unbound_engine_persist::{
    MAX_ACTIVE_MODS, ModCapabilityApprovalStatus, ModCapabilityHostApi,
    ModCapabilityPolicyBaselineEntry, ModCapabilityPolicyPatchFaultInjection,
    ModCapabilityPolicyPatchRecoveryReport, ModCapabilityPolicyPatchRollbackReport,
    ModCapabilityPolicyPatchSnapshot, ModCapabilityPolicyPatchStore,
    ModCapabilityPolicyPatchStoreError, ModCapabilityRiskLevel, ModCapabilityScriptBudget,
};

pub const MOD_CAPABILITY_POLICY_BRIDGE_SCHEMA_VERSION: u32 = 1;
pub const MOD_CAPABILITY_POLICY_BRIDGE_PARTICIPANT_NAME: &str =
    "mod_capability_policy_runtime_bridge";
pub const MOD_CAPABILITY_POLICY_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-capability-policy-runtime-state:v1\0";
pub const MOD_CAPABILITY_POLICY_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-capability-policy-runtime-snapshot:v1\0";
pub const MOD_CAPABILITY_POLICY_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-capability-policy-runtime-tx:v1\0";

pub const DEFAULT_MAX_MOD_CAPABILITY_POLICY_HISTORY_LEN: usize = 64;
pub const DEFAULT_MAX_MOD_CAPABILITY_POLICY_DIAGNOSTICS_LEN: usize = 128;
pub const DEFAULT_MAX_MOD_CAPABILITY_POLICY_EVENTS_LEN: usize = 128;
pub const DEFAULT_MAX_MOD_CAPABILITY_POLICY_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

/// 能力权限策略审批门禁级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModCapabilityPolicyApprovalGatePolicy {
    /// 仅允许普通已审批（无危险授权）快照。
    StrictApprovedOnly,
    /// 允许普通已审批与带危险能力授权的已审批快照（默认）。
    #[default]
    AllowApprovedWithDangerousGrant,
    /// 额外允许待复核快照。
    AllowPendingReview,
    /// 允许所有通过结构与摘要校验的审批状态（仍受独立阻断风险/发现开关约束）。
    AllowAllValidated,
}

impl ModCapabilityPolicyApprovalGatePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictApprovedOnly => "strict_approved_only",
            Self::AllowApprovedWithDangerousGrant => "allow_approved_with_dangerous_grant",
            Self::AllowPendingReview => "allow_pending_review",
            Self::AllowAllValidated => "allow_all_validated",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        match raw {
            "strict_approved_only" => Ok(Self::StrictApprovedOnly),
            "allow_approved_with_dangerous_grant" => Ok(Self::AllowApprovedWithDangerousGrant),
            "allow_pending_review" => Ok(Self::AllowPendingReview),
            "allow_all_validated" => Ok(Self::AllowAllValidated),
            other => Err(parse_err(
                "enum",
                format!("unknown ModCapabilityPolicyApprovalGatePolicy `{other}`"),
            )),
        }
    }

    #[must_use]
    pub const fn allows_status(self, status: ModCapabilityApprovalStatus) -> bool {
        match self {
            Self::StrictApprovedOnly => matches!(status, ModCapabilityApprovalStatus::Approved),
            Self::AllowApprovedWithDangerousGrant => matches!(
                status,
                ModCapabilityApprovalStatus::Approved
                    | ModCapabilityApprovalStatus::ApprovedWithDangerousGrant
            ),
            Self::AllowPendingReview => matches!(
                status,
                ModCapabilityApprovalStatus::Approved
                    | ModCapabilityApprovalStatus::ApprovedWithDangerousGrant
                    | ModCapabilityApprovalStatus::PendingReview
            ),
            Self::AllowAllValidated => true,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::StrictApprovedOnly => 0,
            Self::AllowApprovedWithDangerousGrant => 1,
            Self::AllowPendingReview => 2,
            Self::AllowAllValidated => 3,
        }
    }
}

/// 持久化存储加载模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModCapabilityPolicyStoreLoadMode {
    /// 严格模式：不触发自动隔离恢复，直接读取当前活跃快照。
    Strict,
    /// 安全恢复模式：自动隔离损坏文件并尝试从备份或历史环恢复（默认）。
    #[default]
    SafeRecover,
}

impl ModCapabilityPolicyStoreLoadMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        match raw {
            "strict" => Ok(Self::Strict),
            "safe_recover" => Ok(Self::SafeRecover),
            other => Err(parse_err(
                "enum",
                format!("unknown ModCapabilityPolicyStoreLoadMode `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::SafeRecover => 1,
        }
    }
}

/// 运行时桥接器策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyRuntimePolicy {
    pub max_script_budget: ModScriptBudgetPolicy,
    pub max_active_mods: usize,
    pub approved_dangerous_grants: BTreeMap<String, BTreeSet<String>>,
    pub approval_gate_policy: ModCapabilityPolicyApprovalGatePolicy,
    pub reject_blocked_risk: bool,
    pub reject_blocking_findings: bool,
    pub reject_store_writes_during_pie: bool,
    pub store_load_mode: ModCapabilityPolicyStoreLoadMode,
    pub max_history_len: usize,
    pub max_diagnostics_len: usize,
    pub max_events_len: usize,
    pub max_rollback_stack_len: usize,
}

impl Default for ModCapabilityPolicyRuntimePolicy {
    fn default() -> Self {
        Self {
            max_script_budget: ModScriptBudgetPolicy::default(),
            max_active_mods: MAX_ACTIVE_MODS,
            approved_dangerous_grants: BTreeMap::new(),
            approval_gate_policy:
                ModCapabilityPolicyApprovalGatePolicy::AllowApprovedWithDangerousGrant,
            reject_blocked_risk: true,
            reject_blocking_findings: true,
            reject_store_writes_during_pie: true,
            store_load_mode: ModCapabilityPolicyStoreLoadMode::SafeRecover,
            max_history_len: DEFAULT_MAX_MOD_CAPABILITY_POLICY_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_MOD_CAPABILITY_POLICY_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_MOD_CAPABILITY_POLICY_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_MOD_CAPABILITY_POLICY_ROLLBACK_STACK_LEN,
        }
    }
}

impl ModCapabilityPolicyRuntimePolicy {
    #[must_use]
    pub const fn with_max_script_budget(
        mut self,
        max_script_budget: ModScriptBudgetPolicy,
    ) -> Self {
        self.max_script_budget = max_script_budget;
        self
    }

    #[must_use]
    pub const fn with_max_active_mods(mut self, max_active_mods: usize) -> Self {
        self.max_active_mods = max_active_mods;
        self
    }

    #[must_use]
    pub fn with_approved_dangerous_capability(
        mut self,
        mod_id: impl Into<String>,
        capability: ModHostApiCapability,
    ) -> Self {
        self.approved_dangerous_grants
            .entry(mod_id.into())
            .or_default()
            .insert(capability.as_str().to_owned());
        self
    }

    #[must_use]
    pub const fn with_approval_gate_policy(
        mut self,
        policy: ModCapabilityPolicyApprovalGatePolicy,
    ) -> Self {
        self.approval_gate_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_reject_blocked_risk(mut self, reject: bool) -> Self {
        self.reject_blocked_risk = reject;
        self
    }

    #[must_use]
    pub const fn with_reject_blocking_findings(mut self, reject: bool) -> Self {
        self.reject_blocking_findings = reject;
        self
    }

    #[must_use]
    pub const fn with_reject_store_writes_during_pie(mut self, reject: bool) -> Self {
        self.reject_store_writes_during_pie = reject;
        self
    }

    #[must_use]
    pub const fn with_store_load_mode(mut self, mode: ModCapabilityPolicyStoreLoadMode) -> Self {
        self.store_load_mode = mode;
        self
    }

    #[must_use]
    pub const fn with_max_history_len(mut self, max_history_len: usize) -> Self {
        self.max_history_len = max_history_len;
        self
    }

    #[must_use]
    pub const fn with_max_diagnostics_len(mut self, max_diagnostics_len: usize) -> Self {
        self.max_diagnostics_len = max_diagnostics_len;
        self
    }

    #[must_use]
    pub const fn with_max_events_len(mut self, max_events_len: usize) -> Self {
        self.max_events_len = max_events_len;
        self
    }

    #[must_use]
    pub const fn with_max_rollback_stack_len(mut self, max_rollback_stack_len: usize) -> Self {
        self.max_rollback_stack_len = max_rollback_stack_len;
        self
    }

    pub fn to_preflight_options(
        &self,
    ) -> Result<ModCapabilityPolicyPreflightOptions, ModCapabilityPolicyRuntimeBridgeError> {
        let mut approved = BTreeMap::new();
        for (raw_mod_id, caps) in &self.approved_dangerous_grants {
            let mod_id = ModId::parse(raw_mod_id).map_err(|reason| {
                ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy { reason }
            })?;
            let mut parsed_caps = BTreeSet::new();
            for raw_cap in caps {
                let store_cap = ModCapabilityHostApi::parse_exact(raw_cap).map_err(|err| {
                    ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy {
                        reason: format!("invalid approved capability `{raw_cap}`: {err}"),
                    }
                })?;
                parsed_caps.insert(convert_store_host_api(store_cap));
            }
            approved.insert(mod_id, parsed_caps);
        }

        Ok(ModCapabilityPolicyPreflightOptions {
            max_script_budget: self.max_script_budget,
            max_active_mods: self.max_active_mods,
            approved_dangerous_grants: approved,
        })
    }

    pub fn validate(&self) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
        self.max_script_budget.validate_nonzero().map_err(|err| {
            ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy {
                reason: format!("invalid max_script_budget: {err}"),
            }
        })?;
        if self.max_active_mods == 0 || self.max_active_mods > MAX_ACTIVE_MODS {
            return Err(ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy {
                reason: format!("max_active_mods must be in 1..={MAX_ACTIVE_MODS}"),
            });
        }
        let _ = self.to_preflight_options()?;
        if self.max_history_len == 0 {
            return Err(ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_history_len must be greater than 0"),
            });
        }
        if self.max_diagnostics_len == 0 {
            return Err(ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_diagnostics_len must be greater than 0"),
            });
        }
        if self.max_events_len == 0 {
            return Err(ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_events_len must be greater than 0"),
            });
        }
        if self.max_rollback_stack_len == 0 {
            return Err(ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_rollback_stack_len must be greater than 0"),
            });
        }
        Ok(())
    }
}

/// 热切换故障注入钩子。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModCapabilityPolicyHotSwapFault {
    #[default]
    None,
    FailBeforeCommit,
    FailDuringStorePersist(ModCapabilityPolicyPatchFaultInjection),
}

/// 事务类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityPolicyTxKind {
    Bootstrap,
    LoadFromStore,
    HotSwapPatch,
    HotSwapTargetManifest,
    HotSwapStoreSnapshot,
    RollbackLastTx,
    RollbackToStoreSequence,
    RollbackToStorePatchId,
    PolicyUpdate,
    PieEnter,
    PieReset,
    PieExit,
}

impl ModCapabilityPolicyTxKind {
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
            Self::PieEnter => "pie_enter",
            Self::PieReset => "pie_reset",
            Self::PieExit => "pie_exit",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        match raw {
            "bootstrap" => Ok(Self::Bootstrap),
            "load_from_store" => Ok(Self::LoadFromStore),
            "hot_swap_patch" => Ok(Self::HotSwapPatch),
            "hot_swap_target_manifest" => Ok(Self::HotSwapTargetManifest),
            "hot_swap_store_snapshot" => Ok(Self::HotSwapStoreSnapshot),
            "rollback_last_tx" => Ok(Self::RollbackLastTx),
            "rollback_to_store_sequence" => Ok(Self::RollbackToStoreSequence),
            "rollback_to_store_patch_id" => Ok(Self::RollbackToStorePatchId),
            "policy_update" => Ok(Self::PolicyUpdate),
            "pie_enter" => Ok(Self::PieEnter),
            "pie_reset" => Ok(Self::PieReset),
            "pie_exit" => Ok(Self::PieExit),
            other => Err(parse_err(
                "enum",
                format!("unknown ModCapabilityPolicyTxKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Bootstrap => 0,
            Self::LoadFromStore => 1,
            Self::HotSwapPatch => 2,
            Self::HotSwapTargetManifest => 3,
            Self::HotSwapStoreSnapshot => 4,
            Self::RollbackLastTx => 5,
            Self::RollbackToStoreSequence => 6,
            Self::RollbackToStorePatchId => 7,
            Self::PolicyUpdate => 8,
            Self::PieEnter => 9,
            Self::PieReset => 10,
            Self::PieExit => 11,
        }
    }
}

/// 事务状态枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityPolicyTxStatus {
    Committed,
    NoOp,
    Rejected,
    RolledBack,
}

impl ModCapabilityPolicyTxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::NoOp => "no_op",
            Self::Rejected => "rejected",
            Self::RolledBack => "rolled_back",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        match raw {
            "committed" => Ok(Self::Committed),
            "no_op" => Ok(Self::NoOp),
            "rejected" => Ok(Self::Rejected),
            "rolled_back" => Ok(Self::RolledBack),
            other => Err(parse_err(
                "enum",
                format!("unknown ModCapabilityPolicyTxStatus `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::NoOp => 1,
            Self::Rejected => 2,
            Self::RolledBack => 3,
        }
    }
}

/// 运行时事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityPolicyEventKind {
    Initialized,
    StoreSnapshotLoaded,
    StoreRecoveredOnLoad,
    HotSwapCommitted,
    HotSwapNoOp,
    HotSwapRejected,
    HotSwapRolledBack,
    RollbackCommitted,
    PolicyUpdated,
    PieSessionEntered,
    PieSessionReset,
    PieSessionExited,
}

impl ModCapabilityPolicyEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initialized => "initialized",
            Self::StoreSnapshotLoaded => "store_snapshot_loaded",
            Self::StoreRecoveredOnLoad => "store_recovered_on_load",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::HotSwapNoOp => "hot_swap_no_op",
            Self::HotSwapRejected => "hot_swap_rejected",
            Self::HotSwapRolledBack => "hot_swap_rolled_back",
            Self::RollbackCommitted => "rollback_committed",
            Self::PolicyUpdated => "policy_updated",
            Self::PieSessionEntered => "pie_session_entered",
            Self::PieSessionReset => "pie_session_reset",
            Self::PieSessionExited => "pie_session_exited",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        match raw {
            "initialized" => Ok(Self::Initialized),
            "store_snapshot_loaded" => Ok(Self::StoreSnapshotLoaded),
            "store_recovered_on_load" => Ok(Self::StoreRecoveredOnLoad),
            "hot_swap_committed" => Ok(Self::HotSwapCommitted),
            "hot_swap_no_op" => Ok(Self::HotSwapNoOp),
            "hot_swap_rejected" => Ok(Self::HotSwapRejected),
            "hot_swap_rolled_back" => Ok(Self::HotSwapRolledBack),
            "rollback_committed" => Ok(Self::RollbackCommitted),
            "policy_updated" => Ok(Self::PolicyUpdated),
            "pie_session_entered" => Ok(Self::PieSessionEntered),
            "pie_session_reset" => Ok(Self::PieSessionReset),
            "pie_session_exited" => Ok(Self::PieSessionExited),
            other => Err(parse_err(
                "enum",
                format!("unknown ModCapabilityPolicyEventKind `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Initialized => 0,
            Self::StoreSnapshotLoaded => 1,
            Self::StoreRecoveredOnLoad => 2,
            Self::HotSwapCommitted => 3,
            Self::HotSwapNoOp => 4,
            Self::HotSwapRejected => 5,
            Self::HotSwapRolledBack => 6,
            Self::RollbackCommitted => 7,
            Self::PolicyUpdated => 8,
            Self::PieSessionEntered => 9,
            Self::PieSessionReset => 10,
            Self::PieSessionExited => 11,
        }
    }
}

/// 诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityPolicyDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModCapabilityPolicyDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        match raw {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            other => Err(parse_err(
                "enum",
                format!("unknown ModCapabilityPolicyDiagnosticSeverity `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
        }
    }
}

/// 运行时诊断码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModCapabilityPolicyDiagnosticCode {
    StoreLoadFailed,
    StoreRecovered,
    TamperDetected,
    ApprovalStatusRejected,
    BlockedRiskRejected,
    BlockingFindingRejected,
    DangerousCapabilityUnapproved,
    PathEscapeViolation,
    WildcardPrivilegeEscalation,
    InvalidNetworkDomain,
    QuotaLimitExceeded,
    InvalidScriptBudget,
    MaxActiveModsExceeded,
    PreconditionDrift,
    FaultInjectedRollback,
    PieStoreWriteBlocked,
    RollbackUnavailable,
    InvalidPolicy,
    InvalidPayload,
}

impl ModCapabilityPolicyDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoadFailed => "store_load_failed",
            Self::StoreRecovered => "store_recovered",
            Self::TamperDetected => "tamper_detected",
            Self::ApprovalStatusRejected => "approval_status_rejected",
            Self::BlockedRiskRejected => "blocked_risk_rejected",
            Self::BlockingFindingRejected => "blocking_finding_rejected",
            Self::DangerousCapabilityUnapproved => "dangerous_capability_unapproved",
            Self::PathEscapeViolation => "path_escape_violation",
            Self::WildcardPrivilegeEscalation => "wildcard_privilege_escalation",
            Self::InvalidNetworkDomain => "invalid_network_domain",
            Self::QuotaLimitExceeded => "quota_limit_exceeded",
            Self::InvalidScriptBudget => "invalid_script_budget",
            Self::MaxActiveModsExceeded => "max_active_mods_exceeded",
            Self::PreconditionDrift => "precondition_drift",
            Self::FaultInjectedRollback => "fault_injected_rollback",
            Self::PieStoreWriteBlocked => "pie_store_write_blocked",
            Self::RollbackUnavailable => "rollback_unavailable",
            Self::InvalidPolicy => "invalid_policy",
            Self::InvalidPayload => "invalid_payload",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        match raw {
            "store_load_failed" => Ok(Self::StoreLoadFailed),
            "store_recovered" => Ok(Self::StoreRecovered),
            "tamper_detected" => Ok(Self::TamperDetected),
            "approval_status_rejected" => Ok(Self::ApprovalStatusRejected),
            "blocked_risk_rejected" => Ok(Self::BlockedRiskRejected),
            "blocking_finding_rejected" => Ok(Self::BlockingFindingRejected),
            "dangerous_capability_unapproved" => Ok(Self::DangerousCapabilityUnapproved),
            "path_escape_violation" => Ok(Self::PathEscapeViolation),
            "wildcard_privilege_escalation" => Ok(Self::WildcardPrivilegeEscalation),
            "invalid_network_domain" => Ok(Self::InvalidNetworkDomain),
            "quota_limit_exceeded" => Ok(Self::QuotaLimitExceeded),
            "invalid_script_budget" => Ok(Self::InvalidScriptBudget),
            "max_active_mods_exceeded" => Ok(Self::MaxActiveModsExceeded),
            "precondition_drift" => Ok(Self::PreconditionDrift),
            "fault_injected_rollback" => Ok(Self::FaultInjectedRollback),
            "pie_store_write_blocked" => Ok(Self::PieStoreWriteBlocked),
            "rollback_unavailable" => Ok(Self::RollbackUnavailable),
            "invalid_policy" => Ok(Self::InvalidPolicy),
            "invalid_payload" => Ok(Self::InvalidPayload),
            other => Err(parse_err(
                "enum",
                format!("unknown ModCapabilityPolicyDiagnosticCode `{other}`"),
            )),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::StoreLoadFailed => 0,
            Self::StoreRecovered => 1,
            Self::TamperDetected => 2,
            Self::ApprovalStatusRejected => 3,
            Self::BlockedRiskRejected => 4,
            Self::BlockingFindingRejected => 5,
            Self::DangerousCapabilityUnapproved => 6,
            Self::PathEscapeViolation => 7,
            Self::WildcardPrivilegeEscalation => 8,
            Self::InvalidNetworkDomain => 9,
            Self::QuotaLimitExceeded => 10,
            Self::InvalidScriptBudget => 11,
            Self::MaxActiveModsExceeded => 12,
            Self::PreconditionDrift => 13,
            Self::FaultInjectedRollback => 14,
            Self::PieStoreWriteBlocked => 15,
            Self::RollbackUnavailable => 16,
            Self::InvalidPolicy => 17,
            Self::InvalidPayload => 18,
        }
    }
}

/// 确定性运行时事件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyRuntimeEvent {
    pub event_seq: u64,
    pub runtime_generation: u64,
    pub tx_seq: u64,
    pub kind: ModCapabilityPolicyEventKind,
    pub patch_id: Option<String>,
    pub from_manifest_digest_hex: String,
    pub to_manifest_digest_hex: String,
    pub detail: String,
}

/// 确定性运行时诊断记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyRuntimeDiagnostic {
    pub diag_seq: u64,
    pub runtime_generation: u64,
    pub tx_seq: u64,
    pub severity: ModCapabilityPolicyDiagnosticSeverity,
    pub code: ModCapabilityPolicyDiagnosticCode,
    pub subject: Option<String>,
    pub detail: String,
}

/// 事务历史记录条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyTxHistoryEntry {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: ModCapabilityPolicyTxKind,
    pub status: ModCapabilityPolicyTxStatus,
    pub patch_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub from_manifest_digest_hex: String,
    pub to_manifest_digest_hex: String,
    pub active_mod_count: usize,
    pub dangerous_grant_count: usize,
    pub diagnostic_count: usize,
    pub tx_digest_blake3: [u8; 32],
}

impl ModCapabilityPolicyTxHistoryEntry {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

/// 事务执行结果回执。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyTxOutcome {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: ModCapabilityPolicyTxKind,
    pub status: ModCapabilityPolicyTxStatus,
    pub patch_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub previous_manifest_digest_hex: String,
    pub current_manifest_digest_hex: String,
    pub active_mod_count: usize,
    pub dangerous_grant_count: usize,
    pub rollback_available: bool,
    pub preflight_report: Option<ModCapabilityPolicyPreflightReport>,
    pub recovery_report: Option<ModCapabilityPolicyPatchRecoveryReport>,
    pub tx_digest_blake3: [u8; 32],
}

impl ModCapabilityPolicyTxOutcome {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

/// 运行时统计计数器。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModCapabilityPolicyRuntimeStats {
    pub total_transactions: u64,
    pub committed_hot_swaps: u64,
    pub noop_hot_swaps: u64,
    pub rejected_hot_swaps: u64,
    pub fault_rollbacks: u64,
    pub explicit_rollbacks: u64,
    pub store_loads: u64,
    pub store_recoveries: u64,
    pub pie_sessions_entered: u64,
    pub pie_sessions_exited: u64,
    pub pie_resets: u64,
}

/// 活跃 Mod 能力策略摘要（用于诊断快照导出）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyActiveModSummary {
    pub mod_id: String,
    pub fs_read_scopes: BTreeSet<String>,
    pub fs_write_scopes: BTreeSet<String>,
    pub network_domain_allowlist: BTreeSet<String>,
    pub script_budget: ModScriptBudgetPolicy,
    pub host_capabilities: BTreeSet<String>,
    pub dangerous_capabilities: BTreeSet<String>,
}

/// 可序列化、带 BLAKE3 自摘要防篡改校验的运行时诊断快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub tx_sequence: u64,
    pub event_sequence: u64,
    pub diagnostic_sequence: u64,
    pub pie_session_active: bool,
    pub active_manifest_digest_hex: String,
    pub active_store_snapshot_seq: Option<u64>,
    pub active_store_patch_id: Option<String>,
    pub active_store_content_digest_hex: Option<String>,
    pub active_mods: BTreeMap<String, ModCapabilityPolicyActiveModSummary>,
    pub rollback_stack_depth: usize,
    pub policy: ModCapabilityPolicyRuntimePolicy,
    pub stats: ModCapabilityPolicyRuntimeStats,
    pub history: Vec<ModCapabilityPolicyTxHistoryEntry>,
    pub events: Vec<ModCapabilityPolicyRuntimeEvent>,
    pub diagnostics: Vec<ModCapabilityPolicyRuntimeDiagnostic>,
    pub state_digest_blake3: [u8; 32],
    pub snapshot_digest_blake3: [u8; 32],
}

impl ModCapabilityPolicyRuntimeSnapshot {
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

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let mut writer = RonWriter::new(out);
        write_snapshot_ron(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(2048);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_ron_value(raw)?;
        let snapshot = decode_snapshot_value(&value, "RON")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(2048);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        check_size_limit(raw.len())?;
        let value = parse_json_value(raw)?;
        let snapshot = decode_snapshot_value(&value, "JSON")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_CAPABILITY_POLICY_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.diagnostic_sequence);
        hasher.write_bool(self.pie_session_active);
        hasher.write_str(&self.active_manifest_digest_hex);
        hash_opt_u64(&mut hasher, self.active_store_snapshot_seq);
        hash_opt_str(&mut hasher, self.active_store_patch_id.as_deref());
        hash_opt_str(&mut hasher, self.active_store_content_digest_hex.as_deref());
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
            hash_event_entry(&mut hasher, event);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_diagnostic_entry(&mut hasher, diag);
        }
        hasher.write_bytes(&self.state_digest_blake3);
        hasher.finalize()
    }

    fn validate_integrity(&self) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
        if self.schema_version != MOD_CAPABILITY_POLICY_BRIDGE_SCHEMA_VERSION {
            return Err(
                ModCapabilityPolicyRuntimeBridgeError::UnsupportedSchemaVersion {
                    expected: MOD_CAPABILITY_POLICY_BRIDGE_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        self.policy.validate()?;
        let computed = self.compute_digest_blake3();
        if computed != self.snapshot_digest_blake3 {
            return Err(ModCapabilityPolicyRuntimeBridgeError::SelfDigestMismatch {
                expected_hex: hash_to_hex(&self.snapshot_digest_blake3),
                actual_hex: hash_to_hex(&computed),
            });
        }
        Ok(())
    }
}

/// 运行时桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModCapabilityPolicyRuntimeBridgeError {
    InvalidPolicy {
        reason: String,
    },
    PolicyPatch(ModCapabilityPolicyPatchError),
    Store(ModCapabilityPolicyPatchStoreError),
    TamperedSnapshot {
        context: String,
        expected_hex: String,
        actual_hex: String,
    },
    ApprovalStatusRejected {
        patch_id: String,
        status: ModCapabilityApprovalStatus,
        policy: ModCapabilityPolicyApprovalGatePolicy,
    },
    BlockedRiskRejected {
        patch_id: String,
        risk: ModCapabilityRiskLevel,
    },
    BlockingFindingRejected {
        patch_id: String,
        blocking_count: u32,
        reason: String,
    },
    HotSwapPreflightRejected {
        code: ModPolicyPatchDiagnosticCode,
        error_count: u32,
        first_detail: String,
    },
    HotSwapRolledBack {
        reason: String,
    },
    NoRollbackAvailable,
    StoreSnapshotMissing,
    StoreWriteBlockedInPie {
        operation: &'static str,
    },
    PieSessionAlreadyActive,
    PieSessionNotActive,
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    SelfDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    Deserialize {
        format: &'static str,
        message: String,
    },
}

impl ModCapabilityPolicyRuntimeBridgeError {
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "E_MOD_CAPABILITY_POLICY_BRIDGE_INVALID_POLICY",
            Self::PolicyPatch(_) => "E_MOD_CAPABILITY_POLICY_BRIDGE_POLICY_PATCH",
            Self::Store(_) => "E_MOD_CAPABILITY_POLICY_BRIDGE_STORE",
            Self::TamperedSnapshot { .. } => "E_MOD_CAPABILITY_POLICY_BRIDGE_TAMPERED_SNAPSHOT",
            Self::ApprovalStatusRejected { .. } => {
                "E_MOD_CAPABILITY_POLICY_BRIDGE_APPROVAL_REJECTED"
            }
            Self::BlockedRiskRejected { .. } => {
                "E_MOD_CAPABILITY_POLICY_BRIDGE_BLOCKED_RISK_REJECTED"
            }
            Self::BlockingFindingRejected { .. } => {
                "E_MOD_CAPABILITY_POLICY_BRIDGE_BLOCKING_FINDING_REJECTED"
            }
            Self::HotSwapPreflightRejected { .. } => {
                "E_MOD_CAPABILITY_POLICY_BRIDGE_PREFLIGHT_REJECTED"
            }
            Self::HotSwapRolledBack { .. } => "E_MOD_CAPABILITY_POLICY_BRIDGE_ROLLED_BACK",
            Self::NoRollbackAvailable => "E_MOD_CAPABILITY_POLICY_BRIDGE_NO_ROLLBACK",
            Self::StoreSnapshotMissing => "E_MOD_CAPABILITY_POLICY_BRIDGE_STORE_SNAPSHOT_MISSING",
            Self::StoreWriteBlockedInPie { .. } => {
                "E_MOD_CAPABILITY_POLICY_BRIDGE_PIE_STORE_WRITE_BLOCKED"
            }
            Self::PieSessionAlreadyActive => "E_MOD_CAPABILITY_POLICY_BRIDGE_PIE_ALREADY_ACTIVE",
            Self::PieSessionNotActive => "E_MOD_CAPABILITY_POLICY_BRIDGE_PIE_NOT_ACTIVE",
            Self::UnsupportedSchemaVersion { .. } => {
                "E_MOD_CAPABILITY_POLICY_BRIDGE_UNSUPPORTED_SCHEMA"
            }
            Self::SizeLimitExceeded { .. } => "E_MOD_CAPABILITY_POLICY_BRIDGE_SIZE_LIMIT",
            Self::SelfDigestMismatch { .. } => {
                "E_MOD_CAPABILITY_POLICY_BRIDGE_SELF_DIGEST_MISMATCH"
            }
            Self::Deserialize { .. } => "E_MOD_CAPABILITY_POLICY_BRIDGE_DESERIALIZE",
        }
    }
}

impl fmt::Display for ModCapabilityPolicyRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid mod capability policy runtime policy: {reason}")
            }
            Self::PolicyPatch(err) => write!(f, "mod capability policy patch error: {err}"),
            Self::Store(err) => write!(f, "mod capability policy store error: {err}"),
            Self::TamperedSnapshot {
                context,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "tampered mod capability policy snapshot ({context}): expected {expected_hex}, actual {actual_hex}"
            ),
            Self::ApprovalStatusRejected {
                patch_id,
                status,
                policy,
            } => write!(
                f,
                "store patch `{patch_id}` approval status `{}` rejected by policy `{}`",
                status.as_str(),
                policy.as_str()
            ),
            Self::BlockedRiskRejected { patch_id, risk } => write!(
                f,
                "store patch `{patch_id}` blocked due to risk level `{}`",
                risk.as_str()
            ),
            Self::BlockingFindingRejected {
                patch_id,
                blocking_count,
                reason,
            } => write!(
                f,
                "store patch `{patch_id}` blocked with {blocking_count} blocking findings: {reason}"
            ),
            Self::HotSwapPreflightRejected {
                code,
                error_count,
                first_detail,
            } => write!(
                f,
                "mod capability policy hot-swap preflight rejected ({error_count} errors, first={code:?}): {first_detail}"
            ),
            Self::HotSwapRolledBack { reason } => {
                write!(f, "mod capability policy hot-swap rolled back: {reason}")
            }
            Self::NoRollbackAvailable => {
                write!(f, "no mod capability policy rollback checkpoint available")
            }
            Self::StoreSnapshotMissing => {
                write!(
                    f,
                    "no active snapshot present in mod capability policy store"
                )
            }
            Self::StoreWriteBlockedInPie { operation } => write!(
                f,
                "persistent store operation `{operation}` is blocked while PIE session is active"
            ),
            Self::PieSessionAlreadyActive => write!(f, "PIE session is already active"),
            Self::PieSessionNotActive => write!(f, "PIE session is not active"),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "serialized payload {bytes} bytes exceeds limit {max_bytes}"
            ),
            Self::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "self digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::Deserialize { format, message } => {
                write!(f, "failed to deserialize {format}: {message}")
            }
        }
    }
}

impl std::error::Error for ModCapabilityPolicyRuntimeBridgeError {}

impl From<ModCapabilityPolicyPatchError> for ModCapabilityPolicyRuntimeBridgeError {
    fn from(value: ModCapabilityPolicyPatchError) -> Self {
        Self::PolicyPatch(value)
    }
}

impl From<ModCapabilityPolicyPatchStoreError> for ModCapabilityPolicyRuntimeBridgeError {
    fn from(value: ModCapabilityPolicyPatchStoreError) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug, Clone)]
struct ModCapabilityPolicyRollbackRecord {
    plan: Option<ModCapabilityPolicyRollbackPlan>,
    previous_manifest: ModCapabilityPolicyManifest,
    previous_store_snapshot: Option<ModCapabilityPolicyPatchSnapshot>,
    patch_id: Option<String>,
}

#[derive(Debug, Clone)]
struct ModCapabilityPolicyPieSnapshot {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: ModCapabilityPolicyRuntimePolicy,
    active_manifest: ModCapabilityPolicyManifest,
    active_store_snapshot: Option<ModCapabilityPolicyPatchSnapshot>,
    rollback_stack: Vec<ModCapabilityPolicyRollbackRecord>,
    stats: ModCapabilityPolicyRuntimeStats,
    history: Vec<ModCapabilityPolicyTxHistoryEntry>,
    events: Vec<ModCapabilityPolicyRuntimeEvent>,
    diagnostics: Vec<ModCapabilityPolicyRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
}

struct HistoryRecordInput<'a> {
    tx_seq: u64,
    kind: ModCapabilityPolicyTxKind,
    status: ModCapabilityPolicyTxStatus,
    patch_id: Option<String>,
    store_snapshot_seq: Option<u64>,
    from_digest: &'a str,
    to_digest: &'a str,
    active_mod_count: usize,
    dangerous_grant_count: usize,
    diagnostic_count: usize,
}

/// Mod 能力权限策略运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct ModCapabilityPolicyRuntimeBridge {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: ModCapabilityPolicyRuntimePolicy,
    active_manifest: ModCapabilityPolicyManifest,
    active_store_snapshot: Option<ModCapabilityPolicyPatchSnapshot>,
    rollback_stack: Vec<ModCapabilityPolicyRollbackRecord>,
    stats: ModCapabilityPolicyRuntimeStats,
    history: Vec<ModCapabilityPolicyTxHistoryEntry>,
    events: Vec<ModCapabilityPolicyRuntimeEvent>,
    diagnostics: Vec<ModCapabilityPolicyRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<ModCapabilityPolicyPieSnapshot>,
}

impl ModCapabilityPolicyRuntimeBridge {
    pub fn new(
        initial_manifest: ModCapabilityPolicyManifest,
        policy: ModCapabilityPolicyRuntimePolicy,
    ) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        policy.validate()?;
        verify_manifest_integrity(&initial_manifest, "bootstrap_capability_policy_manifest")?;
        check_manifest_limits(&initial_manifest, &policy)?;

        let digest_hex = initial_manifest.manifest_digest_hex();
        let active_mod_count = initial_manifest.entries.len();
        let dangerous_grant_count = count_manifest_dangerous_grants(&initial_manifest);
        let mut bridge = Self {
            runtime_generation: 1,
            tx_sequence: 0,
            event_sequence: 0,
            diagnostic_sequence: 0,
            policy,
            active_manifest: initial_manifest,
            active_store_snapshot: None,
            rollback_stack: Vec::new(),
            stats: ModCapabilityPolicyRuntimeStats::default(),
            history: Vec::new(),
            events: Vec::new(),
            diagnostics: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };

        let tx_seq = bridge.next_tx_seq();
        bridge.stats.total_transactions = bridge.stats.total_transactions.saturating_add(1);
        bridge.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::Initialized,
            None,
            &digest_hex,
            &digest_hex,
            format!(
                "bootstrapped mod capability policy runtime bridge ({active_mod_count} mods, {dangerous_grant_count} dangerous grants)"
            ),
        );
        bridge.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModCapabilityPolicyTxKind::Bootstrap,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: None,
            store_snapshot_seq: None,
            from_digest: &digest_hex,
            to_digest: &digest_hex,
            active_mod_count,
            dangerous_grant_count,
            diagnostic_count: 0,
        });
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    pub fn empty(
        policy: ModCapabilityPolicyRuntimePolicy,
    ) -> Result<Self, ModCapabilityPolicyRuntimeBridgeError> {
        Self::new(ModCapabilityPolicyManifest::empty(), policy)
    }

    pub fn from_store(
        store: &ModCapabilityPolicyPatchStore,
        policy: ModCapabilityPolicyRuntimePolicy,
    ) -> Result<(Self, ModCapabilityPolicyTxOutcome), ModCapabilityPolicyRuntimeBridgeError> {
        let mut bridge = Self::empty(policy)?;
        let outcome = bridge.load_from_store(store)?;
        Ok((bridge, outcome))
    }

    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    #[must_use]
    pub const fn tx_sequence(&self) -> u64 {
        self.tx_sequence
    }

    #[must_use]
    pub const fn event_sequence(&self) -> u64 {
        self.event_sequence
    }

    #[must_use]
    pub const fn diagnostic_sequence(&self) -> u64 {
        self.diagnostic_sequence
    }

    #[must_use]
    pub const fn policy(&self) -> &ModCapabilityPolicyRuntimePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn active_manifest(&self) -> &ModCapabilityPolicyManifest {
        &self.active_manifest
    }

    #[must_use]
    pub const fn active_store_snapshot(&self) -> Option<&ModCapabilityPolicyPatchSnapshot> {
        self.active_store_snapshot.as_ref()
    }

    #[must_use]
    pub fn active_mod_policy(&self, mod_id: &str) -> Option<&ModCapabilityPolicyEntry> {
        let parsed = ModId::parse(mod_id).ok()?;
        self.active_manifest.entries.get(&parsed)
    }

    #[must_use]
    pub fn active_mod_ids(&self) -> BTreeSet<String> {
        self.active_manifest
            .entries
            .keys()
            .map(|id| id.as_str().to_owned())
            .collect()
    }

    #[must_use]
    pub fn is_mod_active(&self, mod_id: &str) -> bool {
        self.active_mod_policy(mod_id).is_some()
    }

    #[must_use]
    pub fn has_host_capability(&self, mod_id: &str, capability: ModHostApiCapability) -> bool {
        self.active_mod_policy(mod_id)
            .is_some_and(|entry| entry.host_capabilities.contains(&capability))
    }

    #[must_use]
    pub fn active_dangerous_grant_count(&self) -> usize {
        count_manifest_dangerous_grants(&self.active_manifest)
    }

    #[must_use]
    pub fn rollback_stack_len(&self) -> usize {
        self.rollback_stack.len()
    }

    #[must_use]
    pub const fn stats(&self) -> ModCapabilityPolicyRuntimeStats {
        self.stats
    }

    #[must_use]
    pub fn history(&self) -> &[ModCapabilityPolicyTxHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub fn events(&self) -> &[ModCapabilityPolicyRuntimeEvent] {
        &self.events
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[ModCapabilityPolicyRuntimeDiagnostic] {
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

    #[must_use]
    pub const fn is_pie_session_active(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    pub fn preflight_policy_patch(
        &self,
        patch: &ModCapabilityPolicyPatch,
    ) -> Result<ModCapabilityPolicyPreflightReport, ModCapabilityPolicyRuntimeBridgeError> {
        let options = self.policy.to_preflight_options()?;
        Ok(preflight_mod_capability_policy_patch_with_options(
            &self.active_manifest,
            patch,
            &options,
        ))
    }

    pub fn update_policy(
        &mut self,
        policy: ModCapabilityPolicyRuntimePolicy,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        let digest_hex = self.active_manifest.manifest_digest_hex();
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let active_patch_id = self
            .active_store_snapshot
            .as_ref()
            .map(|s| s.patch_id.clone());
        let active_mod_count = self.active_manifest.entries.len();
        let dangerous_grant_count = count_manifest_dangerous_grants(&self.active_manifest);

        if let Err(err) = policy.validate() {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                ModCapabilityPolicyDiagnosticSeverity::Error,
                ModCapabilityPolicyDiagnosticCode::InvalidPolicy,
                None,
                err.to_string(),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind: ModCapabilityPolicyTxKind::PolicyUpdate,
                status: ModCapabilityPolicyTxStatus::Rejected,
                patch_id: active_patch_id,
                store_snapshot_seq: store_seq,
                from_digest: &digest_hex,
                to_digest: &digest_hex,
                active_mod_count,
                dangerous_grant_count,
                diagnostic_count: 1,
            });
            self.recompute_state_digest();
            return Err(err);
        }

        if let Err(err) = check_manifest_limits(&self.active_manifest, &policy) {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                ModCapabilityPolicyDiagnosticSeverity::Error,
                ModCapabilityPolicyDiagnosticCode::QuotaLimitExceeded,
                None,
                err.to_string(),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind: ModCapabilityPolicyTxKind::PolicyUpdate,
                status: ModCapabilityPolicyTxStatus::Rejected,
                patch_id: active_patch_id,
                store_snapshot_seq: store_seq,
                from_digest: &digest_hex,
                to_digest: &digest_hex,
                active_mod_count,
                dangerous_grant_count,
                diagnostic_count: 1,
            });
            self.recompute_state_digest();
            return Err(ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy {
                reason: err.to_string(),
            });
        }

        let tx_seq = self.next_tx_seq();
        self.policy = policy;
        self.trim_buffers_to_policy();
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::PolicyUpdated,
            active_patch_id.clone(),
            &digest_hex,
            &digest_hex,
            format!(
                "updated policy (approval_gate={}, load_mode={}, reject_blocked_risk={})",
                self.policy.approval_gate_policy.as_str(),
                self.policy.store_load_mode.as_str(),
                self.policy.reject_blocked_risk
            ),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModCapabilityPolicyTxKind::PolicyUpdate,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: active_patch_id.clone(),
            store_snapshot_seq: store_seq,
            from_digest: &digest_hex,
            to_digest: &digest_hex,
            active_mod_count,
            dangerous_grant_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(ModCapabilityPolicyTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModCapabilityPolicyTxKind::PolicyUpdate,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: active_patch_id,
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: digest_hex.clone(),
            current_manifest_digest_hex: digest_hex,
            active_mod_count,
            dangerous_grant_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: None,
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    pub fn load_from_store(
        &mut self,
        store: &ModCapabilityPolicyPatchStore,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let (loaded_snapshot_opt, recovery_report) = match self.policy.store_load_mode {
            ModCapabilityPolicyStoreLoadMode::Strict => match store.load_active() {
                Ok(snapshot) => (snapshot, None),
                Err(err) => {
                    self.record_store_load_error(tx_seq, &prev_digest_hex, "strict", &err);
                    return Err(ModCapabilityPolicyRuntimeBridgeError::Store(err));
                }
            },
            ModCapabilityPolicyStoreLoadMode::SafeRecover => match store.load_active_safe() {
                Ok(outcome) => (outcome.snapshot, outcome.recovery_report),
                Err(err) => {
                    self.record_store_load_error(tx_seq, &prev_digest_hex, "safe", &err);
                    return Err(ModCapabilityPolicyRuntimeBridgeError::Store(err));
                }
            },
        };

        let Some(store_snapshot) = loaded_snapshot_opt else {
            self.record_diagnostic(
                tx_seq,
                ModCapabilityPolicyDiagnosticSeverity::Error,
                ModCapabilityPolicyDiagnosticCode::StoreLoadFailed,
                None,
                String::from("no active snapshot present in store"),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind: ModCapabilityPolicyTxKind::LoadFromStore,
                status: ModCapabilityPolicyTxStatus::Rejected,
                patch_id: None,
                store_snapshot_seq: None,
                from_digest: &prev_digest_hex,
                to_digest: &prev_digest_hex,
                active_mod_count: self.active_manifest.entries.len(),
                dangerous_grant_count: count_manifest_dangerous_grants(&self.active_manifest),
                diagnostic_count: 1,
            });
            self.recompute_state_digest();
            return Err(ModCapabilityPolicyRuntimeBridgeError::StoreSnapshotMissing);
        };

        let patch_id = store_snapshot.patch_id.clone();
        let store_seq = store_snapshot.snapshot_seq;
        let mut diag_count = 0_usize;

        if let Some(ref recovery) = recovery_report {
            self.stats.store_recoveries = self.stats.store_recoveries.saturating_add(1);
            diag_count = diag_count.saturating_add(1);
            self.record_diagnostic(
                tx_seq,
                ModCapabilityPolicyDiagnosticSeverity::Warning,
                ModCapabilityPolicyDiagnosticCode::StoreRecovered,
                Some(patch_id.clone()),
                format!(
                    "recovered store active snapshot from {:?} (quarantined={})",
                    recovery.active_recovery_source,
                    recovery.quarantined_files.len()
                ),
            );
            self.record_event(
                tx_seq,
                ModCapabilityPolicyEventKind::StoreRecoveredOnLoad,
                Some(patch_id.clone()),
                &prev_digest_hex,
                &prev_digest_hex,
                format!(
                    "store recovered via {:?} with {} quarantined files",
                    recovery.active_recovery_source,
                    recovery.quarantined_files.len()
                ),
            );
        }

        let target_manifest = match self.validate_and_project_store_snapshot(&store_snapshot) {
            Ok(projected) => projected,
            Err(err) => {
                self.record_rejection_for_error(
                    tx_seq,
                    ModCapabilityPolicyTxKind::LoadFromStore,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };

        let options = match self.policy.to_preflight_options() {
            Ok(opts) => opts,
            Err(err) => {
                self.record_rejection_for_error(
                    tx_seq,
                    ModCapabilityPolicyTxKind::LoadFromStore,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };

        let patch = match plan_mod_capability_policy_patch(
            &self.active_manifest,
            &target_manifest,
            store_snapshot.logical_patch_version.max(1),
        ) {
            Ok(p) => p,
            Err(err) => {
                let wrapped = wrap_policy_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModCapabilityPolicyTxKind::LoadFromStore,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let preflight = preflight_mod_capability_policy_patch_with_options(
            &self.active_manifest,
            &patch,
            &options,
        );
        if !preflight.passed {
            let err = self.record_preflight_rejection(
                tx_seq,
                ModCapabilityPolicyTxKind::LoadFromStore,
                Some(patch_id),
                Some(store_seq),
                &prev_digest_hex,
                &preflight,
            );
            return Err(err);
        }

        let (next_manifest, apply_outcome) =
            match apply_mod_capability_policy_patch_cloned(&self.active_manifest, &patch, &options)
            {
                Ok(res) => res,
                Err(err) => {
                    let wrapped = wrap_policy_patch_error(err);
                    self.record_rejection_for_error(
                        tx_seq,
                        ModCapabilityPolicyTxKind::LoadFromStore,
                        Some(patch_id),
                        Some(store_seq),
                        &prev_digest_hex,
                        &wrapped,
                    );
                    return Err(wrapped);
                }
            };

        let next_digest_hex = next_manifest.manifest_digest_hex();
        self.push_rollback_record(ModCapabilityPolicyRollbackRecord {
            plan: Some(apply_outcome.rollback),
            previous_manifest: self.active_manifest.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            patch_id: Some(patch_id.clone()),
        });
        self.active_manifest = next_manifest;
        self.active_store_snapshot = Some(store_snapshot);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.store_loads = self.stats.store_loads.saturating_add(1);

        let active_mod_count = self.active_manifest.entries.len();
        let dangerous_grant_count = count_manifest_dangerous_grants(&self.active_manifest);
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::StoreSnapshotLoaded,
            Some(patch_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!(
                "loaded store snapshot seq={store_seq} patch_id=`{patch_id}` ({active_mod_count} mods, {dangerous_grant_count} dangerous grants)"
            ),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModCapabilityPolicyTxKind::LoadFromStore,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: Some(patch_id.clone()),
            store_snapshot_seq: Some(store_seq),
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_mod_count,
            dangerous_grant_count,
            diagnostic_count: diag_count,
        });
        self.recompute_state_digest();

        Ok(ModCapabilityPolicyTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModCapabilityPolicyTxKind::LoadFromStore,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: Some(patch_id),
            store_snapshot_seq: Some(store_seq),
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_mod_count,
            dangerous_grant_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: Some(apply_outcome.preflight),
            recovery_report,
            tx_digest_blake3,
        })
    }

    pub fn apply_policy_patch(
        &mut self,
        patch: &ModCapabilityPolicyPatch,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        self.apply_policy_patch_with_fault(patch, ModCapabilityPolicyHotSwapFault::None)
    }

    pub fn apply_policy_patch_with_fault(
        &mut self,
        patch: &ModCapabilityPolicyPatch,
        fault: ModCapabilityPolicyHotSwapFault,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        self.execute_policy_patch_tx(
            ModCapabilityPolicyTxKind::HotSwapPatch,
            patch,
            None,
            None,
            fault,
        )
    }

    pub fn apply_target_manifest(
        &mut self,
        target: &ModCapabilityPolicyManifest,
        logical_patch_version: u64,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        self.apply_target_manifest_with_fault(
            target,
            logical_patch_version,
            ModCapabilityPolicyHotSwapFault::None,
        )
    }

    pub fn apply_target_manifest_with_fault(
        &mut self,
        target: &ModCapabilityPolicyManifest,
        logical_patch_version: u64,
        fault: ModCapabilityPolicyHotSwapFault,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        if let Err(err) = verify_manifest_integrity(target, "hot_swap_target_manifest") {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_rejection_for_error(
                tx_seq,
                ModCapabilityPolicyTxKind::HotSwapTargetManifest,
                None,
                None,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        if let Err(err) = check_manifest_limits(target, &self.policy) {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.record_rejection_for_error(
                tx_seq,
                ModCapabilityPolicyTxKind::HotSwapTargetManifest,
                None,
                None,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let patch = match plan_mod_capability_policy_patch(
            &self.active_manifest,
            target,
            logical_patch_version,
        ) {
            Ok(p) => p,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = wrap_policy_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModCapabilityPolicyTxKind::HotSwapTargetManifest,
                    None,
                    None,
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_policy_patch_tx(
            ModCapabilityPolicyTxKind::HotSwapTargetManifest,
            &patch,
            None,
            None,
            fault,
        )
    }

    pub fn apply_store_snapshot(
        &mut self,
        store_snapshot: ModCapabilityPolicyPatchSnapshot,
        fault: ModCapabilityPolicyHotSwapFault,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        self.execute_store_snapshot_tx(store_snapshot, None, fault)
    }

    pub fn persist_and_apply_store_snapshot(
        &mut self,
        store: &ModCapabilityPolicyPatchStore,
        store_snapshot: ModCapabilityPolicyPatchSnapshot,
        fault: ModCapabilityPolicyHotSwapFault,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            let prev_digest_hex = self.active_manifest.manifest_digest_hex();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = ModCapabilityPolicyRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "persist_and_apply_store_snapshot",
            };
            self.record_rejection_for_error(
                tx_seq,
                ModCapabilityPolicyTxKind::HotSwapStoreSnapshot,
                Some(store_snapshot.patch_id),
                Some(store_snapshot.snapshot_seq),
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }
        self.execute_store_snapshot_tx(store_snapshot, Some(store), fault)
    }

    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let Some(record) = self.rollback_stack.last().cloned() else {
            self.record_diagnostic(
                tx_seq,
                ModCapabilityPolicyDiagnosticSeverity::Error,
                ModCapabilityPolicyDiagnosticCode::RollbackUnavailable,
                None,
                String::from("rollback stack is empty"),
            );
            self.record_history(HistoryRecordInput {
                tx_seq,
                kind: ModCapabilityPolicyTxKind::RollbackLastTx,
                status: ModCapabilityPolicyTxStatus::Rejected,
                patch_id: self
                    .active_store_snapshot
                    .as_ref()
                    .map(|s| s.patch_id.clone()),
                store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
                from_digest: &prev_digest_hex,
                to_digest: &prev_digest_hex,
                active_mod_count: self.active_manifest.entries.len(),
                dangerous_grant_count: count_manifest_dangerous_grants(&self.active_manifest),
                diagnostic_count: 1,
            });
            self.recompute_state_digest();
            return Err(ModCapabilityPolicyRuntimeBridgeError::NoRollbackAvailable);
        };

        let (restored_manifest, preflight_report) = match &record.plan {
            Some(plan) => {
                match apply_mod_capability_policy_rollback_cloned(&self.active_manifest, plan) {
                    Ok((restored, report)) => (restored, Some(report)),
                    Err(err) => {
                        let wrapped = wrap_policy_patch_error(err);
                        self.record_rejection_for_error(
                            tx_seq,
                            ModCapabilityPolicyTxKind::RollbackLastTx,
                            record.patch_id.clone(),
                            record
                                .previous_store_snapshot
                                .as_ref()
                                .map(|s| s.snapshot_seq),
                            &prev_digest_hex,
                            &wrapped,
                        );
                        return Err(wrapped);
                    }
                }
            }
            None => {
                if let Err(err) = verify_manifest_integrity(
                    &record.previous_manifest,
                    "rollback_previous_manifest",
                ) {
                    self.record_rejection_for_error(
                        tx_seq,
                        ModCapabilityPolicyTxKind::RollbackLastTx,
                        record.patch_id.clone(),
                        record
                            .previous_store_snapshot
                            .as_ref()
                            .map(|s| s.snapshot_seq),
                        &prev_digest_hex,
                        &err,
                    );
                    return Err(err);
                }
                (record.previous_manifest.clone(), None)
            }
        };

        let _ = self.rollback_stack.pop();
        let next_digest_hex = restored_manifest.manifest_digest_hex();
        self.active_manifest = restored_manifest;
        self.active_store_snapshot = record.previous_store_snapshot;
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.explicit_rollbacks = self.stats.explicit_rollbacks.saturating_add(1);

        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let patch_id = self
            .active_store_snapshot
            .as_ref()
            .map(|s| s.patch_id.clone())
            .or(record.patch_id);
        let active_mod_count = self.active_manifest.entries.len();
        let dangerous_grant_count = count_manifest_dangerous_grants(&self.active_manifest);
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::RollbackCommitted,
            patch_id.clone(),
            &prev_digest_hex,
            &next_digest_hex,
            format!("rolled back last transaction to manifest digest {next_digest_hex}"),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModCapabilityPolicyTxKind::RollbackLastTx,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: patch_id.clone(),
            store_snapshot_seq: store_seq,
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_mod_count,
            dangerous_grant_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(ModCapabilityPolicyTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind: ModCapabilityPolicyTxKind::RollbackLastTx,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id,
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_mod_count,
            dangerous_grant_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report,
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    pub fn rollback_to_store_sequence(
        &mut self,
        store: &ModCapabilityPolicyPatchStore,
        target_seq: u64,
        fault: ModCapabilityPolicyHotSwapFault,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = ModCapabilityPolicyRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "rollback_to_store_sequence",
            };
            self.record_rejection_for_error(
                tx_seq,
                ModCapabilityPolicyTxKind::RollbackToStoreSequence,
                None,
                Some(target_seq),
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let target_snapshot = match store.load_history_sequence(target_seq) {
            Ok(snap) => snap,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = ModCapabilityPolicyRuntimeBridgeError::Store(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModCapabilityPolicyTxKind::RollbackToStoreSequence,
                    None,
                    Some(target_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_store_rollback_tx(
            store,
            target_snapshot,
            ModCapabilityPolicyTxKind::RollbackToStoreSequence,
            fault,
            |s, snap, store_fault| {
                s.rollback_to_sequence_with_fault(snap.snapshot_seq, store_fault)
            },
        )
    }

    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &ModCapabilityPolicyPatchStore,
        patch_id: &str,
        fault: ModCapabilityPolicyHotSwapFault,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            let err = ModCapabilityPolicyRuntimeBridgeError::StoreWriteBlockedInPie {
                operation: "rollback_to_store_patch_id",
            };
            self.record_rejection_for_error(
                tx_seq,
                ModCapabilityPolicyTxKind::RollbackToStorePatchId,
                Some(patch_id.to_owned()),
                None,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let target_snapshot = match store.load_history_by_patch_id(patch_id) {
            Ok(snap) => snap,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = ModCapabilityPolicyRuntimeBridgeError::Store(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModCapabilityPolicyTxKind::RollbackToStorePatchId,
                    Some(patch_id.to_owned()),
                    None,
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_store_rollback_tx(
            store,
            target_snapshot,
            ModCapabilityPolicyTxKind::RollbackToStorePatchId,
            fault,
            |s, snap, store_fault| s.rollback_to_patch_id_with_fault(&snap.patch_id, store_fault),
        )
    }

    pub fn enter_pie_session(&mut self) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(ModCapabilityPolicyRuntimeBridgeError::PieSessionAlreadyActive);
        }
        self.capture_pie_snapshot();
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.pie_sessions_entered = self.stats.pie_sessions_entered.saturating_add(1);
        let digest_hex = self.active_manifest.manifest_digest_hex();
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let patch_id = self
            .active_store_snapshot
            .as_ref()
            .map(|s| s.patch_id.clone());
        let active_mod_count = self.active_manifest.entries.len();
        let dangerous_grant_count = count_manifest_dangerous_grants(&self.active_manifest);
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::PieSessionEntered,
            patch_id.clone(),
            &digest_hex,
            &digest_hex,
            String::from("entered isolated PIE session"),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModCapabilityPolicyTxKind::PieEnter,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id,
            store_snapshot_seq: store_seq,
            from_digest: &digest_hex,
            to_digest: &digest_hex,
            active_mod_count,
            dangerous_grant_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();
        Ok(())
    }

    pub fn exit_pie_session(&mut self) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(ModCapabilityPolicyRuntimeBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(())
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> ModCapabilityPolicyRuntimeSnapshot {
        let mut active_mods = BTreeMap::new();
        for (mod_id, entry) in &self.active_manifest.entries {
            let host_capabilities: BTreeSet<String> = entry
                .host_capabilities
                .iter()
                .map(|cap| cap.as_str().to_owned())
                .collect();
            let dangerous_capabilities: BTreeSet<String> = entry
                .host_capabilities
                .iter()
                .filter(|cap| cap.is_dangerous())
                .map(|cap| cap.as_str().to_owned())
                .collect();
            active_mods.insert(
                mod_id.as_str().to_owned(),
                ModCapabilityPolicyActiveModSummary {
                    mod_id: mod_id.as_str().to_owned(),
                    fs_read_scopes: entry.fs_read_scopes.clone(),
                    fs_write_scopes: entry.fs_write_scopes.clone(),
                    network_domain_allowlist: entry.network_domain_allowlist.clone(),
                    script_budget: entry.script_budget,
                    host_capabilities,
                    dangerous_capabilities,
                },
            );
        }

        let mut snapshot = ModCapabilityPolicyRuntimeSnapshot {
            schema_version: MOD_CAPABILITY_POLICY_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            pie_session_active: self.is_pie_session_active(),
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

    fn execute_store_snapshot_tx(
        &mut self,
        store_snapshot: ModCapabilityPolicyPatchSnapshot,
        persist_store: Option<&ModCapabilityPolicyPatchStore>,
        fault: ModCapabilityPolicyHotSwapFault,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        let patch_id = store_snapshot.patch_id.clone();
        let store_seq = store_snapshot.snapshot_seq;
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();

        let target_manifest = match self.validate_and_project_store_snapshot(&store_snapshot) {
            Ok(projected) => projected,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                self.record_rejection_for_error(
                    tx_seq,
                    ModCapabilityPolicyTxKind::HotSwapStoreSnapshot,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };

        let patch = match plan_mod_capability_policy_patch(
            &self.active_manifest,
            &target_manifest,
            store_snapshot.logical_patch_version.max(1),
        ) {
            Ok(p) => p,
            Err(err) => {
                let tx_seq = self.next_tx_seq();
                self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
                let wrapped = wrap_policy_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    ModCapabilityPolicyTxKind::HotSwapStoreSnapshot,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        self.execute_policy_patch_tx(
            ModCapabilityPolicyTxKind::HotSwapStoreSnapshot,
            &patch,
            Some(store_snapshot),
            persist_store,
            fault,
        )
    }

    fn execute_policy_patch_tx(
        &mut self,
        kind: ModCapabilityPolicyTxKind,
        patch: &ModCapabilityPolicyPatch,
        store_snapshot: Option<ModCapabilityPolicyPatchSnapshot>,
        persist_store: Option<&ModCapabilityPolicyPatchStore>,
        fault: ModCapabilityPolicyHotSwapFault,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError> {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let patch_id = store_snapshot.as_ref().map(|s| s.patch_id.clone());
        let store_seq = store_snapshot.as_ref().map(|s| s.snapshot_seq);
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        if let Err(err) = verify_policy_patch_integrity(patch) {
            self.record_rejection_for_error(
                tx_seq,
                kind,
                patch_id,
                store_seq,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        let options = match self.policy.to_preflight_options() {
            Ok(opts) => opts,
            Err(err) => {
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    patch_id,
                    store_seq,
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };

        let preflight = preflight_mod_capability_policy_patch_with_options(
            &self.active_manifest,
            patch,
            &options,
        );
        if !preflight.passed {
            let err = self.record_preflight_rejection(
                tx_seq,
                kind,
                patch_id,
                store_seq,
                &prev_digest_hex,
                &preflight,
            );
            return Err(err);
        }

        let (next_manifest, apply_outcome) = match apply_mod_capability_policy_patch_cloned(
            &self.active_manifest,
            patch,
            &options,
        ) {
            Ok(res) => res,
            Err(err) => {
                let wrapped = wrap_policy_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    patch_id,
                    store_seq,
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        if let Err(err) = check_manifest_limits(&next_manifest, &self.policy) {
            self.record_rejection_for_error(
                tx_seq,
                kind,
                patch_id,
                store_seq,
                &prev_digest_hex,
                &err,
            );
            return Err(err);
        }

        if let (Some(store), Some(snap)) = (persist_store, &store_snapshot) {
            let store_fault = match fault {
                ModCapabilityPolicyHotSwapFault::FailDuringStorePersist(injected) => injected,
                _ => ModCapabilityPolicyPatchFaultInjection::None,
            };
            if let Err(err) = store.save_snapshot_with_fault(snap, store_fault) {
                self.record_store_persist_rollback(
                    tx_seq,
                    kind,
                    patch_id,
                    store_seq,
                    &prev_digest_hex,
                    &err,
                );
                return Err(ModCapabilityPolicyRuntimeBridgeError::Store(err));
            }
        }

        if matches!(fault, ModCapabilityPolicyHotSwapFault::FailBeforeCommit) {
            let reason = String::from("injected fault before runtime hot-swap commit");
            self.record_injected_fault_rollback(
                tx_seq,
                kind,
                patch_id,
                store_seq,
                &prev_digest_hex,
                &reason,
            );
            return Err(ModCapabilityPolicyRuntimeBridgeError::HotSwapRolledBack { reason });
        }

        let is_noop = patch.is_no_op() && store_snapshot.is_none();
        if is_noop {
            self.stats.noop_hot_swaps = self.stats.noop_hot_swaps.saturating_add(1);
            let active_mod_count = self.active_manifest.entries.len();
            let dangerous_grant_count = count_manifest_dangerous_grants(&self.active_manifest);
            self.record_event(
                tx_seq,
                ModCapabilityPolicyEventKind::HotSwapNoOp,
                patch_id.clone(),
                &prev_digest_hex,
                &prev_digest_hex,
                String::from("hot-swap patch produced no state change"),
            );
            let tx_digest_blake3 = self.record_history(HistoryRecordInput {
                tx_seq,
                kind,
                status: ModCapabilityPolicyTxStatus::NoOp,
                patch_id: patch_id.clone(),
                store_snapshot_seq: store_seq,
                from_digest: &prev_digest_hex,
                to_digest: &prev_digest_hex,
                active_mod_count,
                dangerous_grant_count,
                diagnostic_count: 0,
            });
            self.recompute_state_digest();
            return Ok(ModCapabilityPolicyTxOutcome {
                tx_seq,
                runtime_generation: self.runtime_generation,
                kind,
                status: ModCapabilityPolicyTxStatus::NoOp,
                patch_id,
                store_snapshot_seq: store_seq,
                previous_manifest_digest_hex: prev_digest_hex.clone(),
                current_manifest_digest_hex: prev_digest_hex,
                active_mod_count,
                dangerous_grant_count,
                rollback_available: !self.rollback_stack.is_empty(),
                preflight_report: Some(apply_outcome.preflight),
                recovery_report: None,
                tx_digest_blake3,
            });
        }

        let next_digest_hex = next_manifest.manifest_digest_hex();
        self.push_rollback_record(ModCapabilityPolicyRollbackRecord {
            plan: Some(apply_outcome.rollback),
            previous_manifest: self.active_manifest.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            patch_id: patch_id.clone(),
        });
        self.active_manifest = next_manifest;
        if let Some(snap) = store_snapshot {
            self.active_store_snapshot = Some(snap);
        }
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.committed_hot_swaps = self.stats.committed_hot_swaps.saturating_add(1);

        let active_mod_count = self.active_manifest.entries.len();
        let dangerous_grant_count = count_manifest_dangerous_grants(&self.active_manifest);
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::HotSwapCommitted,
            patch_id.clone(),
            &prev_digest_hex,
            &next_digest_hex,
            format!(
                "committed hot-swap transaction (generation={}, active_mods={active_mod_count}, dangerous_grants={dangerous_grant_count})",
                self.runtime_generation
            ),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: patch_id.clone(),
            store_snapshot_seq: store_seq,
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_mod_count,
            dangerous_grant_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(ModCapabilityPolicyTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id,
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_mod_count,
            dangerous_grant_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: Some(apply_outcome.preflight),
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    fn execute_store_rollback_tx<F>(
        &mut self,
        store: &ModCapabilityPolicyPatchStore,
        target_snapshot: ModCapabilityPolicyPatchSnapshot,
        kind: ModCapabilityPolicyTxKind,
        fault: ModCapabilityPolicyHotSwapFault,
        store_rollback_fn: F,
    ) -> Result<ModCapabilityPolicyTxOutcome, ModCapabilityPolicyRuntimeBridgeError>
    where
        F: FnOnce(
            &ModCapabilityPolicyPatchStore,
            &ModCapabilityPolicyPatchSnapshot,
            ModCapabilityPolicyPatchFaultInjection,
        ) -> Result<
            ModCapabilityPolicyPatchRollbackReport,
            ModCapabilityPolicyPatchStoreError,
        >,
    {
        let tx_seq = self.next_tx_seq();
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let patch_id = target_snapshot.patch_id.clone();
        let store_seq = target_snapshot.snapshot_seq;
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);

        let target_manifest = match self.validate_and_project_store_snapshot(&target_snapshot) {
            Ok(projected) => projected,
            Err(err) => {
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };

        let mut options = match self.policy.to_preflight_options() {
            Ok(opts) => opts,
            Err(err) => {
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &err,
                );
                return Err(err);
            }
        };
        for (raw_mod_id, caps) in &target_snapshot.preflight_audit.approved_dangerous_grants {
            if let Ok(mod_id) = ModId::parse(raw_mod_id) {
                for cap in caps {
                    options = options
                        .approve_dangerous_capability(mod_id.clone(), convert_store_host_api(*cap));
                }
            }
        }

        let patch = match plan_mod_capability_policy_patch(
            &self.active_manifest,
            &target_manifest,
            target_snapshot.logical_patch_version.max(1),
        ) {
            Ok(p) => p,
            Err(err) => {
                let wrapped = wrap_policy_patch_error(err);
                self.record_rejection_for_error(
                    tx_seq,
                    kind,
                    Some(patch_id),
                    Some(store_seq),
                    &prev_digest_hex,
                    &wrapped,
                );
                return Err(wrapped);
            }
        };

        let (next_manifest, apply_outcome) =
            match apply_mod_capability_policy_patch_cloned(&self.active_manifest, &patch, &options)
            {
                Ok(res) => res,
                Err(err) => {
                    let wrapped = wrap_policy_patch_error(err);
                    self.record_rejection_for_error(
                        tx_seq,
                        kind,
                        Some(patch_id),
                        Some(store_seq),
                        &prev_digest_hex,
                        &wrapped,
                    );
                    return Err(wrapped);
                }
            };

        let store_fault = match fault {
            ModCapabilityPolicyHotSwapFault::FailDuringStorePersist(injected) => injected,
            _ => ModCapabilityPolicyPatchFaultInjection::None,
        };
        if let Err(err) = store_rollback_fn(store, &target_snapshot, store_fault) {
            self.record_store_persist_rollback(
                tx_seq,
                kind,
                Some(patch_id),
                Some(store_seq),
                &prev_digest_hex,
                &err,
            );
            return Err(ModCapabilityPolicyRuntimeBridgeError::Store(err));
        }

        if matches!(fault, ModCapabilityPolicyHotSwapFault::FailBeforeCommit) {
            let reason = String::from("injected fault before store rollback commit");
            self.record_injected_fault_rollback(
                tx_seq,
                kind,
                Some(patch_id),
                Some(store_seq),
                &prev_digest_hex,
                &reason,
            );
            return Err(ModCapabilityPolicyRuntimeBridgeError::HotSwapRolledBack { reason });
        }

        let next_digest_hex = next_manifest.manifest_digest_hex();
        self.push_rollback_record(ModCapabilityPolicyRollbackRecord {
            plan: Some(apply_outcome.rollback),
            previous_manifest: self.active_manifest.clone(),
            previous_store_snapshot: self.active_store_snapshot.clone(),
            patch_id: Some(patch_id.clone()),
        });
        self.active_manifest = next_manifest;
        self.active_store_snapshot = Some(target_snapshot);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.stats.explicit_rollbacks = self.stats.explicit_rollbacks.saturating_add(1);

        let active_mod_count = self.active_manifest.entries.len();
        let dangerous_grant_count = count_manifest_dangerous_grants(&self.active_manifest);
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::RollbackCommitted,
            Some(patch_id.clone()),
            &prev_digest_hex,
            &next_digest_hex,
            format!("rolled back store and runtime to seq={store_seq} patch_id=`{patch_id}`"),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: Some(patch_id.clone()),
            store_snapshot_seq: Some(store_seq),
            from_digest: &prev_digest_hex,
            to_digest: &next_digest_hex,
            active_mod_count,
            dangerous_grant_count,
            diagnostic_count: 0,
        });
        self.recompute_state_digest();

        Ok(ModCapabilityPolicyTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status: ModCapabilityPolicyTxStatus::Committed,
            patch_id: Some(patch_id),
            store_snapshot_seq: Some(store_seq),
            previous_manifest_digest_hex: prev_digest_hex,
            current_manifest_digest_hex: next_digest_hex,
            active_mod_count,
            dangerous_grant_count,
            rollback_available: !self.rollback_stack.is_empty(),
            preflight_report: Some(apply_outcome.preflight),
            recovery_report: None,
            tx_digest_blake3,
        })
    }

    fn validate_and_project_store_snapshot(
        &self,
        store_snapshot: &ModCapabilityPolicyPatchSnapshot,
    ) -> Result<ModCapabilityPolicyManifest, ModCapabilityPolicyRuntimeBridgeError> {
        let computed_payload = store_snapshot.compute_payload_blake3_hex();
        if computed_payload != store_snapshot.payload_blake3_hex {
            return Err(ModCapabilityPolicyRuntimeBridgeError::TamperedSnapshot {
                context: format!("store snapshot `{}` payload", store_snapshot.patch_id),
                expected_hex: store_snapshot.payload_blake3_hex.clone(),
                actual_hex: computed_payload,
            });
        }
        let computed_content = store_snapshot.compute_content_blake3_hex();
        if computed_content != store_snapshot.content_blake3_hex {
            return Err(ModCapabilityPolicyRuntimeBridgeError::TamperedSnapshot {
                context: format!("store snapshot `{}` envelope", store_snapshot.patch_id),
                expected_hex: store_snapshot.content_blake3_hex.clone(),
                actual_hex: computed_content,
            });
        }
        store_snapshot.validate()?;

        let audit = &store_snapshot.preflight_audit;
        if !self
            .policy
            .approval_gate_policy
            .allows_status(audit.approval_status)
        {
            return Err(
                ModCapabilityPolicyRuntimeBridgeError::ApprovalStatusRejected {
                    patch_id: store_snapshot.patch_id.clone(),
                    status: audit.approval_status,
                    policy: self.policy.approval_gate_policy,
                },
            );
        }

        if self.policy.reject_blocked_risk && audit.overall_risk == ModCapabilityRiskLevel::Blocked
        {
            return Err(ModCapabilityPolicyRuntimeBridgeError::BlockedRiskRejected {
                patch_id: store_snapshot.patch_id.clone(),
                risk: audit.overall_risk,
            });
        }

        if self.policy.reject_blocking_findings
            && (audit.blocking_count > 0 || !audit.blocking_findings.is_empty())
        {
            let reason = audit
                .blocking_findings
                .first()
                .map(|finding| {
                    format!(
                        "[{}] {}: {}",
                        finding.code,
                        finding.mod_id.as_deref().unwrap_or("<global>"),
                        finding.detail
                    )
                })
                .unwrap_or_else(|| String::from("blocking audit finding detected"));
            return Err(
                ModCapabilityPolicyRuntimeBridgeError::BlockingFindingRejected {
                    patch_id: store_snapshot.patch_id.clone(),
                    blocking_count: audit.blocking_count,
                    reason,
                },
            );
        }

        let manifest = project_store_snapshot_to_manifest(store_snapshot)?;
        check_manifest_limits(&manifest, &self.policy)?;
        Ok(manifest)
    }

    fn record_preflight_rejection(
        &mut self,
        tx_seq: u64,
        kind: ModCapabilityPolicyTxKind,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        prev_digest_hex: &str,
        preflight: &ModCapabilityPolicyPreflightReport,
    ) -> ModCapabilityPolicyRuntimeBridgeError {
        let mut diag_count = 0_usize;
        for diag in &preflight.diagnostics {
            let sev = match diag.severity {
                ModPolicyPatchDiagnosticSeverity::Warning => {
                    ModCapabilityPolicyDiagnosticSeverity::Warning
                }
                ModPolicyPatchDiagnosticSeverity::Error => {
                    ModCapabilityPolicyDiagnosticSeverity::Error
                }
            };
            self.record_diagnostic(
                tx_seq,
                sev,
                map_patch_diag_code(diag.code),
                diag.mod_id.as_ref().map(|id| id.as_str().to_owned()),
                diag.detail.clone(),
            );
            diag_count = diag_count.saturating_add(1);
        }
        let first = preflight
            .diagnostics
            .iter()
            .find(|diag| diag.severity == ModPolicyPatchDiagnosticSeverity::Error);
        let (first_code, first_detail) = match first {
            Some(diag) => (diag.code, diag.detail.clone()),
            None => (
                ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch,
                String::from("preflight failed without error diagnostic"),
            ),
        };
        self.stats.rejected_hot_swaps = self.stats.rejected_hot_swaps.saturating_add(1);
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::HotSwapRejected,
            patch_id.clone(),
            prev_digest_hex,
            prev_digest_hex,
            format!("preflight rejected ({first_code:?}): {first_detail}"),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModCapabilityPolicyTxStatus::Rejected,
            patch_id,
            store_snapshot_seq: store_seq,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_mod_count: self.active_manifest.entries.len(),
            dangerous_grant_count: count_manifest_dangerous_grants(&self.active_manifest),
            diagnostic_count: diag_count,
        });
        self.recompute_state_digest();
        ModCapabilityPolicyRuntimeBridgeError::HotSwapPreflightRejected {
            code: first_code,
            error_count: preflight.summary.error_count,
            first_detail,
        }
    }

    fn record_store_load_error(
        &mut self,
        tx_seq: u64,
        prev_digest_hex: &str,
        mode: &str,
        err: &ModCapabilityPolicyPatchStoreError,
    ) {
        let diag_code = map_store_error_to_diag_code(err);
        self.record_diagnostic(
            tx_seq,
            ModCapabilityPolicyDiagnosticSeverity::Error,
            diag_code,
            None,
            err.to_string(),
        );
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::HotSwapRejected,
            None,
            prev_digest_hex,
            prev_digest_hex,
            format!("{mode} store load failed: {err}"),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind: ModCapabilityPolicyTxKind::LoadFromStore,
            status: ModCapabilityPolicyTxStatus::Rejected,
            patch_id: None,
            store_snapshot_seq: None,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_mod_count: self.active_manifest.entries.len(),
            dangerous_grant_count: count_manifest_dangerous_grants(&self.active_manifest),
            diagnostic_count: 1,
        });
        self.recompute_state_digest();
    }

    fn record_store_persist_rollback(
        &mut self,
        tx_seq: u64,
        kind: ModCapabilityPolicyTxKind,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        prev_digest_hex: &str,
        err: &ModCapabilityPolicyPatchStoreError,
    ) {
        self.stats.fault_rollbacks = self.stats.fault_rollbacks.saturating_add(1);
        let diag_code = if matches!(
            err,
            ModCapabilityPolicyPatchStoreError::RolledBack { .. }
                | ModCapabilityPolicyPatchStoreError::CrashSimulated { .. }
        ) {
            ModCapabilityPolicyDiagnosticCode::FaultInjectedRollback
        } else {
            map_store_error_to_diag_code(err)
        };
        self.record_diagnostic(
            tx_seq,
            ModCapabilityPolicyDiagnosticSeverity::Error,
            diag_code,
            patch_id.clone(),
            format!("store operation failed, runtime state rolled back: {err}"),
        );
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::HotSwapRolledBack,
            patch_id.clone(),
            prev_digest_hex,
            prev_digest_hex,
            format!("rolled back transaction after store error: {err}"),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModCapabilityPolicyTxStatus::RolledBack,
            patch_id,
            store_snapshot_seq: store_seq,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_mod_count: self.active_manifest.entries.len(),
            dangerous_grant_count: count_manifest_dangerous_grants(&self.active_manifest),
            diagnostic_count: 1,
        });
        self.recompute_state_digest();
    }

    fn record_injected_fault_rollback(
        &mut self,
        tx_seq: u64,
        kind: ModCapabilityPolicyTxKind,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        prev_digest_hex: &str,
        reason: &str,
    ) {
        self.stats.fault_rollbacks = self.stats.fault_rollbacks.saturating_add(1);
        self.record_diagnostic(
            tx_seq,
            ModCapabilityPolicyDiagnosticSeverity::Error,
            ModCapabilityPolicyDiagnosticCode::FaultInjectedRollback,
            patch_id.clone(),
            reason.to_owned(),
        );
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::HotSwapRolledBack,
            patch_id.clone(),
            prev_digest_hex,
            prev_digest_hex,
            reason.to_owned(),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModCapabilityPolicyTxStatus::RolledBack,
            patch_id,
            store_snapshot_seq: store_seq,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_mod_count: self.active_manifest.entries.len(),
            dangerous_grant_count: count_manifest_dangerous_grants(&self.active_manifest),
            diagnostic_count: 1,
        });
        self.recompute_state_digest();
    }

    fn record_rejection_for_error(
        &mut self,
        tx_seq: u64,
        kind: ModCapabilityPolicyTxKind,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        prev_digest_hex: &str,
        err: &ModCapabilityPolicyRuntimeBridgeError,
    ) {
        self.stats.rejected_hot_swaps = self.stats.rejected_hot_swaps.saturating_add(1);
        let (code, subject) = match err {
            ModCapabilityPolicyRuntimeBridgeError::TamperedSnapshot { context, .. } => (
                ModCapabilityPolicyDiagnosticCode::TamperDetected,
                Some(context.clone()),
            ),
            ModCapabilityPolicyRuntimeBridgeError::ApprovalStatusRejected { patch_id, .. } => (
                ModCapabilityPolicyDiagnosticCode::ApprovalStatusRejected,
                Some(patch_id.clone()),
            ),
            ModCapabilityPolicyRuntimeBridgeError::BlockedRiskRejected { patch_id, .. } => (
                ModCapabilityPolicyDiagnosticCode::BlockedRiskRejected,
                Some(patch_id.clone()),
            ),
            ModCapabilityPolicyRuntimeBridgeError::BlockingFindingRejected { patch_id, .. } => (
                ModCapabilityPolicyDiagnosticCode::BlockingFindingRejected,
                Some(patch_id.clone()),
            ),
            ModCapabilityPolicyRuntimeBridgeError::HotSwapPreflightRejected { code, .. } => {
                (map_patch_diag_code(*code), patch_id.clone())
            }
            ModCapabilityPolicyRuntimeBridgeError::StoreWriteBlockedInPie { operation } => (
                ModCapabilityPolicyDiagnosticCode::PieStoreWriteBlocked,
                Some((*operation).to_owned()),
            ),
            ModCapabilityPolicyRuntimeBridgeError::Store(store_err) => {
                (map_store_error_to_diag_code(store_err), patch_id.clone())
            }
            ModCapabilityPolicyRuntimeBridgeError::PolicyPatch(patch_err) => {
                (map_patch_error_to_diag_code(patch_err), patch_id.clone())
            }
            ModCapabilityPolicyRuntimeBridgeError::InvalidPolicy { .. } => {
                (ModCapabilityPolicyDiagnosticCode::InvalidPolicy, None)
            }
            _ => (ModCapabilityPolicyDiagnosticCode::InvalidPayload, None),
        };
        self.record_diagnostic(
            tx_seq,
            ModCapabilityPolicyDiagnosticSeverity::Error,
            code,
            subject,
            err.to_string(),
        );
        self.record_event(
            tx_seq,
            ModCapabilityPolicyEventKind::HotSwapRejected,
            patch_id.clone(),
            prev_digest_hex,
            prev_digest_hex,
            err.to_string(),
        );
        self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: ModCapabilityPolicyTxStatus::Rejected,
            patch_id,
            store_snapshot_seq: store_seq,
            from_digest: prev_digest_hex,
            to_digest: prev_digest_hex,
            active_mod_count: self.active_manifest.entries.len(),
            dangerous_grant_count: count_manifest_dangerous_grants(&self.active_manifest),
            diagnostic_count: 1,
        });
        self.recompute_state_digest();
    }

    fn next_tx_seq(&mut self) -> u64 {
        self.tx_sequence = self.tx_sequence.saturating_add(1);
        self.tx_sequence
    }

    fn push_rollback_record(&mut self, record: ModCapabilityPolicyRollbackRecord) {
        self.rollback_stack.push(record);
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let overflow = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..overflow);
        }
    }

    fn record_event(
        &mut self,
        tx_seq: u64,
        kind: ModCapabilityPolicyEventKind,
        patch_id: Option<String>,
        from_digest: &str,
        to_digest: &str,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.events.push(ModCapabilityPolicyRuntimeEvent {
            event_seq: self.event_sequence,
            runtime_generation: self.runtime_generation,
            tx_seq,
            kind,
            patch_id,
            from_manifest_digest_hex: from_digest.to_owned(),
            to_manifest_digest_hex: to_digest.to_owned(),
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
        severity: ModCapabilityPolicyDiagnosticSeverity,
        code: ModCapabilityPolicyDiagnosticCode,
        subject: Option<String>,
        detail: String,
    ) {
        self.diagnostic_sequence = self.diagnostic_sequence.saturating_add(1);
        self.diagnostics.push(ModCapabilityPolicyRuntimeDiagnostic {
            diag_seq: self.diagnostic_sequence,
            runtime_generation: self.runtime_generation,
            tx_seq,
            severity,
            code,
            subject,
            detail,
        });
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let overflow = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..overflow);
        }
    }

    fn record_history(&mut self, input: HistoryRecordInput<'_>) -> [u8; 32] {
        let tx_digest_blake3 = compute_tx_digest(self.runtime_generation, &input);
        self.history.push(ModCapabilityPolicyTxHistoryEntry {
            tx_seq: input.tx_seq,
            runtime_generation: self.runtime_generation,
            kind: input.kind,
            status: input.status,
            patch_id: input.patch_id,
            store_snapshot_seq: input.store_snapshot_seq,
            from_manifest_digest_hex: input.from_digest.to_owned(),
            to_manifest_digest_hex: input.to_digest.to_owned(),
            active_mod_count: input.active_mod_count,
            dangerous_grant_count: input.dangerous_grant_count,
            diagnostic_count: input.diagnostic_count,
            tx_digest_blake3,
        });
        if self.history.len() > self.policy.max_history_len {
            let overflow = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..overflow);
        }
        tx_digest_blake3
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
        hasher.write_bytes(MOD_CAPABILITY_POLICY_BRIDGE_STATE_DIGEST_DOMAIN);
        hasher.write_u32(MOD_CAPABILITY_POLICY_BRIDGE_SCHEMA_VERSION);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.diagnostic_sequence);
        hasher.write_bool(self.pie_snapshot.is_some());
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
            hash_opt_str(&mut hasher, rec.patch_id.as_deref());
            hasher.write_bytes(&rec.previous_manifest.manifest_digest_blake3);
            match &rec.plan {
                Some(plan) => {
                    hasher.write_bool(true);
                    hasher.write_bytes(&plan.rollback_digest_blake3);
                }
                None => hasher.write_bool(false),
            }
        }
        hash_policy(&mut hasher, &self.policy);
        hash_stats(&mut hasher, &self.stats);
        hasher.write_u64(self.history.len() as u64);
        for entry in &self.history {
            hash_history_entry(&mut hasher, entry);
        }
        hasher.write_u64(self.events.len() as u64);
        for event in &self.events {
            hash_event_entry(&mut hasher, event);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_diagnostic_entry(&mut hasher, diag);
        }
        self.state_digest_blake3 = hasher.finalize();
    }
}

impl PieParticipant for ModCapabilityPolicyRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_CAPABILITY_POLICY_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ModCapabilityPolicyPieSnapshot {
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
            self.state_digest_blake3 = saved.state_digest_blake3;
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

fn count_manifest_dangerous_grants(manifest: &ModCapabilityPolicyManifest) -> usize {
    manifest
        .entries
        .values()
        .map(|entry| {
            entry
                .host_capabilities
                .iter()
                .filter(|cap| cap.is_dangerous())
                .count()
        })
        .sum()
}

fn verify_manifest_integrity(
    manifest: &ModCapabilityPolicyManifest,
    context: &str,
) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
    if !manifest.verify_self_digest() {
        let mut scratch = Vec::with_capacity(256);
        let actual = manifest.compute_digest_blake3_into(&mut scratch);
        return Err(ModCapabilityPolicyRuntimeBridgeError::TamperedSnapshot {
            context: context.to_owned(),
            expected_hex: manifest.manifest_digest_hex(),
            actual_hex: hash_to_hex(&actual),
        });
    }
    manifest
        .validate_integrity()
        .map_err(wrap_policy_patch_error)?;
    Ok(())
}

fn verify_policy_patch_integrity(
    patch: &ModCapabilityPolicyPatch,
) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
    if patch.schema_version != MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION {
        return Err(
            ModCapabilityPolicyRuntimeBridgeError::UnsupportedSchemaVersion {
                expected: MOD_CAPABILITY_POLICY_PATCH_SCHEMA_VERSION,
                actual: patch.schema_version,
            },
        );
    }
    if !patch.verify_self_digest() {
        let mut scratch = Vec::with_capacity(256);
        let actual = patch.compute_digest_blake3_into(&mut scratch);
        return Err(ModCapabilityPolicyRuntimeBridgeError::TamperedSnapshot {
            context: String::from("hot_swap_capability_policy_patch"),
            expected_hex: patch.patch_digest_hex(),
            actual_hex: hash_to_hex(&actual),
        });
    }
    patch
        .validate_integrity()
        .map_err(wrap_policy_patch_error)?;
    Ok(())
}

fn check_manifest_limits(
    manifest: &ModCapabilityPolicyManifest,
    policy: &ModCapabilityPolicyRuntimePolicy,
) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
    if manifest.entries.len() > policy.max_active_mods {
        return Err(
            ModCapabilityPolicyRuntimeBridgeError::HotSwapPreflightRejected {
                code: ModPolicyPatchDiagnosticCode::MaxActiveModsExceeded,
                error_count: 1,
                first_detail: format!(
                    "manifest has {} active mods, exceeding max_active_mods {}",
                    manifest.entries.len(),
                    policy.max_active_mods
                ),
            },
        );
    }
    for (mod_id, entry) in &manifest.entries {
        let b = entry.script_budget;
        let max = policy.max_script_budget;
        if b.max_ops_per_tick > max.max_ops_per_tick
            || b.max_heap_bytes > max.max_heap_bytes
            || b.max_frame_budget_us > max.max_frame_budget_us
            || b.max_call_depth > max.max_call_depth
        {
            return Err(
                ModCapabilityPolicyRuntimeBridgeError::HotSwapPreflightRejected {
                    code: ModPolicyPatchDiagnosticCode::QuotaLimitExceeded,
                    error_count: 1,
                    first_detail: format!(
                        "mod `{}` script budget exceeds runtime max_script_budget",
                        mod_id.as_str()
                    ),
                },
            );
        }
    }
    Ok(())
}

fn project_store_snapshot_to_manifest(
    snapshot: &ModCapabilityPolicyPatchSnapshot,
) -> Result<ModCapabilityPolicyManifest, ModCapabilityPolicyRuntimeBridgeError> {
    let resulting = snapshot.preview_resulting_policy()?;
    let mut builder = ModCapabilityPolicyManifest::builder();
    for entry in resulting.values() {
        builder = builder.add_entry(convert_store_baseline_entry(entry)?);
    }
    Ok(builder.build()?)
}

fn convert_store_baseline_entry(
    entry: &ModCapabilityPolicyBaselineEntry,
) -> Result<ModCapabilityPolicyEntry, ModCapabilityPolicyRuntimeBridgeError> {
    let mod_id = ModId::parse(&entry.mod_id).map_err(|reason| {
        ModCapabilityPolicyRuntimeBridgeError::PolicyPatch(
            ModCapabilityPolicyPatchError::InvalidManifest { reason },
        )
    })?;
    let mut out = ModCapabilityPolicyEntry::new(mod_id, convert_store_budget(entry.script_budget));
    out.fs_read_scopes = entry.fs_read_scopes.clone();
    out.fs_write_scopes = entry.fs_write_scopes.clone();
    out.network_domain_allowlist = entry.network_domain_allowlist.clone();
    out.host_capabilities = entry
        .host_capabilities
        .iter()
        .copied()
        .map(convert_store_host_api)
        .collect();
    out.validate()?;
    Ok(out)
}

const fn convert_store_budget(budget: ModCapabilityScriptBudget) -> ModScriptBudgetPolicy {
    ModScriptBudgetPolicy {
        max_ops_per_tick: budget.max_ops_per_tick,
        max_heap_bytes: budget.max_heap_bytes,
        max_frame_budget_us: budget.max_frame_budget_us,
        max_call_depth: budget.max_call_depth,
    }
}

const fn convert_store_host_api(api: ModCapabilityHostApi) -> ModHostApiCapability {
    match api {
        ModCapabilityHostApi::ReadVfsAssets => ModHostApiCapability::ReadVfsAssets,
        ModCapabilityHostApi::ReadConfigOverlay => ModHostApiCapability::ReadConfigOverlay,
        ModCapabilityHostApi::EmitGameplayEvents => ModHostApiCapability::EmitGameplayEvents,
        ModCapabilityHostApi::QueryDeterministicTime => {
            ModHostApiCapability::QueryDeterministicTime
        }
        ModCapabilityHostApi::QueryWorldSnapshot => ModHostApiCapability::QueryWorldSnapshot,
        ModCapabilityHostApi::PersistModSaveData => ModHostApiCapability::PersistModSaveData,
        ModCapabilityHostApi::DispatchAudioCue => ModHostApiCapability::DispatchAudioCue,
        ModCapabilityHostApi::RegisterUiWidget => ModHostApiCapability::RegisterUiWidget,
        ModCapabilityHostApi::WriteVfsWorkspace => ModHostApiCapability::WriteVfsWorkspace,
        ModCapabilityHostApi::OutboundNetworkHttp => ModHostApiCapability::OutboundNetworkHttp,
        ModCapabilityHostApi::LoadWasmModule => ModHostApiCapability::LoadWasmModule,
        ModCapabilityHostApi::LoadNativePlugin => ModHostApiCapability::LoadNativePlugin,
        ModCapabilityHostApi::CrossModIpc => ModHostApiCapability::CrossModIpc,
        ModCapabilityHostApi::InspectEngineTelemetry => {
            ModHostApiCapability::InspectEngineTelemetry
        }
    }
}

fn wrap_policy_patch_error(
    err: ModCapabilityPolicyPatchError,
) -> ModCapabilityPolicyRuntimeBridgeError {
    match err {
        ModCapabilityPolicyPatchError::SelfDigestMismatch {
            expected_hex,
            actual_hex,
            ..
        } => ModCapabilityPolicyRuntimeBridgeError::TamperedSnapshot {
            context: String::from("mod_capability_policy_patch"),
            expected_hex,
            actual_hex,
        },
        ModCapabilityPolicyPatchError::PreflightRejected {
            error_count,
            first_code,
            first_detail,
        } => ModCapabilityPolicyRuntimeBridgeError::HotSwapPreflightRejected {
            code: first_code,
            error_count: u32::try_from(error_count).unwrap_or(u32::MAX),
            first_detail,
        },
        other => ModCapabilityPolicyRuntimeBridgeError::PolicyPatch(other),
    }
}

fn map_patch_diag_code(code: ModPolicyPatchDiagnosticCode) -> ModCapabilityPolicyDiagnosticCode {
    match code {
        ModPolicyPatchDiagnosticCode::SelfDigestMismatch
        | ModPolicyPatchDiagnosticCode::BaseManifestDigestMismatch
        | ModPolicyPatchDiagnosticCode::TargetManifestDigestMismatch => {
            ModCapabilityPolicyDiagnosticCode::TamperDetected
        }
        ModPolicyPatchDiagnosticCode::UnapprovedDangerousCapabilityElevation => {
            ModCapabilityPolicyDiagnosticCode::DangerousCapabilityUnapproved
        }
        ModPolicyPatchDiagnosticCode::PathEscapeViolation => {
            ModCapabilityPolicyDiagnosticCode::PathEscapeViolation
        }
        ModPolicyPatchDiagnosticCode::WildcardPrivilegeEscalation => {
            ModCapabilityPolicyDiagnosticCode::WildcardPrivilegeEscalation
        }
        ModPolicyPatchDiagnosticCode::InvalidNetworkDomain => {
            ModCapabilityPolicyDiagnosticCode::InvalidNetworkDomain
        }
        ModPolicyPatchDiagnosticCode::QuotaLimitExceeded => {
            ModCapabilityPolicyDiagnosticCode::QuotaLimitExceeded
        }
        ModPolicyPatchDiagnosticCode::InvalidScriptBudget => {
            ModCapabilityPolicyDiagnosticCode::InvalidScriptBudget
        }
        ModPolicyPatchDiagnosticCode::MaxActiveModsExceeded => {
            ModCapabilityPolicyDiagnosticCode::MaxActiveModsExceeded
        }
        ModPolicyPatchDiagnosticCode::DeltaPreconditionMismatch => {
            ModCapabilityPolicyDiagnosticCode::PreconditionDrift
        }
        _ => ModCapabilityPolicyDiagnosticCode::InvalidPayload,
    }
}

fn map_patch_error_to_diag_code(
    err: &ModCapabilityPolicyPatchError,
) -> ModCapabilityPolicyDiagnosticCode {
    match err {
        ModCapabilityPolicyPatchError::SelfDigestMismatch { .. }
        | ModCapabilityPolicyPatchError::BaseDigestMismatch { .. }
        | ModCapabilityPolicyPatchError::TargetDigestMismatch { .. } => {
            ModCapabilityPolicyDiagnosticCode::TamperDetected
        }
        ModCapabilityPolicyPatchError::PathEscapeViolation { .. } => {
            ModCapabilityPolicyDiagnosticCode::PathEscapeViolation
        }
        ModCapabilityPolicyPatchError::WildcardPrivilegeEscalation { .. } => {
            ModCapabilityPolicyDiagnosticCode::WildcardPrivilegeEscalation
        }
        ModCapabilityPolicyPatchError::InvalidNetworkDomain { .. } => {
            ModCapabilityPolicyDiagnosticCode::InvalidNetworkDomain
        }
        ModCapabilityPolicyPatchError::InvalidScriptBudget { .. } => {
            ModCapabilityPolicyDiagnosticCode::InvalidScriptBudget
        }
        ModCapabilityPolicyPatchError::PreflightRejected { first_code, .. } => {
            map_patch_diag_code(*first_code)
        }
        _ => ModCapabilityPolicyDiagnosticCode::InvalidPayload,
    }
}

fn map_store_error_to_diag_code(
    err: &ModCapabilityPolicyPatchStoreError,
) -> ModCapabilityPolicyDiagnosticCode {
    match err {
        ModCapabilityPolicyPatchStoreError::IntegrityMismatch { .. }
        | ModCapabilityPolicyPatchStoreError::InvalidDigestHex { .. } => {
            ModCapabilityPolicyDiagnosticCode::TamperDetected
        }
        ModCapabilityPolicyPatchStoreError::InvalidFsScope { .. } => {
            ModCapabilityPolicyDiagnosticCode::PathEscapeViolation
        }
        ModCapabilityPolicyPatchStoreError::InvalidNetworkDomain { .. } => {
            ModCapabilityPolicyDiagnosticCode::InvalidNetworkDomain
        }
        ModCapabilityPolicyPatchStoreError::InvalidScriptBudget { .. } => {
            ModCapabilityPolicyDiagnosticCode::InvalidScriptBudget
        }
        ModCapabilityPolicyPatchStoreError::LimitExceeded { .. } => {
            ModCapabilityPolicyDiagnosticCode::QuotaLimitExceeded
        }
        ModCapabilityPolicyPatchStoreError::RolledBack { .. }
        | ModCapabilityPolicyPatchStoreError::CrashSimulated { .. } => {
            ModCapabilityPolicyDiagnosticCode::FaultInjectedRollback
        }
        _ => ModCapabilityPolicyDiagnosticCode::StoreLoadFailed,
    }
}

fn compute_tx_digest(runtime_generation: u64, input: &HistoryRecordInput<'_>) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_CAPABILITY_POLICY_BRIDGE_TX_DIGEST_DOMAIN);
    hasher.write_u64(input.tx_seq);
    hasher.write_u64(runtime_generation);
    hasher.write_bytes(&[input.kind.tag(), input.status.tag()]);
    hash_opt_str(&mut hasher, input.patch_id.as_deref());
    hash_opt_u64(&mut hasher, input.store_snapshot_seq);
    hasher.write_str(input.from_digest);
    hasher.write_str(input.to_digest);
    hasher.write_u64(input.active_mod_count as u64);
    hasher.write_u64(input.dangerous_grant_count as u64);
    hasher.write_u64(input.diagnostic_count as u64);
    hasher.finalize()
}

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

fn hash_script_budget(hasher: &mut Blake3Hasher, budget: ModScriptBudgetPolicy) {
    hasher.write_u64(budget.max_ops_per_tick);
    hasher.write_u64(budget.max_heap_bytes);
    hasher.write_u64(budget.max_frame_budget_us);
    hasher.write_u32(budget.max_call_depth);
}

fn hash_policy(hasher: &mut Blake3Hasher, policy: &ModCapabilityPolicyRuntimePolicy) {
    hash_script_budget(hasher, policy.max_script_budget);
    hasher.write_u64(policy.max_active_mods as u64);
    hasher.write_u64(policy.approved_dangerous_grants.len() as u64);
    for (mod_id, caps) in &policy.approved_dangerous_grants {
        hasher.write_str(mod_id);
        hasher.write_u64(caps.len() as u64);
        for cap in caps {
            hasher.write_str(cap);
        }
    }
    hasher.write_bytes(&[
        policy.approval_gate_policy.tag(),
        policy.store_load_mode.tag(),
    ]);
    hasher.write_bool(policy.reject_blocked_risk);
    hasher.write_bool(policy.reject_blocking_findings);
    hasher.write_bool(policy.reject_store_writes_during_pie);
    hasher.write_u64(policy.max_history_len as u64);
    hasher.write_u64(policy.max_diagnostics_len as u64);
    hasher.write_u64(policy.max_events_len as u64);
    hasher.write_u64(policy.max_rollback_stack_len as u64);
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &ModCapabilityPolicyRuntimeStats) {
    hasher.write_u64(stats.total_transactions);
    hasher.write_u64(stats.committed_hot_swaps);
    hasher.write_u64(stats.noop_hot_swaps);
    hasher.write_u64(stats.rejected_hot_swaps);
    hasher.write_u64(stats.fault_rollbacks);
    hasher.write_u64(stats.explicit_rollbacks);
    hasher.write_u64(stats.store_loads);
    hasher.write_u64(stats.store_recoveries);
    hasher.write_u64(stats.pie_sessions_entered);
    hasher.write_u64(stats.pie_sessions_exited);
    hasher.write_u64(stats.pie_resets);
}

fn hash_active_mod_summary(
    hasher: &mut Blake3Hasher,
    summary: &ModCapabilityPolicyActiveModSummary,
) {
    hasher.write_str(&summary.mod_id);
    hasher.write_u64(summary.fs_read_scopes.len() as u64);
    for scope in &summary.fs_read_scopes {
        hasher.write_str(scope);
    }
    hasher.write_u64(summary.fs_write_scopes.len() as u64);
    for scope in &summary.fs_write_scopes {
        hasher.write_str(scope);
    }
    hasher.write_u64(summary.network_domain_allowlist.len() as u64);
    for domain in &summary.network_domain_allowlist {
        hasher.write_str(domain);
    }
    hash_script_budget(hasher, summary.script_budget);
    hasher.write_u64(summary.host_capabilities.len() as u64);
    for cap in &summary.host_capabilities {
        hasher.write_str(cap);
    }
    hasher.write_u64(summary.dangerous_capabilities.len() as u64);
    for cap in &summary.dangerous_capabilities {
        hasher.write_str(cap);
    }
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &ModCapabilityPolicyTxHistoryEntry) {
    hasher.write_u64(entry.tx_seq);
    hasher.write_u64(entry.runtime_generation);
    hasher.write_bytes(&[entry.kind.tag(), entry.status.tag()]);
    hash_opt_str(hasher, entry.patch_id.as_deref());
    hash_opt_u64(hasher, entry.store_snapshot_seq);
    hasher.write_str(&entry.from_manifest_digest_hex);
    hasher.write_str(&entry.to_manifest_digest_hex);
    hasher.write_u64(entry.active_mod_count as u64);
    hasher.write_u64(entry.dangerous_grant_count as u64);
    hasher.write_u64(entry.diagnostic_count as u64);
    hasher.write_bytes(&entry.tx_digest_blake3);
}

fn hash_event_entry(hasher: &mut Blake3Hasher, event: &ModCapabilityPolicyRuntimeEvent) {
    hasher.write_u64(event.event_seq);
    hasher.write_u64(event.runtime_generation);
    hasher.write_u64(event.tx_seq);
    hasher.write_bytes(&[event.kind.tag()]);
    hash_opt_str(hasher, event.patch_id.as_deref());
    hasher.write_str(&event.from_manifest_digest_hex);
    hasher.write_str(&event.to_manifest_digest_hex);
    hasher.write_str(&event.detail);
}

fn hash_diagnostic_entry(hasher: &mut Blake3Hasher, diag: &ModCapabilityPolicyRuntimeDiagnostic) {
    hasher.write_u64(diag.diag_seq);
    hasher.write_u64(diag.runtime_generation);
    hasher.write_u64(diag.tx_seq);
    hasher.write_bytes(&[diag.severity.tag(), diag.code.tag()]);
    hash_opt_str(hasher, diag.subject.as_deref());
    hasher.write_str(&diag.detail);
}

fn check_size_limit(bytes: usize) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
    if bytes > MAX_SERIALIZED_BYTES {
        return Err(ModCapabilityPolicyRuntimeBridgeError::SizeLimitExceeded {
            bytes,
            max_bytes: MAX_SERIALIZED_BYTES,
        });
    }
    Ok(())
}

fn parse_err(
    format: &'static str,
    message: impl Into<String>,
) -> ModCapabilityPolicyRuntimeBridgeError {
    ModCapabilityPolicyRuntimeBridgeError::Deserialize {
        format,
        message: message.into(),
    }
}

struct RonWriter<'a> {
    out: &'a mut String,
    indent: usize,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out, indent: 0 }
    }

    fn write_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
    }

    fn write_str_lit(&mut self, value: &str) {
        write_escaped_string(self.out, value);
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(v) => {
                self.out.push_str("Some(");
                self.write_str_lit(v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => {
                let _ = write!(self.out, "Some({v})");
            }
            None => self.out.push_str("None"),
        }
    }

    fn finish_lf(&mut self) {
        if !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }
}

fn write_snapshot_ron(w: &mut RonWriter<'_>, snap: &ModCapabilityPolicyRuntimeSnapshot) {
    w.out.push_str("(\n");
    w.indent += 1;

    write_ron_field_u64(w, "schema_version", u64::from(snap.schema_version));
    write_ron_field_u64(w, "runtime_generation", snap.runtime_generation);
    write_ron_field_u64(w, "tx_sequence", snap.tx_sequence);
    write_ron_field_u64(w, "event_sequence", snap.event_sequence);
    write_ron_field_u64(w, "diagnostic_sequence", snap.diagnostic_sequence);
    write_ron_field_bool(w, "pie_session_active", snap.pie_session_active);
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

    w.write_indent();
    w.out.push_str("active_mods: {");
    if snap.active_mods.is_empty() {
        w.out.push_str("},\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for (mod_id, summary) in &snap.active_mods {
            w.write_indent();
            w.write_str_lit(mod_id);
            w.out.push_str(": (\n");
            w.indent += 1;
            write_ron_field_str(w, "mod_id", &summary.mod_id);
            write_ron_field_str_set(w, "fs_read_scopes", &summary.fs_read_scopes);
            write_ron_field_str_set(w, "fs_write_scopes", &summary.fs_write_scopes);
            write_ron_field_str_set(
                w,
                "network_domain_allowlist",
                &summary.network_domain_allowlist,
            );
            write_ron_field_script_budget(w, "script_budget", summary.script_budget);
            write_ron_field_str_set(w, "host_capabilities", &summary.host_capabilities);
            write_ron_field_str_set(w, "dangerous_capabilities", &summary.dangerous_capabilities);
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("},\n");
    }

    write_ron_field_u64(w, "rollback_stack_depth", snap.rollback_stack_depth as u64);

    w.write_indent();
    w.out.push_str("policy: (\n");
    w.indent += 1;
    write_ron_field_script_budget(w, "max_script_budget", snap.policy.max_script_budget);
    write_ron_field_u64(w, "max_active_mods", snap.policy.max_active_mods as u64);
    write_ron_field_str_set_map(
        w,
        "approved_dangerous_grants",
        &snap.policy.approved_dangerous_grants,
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

    w.write_indent();
    w.out.push_str("stats: (\n");
    w.indent += 1;
    write_ron_field_u64(w, "total_transactions", snap.stats.total_transactions);
    write_ron_field_u64(w, "committed_hot_swaps", snap.stats.committed_hot_swaps);
    write_ron_field_u64(w, "noop_hot_swaps", snap.stats.noop_hot_swaps);
    write_ron_field_u64(w, "rejected_hot_swaps", snap.stats.rejected_hot_swaps);
    write_ron_field_u64(w, "fault_rollbacks", snap.stats.fault_rollbacks);
    write_ron_field_u64(w, "explicit_rollbacks", snap.stats.explicit_rollbacks);
    write_ron_field_u64(w, "store_loads", snap.stats.store_loads);
    write_ron_field_u64(w, "store_recoveries", snap.stats.store_recoveries);
    write_ron_field_u64(w, "pie_sessions_entered", snap.stats.pie_sessions_entered);
    write_ron_field_u64(w, "pie_sessions_exited", snap.stats.pie_sessions_exited);
    write_ron_field_u64(w, "pie_resets", snap.stats.pie_resets);
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("),\n");

    w.write_indent();
    w.out.push_str("history: [");
    if snap.history.is_empty() {
        w.out.push_str("],\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for entry in &snap.history {
            w.write_indent();
            w.out.push_str("(\n");
            w.indent += 1;
            write_ron_field_u64(w, "tx_seq", entry.tx_seq);
            write_ron_field_u64(w, "runtime_generation", entry.runtime_generation);
            write_ron_field_str(w, "kind", entry.kind.as_str());
            write_ron_field_str(w, "status", entry.status.as_str());
            write_ron_field_opt_str(w, "patch_id", entry.patch_id.as_deref());
            write_ron_field_opt_u64(w, "store_snapshot_seq", entry.store_snapshot_seq);
            write_ron_field_str(
                w,
                "from_manifest_digest_hex",
                &entry.from_manifest_digest_hex,
            );
            write_ron_field_str(w, "to_manifest_digest_hex", &entry.to_manifest_digest_hex);
            write_ron_field_u64(w, "active_mod_count", entry.active_mod_count as u64);
            write_ron_field_u64(
                w,
                "dangerous_grant_count",
                entry.dangerous_grant_count as u64,
            );
            write_ron_field_u64(w, "diagnostic_count", entry.diagnostic_count as u64);
            write_ron_field_str(w, "tx_digest_hex", &entry.tx_digest_hex());
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("],\n");
    }

    w.write_indent();
    w.out.push_str("events: [");
    if snap.events.is_empty() {
        w.out.push_str("],\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for event in &snap.events {
            w.write_indent();
            w.out.push_str("(\n");
            w.indent += 1;
            write_ron_field_u64(w, "event_seq", event.event_seq);
            write_ron_field_u64(w, "runtime_generation", event.runtime_generation);
            write_ron_field_u64(w, "tx_seq", event.tx_seq);
            write_ron_field_str(w, "kind", event.kind.as_str());
            write_ron_field_opt_str(w, "patch_id", event.patch_id.as_deref());
            write_ron_field_str(
                w,
                "from_manifest_digest_hex",
                &event.from_manifest_digest_hex,
            );
            write_ron_field_str(w, "to_manifest_digest_hex", &event.to_manifest_digest_hex);
            write_ron_field_str(w, "detail", &event.detail);
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("],\n");
    }

    w.write_indent();
    w.out.push_str("diagnostics: [");
    if snap.diagnostics.is_empty() {
        w.out.push_str("],\n");
    } else {
        w.out.push('\n');
        w.indent += 1;
        for diag in &snap.diagnostics {
            w.write_indent();
            w.out.push_str("(\n");
            w.indent += 1;
            write_ron_field_u64(w, "diag_seq", diag.diag_seq);
            write_ron_field_u64(w, "runtime_generation", diag.runtime_generation);
            write_ron_field_u64(w, "tx_seq", diag.tx_seq);
            write_ron_field_str(w, "severity", diag.severity.as_str());
            write_ron_field_str(w, "code", diag.code.as_str());
            write_ron_field_opt_str(w, "subject", diag.subject.as_deref());
            write_ron_field_str(w, "detail", &diag.detail);
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("),\n");
        }
        w.indent -= 1;
        w.write_indent();
        w.out.push_str("],\n");
    }

    write_ron_field_str(w, "state_digest_hex", &snap.state_digest_hex());
    write_ron_field_str(w, "snapshot_digest_hex", &snap.snapshot_digest_hex());

    w.indent -= 1;
    w.out.push_str(")\n");
}

fn write_ron_field_script_budget(w: &mut RonWriter<'_>, name: &str, budget: ModScriptBudgetPolicy) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": (\n");
    w.indent += 1;
    write_ron_field_u64(w, "max_ops_per_tick", budget.max_ops_per_tick);
    write_ron_field_u64(w, "max_heap_bytes", budget.max_heap_bytes);
    write_ron_field_u64(w, "max_frame_budget_us", budget.max_frame_budget_us);
    write_ron_field_u64(w, "max_call_depth", u64::from(budget.max_call_depth));
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("),\n");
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
    w.write_str_lit(value);
    w.out.push_str(",\n");
}

fn write_ron_field_opt_str(w: &mut RonWriter<'_>, name: &str, value: Option<&str>) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": ");
    w.write_opt_str(value);
    w.out.push_str(",\n");
}

fn write_ron_field_opt_u64(w: &mut RonWriter<'_>, name: &str, value: Option<u64>) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": ");
    w.write_opt_u64(value);
    w.out.push_str(",\n");
}

fn write_ron_field_str_set(w: &mut RonWriter<'_>, name: &str, values: &BTreeSet<String>) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": [");
    if values.is_empty() {
        w.out.push_str("],\n");
        return;
    }
    w.out.push('\n');
    w.indent += 1;
    for item in values {
        w.write_indent();
        w.write_str_lit(item);
        w.out.push_str(",\n");
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("],\n");
}

fn write_ron_field_str_set_map(
    w: &mut RonWriter<'_>,
    name: &str,
    values: &BTreeMap<String, BTreeSet<String>>,
) {
    w.write_indent();
    w.out.push_str(name);
    w.out.push_str(": {");
    if values.is_empty() {
        w.out.push_str("},\n");
        return;
    }
    w.out.push('\n');
    w.indent += 1;
    for (k, set) in values {
        w.write_indent();
        w.write_str_lit(k);
        w.out.push_str(": [");
        if set.is_empty() {
            w.out.push_str("],\n");
        } else {
            w.out.push('\n');
            w.indent += 1;
            for item in set {
                w.write_indent();
                w.write_str_lit(item);
                w.out.push_str(",\n");
            }
            w.indent -= 1;
            w.write_indent();
            w.out.push_str("],\n");
        }
    }
    w.indent -= 1;
    w.write_indent();
    w.out.push_str("},\n");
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

    fn write_newline_indent(&mut self) {
        if self.pretty {
            self.out.push('\n');
            for _ in 0..self.indent {
                self.out.push_str("  ");
            }
        }
    }

    fn write_key(&mut self, key: &str, first: &mut bool) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        self.write_newline_indent();
        write_escaped_string(self.out, key);
        if self.pretty {
            self.out.push_str(": ");
        } else {
            self.out.push(':');
        }
    }

    fn write_str_val(&mut self, val: &str) {
        write_escaped_string(self.out, val);
    }

    fn write_opt_str_val(&mut self, val: Option<&str>) {
        match val {
            Some(v) => self.write_str_val(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_opt_u64_val(&mut self, val: Option<u64>) {
        match val {
            Some(v) => {
                let _ = write!(self.out, "{v}");
            }
            None => self.out.push_str("null"),
        }
    }

    fn finish_lf(&mut self) {
        if self.pretty && !self.out.ends_with('\n') {
            self.out.push('\n');
        }
    }
}

fn write_snapshot_json(w: &mut JsonWriter<'_>, snap: &ModCapabilityPolicyRuntimeSnapshot) {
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
    w.write_key("active_manifest_digest_hex", &mut first);
    w.write_str_val(&snap.active_manifest_digest_hex);
    w.write_key("active_store_snapshot_seq", &mut first);
    w.write_opt_u64_val(snap.active_store_snapshot_seq);
    w.write_key("active_store_patch_id", &mut first);
    w.write_opt_str_val(snap.active_store_patch_id.as_deref());
    w.write_key("active_store_content_digest_hex", &mut first);
    w.write_opt_str_val(snap.active_store_content_digest_hex.as_deref());

    w.write_key("active_mods", &mut first);
    w.out.push('{');
    if !snap.active_mods.is_empty() {
        w.indent += 1;
        let mut mod_first = true;
        for (mod_id, summary) in &snap.active_mods {
            w.write_key(mod_id, &mut mod_first);
            w.out.push('{');
            w.indent += 1;
            let mut f = true;
            w.write_key("mod_id", &mut f);
            w.write_str_val(&summary.mod_id);
            w.write_key("fs_read_scopes", &mut f);
            write_json_str_set(w, &summary.fs_read_scopes);
            w.write_key("fs_write_scopes", &mut f);
            write_json_str_set(w, &summary.fs_write_scopes);
            w.write_key("network_domain_allowlist", &mut f);
            write_json_str_set(w, &summary.network_domain_allowlist);
            w.write_key("script_budget", &mut f);
            write_json_script_budget(w, summary.script_budget);
            w.write_key("host_capabilities", &mut f);
            write_json_str_set(w, &summary.host_capabilities);
            w.write_key("dangerous_capabilities", &mut f);
            write_json_str_set(w, &summary.dangerous_capabilities);
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push('}');

    w.write_key("rollback_stack_depth", &mut first);
    let _ = write!(w.out, "{}", snap.rollback_stack_depth);

    w.write_key("policy", &mut first);
    w.out.push('{');
    w.indent += 1;
    let mut pf = true;
    w.write_key("max_script_budget", &mut pf);
    write_json_script_budget(w, snap.policy.max_script_budget);
    w.write_key("max_active_mods", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.max_active_mods);
    w.write_key("approved_dangerous_grants", &mut pf);
    write_json_str_set_map(w, &snap.policy.approved_dangerous_grants);
    w.write_key("approval_gate_policy", &mut pf);
    w.write_str_val(snap.policy.approval_gate_policy.as_str());
    w.write_key("reject_blocked_risk", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_blocked_risk);
    w.write_key("reject_blocking_findings", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_blocking_findings);
    w.write_key("reject_store_writes_during_pie", &mut pf);
    let _ = write!(w.out, "{}", snap.policy.reject_store_writes_during_pie);
    w.write_key("store_load_mode", &mut pf);
    w.write_str_val(snap.policy.store_load_mode.as_str());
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
    w.write_key("rejected_hot_swaps", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.rejected_hot_swaps);
    w.write_key("fault_rollbacks", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.fault_rollbacks);
    w.write_key("explicit_rollbacks", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.explicit_rollbacks);
    w.write_key("store_loads", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.store_loads);
    w.write_key("store_recoveries", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.store_recoveries);
    w.write_key("pie_sessions_entered", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_sessions_entered);
    w.write_key("pie_sessions_exited", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_sessions_exited);
    w.write_key("pie_resets", &mut sf);
    let _ = write!(w.out, "{}", snap.stats.pie_resets);
    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');

    w.write_key("history", &mut first);
    w.out.push('[');
    if !snap.history.is_empty() {
        w.indent += 1;
        for (idx, entry) in snap.history.iter().enumerate() {
            if idx > 0 {
                w.out.push(',');
            }
            w.write_newline_indent();
            w.out.push('{');
            w.indent += 1;
            let mut hf = true;
            w.write_key("tx_seq", &mut hf);
            let _ = write!(w.out, "{}", entry.tx_seq);
            w.write_key("runtime_generation", &mut hf);
            let _ = write!(w.out, "{}", entry.runtime_generation);
            w.write_key("kind", &mut hf);
            w.write_str_val(entry.kind.as_str());
            w.write_key("status", &mut hf);
            w.write_str_val(entry.status.as_str());
            w.write_key("patch_id", &mut hf);
            w.write_opt_str_val(entry.patch_id.as_deref());
            w.write_key("store_snapshot_seq", &mut hf);
            w.write_opt_u64_val(entry.store_snapshot_seq);
            w.write_key("from_manifest_digest_hex", &mut hf);
            w.write_str_val(&entry.from_manifest_digest_hex);
            w.write_key("to_manifest_digest_hex", &mut hf);
            w.write_str_val(&entry.to_manifest_digest_hex);
            w.write_key("active_mod_count", &mut hf);
            let _ = write!(w.out, "{}", entry.active_mod_count);
            w.write_key("dangerous_grant_count", &mut hf);
            let _ = write!(w.out, "{}", entry.dangerous_grant_count);
            w.write_key("diagnostic_count", &mut hf);
            let _ = write!(w.out, "{}", entry.diagnostic_count);
            w.write_key("tx_digest_hex", &mut hf);
            w.write_str_val(&entry.tx_digest_hex());
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push(']');

    w.write_key("events", &mut first);
    w.out.push('[');
    if !snap.events.is_empty() {
        w.indent += 1;
        for (idx, event) in snap.events.iter().enumerate() {
            if idx > 0 {
                w.out.push(',');
            }
            w.write_newline_indent();
            w.out.push('{');
            w.indent += 1;
            let mut ef = true;
            w.write_key("event_seq", &mut ef);
            let _ = write!(w.out, "{}", event.event_seq);
            w.write_key("runtime_generation", &mut ef);
            let _ = write!(w.out, "{}", event.runtime_generation);
            w.write_key("tx_seq", &mut ef);
            let _ = write!(w.out, "{}", event.tx_seq);
            w.write_key("kind", &mut ef);
            w.write_str_val(event.kind.as_str());
            w.write_key("patch_id", &mut ef);
            w.write_opt_str_val(event.patch_id.as_deref());
            w.write_key("from_manifest_digest_hex", &mut ef);
            w.write_str_val(&event.from_manifest_digest_hex);
            w.write_key("to_manifest_digest_hex", &mut ef);
            w.write_str_val(&event.to_manifest_digest_hex);
            w.write_key("detail", &mut ef);
            w.write_str_val(&event.detail);
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push(']');

    w.write_key("diagnostics", &mut first);
    w.out.push('[');
    if !snap.diagnostics.is_empty() {
        w.indent += 1;
        for (idx, diag) in snap.diagnostics.iter().enumerate() {
            if idx > 0 {
                w.out.push(',');
            }
            w.write_newline_indent();
            w.out.push('{');
            w.indent += 1;
            let mut df = true;
            w.write_key("diag_seq", &mut df);
            let _ = write!(w.out, "{}", diag.diag_seq);
            w.write_key("runtime_generation", &mut df);
            let _ = write!(w.out, "{}", diag.runtime_generation);
            w.write_key("tx_seq", &mut df);
            let _ = write!(w.out, "{}", diag.tx_seq);
            w.write_key("severity", &mut df);
            w.write_str_val(diag.severity.as_str());
            w.write_key("code", &mut df);
            w.write_str_val(diag.code.as_str());
            w.write_key("subject", &mut df);
            w.write_opt_str_val(diag.subject.as_deref());
            w.write_key("detail", &mut df);
            w.write_str_val(&diag.detail);
            w.indent -= 1;
            w.write_newline_indent();
            w.out.push('}');
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push(']');

    w.write_key("state_digest_hex", &mut first);
    w.write_str_val(&snap.state_digest_hex());
    w.write_key("snapshot_digest_hex", &mut first);
    w.write_str_val(&snap.snapshot_digest_hex());

    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');
}

fn write_json_script_budget(w: &mut JsonWriter<'_>, budget: ModScriptBudgetPolicy) {
    w.out.push('{');
    w.indent += 1;
    let mut f = true;
    w.write_key("max_ops_per_tick", &mut f);
    let _ = write!(w.out, "{}", budget.max_ops_per_tick);
    w.write_key("max_heap_bytes", &mut f);
    let _ = write!(w.out, "{}", budget.max_heap_bytes);
    w.write_key("max_frame_budget_us", &mut f);
    let _ = write!(w.out, "{}", budget.max_frame_budget_us);
    w.write_key("max_call_depth", &mut f);
    let _ = write!(w.out, "{}", budget.max_call_depth);
    w.indent -= 1;
    w.write_newline_indent();
    w.out.push('}');
}

fn write_json_str_set(w: &mut JsonWriter<'_>, values: &BTreeSet<String>) {
    w.out.push('[');
    if !values.is_empty() {
        w.indent += 1;
        for (idx, item) in values.iter().enumerate() {
            if idx > 0 {
                w.out.push(',');
            }
            w.write_newline_indent();
            w.write_str_val(item);
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push(']');
}

fn write_json_str_set_map(w: &mut JsonWriter<'_>, values: &BTreeMap<String, BTreeSet<String>>) {
    w.out.push('{');
    if !values.is_empty() {
        w.indent += 1;
        let mut first = true;
        for (k, set) in values {
            w.write_key(k, &mut first);
            write_json_str_set(w, set);
        }
        w.indent -= 1;
        w.write_newline_indent();
    }
    w.out.push('}');
}

fn write_escaped_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Debug, Clone)]
enum ParsedValue {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    List(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

struct StrCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
    format: &'static str,
}

impl<'a> StrCursor<'a> {
    fn new(raw: &'a str, format: &'static str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            format,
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

    fn bump(&mut self) -> Option<u8> {
        let ch = self.peek()?;
        self.pos += 1;
        Some(ch)
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModCapabilityPolicyRuntimeBridgeError> {
        self.skip_ws();
        match self.bump() {
            Some(ch) if ch == expected => Ok(()),
            Some(other) => Err(parse_err(
                self.format,
                format!(
                    "expected `{}` at byte {}, found `{}`",
                    expected as char, self.pos, other as char
                ),
            )),
            None => Err(parse_err(
                self.format,
                format!("unexpected EOF expecting `{}`", expected as char),
            )),
        }
    }

    fn parse_string(&mut self) -> Result<String, ModCapabilityPolicyRuntimeBridgeError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bump()
                        .ok_or_else(|| parse_err(self.format, "unterminated string escape"))?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                parse_err(self.format, format!("invalid unicode scalar 0x{code:x}"))
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(parse_err(
                                self.format,
                                format!("unsupported escape `\\{}`", other as char),
                            ));
                        }
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|err| parse_err(self.format, format!("invalid UTF-8: {err}")))?;
                    let ch = remaining
                        .chars()
                        .next()
                        .ok_or_else(|| parse_err(self.format, "unexpected empty UTF-8 char"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(parse_err(self.format, "unterminated string literal"))
    }

    fn parse_hex4(&mut self) -> Result<u32, ModCapabilityPolicyRuntimeBridgeError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(parse_err(self.format, "truncated \\uXXXX escape"));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| parse_err(self.format, "non-ASCII \\uXXXX escape"))?;
        self.pos += 4;
        u32::from_str_radix(hex, 16)
            .map_err(|_| parse_err(self.format, format!("invalid hex escape `{hex}`")))
    }

    fn parse_u64(&mut self) -> Result<u64, ModCapabilityPolicyRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return Err(parse_err(self.format, "expected unsigned integer"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| parse_err(self.format, "invalid integer bytes"))?;
        raw.parse::<u64>()
            .map_err(|err| parse_err(self.format, format!("invalid u64 `{raw}`: {err}")))
    }

    fn parse_ident(&mut self) -> Result<String, ModCapabilityPolicyRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if start == self.pos {
            return Err(parse_err(self.format, "expected identifier"));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|_| parse_err(self.format, "invalid identifier bytes"))
    }
}

fn parse_json_value(raw: &str) -> Result<ParsedValue, ModCapabilityPolicyRuntimeBridgeError> {
    let mut cursor = StrCursor::new(raw, "JSON");
    let value = parse_json_recursive(&mut cursor, 0)?;
    cursor.skip_ws();
    if cursor.peek().is_some() {
        return Err(parse_err("JSON", "trailing characters after JSON root"));
    }
    Ok(value)
}

fn parse_json_recursive(
    c: &mut StrCursor<'_>,
    depth: usize,
) -> Result<ParsedValue, ModCapabilityPolicyRuntimeBridgeError> {
    if depth > MAX_PARSE_DEPTH {
        return Err(parse_err("JSON", "nesting depth exceeded"));
    }
    c.skip_ws();
    let ch = c
        .peek()
        .ok_or_else(|| parse_err("JSON", "unexpected EOF in JSON value"))?;
    match ch {
        b'"' => Ok(ParsedValue::Str(c.parse_string()?)),
        b'0'..=b'9' => Ok(ParsedValue::U64(c.parse_u64()?)),
        b'{' => {
            c.bump();
            let mut map = BTreeMap::new();
            c.skip_ws();
            if c.peek() == Some(b'}') {
                c.bump();
                return Ok(ParsedValue::Map(map));
            }
            loop {
                c.skip_ws();
                let key = c.parse_string()?;
                c.expect_byte(b':')?;
                let val = parse_json_recursive(c, depth + 1)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(parse_err("JSON", format!("duplicate JSON key `{key}`")));
                }
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b'}') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("JSON", "expected `,` or `}` in JSON object")),
                }
            }
            Ok(ParsedValue::Map(map))
        }
        b'[' => {
            c.bump();
            let mut items = Vec::new();
            c.skip_ws();
            if c.peek() == Some(b']') {
                c.bump();
                return Ok(ParsedValue::List(items));
            }
            loop {
                items.push(parse_json_recursive(c, depth + 1)?);
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b']') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("JSON", "expected `,` or `]` in JSON array")),
                }
            }
            Ok(ParsedValue::List(items))
        }
        _ => {
            let ident = c.parse_ident()?;
            match ident.as_str() {
                "true" => Ok(ParsedValue::Bool(true)),
                "false" => Ok(ParsedValue::Bool(false)),
                "null" => Ok(ParsedValue::Null),
                other => Err(parse_err(
                    "JSON",
                    format!("unexpected JSON token `{other}`"),
                )),
            }
        }
    }
}

fn parse_ron_value(raw: &str) -> Result<ParsedValue, ModCapabilityPolicyRuntimeBridgeError> {
    let mut cursor = StrCursor::new(raw, "RON");
    let value = parse_ron_recursive(&mut cursor, 0)?;
    cursor.skip_ws();
    if cursor.peek().is_some() {
        return Err(parse_err("RON", "trailing characters after RON root"));
    }
    Ok(value)
}

fn parse_ron_recursive(
    c: &mut StrCursor<'_>,
    depth: usize,
) -> Result<ParsedValue, ModCapabilityPolicyRuntimeBridgeError> {
    if depth > MAX_PARSE_DEPTH {
        return Err(parse_err("RON", "nesting depth exceeded"));
    }
    c.skip_ws();
    let ch = c
        .peek()
        .ok_or_else(|| parse_err("RON", "unexpected EOF in RON value"))?;
    match ch {
        b'"' => Ok(ParsedValue::Str(c.parse_string()?)),
        b'0'..=b'9' => Ok(ParsedValue::U64(c.parse_u64()?)),
        b'(' => {
            c.bump();
            let mut map = BTreeMap::new();
            c.skip_ws();
            if c.peek() == Some(b')') {
                c.bump();
                return Ok(ParsedValue::Map(map));
            }
            loop {
                c.skip_ws();
                if c.peek() == Some(b')') {
                    c.bump();
                    break;
                }
                let key = c.parse_ident()?;
                c.expect_byte(b':')?;
                let val = parse_ron_recursive(c, depth + 1)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(parse_err("RON", format!("duplicate RON field `{key}`")));
                }
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b')') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("RON", "expected `,` or `)` in RON struct")),
                }
            }
            Ok(ParsedValue::Map(map))
        }
        b'{' => {
            c.bump();
            let mut map = BTreeMap::new();
            c.skip_ws();
            if c.peek() == Some(b'}') {
                c.bump();
                return Ok(ParsedValue::Map(map));
            }
            loop {
                c.skip_ws();
                if c.peek() == Some(b'}') {
                    c.bump();
                    break;
                }
                let key = c.parse_string()?;
                c.expect_byte(b':')?;
                let val = parse_ron_recursive(c, depth + 1)?;
                if map.insert(key.clone(), val).is_some() {
                    return Err(parse_err("RON", format!("duplicate RON map key `{key}`")));
                }
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b'}') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("RON", "expected `,` or `}` in RON map")),
                }
            }
            Ok(ParsedValue::Map(map))
        }
        b'[' => {
            c.bump();
            let mut items = Vec::new();
            c.skip_ws();
            if c.peek() == Some(b']') {
                c.bump();
                return Ok(ParsedValue::List(items));
            }
            loop {
                c.skip_ws();
                if c.peek() == Some(b']') {
                    c.bump();
                    break;
                }
                items.push(parse_ron_recursive(c, depth + 1)?);
                c.skip_ws();
                match c.peek() {
                    Some(b',') => {
                        c.bump();
                    }
                    Some(b']') => {
                        c.bump();
                        break;
                    }
                    _ => return Err(parse_err("RON", "expected `,` or `]` in RON list")),
                }
            }
            Ok(ParsedValue::List(items))
        }
        _ => {
            let ident = c.parse_ident()?;
            match ident.as_str() {
                "true" => Ok(ParsedValue::Bool(true)),
                "false" => Ok(ParsedValue::Bool(false)),
                "None" => Ok(ParsedValue::Null),
                "Some" => {
                    c.expect_byte(b'(')?;
                    let inner = parse_ron_recursive(c, depth + 1)?;
                    c.expect_byte(b')')?;
                    Ok(inner)
                }
                other => Err(parse_err("RON", format!("unexpected RON token `{other}`"))),
            }
        }
    }
}

fn as_map<'a>(
    value: &'a ParsedValue,
    format: &'static str,
    context: &str,
) -> Result<&'a BTreeMap<String, ParsedValue>, ModCapabilityPolicyRuntimeBridgeError> {
    match value {
        ParsedValue::Map(m) => Ok(m),
        _ => Err(parse_err(format, format!("expected map for {context}"))),
    }
}

fn req_field<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<&'a ParsedValue, ModCapabilityPolicyRuntimeBridgeError> {
    map.get(key)
        .ok_or_else(|| parse_err(format, format!("missing required field `{key}`")))
}

fn req_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<u64, ModCapabilityPolicyRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::U64(v) => Ok(*v),
        _ => Err(parse_err(format, format!("expected u64 for `{key}`"))),
    }
}

fn req_opt_u64(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<Option<u64>, ModCapabilityPolicyRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::U64(v) => Ok(Some(*v)),
        _ => Err(parse_err(
            format,
            format!("expected Option<u64> for `{key}`"),
        )),
    }
}

fn req_bool(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<bool, ModCapabilityPolicyRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Bool(v) => Ok(*v),
        _ => Err(parse_err(format, format!("expected bool for `{key}`"))),
    }
}

fn req_str(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<String, ModCapabilityPolicyRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Str(v) => Ok(v.clone()),
        _ => Err(parse_err(format, format!("expected string for `{key}`"))),
    }
}

fn req_opt_str(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<Option<String>, ModCapabilityPolicyRuntimeBridgeError> {
    match req_field(map, key, format)? {
        ParsedValue::Null => Ok(None),
        ParsedValue::Str(v) => Ok(Some(v.clone())),
        _ => Err(parse_err(
            format,
            format!("expected Option<String> for `{key}`"),
        )),
    }
}

fn req_hash32(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<[u8; 32], ModCapabilityPolicyRuntimeBridgeError> {
    let raw = req_str(map, key, format)?;
    hex_to_hash(&raw)
        .ok_or_else(|| parse_err(format, format!("invalid 64-char hex digest for `{key}`")))
}

fn req_str_set(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeSet<String>, ModCapabilityPolicyRuntimeBridgeError> {
    let ParsedValue::List(items) = req_field(map, key, format)? else {
        return Err(parse_err(format, format!("expected list for `{key}`")));
    };
    let mut out = BTreeSet::new();
    for item in items {
        let ParsedValue::Str(s) = item else {
            return Err(parse_err(
                format,
                format!("expected string item in `{key}`"),
            ));
        };
        out.insert(s.clone());
    }
    Ok(out)
}

fn req_str_set_map(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeMap<String, BTreeSet<String>>, ModCapabilityPolicyRuntimeBridgeError> {
    let inner = as_map(req_field(map, key, format)?, format, key)?;
    let mut out = BTreeMap::new();
    for (k, v) in inner {
        let ParsedValue::List(items) = v else {
            return Err(parse_err(
                format,
                format!("expected list value in `{key}.{k}`"),
            ));
        };
        let mut set = BTreeSet::new();
        for item in items {
            let ParsedValue::Str(s) = item else {
                return Err(parse_err(
                    format,
                    format!("expected string item in `{key}.{k}`"),
                ));
            };
            set.insert(s.clone());
        }
        out.insert(k.clone(), set);
    }
    Ok(out)
}

fn req_script_budget(
    map: &BTreeMap<String, ParsedValue>,
    key: &str,
    format: &'static str,
) -> Result<ModScriptBudgetPolicy, ModCapabilityPolicyRuntimeBridgeError> {
    let inner = as_map(req_field(map, key, format)?, format, key)?;
    Ok(ModScriptBudgetPolicy {
        max_ops_per_tick: req_u64(inner, "max_ops_per_tick", format)?,
        max_heap_bytes: req_u64(inner, "max_heap_bytes", format)?,
        max_frame_budget_us: req_u64(inner, "max_frame_budget_us", format)?,
        max_call_depth: u32::try_from(req_u64(inner, "max_call_depth", format)?)
            .map_err(|_| parse_err(format, "max_call_depth out of u32 range"))?,
    })
}

fn decode_snapshot_value(
    value: &ParsedValue,
    format: &'static str,
) -> Result<ModCapabilityPolicyRuntimeSnapshot, ModCapabilityPolicyRuntimeBridgeError> {
    let root = as_map(value, format, "snapshot root")?;

    let schema_version = u32::try_from(req_u64(root, "schema_version", format)?)
        .map_err(|_| parse_err(format, "schema_version out of u32 range"))?;
    let runtime_generation = req_u64(root, "runtime_generation", format)?;
    let tx_sequence = req_u64(root, "tx_sequence", format)?;
    let event_sequence = req_u64(root, "event_sequence", format)?;
    let diagnostic_sequence = req_u64(root, "diagnostic_sequence", format)?;
    let pie_session_active = req_bool(root, "pie_session_active", format)?;
    let active_manifest_digest_hex = req_str(root, "active_manifest_digest_hex", format)?;
    let active_store_snapshot_seq = req_opt_u64(root, "active_store_snapshot_seq", format)?;
    let active_store_patch_id = req_opt_str(root, "active_store_patch_id", format)?;
    let active_store_content_digest_hex =
        req_opt_str(root, "active_store_content_digest_hex", format)?;

    let active_mods_raw = as_map(
        req_field(root, "active_mods", format)?,
        format,
        "active_mods",
    )?;
    let mut active_mods = BTreeMap::new();
    for (mod_key, mod_val) in active_mods_raw {
        let m = as_map(mod_val, format, "active_mods entry")?;
        active_mods.insert(
            mod_key.clone(),
            ModCapabilityPolicyActiveModSummary {
                mod_id: req_str(m, "mod_id", format)?,
                fs_read_scopes: req_str_set(m, "fs_read_scopes", format)?,
                fs_write_scopes: req_str_set(m, "fs_write_scopes", format)?,
                network_domain_allowlist: req_str_set(m, "network_domain_allowlist", format)?,
                script_budget: req_script_budget(m, "script_budget", format)?,
                host_capabilities: req_str_set(m, "host_capabilities", format)?,
                dangerous_capabilities: req_str_set(m, "dangerous_capabilities", format)?,
            },
        );
    }

    let rollback_stack_depth = usize::try_from(req_u64(root, "rollback_stack_depth", format)?)
        .map_err(|_| parse_err(format, "rollback_stack_depth out of usize range"))?;

    let policy_map = as_map(req_field(root, "policy", format)?, format, "policy")?;
    let policy = ModCapabilityPolicyRuntimePolicy {
        max_script_budget: req_script_budget(policy_map, "max_script_budget", format)?,
        max_active_mods: usize::try_from(req_u64(policy_map, "max_active_mods", format)?)
            .map_err(|_| parse_err(format, "max_active_mods out of usize range"))?,
        approved_dangerous_grants: req_str_set_map(
            policy_map,
            "approved_dangerous_grants",
            format,
        )?,
        approval_gate_policy: ModCapabilityPolicyApprovalGatePolicy::parse_str(&req_str(
            policy_map,
            "approval_gate_policy",
            format,
        )?)?,
        reject_blocked_risk: req_bool(policy_map, "reject_blocked_risk", format)?,
        reject_blocking_findings: req_bool(policy_map, "reject_blocking_findings", format)?,
        reject_store_writes_during_pie: req_bool(
            policy_map,
            "reject_store_writes_during_pie",
            format,
        )?,
        store_load_mode: ModCapabilityPolicyStoreLoadMode::parse_str(&req_str(
            policy_map,
            "store_load_mode",
            format,
        )?)?,
        max_history_len: usize::try_from(req_u64(policy_map, "max_history_len", format)?)
            .map_err(|_| parse_err(format, "max_history_len out of usize range"))?,
        max_diagnostics_len: usize::try_from(req_u64(policy_map, "max_diagnostics_len", format)?)
            .map_err(|_| {
            parse_err(format, "max_diagnostics_len out of usize range")
        })?,
        max_events_len: usize::try_from(req_u64(policy_map, "max_events_len", format)?)
            .map_err(|_| parse_err(format, "max_events_len out of usize range"))?,
        max_rollback_stack_len: usize::try_from(req_u64(
            policy_map,
            "max_rollback_stack_len",
            format,
        )?)
        .map_err(|_| parse_err(format, "max_rollback_stack_len out of usize range"))?,
    };

    let stats_map = as_map(req_field(root, "stats", format)?, format, "stats")?;
    let stats = ModCapabilityPolicyRuntimeStats {
        total_transactions: req_u64(stats_map, "total_transactions", format)?,
        committed_hot_swaps: req_u64(stats_map, "committed_hot_swaps", format)?,
        noop_hot_swaps: req_u64(stats_map, "noop_hot_swaps", format)?,
        rejected_hot_swaps: req_u64(stats_map, "rejected_hot_swaps", format)?,
        fault_rollbacks: req_u64(stats_map, "fault_rollbacks", format)?,
        explicit_rollbacks: req_u64(stats_map, "explicit_rollbacks", format)?,
        store_loads: req_u64(stats_map, "store_loads", format)?,
        store_recoveries: req_u64(stats_map, "store_recoveries", format)?,
        pie_sessions_entered: req_u64(stats_map, "pie_sessions_entered", format)?,
        pie_sessions_exited: req_u64(stats_map, "pie_sessions_exited", format)?,
        pie_resets: req_u64(stats_map, "pie_resets", format)?,
    };

    let ParsedValue::List(history_raw) = req_field(root, "history", format)? else {
        return Err(parse_err(format, "expected list for `history`"));
    };
    let mut history = Vec::with_capacity(history_raw.len());
    for item in history_raw {
        let h = as_map(item, format, "history entry")?;
        history.push(ModCapabilityPolicyTxHistoryEntry {
            tx_seq: req_u64(h, "tx_seq", format)?,
            runtime_generation: req_u64(h, "runtime_generation", format)?,
            kind: ModCapabilityPolicyTxKind::parse_str(&req_str(h, "kind", format)?)?,
            status: ModCapabilityPolicyTxStatus::parse_str(&req_str(h, "status", format)?)?,
            patch_id: req_opt_str(h, "patch_id", format)?,
            store_snapshot_seq: req_opt_u64(h, "store_snapshot_seq", format)?,
            from_manifest_digest_hex: req_str(h, "from_manifest_digest_hex", format)?,
            to_manifest_digest_hex: req_str(h, "to_manifest_digest_hex", format)?,
            active_mod_count: usize::try_from(req_u64(h, "active_mod_count", format)?)
                .map_err(|_| parse_err(format, "active_mod_count out of usize range"))?,
            dangerous_grant_count: usize::try_from(req_u64(h, "dangerous_grant_count", format)?)
                .map_err(|_| parse_err(format, "dangerous_grant_count out of usize range"))?,
            diagnostic_count: usize::try_from(req_u64(h, "diagnostic_count", format)?)
                .map_err(|_| parse_err(format, "diagnostic_count out of usize range"))?,
            tx_digest_blake3: req_hash32(h, "tx_digest_hex", format)?,
        });
    }

    let ParsedValue::List(events_raw) = req_field(root, "events", format)? else {
        return Err(parse_err(format, "expected list for `events`"));
    };
    let mut events = Vec::with_capacity(events_raw.len());
    for item in events_raw {
        let e = as_map(item, format, "events entry")?;
        events.push(ModCapabilityPolicyRuntimeEvent {
            event_seq: req_u64(e, "event_seq", format)?,
            runtime_generation: req_u64(e, "runtime_generation", format)?,
            tx_seq: req_u64(e, "tx_seq", format)?,
            kind: ModCapabilityPolicyEventKind::parse_str(&req_str(e, "kind", format)?)?,
            patch_id: req_opt_str(e, "patch_id", format)?,
            from_manifest_digest_hex: req_str(e, "from_manifest_digest_hex", format)?,
            to_manifest_digest_hex: req_str(e, "to_manifest_digest_hex", format)?,
            detail: req_str(e, "detail", format)?,
        });
    }

    let ParsedValue::List(diags_raw) = req_field(root, "diagnostics", format)? else {
        return Err(parse_err(format, "expected list for `diagnostics`"));
    };
    let mut diagnostics = Vec::with_capacity(diags_raw.len());
    for item in diags_raw {
        let d = as_map(item, format, "diagnostics entry")?;
        diagnostics.push(ModCapabilityPolicyRuntimeDiagnostic {
            diag_seq: req_u64(d, "diag_seq", format)?,
            runtime_generation: req_u64(d, "runtime_generation", format)?,
            tx_seq: req_u64(d, "tx_seq", format)?,
            severity: ModCapabilityPolicyDiagnosticSeverity::parse_str(&req_str(
                d, "severity", format,
            )?)?,
            code: ModCapabilityPolicyDiagnosticCode::parse_str(&req_str(d, "code", format)?)?,
            subject: req_opt_str(d, "subject", format)?,
            detail: req_str(d, "detail", format)?,
        });
    }

    let state_digest_blake3 = req_hash32(root, "state_digest_hex", format)?;
    let snapshot_digest_blake3 = req_hash32(root, "snapshot_digest_hex", format)?;

    Ok(ModCapabilityPolicyRuntimeSnapshot {
        schema_version,
        runtime_generation,
        tx_sequence,
        event_sequence,
        diagnostic_sequence,
        pie_session_active,
        active_manifest_digest_hex,
        active_store_snapshot_seq,
        active_store_patch_id,
        active_store_content_digest_hex,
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

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_persist::{
        ModCapabilityBlockingFinding, ModCapabilityPolicyPatchOp, ModCapabilityPreflightAudit,
    };

    fn make_entry(
        mod_id: &str,
        read_scopes: &[&str],
        caps: &[ModHostApiCapability],
    ) -> ModCapabilityPolicyEntry {
        let mut entry = ModCapabilityPolicyEntry::new(
            ModId::parse(mod_id).expect("valid mod_id"),
            ModScriptBudgetPolicy::default(),
        );
        for scope in read_scopes {
            entry.fs_read_scopes.insert((*scope).to_owned());
        }
        for cap in caps {
            entry.host_capabilities.insert(*cap);
        }
        entry
    }

    fn make_manifest(entries: Vec<ModCapabilityPolicyEntry>) -> ModCapabilityPolicyManifest {
        ModCapabilityPolicyManifest::builder()
            .add_entries(entries)
            .build()
            .expect("valid manifest")
    }

    fn make_store_snapshot(
        seq: u64,
        patch_id: &str,
        mod_id: &str,
        host_caps: &[ModCapabilityHostApi],
        risk: ModCapabilityRiskLevel,
        approval: ModCapabilityApprovalStatus,
        blocking_findings: Vec<ModCapabilityBlockingFinding>,
    ) -> ModCapabilityPolicyPatchSnapshot {
        let mut entry =
            ModCapabilityPolicyBaselineEntry::new(mod_id, ModCapabilityScriptBudget::default());
        entry.fs_read_scopes.insert(String::from("assets/core"));
        for cap in host_caps {
            entry.host_capabilities.insert(*cap);
        }
        let op = ModCapabilityPolicyPatchOp::add(entry, "unit test add");
        let base_manifest = ModCapabilityPolicyManifest::empty();
        let target_manifest = make_manifest(vec![make_entry(
            mod_id,
            &["assets/core"],
            &host_caps
                .iter()
                .copied()
                .map(convert_store_host_api)
                .collect::<Vec<_>>(),
        )]);

        let mut approved_grants = BTreeMap::new();
        let dangerous: BTreeSet<ModCapabilityHostApi> = host_caps
            .iter()
            .copied()
            .filter(|c| c.is_dangerous())
            .collect();
        if !dangerous.is_empty()
            && approval == ModCapabilityApprovalStatus::ApprovedWithDangerousGrant
        {
            approved_grants.insert(mod_id.to_owned(), dangerous);
        }

        let audit = ModCapabilityPreflightAudit {
            auditor_id: String::from("unit-auditor"),
            audit_epoch: seq,
            overall_risk: risk,
            approval_status: approval,
            approved_dangerous_grants: approved_grants,
            blocking_findings: blocking_findings.clone(),
            warnings: Vec::new(),
            mods_added: 1,
            mods_removed: 0,
            mods_modified: 0,
            dangerous_grant_count: host_caps.iter().filter(|c| c.is_dangerous()).count() as u32,
            blocking_count: blocking_findings.len() as u32,
        };

        ModCapabilityPolicyPatchSnapshot::new(
            seq,
            seq,
            patch_id,
            base_manifest.manifest_digest_hex(),
            target_manifest.manifest_digest_hex(),
            BTreeMap::new(),
            vec![op],
            audit,
        )
        .expect("valid store snapshot")
    }

    #[test]
    fn hot_swap_dangerous_capability_gate_and_rollback() {
        let base = make_manifest(vec![make_entry(
            "core.gameplay",
            &["assets/gameplay"],
            &[ModHostApiCapability::ReadVfsAssets],
        )]);
        let mut bridge = ModCapabilityPolicyRuntimeBridge::new(
            base.clone(),
            ModCapabilityPolicyRuntimePolicy::default(),
        )
        .expect("bootstrap");

        assert_eq!(bridge.runtime_generation(), 1);
        assert!(bridge.has_host_capability("core.gameplay", ModHostApiCapability::ReadVfsAssets));
        assert_eq!(bridge.active_dangerous_grant_count(), 0);

        let elevated = make_manifest(vec![make_entry(
            "core.gameplay",
            &["assets/gameplay"],
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::OutboundNetworkHttp,
            ],
        )]);

        let err = bridge
            .apply_target_manifest(&elevated, 1)
            .expect_err("unapproved dangerous capability must be rejected");
        assert!(matches!(
            err,
            ModCapabilityPolicyRuntimeBridgeError::HotSwapPreflightRejected {
                code: ModPolicyPatchDiagnosticCode::UnapprovedDangerousCapabilityElevation,
                ..
            }
        ));
        assert_eq!(bridge.active_manifest(), &base);

        bridge
            .update_policy(
                ModCapabilityPolicyRuntimePolicy::default().with_approved_dangerous_capability(
                    "core.gameplay",
                    ModHostApiCapability::OutboundNetworkHttp,
                ),
            )
            .expect("approve dangerous capability");

        let ok = bridge
            .apply_target_manifest(&elevated, 2)
            .expect("approved dangerous capability succeeds");
        assert_eq!(ok.status, ModCapabilityPolicyTxStatus::Committed);
        assert_eq!(ok.dangerous_grant_count, 1);
        assert!(
            bridge.has_host_capability("core.gameplay", ModHostApiCapability::OutboundNetworkHttp)
        );

        let rb = bridge.rollback_last_transaction().expect("rollback");
        assert_eq!(rb.status, ModCapabilityPolicyTxStatus::Committed);
        assert_eq!(bridge.active_manifest(), &base);
        assert_eq!(bridge.active_dangerous_grant_count(), 0);
        assert_eq!(bridge.rollback_stack_len(), 0);
    }

    #[test]
    fn fault_injection_rolls_back_atomically_with_zero_pollution() {
        let base = make_manifest(vec![make_entry(
            "mod.alpha",
            &["assets/alpha"],
            &[ModHostApiCapability::ReadVfsAssets],
        )]);
        let next = make_manifest(vec![make_entry(
            "mod.alpha",
            &["assets/alpha", "assets/shared"],
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::EmitGameplayEvents,
            ],
        )]);
        let mut bridge = ModCapabilityPolicyRuntimeBridge::new(
            base.clone(),
            ModCapabilityPolicyRuntimePolicy::default(),
        )
        .expect("bootstrap");

        let err = bridge
            .apply_target_manifest_with_fault(
                &next,
                1,
                ModCapabilityPolicyHotSwapFault::FailBeforeCommit,
            )
            .expect_err("fault should abort commit");
        assert!(matches!(
            err,
            ModCapabilityPolicyRuntimeBridgeError::HotSwapRolledBack { .. }
        ));
        assert_eq!(bridge.active_manifest(), &base);
        assert_eq!(bridge.stats().fault_rollbacks, 1);
    }

    #[test]
    fn store_snapshot_tamper_approval_and_blocked_risk_gates() {
        let mut bridge = ModCapabilityPolicyRuntimeBridge::empty(
            ModCapabilityPolicyRuntimePolicy::default().with_approval_gate_policy(
                ModCapabilityPolicyApprovalGatePolicy::StrictApprovedOnly,
            ),
        )
        .expect("empty bridge");

        let pending = make_store_snapshot(
            1,
            "patch-pending-01",
            "mod.pending",
            &[ModCapabilityHostApi::ReadVfsAssets],
            ModCapabilityRiskLevel::Low,
            ModCapabilityApprovalStatus::PendingReview,
            vec![],
        );
        let err = bridge
            .apply_store_snapshot(pending, ModCapabilityPolicyHotSwapFault::None)
            .expect_err("pending snapshot blocked under StrictApprovedOnly");
        assert!(matches!(
            err,
            ModCapabilityPolicyRuntimeBridgeError::ApprovalStatusRejected { .. }
        ));

        let blocked = make_store_snapshot(
            2,
            "patch-blocked-02",
            "mod.blocked",
            &[ModCapabilityHostApi::ReadVfsAssets],
            ModCapabilityRiskLevel::Blocked,
            ModCapabilityApprovalStatus::Approved,
            vec![],
        );
        let err = bridge
            .apply_store_snapshot(blocked, ModCapabilityPolicyHotSwapFault::None)
            .expect_err("blocked risk level must be rejected");
        assert!(matches!(
            err,
            ModCapabilityPolicyRuntimeBridgeError::BlockedRiskRejected { .. }
        ));

        let mut tampered = make_store_snapshot(
            3,
            "patch-tampered-03",
            "mod.clean",
            &[ModCapabilityHostApi::ReadVfsAssets],
            ModCapabilityRiskLevel::Low,
            ModCapabilityApprovalStatus::Approved,
            vec![],
        );
        tampered.patch_id = String::from("patch-mutated-99");
        let err = bridge
            .apply_store_snapshot(tampered, ModCapabilityPolicyHotSwapFault::None)
            .expect_err("tampered store snapshot must fail");
        assert!(matches!(
            err,
            ModCapabilityPolicyRuntimeBridgeError::TamperedSnapshot { .. }
        ));
    }

    #[test]
    fn pie_session_isolates_mutations_and_restores_bit_exact_state() {
        let base = make_manifest(vec![make_entry(
            "mod.base",
            &["assets/base"],
            &[ModHostApiCapability::ReadVfsAssets],
        )]);
        let pie_target = make_manifest(vec![
            make_entry(
                "mod.base",
                &["assets/base"],
                &[ModHostApiCapability::ReadVfsAssets],
            ),
            make_entry(
                "mod.pie-temp",
                &["assets/pie"],
                &[ModHostApiCapability::EmitGameplayEvents],
            ),
        ]);

        let mut bridge = ModCapabilityPolicyRuntimeBridge::new(
            base.clone(),
            ModCapabilityPolicyRuntimePolicy::default(),
        )
        .expect("bootstrap");

        let pre_pie_hash = bridge.state_hash();
        let pre_pie_gen = bridge.runtime_generation();

        bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_pie_session_active());
        bridge
            .apply_target_manifest(&pie_target, 1)
            .expect("PIE hot-swap");
        assert!(bridge.is_mod_active("mod.pie-temp"));
        assert_ne!(bridge.state_hash(), pre_pie_hash);

        bridge.exit_pie_session().expect("exit PIE");
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.state_hash(), pre_pie_hash);
        assert_eq!(bridge.runtime_generation(), pre_pie_gen);
        assert_eq!(bridge.active_manifest(), &base);
        assert!(!bridge.is_mod_active("mod.pie-temp"));
    }

    #[test]
    fn diagnostic_snapshot_ron_json_roundtrip_buffer_reuse_and_tamper_detection() {
        let base = make_manifest(vec![make_entry(
            "mod.inspect",
            &["assets/inspect"],
            &[
                ModHostApiCapability::ReadVfsAssets,
                ModHostApiCapability::RegisterUiWidget,
            ],
        )]);
        let bridge = ModCapabilityPolicyRuntimeBridge::new(
            base,
            ModCapabilityPolicyRuntimePolicy::default(),
        )
        .expect("bootstrap");

        let snap = bridge.capture_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron_buf = String::from("stale buffer contents");
        snap.to_canonical_ron_into(&mut ron_buf);
        assert_eq!(ron_buf, snap.to_canonical_ron());
        assert!(!ron_buf.contains('\r'));
        let parsed_ron =
            ModCapabilityPolicyRuntimeSnapshot::from_ron_str(&ron_buf).expect("RON parse");
        assert_eq!(parsed_ron, snap);

        let mut json_buf = String::from("stale json contents");
        snap.to_deterministic_json_into(&mut json_buf, true);
        assert_eq!(json_buf, snap.to_deterministic_json(true));
        let parsed_json =
            ModCapabilityPolicyRuntimeSnapshot::from_json_str(&json_buf).expect("JSON parse");
        assert_eq!(parsed_json, snap);

        let tampered_json =
            json_buf.replace("\"runtime_generation\": 1", "\"runtime_generation\": 42");
        let err = ModCapabilityPolicyRuntimeSnapshot::from_json_str(&tampered_json)
            .expect_err("tampered snapshot must fail digest check");
        assert!(matches!(
            err,
            ModCapabilityPolicyRuntimeBridgeError::SelfDigestMismatch { .. }
        ));
    }
}
