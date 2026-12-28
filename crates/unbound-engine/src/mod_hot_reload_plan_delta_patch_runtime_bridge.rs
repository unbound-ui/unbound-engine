//! Mod 热重载计划增量补丁运行时热切换与 PIE 隔离桥接器（Spec #293 / #228）。
//!
//! 职责边界：
//! - 衔接资产层 `unbound_engine_assets::mod_hot_reload_plan_delta_patch` 与持久化层
//!   `unbound_engine_persist::mod_hot_reload_plan_delta_patch_store`，提供确定性、
//!   零副作用拒绝路径、可回滚的运行时热切换状态机；
//! - 支持 `Strict` / `SafeRecover` 启动加载、双层 BLAKE3 摘要校验、DAG 环与悬空依赖检查、
//!   受保护核心 Mod/阶段与 `ColdRestartRequired` 降级保护、`require_atomic_checkpoint` 审批门禁；
//! - 实现 `unbound_engine_core::PieParticipant`，默认 `block_persistence_during_pie = true`，
//!   确保试玩态与持久态完全隔离并在退出 PIE 后位级精确还原基线状态；
//! - 提供 4 阶段故障注入钩子与规范化 LF RON/JSON 零额外分配 `*_into` 编解码器。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use unbound_engine_assets::ModId;
use unbound_engine_assets::mod_hot_reload_plan_delta_patch::{
    ModHotReloadCheckpointPolicy, ModHotReloadExecutionStrategy, ModHotReloadMountEdge,
    ModHotReloadPlanDeltaDiagnosticCode, ModHotReloadPlanDeltaDiagnosticReport,
    ModHotReloadPlanDeltaError, ModHotReloadPlanDeltaOpKind, ModHotReloadPlanDeltaPatch,
    ModHotReloadPlanDeltaPreflightOptions, ModHotReloadPlanDeltaRollbackPlan,
    ModHotReloadPlanSnapshot, ModHotReloadStagePhase, ModHotReloadStageSpec, ModHotReloadStepKind,
    ModHotReloadStepSpec, apply_mod_hot_reload_plan_delta_cloned_with_options,
    apply_mod_hot_reload_plan_delta_rollback_cloned, build_mod_hot_reload_plan_rollback_plan,
    plan_mod_hot_reload_plan_delta, preflight_mod_hot_reload_plan_delta_with_options,
    validate_hot_reload_approval_token,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine_persist::mod_hot_reload_plan_delta_patch_store::{
    ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanCheckpointPolicy,
    ModHotReloadPlanDeltaApprovalOptions, ModHotReloadPlanDeltaPatchFaultInjection,
    ModHotReloadPlanDeltaPatchRecoverySource, ModHotReloadPlanDeltaPatchSnapshot,
    ModHotReloadPlanDeltaPatchStore, ModHotReloadPlanDeltaPatchStoreError,
    ModHotReloadPlanDeltaPreflightVerdict, ModHotReloadPlanExecutionStrategy,
    ModHotReloadPlanMountEdge, ModHotReloadPlanStagePhase, ModHotReloadPlanStageSpec,
    ModHotReloadPlanStepKind, ModHotReloadPlanStepSpec,
};

/// 桥接器快照协议版本号。
pub const MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者名称。
pub const MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "mod_hot_reload_plan_delta_patch_runtime_bridge";
/// 桥接器运行态 BLAKE3 域分离标签。
pub const MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.mod_hot_reload_plan_delta_patch_runtime_bridge.state.v1";
/// 事务记录 BLAKE3 域分离标签。
pub const MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.mod_hot_reload_plan_delta_patch_runtime_bridge.tx.v1";
/// 运行时诊断快照自校验 BLAKE3 域分离标签。
pub const MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.mod_hot_reload_plan_delta_patch_runtime_bridge.snapshot.v1";

/// 默认有界事务历史队列容量。
pub const DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_HISTORY_LEN: usize = 64;
/// 默认有界诊断队列容量。
pub const DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_DIAGNOSTICS_LEN: usize = 128;
/// 默认有界审计事件队列容量。
pub const DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_EVENTS_LEN: usize = 128;
/// 默认有界事务回滚栈容量。
pub const DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_ROLLBACK_STACK_LEN: usize = 32;

const MAX_RUNTIME_SNAPSHOT_BYTES: usize = 512 * 1024;

/// 持久化仓启动加载模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaStoreLoadMode {
    /// 严格模式：活跃快照损坏或校验失败时直接报错。
    Strict,
    /// 安全恢复模式：自动隔离损坏文件并尝试从备份或历史恢复。
    SafeRecover,
}

impl ModHotReloadPlanDeltaStoreLoadMode {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::SafeRecover => "SafeRecover",
        }
    }
}

/// 审计门禁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaAuditGatePolicy {
    /// 仅放行完全无警告、无受保护区变更且无冷重启/检查点降级的补丁。
    StrictApprovedOnly,
    /// 允许携带显式策略授权与审批令牌的受保护区变更或降级操作。
    AllowWarningWithPolicy,
    /// 放行所有通过结构与摘要校验的补丁（仅用于受控测试或离线迁移）。
    AllowAllValidated,
}

impl ModHotReloadPlanDeltaAuditGatePolicy {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictApprovedOnly => "StrictApprovedOnly",
            Self::AllowWarningWithPolicy => "AllowWarningWithPolicy",
            Self::AllowAllValidated => "AllowAllValidated",
        }
    }
}

/// 门禁判决结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaGateVerdict {
    /// 允许执行热切换。
    Allow,
    /// 需要额外审批策略或有效审批令牌。
    ApprovalRequired,
    /// 硬阻断（校验失败或策略明确禁止）。
    Blocked,
}

impl ModHotReloadPlanDeltaGateVerdict {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::ApprovalRequired => "ApprovalRequired",
            Self::Blocked => "Blocked",
        }
    }
}

/// 4 阶段故障注入钩子。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaHotSwapFault {
    /// 无故障注入。
    None,
    /// 阶段 1：应用补丁前注入故障。
    FailBeforeApply,
    /// 阶段 2：内存应用通过后、持久化落盘前注入故障。
    FailAfterApplyBeforePersist,
    /// 阶段 3：持久化仓原子落盘期间透传存储层故障。
    FailDuringStorePersist(ModHotReloadPlanDeltaPatchFaultInjection),
    /// 阶段 4：最终提交切换活跃态前注入故障。
    FailBeforeCommit,
}

/// 事务状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaTxStatus {
    /// 已提交生效。
    Committed,
    /// 幂等空操作（目标与当前一致）。
    IdempotentNoop,
    /// 已执行回滚。
    RolledBack,
    /// 已拒绝或故障中止（零副作用）。
    Rejected,
}

impl ModHotReloadPlanDeltaTxStatus {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "Committed",
            Self::IdempotentNoop => "IdempotentNoop",
            Self::RolledBack => "RolledBack",
            Self::Rejected => "Rejected",
        }
    }
}

/// 运行时诊断级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaDiagnosticSeverity {
    /// 信息。
    Info,
    /// 警告。
    Warning,
    /// 错误。
    Error,
}

impl ModHotReloadPlanDeltaDiagnosticSeverity {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }
}

/// 运行时诊断码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaRuntimeDiagnosticCode {
    /// 预检通过。
    PreflightPassed,
    /// 预检阻断。
    PreflightBlocked,
    /// 触及受保护核心 Mod。
    ProtectedModMutation,
    /// 触及受保护阶段。
    ProtectedStageMutation,
    /// 冷重启策略降级。
    ColdRestartDowngrade,
    /// 原子检查点保护被弱化或关闭。
    AtomicCheckpointDegraded,
    /// 缺少审批令牌。
    ApprovalTokenMissing,
    /// 审批令牌不匹配或格式无效。
    ApprovalTokenMismatch,
    /// 审计门禁阻断。
    AuditGateBlocked,
    /// DAG 环或悬空依赖错误。
    DagCycleOrDanglingDependency,
    /// 持久化仓已通过安全恢复加载。
    StoreLoadRecovered,
    /// 触发故障注入。
    FaultInjected,
    /// PIE 会话期间禁止持久化落盘。
    PiePersistenceBlocked,
    /// 已执行事务或持久化回滚。
    RollbackExecuted,
    /// 已完成历史审计链重放。
    HistoryReplayed,
}

impl ModHotReloadPlanDeltaRuntimeDiagnosticCode {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreflightPassed => "PreflightPassed",
            Self::PreflightBlocked => "PreflightBlocked",
            Self::ProtectedModMutation => "ProtectedModMutation",
            Self::ProtectedStageMutation => "ProtectedStageMutation",
            Self::ColdRestartDowngrade => "ColdRestartDowngrade",
            Self::AtomicCheckpointDegraded => "AtomicCheckpointDegraded",
            Self::ApprovalTokenMissing => "ApprovalTokenMissing",
            Self::ApprovalTokenMismatch => "ApprovalTokenMismatch",
            Self::AuditGateBlocked => "AuditGateBlocked",
            Self::DagCycleOrDanglingDependency => "DagCycleOrDanglingDependency",
            Self::StoreLoadRecovered => "StoreLoadRecovered",
            Self::FaultInjected => "FaultInjected",
            Self::PiePersistenceBlocked => "PiePersistenceBlocked",
            Self::RollbackExecuted => "RollbackExecuted",
            Self::HistoryReplayed => "HistoryReplayed",
        }
    }
}

/// 运行时事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModHotReloadPlanDeltaEventKind {
    /// 桥接器初始化完成。
    Initialized,
    /// 从持久化仓加载成功。
    StoreLoaded,
    /// 从持久化仓安全恢复成功。
    StoreRecovered,
    /// 热切换已提交。
    HotSwapCommitted,
    /// 幂等空操作。
    HotSwapNoop,
    /// 热切换被门禁或校验拒绝。
    HotSwapRejected,
    /// 热切换故障中止并保持零污染。
    HotSwapFaultRolledBack,
    /// 内存事务已回滚。
    TransactionRolledBack,
    /// 持久化仓已回滚。
    StoreRolledBack,
    /// 历史重放完成。
    HistoryReplayed,
    /// 进入 PIE 会话。
    PieEntered,
    /// 退出 PIE 会话并还原基线。
    PieExited,
}

impl ModHotReloadPlanDeltaEventKind {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initialized => "Initialized",
            Self::StoreLoaded => "StoreLoaded",
            Self::StoreRecovered => "StoreRecovered",
            Self::HotSwapCommitted => "HotSwapCommitted",
            Self::HotSwapNoop => "HotSwapNoop",
            Self::HotSwapRejected => "HotSwapRejected",
            Self::HotSwapFaultRolledBack => "HotSwapFaultRolledBack",
            Self::TransactionRolledBack => "TransactionRolledBack",
            Self::StoreRolledBack => "StoreRolledBack",
            Self::HistoryReplayed => "HistoryReplayed",
            Self::PieEntered => "PieEntered",
            Self::PieExited => "PieExited",
        }
    }
}

/// 运行时桥接器策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaRuntimePolicy {
    /// 审计门禁模式。
    pub audit_gate_policy: ModHotReloadPlanDeltaAuditGatePolicy,
    /// 是否允许幂等重放。
    pub allow_noop_replay: bool,
    /// 是否允许版本号回退。
    pub allow_revision_rollback: bool,
    /// 是否允许变更受保护核心 Mod 或阶段（仍需审批令牌）。
    pub allow_protected_mutation: bool,
    /// 是否允许 `ColdRestartRequired` 降级（仍需审批令牌）。
    pub allow_cold_restart_downgrade: bool,
    /// 显式白名单授权的受保护 Mod ID 集合。
    pub approved_protected_mod_ids: BTreeSet<String>,
    /// 显式白名单授权的受保护阶段 ID 集合。
    pub approved_protected_stage_ids: BTreeSet<String>,
    /// 若设置，敏感变更或降级时必须携带完全匹配的审批令牌。
    pub required_approval_token: Option<String>,
    /// 是否强制校验原子检查点完整性与防弱化保护。
    pub require_atomic_checkpoint_integrity: bool,
    /// 是否严格执行步骤依赖 DAG 环与悬空依赖检查。
    pub strict_dependency_acyclic_check: bool,
    /// PIE 会话期间是否阻止一切持久化落盘操作（默认 `true`）。
    pub block_persistence_during_pie: bool,
    /// 事务历史队列最大容量。
    pub max_history_len: usize,
    /// 诊断队列最大容量。
    pub max_diagnostics_len: usize,
    /// 事件队列最大容量。
    pub max_events_len: usize,
    /// 事务回滚栈最大容量。
    pub max_rollback_stack_len: usize,
}

impl Default for ModHotReloadPlanDeltaRuntimePolicy {
    fn default() -> Self {
        Self {
            audit_gate_policy: ModHotReloadPlanDeltaAuditGatePolicy::AllowWarningWithPolicy,
            allow_noop_replay: true,
            allow_revision_rollback: false,
            allow_protected_mutation: false,
            allow_cold_restart_downgrade: false,
            approved_protected_mod_ids: BTreeSet::new(),
            approved_protected_stage_ids: BTreeSet::new(),
            required_approval_token: None,
            require_atomic_checkpoint_integrity: true,
            strict_dependency_acyclic_check: true,
            block_persistence_during_pie: true,
            max_history_len: DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_MOD_HOT_RELOAD_PLAN_DELTA_ROLLBACK_STACK_LEN,
        }
    }
}

impl ModHotReloadPlanDeltaRuntimePolicy {
    /// 校验策略合法性。
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaBridgeError> {
        if self.max_history_len == 0 {
            return Err(ModHotReloadPlanDeltaBridgeError::InvalidPolicy(
                String::from("max_history_len must be >= 1"),
            ));
        }
        if self.max_diagnostics_len == 0 {
            return Err(ModHotReloadPlanDeltaBridgeError::InvalidPolicy(
                String::from("max_diagnostics_len must be >= 1"),
            ));
        }
        if self.max_events_len == 0 {
            return Err(ModHotReloadPlanDeltaBridgeError::InvalidPolicy(
                String::from("max_events_len must be >= 1"),
            ));
        }
        if self.max_rollback_stack_len == 0 {
            return Err(ModHotReloadPlanDeltaBridgeError::InvalidPolicy(
                String::from("max_rollback_stack_len must be >= 1"),
            ));
        }
        if let Some(token) = &self.required_approval_token {
            validate_hot_reload_approval_token(token).map_err(|err| {
                ModHotReloadPlanDeltaBridgeError::InvalidPolicy(format!(
                    "invalid required_approval_token: {err}"
                ))
            })?;
        }
        Ok(())
    }

    fn build_preflight_options(
        &self,
        approval_token: Option<&str>,
    ) -> ModHotReloadPlanDeltaPreflightOptions {
        let allow_protected = self.audit_gate_policy
            == ModHotReloadPlanDeltaAuditGatePolicy::AllowAllValidated
            || self.allow_protected_mutation
            || !self.approved_protected_mod_ids.is_empty()
            || !self.approved_protected_stage_ids.is_empty();
        let allow_cold = self.audit_gate_policy
            == ModHotReloadPlanDeltaAuditGatePolicy::AllowAllValidated
            || self.allow_cold_restart_downgrade;
        ModHotReloadPlanDeltaPreflightOptions {
            allow_noop_replay: self.allow_noop_replay,
            allow_revision_rollback: self.allow_revision_rollback,
            allow_protected_downgrade_or_removal: allow_protected,
            allow_cold_restart_downgrade: allow_cold,
            approval_token: approval_token.map(String::from),
            require_atomic_checkpoint_integrity: self.require_atomic_checkpoint_integrity,
            strict_dependency_acyclic_check: self.strict_dependency_acyclic_check,
        }
    }

    fn build_store_approval_options(
        &self,
        approval_token: Option<&str>,
        allow_revision_regression: bool,
    ) -> ModHotReloadPlanDeltaApprovalOptions {
        if self.audit_gate_policy == ModHotReloadPlanDeltaAuditGatePolicy::AllowAllValidated {
            let mut opts = ModHotReloadPlanDeltaApprovalOptions::allow_all();
            opts.allow_revision_regression = allow_revision_regression;
            opts.allow_noop_patch = self.allow_noop_replay;
            if let Some(tok) = approval_token {
                opts.approval_token = Some(tok.to_string());
            }
            return opts;
        }
        ModHotReloadPlanDeltaApprovalOptions {
            allow_protected_mutation: self.allow_protected_mutation,
            allow_cold_restart_downgrade: self.allow_cold_restart_downgrade,
            approved_protected_mod_ids: self.approved_protected_mod_ids.clone(),
            approved_protected_stage_ids: self.approved_protected_stage_ids.clone(),
            approval_token: approval_token.map(String::from),
            required_approval_token: self.required_approval_token.clone(),
            allow_revision_regression,
            allow_noop_patch: self.allow_noop_replay,
        }
    }
}

/// 持久化提交请求参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPersistRequest {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 单调递增序列号（>= 1）。
    pub sequence: u64,
    /// 操作者标识。
    pub author: String,
    /// 变更说明。
    pub reason: String,
    /// 可选审批令牌。
    pub approval_token: Option<String>,
    /// 可选审计备注键值表。
    pub approval_notes: BTreeMap<String, String>,
}

impl ModHotReloadPlanDeltaPersistRequest {
    /// 构造持久化提交请求。
    pub fn new(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            patch_id: patch_id.into(),
            sequence,
            author: author.into(),
            reason: reason.into(),
            approval_token: None,
            approval_notes: BTreeMap::new(),
        }
    }

    /// 附加审批令牌。
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.approval_token = Some(token.into());
        self
    }

    /// 附加一条审计备注。
    pub fn with_approval_note(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.approval_notes.insert(key.into(), value.into());
        self
    }
}

/// 门禁评估决策结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaGateDecision {
    /// 门禁最终判决。
    pub verdict: ModHotReloadPlanDeltaGateVerdict,
    /// 当前生效门禁策略。
    pub policy: ModHotReloadPlanDeltaAuditGatePolicy,
    /// 资产层预检是否通过。
    pub preflight_passed: bool,
    /// 持久化层预检审计判决（如有）。
    pub store_verdict: Option<ModHotReloadPlanDeltaPreflightVerdict>,
    /// 是否触及受保护核心 Mod。
    pub touches_protected_mod: bool,
    /// 是否触及受保护阶段。
    pub touches_protected_stage: bool,
    /// 是否存在 `ColdRestartRequired` 降级。
    pub downgrades_cold_restart: bool,
    /// 是否弱化或关闭了 `require_atomic_checkpoint`。
    pub weakens_atomic_checkpoint: bool,
    /// 是否要求审批令牌。
    pub approval_token_required: bool,
    /// 审批令牌是否被拒绝（缺失、无效或不匹配）。
    pub approval_token_rejected: bool,
    /// 判决理由列表。
    pub reasons: Vec<String>,
}

/// 预检预览输出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPreviewOutcome {
    /// 门禁决策。
    pub gate: ModHotReloadPlanDeltaGateDecision,
    /// 补丁外层 BLAKE3 摘要。
    pub patch_digest_hex: String,
    /// 目标版本号。
    pub target_revision: u64,
    /// 目标快照摘要。
    pub target_digest_hex: String,
    /// 是否为幂等空操作。
    pub idempotent_replay: bool,
    /// 变更操作总数。
    pub total_operations: usize,
    /// 资产层预检诊断报告。
    pub diagnostic_report: ModHotReloadPlanDeltaDiagnosticReport,
}

/// 热切换执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaHotSwapOutcome {
    /// 事务单调 ID。
    pub tx_id: u64,
    /// 逻辑刻。
    pub logical_tick: u64,
    /// 事务状态。
    pub status: ModHotReloadPlanDeltaTxStatus,
    /// 门禁决策。
    pub gate: ModHotReloadPlanDeltaGateDecision,
    /// 切换前版本号。
    pub previous_revision: u64,
    /// 切换后活跃版本号。
    pub active_revision: u64,
    /// 切换前快照摘要。
    pub previous_digest_hex: String,
    /// 切换后活跃快照摘要。
    pub active_digest_hex: String,
    /// 本次应用补丁摘要。
    pub patch_digest_hex: String,
    /// 是否已持久化落盘。
    pub persisted: bool,
    /// 持久化序列号（如有）。
    pub persisted_sequence: Option<u64>,
    /// 持久化审计链哈希（如有）。
    pub persisted_audit_hash: Option<String>,
    /// 事务记录摘要。
    pub tx_digest_hex: String,
}

/// 持久化仓加载结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaStoreLoadOutcome {
    /// 加载模式。
    pub mode: ModHotReloadPlanDeltaStoreLoadMode,
    /// 加载到的最新补丁 ID（空仓为 `None`）。
    pub loaded_patch_id: Option<String>,
    /// 加载到的最新序列号（空仓为 `None`）。
    pub loaded_sequence: Option<u64>,
    /// 加载到的最新审计哈希（空仓为 `None`）。
    pub loaded_audit_hash: Option<String>,
    /// 加载后活跃快照版本号。
    pub active_revision: u64,
    /// 加载后活跃快照摘要。
    pub active_digest_hex: String,
    /// 是否触发了损坏恢复动作。
    pub recovered: bool,
    /// 恢复来源（如有）。
    pub recovery_source: Option<ModHotReloadPlanDeltaPatchRecoverySource>,
    /// 隔离的损坏文件数量。
    pub quarantined_file_count: usize,
    /// 重放的补丁数量。
    pub replayed_patch_count: usize,
}

/// 回滚执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaRollbackOutcome {
    /// 事务 ID。
    pub tx_id: u64,
    /// 逻辑刻。
    pub logical_tick: u64,
    /// 回滚后版本号。
    pub restored_revision: u64,
    /// 回滚后活跃快照摘要。
    pub restored_digest_hex: String,
    /// 若来自持久化仓回滚，对应的源历史序列号。
    pub restored_sequence: Option<u64>,
    /// 若来自持久化仓回滚，对应的源历史补丁 ID。
    pub restored_patch_id: Option<String>,
    /// 逆向补丁或回滚计划摘要。
    pub rollback_digest_hex: String,
    /// 若持久化仓生成了新的回滚快照序列号。
    pub persisted_new_sequence: Option<u64>,
    /// 事务摘要。
    pub tx_digest_hex: String,
}

/// 历史重放执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaReplayOutcome {
    /// 重放起始版本号。
    pub initial_revision: u64,
    /// 重放结束版本号。
    pub final_revision: u64,
    /// 实际重放的补丁数量。
    pub replayed_patches: usize,
    /// 重放的序列号列表。
    pub applied_sequences: Vec<u64>,
    /// 重放的补丁 ID 列表。
    pub applied_patch_ids: Vec<String>,
    /// 重放结束时的审计链头哈希。
    pub head_audit_hash: String,
    /// 重放后活跃快照摘要。
    pub active_digest_hex: String,
}

/// 运行时诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaRuntimeDiagnostic {
    /// 发生时的逻辑刻。
    pub logical_tick: u64,
    /// 级别。
    pub severity: ModHotReloadPlanDeltaDiagnosticSeverity,
    /// 诊断码。
    pub code: ModHotReloadPlanDeltaRuntimeDiagnosticCode,
    /// 关联主体。
    pub subject: String,
    /// 诊断信息。
    pub message: String,
}

/// 运行时事件条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaRuntimeEvent {
    /// 单调递增事件 ID。
    pub event_id: u64,
    /// 发生时的逻辑刻。
    pub logical_tick: u64,
    /// 事件类型。
    pub kind: ModHotReloadPlanDeltaEventKind,
    /// 关联补丁 ID（如有）。
    pub patch_id: Option<String>,
    /// 变更前版本号。
    pub from_revision: u64,
    /// 变更后版本号。
    pub to_revision: u64,
    /// 事件详情。
    pub detail: String,
}

/// 事务历史记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaTxRecord {
    /// 事务 ID。
    pub tx_id: u64,
    /// 逻辑刻。
    pub logical_tick: u64,
    /// 状态。
    pub status: ModHotReloadPlanDeltaTxStatus,
    /// 关联补丁 ID（如有）。
    pub patch_id: Option<String>,
    /// 变更前版本号。
    pub from_revision: u64,
    /// 变更后版本号。
    pub to_revision: u64,
    /// 变更前摘要。
    pub from_digest_hex: String,
    /// 变更后摘要。
    pub to_digest_hex: String,
    /// 补丁摘要。
    pub patch_digest_hex: String,
    /// 持久化序列号（如有）。
    pub persisted_sequence: Option<u64>,
    /// 事务记录摘要。
    pub tx_digest_hex: String,
}

/// 运行时状态摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaStatusSummary {
    /// 工作区 ID。
    pub workspace_id: String,
    /// 热重载计划 ID。
    pub plan_id: String,
    /// 当前活跃版本号。
    pub active_revision: u64,
    /// 当前生效执行策略。
    pub effective_strategy: ModHotReloadExecutionStrategy,
    /// 阶段总数。
    pub stage_count: usize,
    /// 步骤总数。
    pub step_count: usize,
    /// 挂载依赖边总数。
    pub mount_edge_count: usize,
    /// 受保护 Mod 数量。
    pub protected_mod_count: usize,
    /// 受保护阶段数量。
    pub protected_stage_count: usize,
    /// 是否强制要求原子检查点。
    pub require_atomic_checkpoint: bool,
    /// 当前活跃快照摘要。
    pub active_digest_hex: String,
    /// 当前逻辑刻。
    pub logical_tick: u64,
    /// 是否处于 PIE 试玩态。
    pub pie_active: bool,
    /// 当前内存回滚栈深度。
    pub rollback_depth: usize,
    /// 当前事务历史队列长度。
    pub history_len: usize,
    /// 当前诊断队列长度。
    pub diagnostic_count: usize,
    /// 当前事件队列长度。
    pub event_count: usize,
    /// 最近持久化序列号。
    pub last_persisted_sequence: Option<u64>,
    /// 最近持久化审计哈希。
    pub last_audit_hash: Option<String>,
}

/// 可序列化的运行时状态快照（支持规范化 LF RON/JSON 与零额外分配 `*_into`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaRuntimeSnapshot {
    /// 快照协议版本。
    pub schema_version: u32,
    /// 工作区 ID。
    pub workspace_id: String,
    /// 热重载计划 ID。
    pub plan_id: String,
    /// 当前逻辑刻。
    pub logical_tick: u64,
    /// 活跃快照版本号。
    pub active_revision: u64,
    /// 当前生效策略名称。
    pub effective_strategy: String,
    /// 活跃快照 BLAKE3 摘要。
    pub active_digest_hex: String,
    /// 桥接器整体状态哈希。
    pub state_hash_hex: String,
    /// 是否处于 PIE 会话。
    pub pie_active: bool,
    /// 内存回滚栈深度。
    pub rollback_depth: usize,
    /// 最近持久化序列号。
    pub last_persisted_sequence: Option<u64>,
    /// 最近持久化审计链哈希。
    pub last_audit_hash: Option<String>,
    /// 下一个事务 ID。
    pub next_tx_id: u64,
    /// 下一个事件 ID。
    pub next_event_id: u64,
    /// 阶段数量。
    pub stage_count: usize,
    /// 步骤数量。
    pub step_count: usize,
    /// 挂载依赖边数量。
    pub mount_edge_count: usize,
    /// 受保护 Mod ID 有序集合。
    pub protected_mod_ids: BTreeSet<String>,
    /// 受保护阶段 ID 有序集合。
    pub protected_stage_ids: BTreeSet<String>,
    /// 是否要求原子检查点。
    pub require_atomic_checkpoint: bool,
    /// 历史记录数量。
    pub history_len: usize,
    /// 诊断条目数量。
    pub diagnostic_count: usize,
    /// 事件条目数量。
    pub event_count: usize,
    /// 快照自校验 BLAKE3 摘要。
    pub self_digest_hex: String,
}

/// 桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaBridgeError {
    /// 策略配置无效。
    InvalidPolicy(String),
    /// 快照结构或数据非法。
    InvalidSnapshot(String),
    /// 资产层增量补丁错误。
    AssetDelta(ModHotReloadPlanDeltaError),
    /// 持久化层存储错误。
    Store(ModHotReloadPlanDeltaPatchStoreError),
    /// 工作区不匹配。
    WorkspaceMismatch {
        /// 期望工作区 ID。
        expected: String,
        /// 实际工作区 ID。
        actual: String,
    },
    /// 热重载计划 ID 不匹配。
    PlanIdMismatch {
        /// 期望计划 ID。
        expected: String,
        /// 实际计划 ID。
        actual: String,
    },
    /// 门禁硬阻断。
    GateBlocked(ModHotReloadPlanDeltaGateDecision),
    /// 门禁要求审批授权或有效审批令牌。
    GateApprovalRequired(ModHotReloadPlanDeltaGateDecision),
    /// PIE 会话期间禁止持久化落盘。
    PiePersistenceBlocked,
    /// PIE 会话已经处于激活态。
    PieAlreadyActive,
    /// PIE 会话未处于激活态。
    PieNotActive,
    /// 触发故障注入。
    FaultInjected {
        /// 故障阶段名。
        stage: &'static str,
        /// 详情。
        detail: String,
    },
    /// 内存回滚栈为空。
    RollbackStackEmpty,
    /// 持久化仓目标版本未找到。
    StoreTargetNotFound(String),
    /// RON/JSON 编解码失败。
    CodecError(String),
    /// 摘要校验失败。
    DigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
}

impl fmt::Display for ModHotReloadPlanDeltaBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "invalid runtime policy: {msg}"),
            Self::InvalidSnapshot(msg) => write!(f, "invalid hot reload plan snapshot: {msg}"),
            Self::AssetDelta(err) => write!(f, "asset delta error: {err}"),
            Self::Store(err) => write!(f, "delta patch store error: {err}"),
            Self::WorkspaceMismatch { expected, actual } => {
                write!(
                    f,
                    "workspace_id mismatch: expected {expected}, got {actual}"
                )
            }
            Self::PlanIdMismatch { expected, actual } => {
                write!(f, "plan_id mismatch: expected {expected}, got {actual}")
            }
            Self::GateBlocked(decision) => {
                write!(f, "hot swap blocked by audit gate: {:?}", decision.reasons)
            }
            Self::GateApprovalRequired(decision) => write!(
                f,
                "hot swap requires approval or valid token: {:?}",
                decision.reasons
            ),
            Self::PiePersistenceBlocked => {
                write!(f, "persistence is blocked while PIE session is active")
            }
            Self::PieAlreadyActive => write!(f, "PIE session is already active"),
            Self::PieNotActive => write!(f, "PIE session is not active"),
            Self::FaultInjected { stage, detail } => {
                write!(f, "fault injected at stage {stage}: {detail}")
            }
            Self::RollbackStackEmpty => write!(f, "in-memory rollback stack is empty"),
            Self::StoreTargetNotFound(target) => {
                write!(f, "store rollback target not found: {target}")
            }
            Self::CodecError(msg) => write!(f, "runtime snapshot codec error: {msg}"),
            Self::DigestMismatch { expected, actual } => {
                write!(f, "digest mismatch: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for ModHotReloadPlanDeltaBridgeError {}

impl From<ModHotReloadPlanDeltaError> for ModHotReloadPlanDeltaBridgeError {
    fn from(value: ModHotReloadPlanDeltaError) -> Self {
        Self::AssetDelta(value)
    }
}

impl From<ModHotReloadPlanDeltaPatchStoreError> for ModHotReloadPlanDeltaBridgeError {
    fn from(value: ModHotReloadPlanDeltaPatchStoreError) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug, Clone)]
struct RollbackStackEntry {
    tx_id: u64,
    rollback_plan: ModHotReloadPlanDeltaRollbackPlan,
    previous_snapshot: ModHotReloadPlanSnapshot,
    previous_persisted_sequence: Option<u64>,
    previous_audit_hash: Option<String>,
}

#[derive(Debug, Clone)]
struct PieBaselineState {
    active_snapshot: ModHotReloadPlanSnapshot,
    logical_tick: u64,
    next_tx_id: u64,
    next_event_id: u64,
    last_persisted_sequence: Option<u64>,
    last_audit_hash: Option<String>,
    rollback_stack: VecDeque<RollbackStackEntry>,
    history: VecDeque<ModHotReloadPlanDeltaTxRecord>,
    diagnostics: VecDeque<ModHotReloadPlanDeltaRuntimeDiagnostic>,
    events: VecDeque<ModHotReloadPlanDeltaRuntimeEvent>,
}

/// Mod 热重载计划增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct ModHotReloadPlanDeltaPatchRuntimeBridge {
    initial_snapshot: ModHotReloadPlanSnapshot,
    active_snapshot: ModHotReloadPlanSnapshot,
    policy: ModHotReloadPlanDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_event_id: u64,
    last_persisted_sequence: Option<u64>,
    last_audit_hash: Option<String>,
    rollback_stack: VecDeque<RollbackStackEntry>,
    history: VecDeque<ModHotReloadPlanDeltaTxRecord>,
    diagnostics: VecDeque<ModHotReloadPlanDeltaRuntimeDiagnostic>,
    events: VecDeque<ModHotReloadPlanDeltaRuntimeEvent>,
    pie_baseline: Option<PieBaselineState>,
}

impl ModHotReloadPlanDeltaPatchRuntimeBridge {
    /// 以经过完整性校验的初始快照与策略创建桥接器。
    pub fn new(
        initial_snapshot: ModHotReloadPlanSnapshot,
        policy: ModHotReloadPlanDeltaRuntimePolicy,
    ) -> Result<Self, ModHotReloadPlanDeltaBridgeError> {
        policy.validate()?;
        initial_snapshot.validate_integrity()?;
        let initial_rev = initial_snapshot.revision;
        let mut bridge = Self {
            initial_snapshot: initial_snapshot.clone(),
            active_snapshot: initial_snapshot,
            policy,
            logical_tick: 0,
            next_tx_id: 1,
            next_event_id: 1,
            last_persisted_sequence: None,
            last_audit_hash: None,
            rollback_stack: VecDeque::new(),
            history: VecDeque::new(),
            diagnostics: VecDeque::new(),
            events: VecDeque::new(),
            pie_baseline: None,
        };
        bridge.push_event(
            ModHotReloadPlanDeltaEventKind::Initialized,
            None,
            initial_rev,
            initial_rev,
            String::from("runtime bridge initialized"),
        );
        Ok(bridge)
    }

    /// 返回当前策略只读引用。
    pub const fn policy(&self) -> &ModHotReloadPlanDeltaRuntimePolicy {
        &self.policy
    }

    /// 校验并更新运行时策略。
    pub fn set_policy(
        &mut self,
        policy: ModHotReloadPlanDeltaRuntimePolicy,
    ) -> Result<(), ModHotReloadPlanDeltaBridgeError> {
        policy.validate()?;
        self.policy = policy;
        self.trim_bounded_queues();
        Ok(())
    }

    /// 返回初始基线快照。
    pub const fn initial_snapshot(&self) -> &ModHotReloadPlanSnapshot {
        &self.initial_snapshot
    }

    /// 返回当前活跃快照。
    pub const fn active_snapshot(&self) -> &ModHotReloadPlanSnapshot {
        &self.active_snapshot
    }

    /// 返回当前逻辑刻。
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    /// 单调推进逻辑刻。
    pub fn advance_logical_tick(&mut self, delta: u64) -> u64 {
        self.logical_tick = self.logical_tick.saturating_add(delta);
        self.logical_tick
    }

    /// 是否处于 PIE 会话中。
    pub const fn is_pie_active(&self) -> bool {
        self.pie_baseline.is_some()
    }

    /// 当前内存回滚栈深度。
    pub fn rollback_depth(&self) -> usize {
        self.rollback_stack.len()
    }

    /// 最近持久化的序列号。
    pub const fn last_persisted_sequence(&self) -> Option<u64> {
        self.last_persisted_sequence
    }

    /// 最近持久化的审计链哈希。
    pub fn last_audit_hash(&self) -> Option<&str> {
        self.last_audit_hash.as_deref()
    }

    /// 事务历史队列。
    pub const fn history(&self) -> &VecDeque<ModHotReloadPlanDeltaTxRecord> {
        &self.history
    }

    /// 运行时诊断队列。
    pub const fn diagnostics(&self) -> &VecDeque<ModHotReloadPlanDeltaRuntimeDiagnostic> {
        &self.diagnostics
    }

    /// 运行时事件队列。
    pub const fn events(&self) -> &VecDeque<ModHotReloadPlanDeltaRuntimeEvent> {
        &self.events
    }

    /// 进入 PIE 试玩会话并捕获基线，返回进入前的状态哈希。
    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], ModHotReloadPlanDeltaBridgeError> {
        if self.pie_baseline.is_some() {
            return Err(ModHotReloadPlanDeltaBridgeError::PieAlreadyActive);
        }
        let pre_hash = self.state_hash();
        self.capture_pie_snapshot();
        let rev = self.active_snapshot.revision;
        self.push_event(
            ModHotReloadPlanDeltaEventKind::PieEntered,
            None,
            rev,
            rev,
            String::from("entered PIE session"),
        );
        Ok(pre_hash)
    }

    /// 退出 PIE 试玩会话并位级还原基线，返回退出后的状态哈希。
    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], ModHotReloadPlanDeltaBridgeError> {
        if self.pie_baseline.is_none() {
            return Err(ModHotReloadPlanDeltaBridgeError::PieNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.state_hash())
    }

    /// 零副作用预检资产层增量补丁。
    pub fn preview_asset_patch(
        &self,
        patch: &ModHotReloadPlanDeltaPatch,
        approval_token: Option<&str>,
    ) -> Result<ModHotReloadPlanDeltaPreviewOutcome, ModHotReloadPlanDeltaBridgeError> {
        patch.validate_integrity()?;
        self.ensure_workspace_and_plan_match(&patch.workspace_id, &patch.plan_id)?;
        let preflight_opts = self.policy.build_preflight_options(approval_token);
        let report = preflight_mod_hot_reload_plan_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        );
        let gate = self.evaluate_gate(patch, &report, None, approval_token);
        Ok(ModHotReloadPlanDeltaPreviewOutcome {
            gate,
            patch_digest_hex: patch.patch_digest_hex(),
            target_revision: patch.target_revision,
            target_digest_hex: bytes32_to_hex(&patch.target_digest_blake3),
            idempotent_replay: report.idempotent_replay,
            total_operations: patch.stats.total_operations,
            diagnostic_report: report,
        })
    }

    /// 零副作用预检从当前活跃态切换到目标快照的增量补丁。
    pub fn preview_target_snapshot(
        &self,
        target: &ModHotReloadPlanSnapshot,
        approval_token: Option<&str>,
    ) -> Result<ModHotReloadPlanDeltaPreviewOutcome, ModHotReloadPlanDeltaBridgeError> {
        target.validate_integrity()?;
        self.ensure_workspace_and_plan_match(&target.workspace_id, &target.plan_id)?;
        let patch = plan_mod_hot_reload_plan_delta(&self.active_snapshot, target)?;
        self.preview_asset_patch(&patch, approval_token)
    }

    /// 零副作用预检来自持久化仓的补丁快照。
    pub fn preview_store_snapshot(
        &self,
        store_snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
        approval_token: Option<&str>,
    ) -> Result<ModHotReloadPlanDeltaPreviewOutcome, ModHotReloadPlanDeltaBridgeError> {
        store_snapshot.validate()?;
        self.ensure_workspace_and_plan_match(
            &store_snapshot.workspace_id,
            &store_snapshot.plan_id,
        )?;
        let base_persist = asset_snapshot_to_persist_baseline(&self.active_snapshot)?;
        let preview_opts = self
            .policy
            .build_store_approval_options(approval_token, self.policy.allow_revision_rollback);
        // 使用 allow_all 构造目标快照以供完整资产层 diff + 门禁分析，同时保留 store verdict。
        let mut permissive = ModHotReloadPlanDeltaApprovalOptions::allow_all();
        permissive.allow_revision_regression = true;
        permissive.allow_noop_patch = true;
        let target_persist = store_snapshot.apply_to_baseline(&base_persist, &permissive)?;
        let target_asset = persist_baseline_to_asset_snapshot(&target_persist)?;
        let patch = plan_mod_hot_reload_plan_delta(&self.active_snapshot, &target_asset)?;
        let preflight_opts = self.policy.build_preflight_options(approval_token);
        let report = preflight_mod_hot_reload_plan_delta_with_options(
            &self.active_snapshot,
            &patch,
            &preflight_opts,
        );
        let mut gate = self.evaluate_gate(
            &patch,
            &report,
            Some(store_snapshot.preflight_audit.verdict),
            approval_token,
        );
        if let Err(err) = store_snapshot.check_protected_approval(&preview_opts) {
            if gate.verdict == ModHotReloadPlanDeltaGateVerdict::Allow {
                gate.verdict = ModHotReloadPlanDeltaGateVerdict::ApprovalRequired;
            }
            gate.reasons.push(format!("store approval check: {err}"));
        }
        Ok(ModHotReloadPlanDeltaPreviewOutcome {
            gate,
            patch_digest_hex: patch.patch_digest_hex(),
            target_revision: patch.target_revision,
            target_digest_hex: target_asset.snapshot_digest_hex(),
            idempotent_replay: report.idempotent_replay,
            total_operations: patch.stats.total_operations,
            diagnostic_report: report,
        })
    }

    /// 从持久化仓加载最新状态，支持 `Strict` 与 `SafeRecover` 两种策略。
    pub fn load_from_store(
        &mut self,
        store: &ModHotReloadPlanDeltaPatchStore,
        mode: ModHotReloadPlanDeltaStoreLoadMode,
    ) -> Result<ModHotReloadPlanDeltaStoreLoadOutcome, ModHotReloadPlanDeltaBridgeError> {
        let (active_patch_opt, recovered, recovery_source, quarantined_count) = match mode {
            ModHotReloadPlanDeltaStoreLoadMode::Strict => {
                let loaded = store.load_active()?;
                (loaded, false, None, 0)
            }
            ModHotReloadPlanDeltaStoreLoadMode::SafeRecover => {
                let safe = store.load_active_safe()?;
                let had_recovery = safe.recovery.had_recovery_actions();
                let q_count = safe.recovery.quarantined_files.len();
                (safe.snapshot, had_recovery, safe.source, q_count)
            }
        };

        let Some(active_patch) = active_patch_opt else {
            return Ok(ModHotReloadPlanDeltaStoreLoadOutcome {
                mode,
                loaded_patch_id: None,
                loaded_sequence: None,
                loaded_audit_hash: None,
                active_revision: self.active_snapshot.revision,
                active_digest_hex: self.active_snapshot.snapshot_digest_hex(),
                recovered,
                recovery_source,
                quarantined_file_count: quarantined_count,
                replayed_patch_count: 0,
            });
        };

        active_patch.validate()?;
        self.ensure_workspace_and_plan_match(&active_patch.workspace_id, &active_patch.plan_id)?;

        // 先尝试直接增量应用；若当前活跃态早于活跃补丁的基线，则从初始基线按序重放至目标序列。
        let current_baseline = asset_snapshot_to_persist_baseline(&self.active_snapshot)?;
        let current_baseline_digest = current_baseline.compute_digest_hex()?;

        let mut replay_opts = ModHotReloadPlanDeltaApprovalOptions::allow_all();
        replay_opts.allow_revision_regression = true;
        replay_opts.allow_noop_patch = true;

        let (next_asset_snapshot, replayed_count) = if active_patch.target_revision
            == self.active_snapshot.revision
            && active_patch.target_snapshot_blake3_hex == current_baseline_digest
        {
            (self.active_snapshot.clone(), 0)
        } else if active_patch.base_revision == self.active_snapshot.revision
            && active_patch.base_snapshot_blake3_hex == current_baseline_digest
        {
            let next_base = active_patch.apply_to_baseline(&current_baseline, &replay_opts)?;
            (persist_baseline_to_asset_snapshot(&next_base)?, 1)
        } else {
            let initial_base = asset_snapshot_to_persist_baseline(&self.initial_snapshot)?;
            let report = store.replay_history_onto_baseline(
                &initial_base,
                Some(active_patch.sequence),
                &replay_opts,
            )?;
            let target_asset = persist_baseline_to_asset_snapshot(&report.resulting_snapshot)?;
            (target_asset, report.applied_sequences.len())
        };

        next_asset_snapshot.validate_integrity()?;

        let prev_rev = self.active_snapshot.revision;
        let next_rev = next_asset_snapshot.revision;
        let next_digest = next_asset_snapshot.snapshot_digest_hex();
        self.active_snapshot = next_asset_snapshot;
        self.last_persisted_sequence = Some(active_patch.sequence);
        self.last_audit_hash = Some(active_patch.audit_hash.clone());

        if recovered {
            self.push_diagnostic(
                ModHotReloadPlanDeltaDiagnosticSeverity::Warning,
                ModHotReloadPlanDeltaRuntimeDiagnosticCode::StoreLoadRecovered,
                active_patch.patch_id.clone(),
                format!(
                    "recovered store state at sequence {} (quarantined={quarantined_count})",
                    active_patch.sequence
                ),
            );
            self.push_event(
                ModHotReloadPlanDeltaEventKind::StoreRecovered,
                Some(active_patch.patch_id.clone()),
                prev_rev,
                next_rev,
                format!("safe recovered sequence {}", active_patch.sequence),
            );
        } else {
            self.push_event(
                ModHotReloadPlanDeltaEventKind::StoreLoaded,
                Some(active_patch.patch_id.clone()),
                prev_rev,
                next_rev,
                format!("loaded sequence {}", active_patch.sequence),
            );
        }

        Ok(ModHotReloadPlanDeltaStoreLoadOutcome {
            mode,
            loaded_patch_id: Some(active_patch.patch_id),
            loaded_sequence: Some(active_patch.sequence),
            loaded_audit_hash: Some(active_patch.audit_hash),
            active_revision: next_rev,
            active_digest_hex: next_digest,
            recovered,
            recovery_source,
            quarantined_file_count: quarantined_count,
            replayed_patch_count: replayed_count,
        })
    }

    /// 将资产层增量补丁热切换到运行时活跃态，可选原子持久化落盘与 4 阶段故障注入。
    pub fn apply_asset_patch(
        &mut self,
        patch: &ModHotReloadPlanDeltaPatch,
        store: Option<&ModHotReloadPlanDeltaPatchStore>,
        persist_req: Option<&ModHotReloadPlanDeltaPersistRequest>,
        fault: ModHotReloadPlanDeltaHotSwapFault,
    ) -> Result<ModHotReloadPlanDeltaHotSwapOutcome, ModHotReloadPlanDeltaBridgeError> {
        let approval_token = persist_req.and_then(|req| req.approval_token.as_deref());
        let wants_persist = store.is_some() || persist_req.is_some();
        if wants_persist && self.is_pie_active() && self.policy.block_persistence_during_pie {
            self.push_diagnostic(
                ModHotReloadPlanDeltaDiagnosticSeverity::Warning,
                ModHotReloadPlanDeltaRuntimeDiagnosticCode::PiePersistenceBlocked,
                patch.plan_id.clone(),
                String::from("persistence blocked during active PIE session"),
            );
            return Err(ModHotReloadPlanDeltaBridgeError::PiePersistenceBlocked);
        }

        patch.validate_integrity()?;
        self.ensure_workspace_and_plan_match(&patch.workspace_id, &patch.plan_id)?;

        let preflight_opts = self.policy.build_preflight_options(approval_token);
        let report = preflight_mod_hot_reload_plan_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        );
        let gate = self.evaluate_gate(patch, &report, None, approval_token);
        let patch_id_opt = persist_req.map(|r| r.patch_id.clone());

        match gate.verdict {
            ModHotReloadPlanDeltaGateVerdict::Blocked => {
                self.record_gate_rejection(&gate, patch_id_opt.as_deref(), patch);
                return Err(ModHotReloadPlanDeltaBridgeError::GateBlocked(gate));
            }
            ModHotReloadPlanDeltaGateVerdict::ApprovalRequired => {
                self.record_gate_rejection(&gate, patch_id_opt.as_deref(), patch);
                return Err(ModHotReloadPlanDeltaBridgeError::GateApprovalRequired(gate));
            }
            ModHotReloadPlanDeltaGateVerdict::Allow => {}
        }

        // 阶段 1 故障注入：应用前失败（零副作用）
        if matches!(fault, ModHotReloadPlanDeltaHotSwapFault::FailBeforeApply) {
            return Err(self.record_fault(
                "FailBeforeApply",
                patch_id_opt.as_deref(),
                "injected failure before patch application",
            ));
        }

        let (candidate_snapshot, apply_outcome) =
            apply_mod_hot_reload_plan_delta_cloned_with_options(
                &self.active_snapshot,
                patch,
                &preflight_opts,
            )?;
        candidate_snapshot.validate_integrity()?;

        let rollback_plan = if apply_outcome.idempotent_replay {
            None
        } else {
            Some(build_mod_hot_reload_plan_rollback_plan(
                &self.active_snapshot,
                patch,
            )?)
        };

        // 阶段 2 故障注入：内存应用后、落盘前失败（零副作用）
        if matches!(
            fault,
            ModHotReloadPlanDeltaHotSwapFault::FailAfterApplyBeforePersist
        ) {
            return Err(self.record_fault(
                "FailAfterApplyBeforePersist",
                patch_id_opt.as_deref(),
                "injected failure after staged apply and before store persist",
            ));
        }

        // 阶段 3：可选原子落盘（若阶段 4 将注入失败，则需提前决定或确保落盘原子性；
        // 为保证 FailBeforeCommit 同样零磁盘污染与零内存污染，先在落盘前检查或构造快照并校验）
        let store_fault = match fault {
            ModHotReloadPlanDeltaHotSwapFault::FailDuringStorePersist(inner) => inner,
            _ => ModHotReloadPlanDeltaPatchFaultInjection::None,
        };

        let mut prepared_store_snapshot: Option<(
            &ModHotReloadPlanDeltaPatchStore,
            ModHotReloadPlanDeltaPatchSnapshot,
            ModHotReloadPlanDeltaApprovalOptions,
        )> = None;

        if let (Some(target_store), Some(req)) = (store, persist_req) {
            let base_persist = asset_snapshot_to_persist_baseline(&self.active_snapshot)?;
            let target_persist = asset_snapshot_to_persist_baseline(&candidate_snapshot)?;
            let prev_audit_hash = target_store.load_active()?.map(|s| s.audit_hash);
            let store_snap = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
                req.patch_id.clone(),
                req.sequence,
                req.author.clone(),
                req.reason.clone(),
                prev_audit_hash,
                &base_persist,
                &target_persist,
                req.approval_notes.clone(),
            )?;
            let store_opts = self.policy.build_store_approval_options(
                req.approval_token.as_deref(),
                self.policy.allow_revision_rollback,
            );
            store_snap.check_protected_approval(&store_opts)?;
            prepared_store_snapshot = Some((target_store, store_snap, store_opts));
        } else if store.is_some() != persist_req.is_some() {
            return Err(ModHotReloadPlanDeltaBridgeError::InvalidPolicy(
                String::from("store and persist_req must both be Some or both be None"),
            ));
        }

        // 阶段 4 故障注入：提交前失败（在落盘与内存提交前中止，确保磁盘与内存均零污染）
        if matches!(fault, ModHotReloadPlanDeltaHotSwapFault::FailBeforeCommit) {
            return Err(self.record_fault(
                "FailBeforeCommit",
                patch_id_opt.as_deref(),
                "injected failure immediately before atomic commit",
            ));
        }

        let mut persisted = false;
        let mut persisted_sequence = None;
        let mut persisted_audit_hash = None;

        if let Some((target_store, store_snap, store_opts)) = prepared_store_snapshot {
            let save_report = target_store.save_snapshot_with_options_and_fault(
                &store_snap,
                &store_opts,
                store_fault,
            )?;
            persisted = true;
            persisted_sequence = Some(save_report.saved_sequence);
            persisted_audit_hash = Some(save_report.audit_hash);
        }

        // 提交切换活跃态
        let previous_snapshot = self.active_snapshot.clone();
        let previous_revision = previous_snapshot.revision;
        let previous_digest_hex = previous_snapshot.snapshot_digest_hex();
        let active_revision = candidate_snapshot.revision;
        let active_digest_hex = candidate_snapshot.snapshot_digest_hex();
        let patch_digest_hex = patch.patch_digest_hex();

        let tx_id = self.allocate_tx_id();
        let status = if apply_outcome.idempotent_replay {
            ModHotReloadPlanDeltaTxStatus::IdempotentNoop
        } else {
            ModHotReloadPlanDeltaTxStatus::Committed
        };

        if let Some(plan) = rollback_plan {
            let entry = RollbackStackEntry {
                tx_id,
                rollback_plan: plan,
                previous_snapshot,
                previous_persisted_sequence: self.last_persisted_sequence,
                previous_audit_hash: self.last_audit_hash.clone(),
            };
            self.push_rollback_entry(entry);
        }

        self.active_snapshot = candidate_snapshot;
        if let Some(seq) = persisted_sequence {
            self.last_persisted_sequence = Some(seq);
        }
        if let Some(ref hash) = persisted_audit_hash {
            self.last_audit_hash = Some(hash.clone());
        }

        let tx_digest_hex = compute_tx_digest_hex(
            tx_id,
            self.logical_tick,
            status,
            previous_revision,
            active_revision,
            &previous_digest_hex,
            &active_digest_hex,
            &patch_digest_hex,
            persisted_sequence,
        );

        self.push_history(ModHotReloadPlanDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status,
            patch_id: patch_id_opt.clone(),
            from_revision: previous_revision,
            to_revision: active_revision,
            from_digest_hex: previous_digest_hex.clone(),
            to_digest_hex: active_digest_hex.clone(),
            patch_digest_hex: patch_digest_hex.clone(),
            persisted_sequence,
            tx_digest_hex: tx_digest_hex.clone(),
        });

        self.push_diagnostic(
            ModHotReloadPlanDeltaDiagnosticSeverity::Info,
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::PreflightPassed,
            patch.plan_id.clone(),
            format!("hot swap tx#{tx_id} {previous_revision} -> {active_revision}"),
        );
        self.push_event(
            if apply_outcome.idempotent_replay {
                ModHotReloadPlanDeltaEventKind::HotSwapNoop
            } else {
                ModHotReloadPlanDeltaEventKind::HotSwapCommitted
            },
            patch_id_opt,
            previous_revision,
            active_revision,
            format!("tx#{tx_id} persisted={persisted}"),
        );

        Ok(ModHotReloadPlanDeltaHotSwapOutcome {
            tx_id,
            logical_tick: self.logical_tick,
            status,
            gate,
            previous_revision,
            active_revision,
            previous_digest_hex,
            active_digest_hex,
            patch_digest_hex,
            persisted,
            persisted_sequence,
            persisted_audit_hash,
            tx_digest_hex,
        })
    }

    /// 直接基于目标资产层快照自动规划增量补丁并执行热切换。
    pub fn hot_swap_to_target_snapshot(
        &mut self,
        target: &ModHotReloadPlanSnapshot,
        store: Option<&ModHotReloadPlanDeltaPatchStore>,
        persist_req: Option<&ModHotReloadPlanDeltaPersistRequest>,
        fault: ModHotReloadPlanDeltaHotSwapFault,
    ) -> Result<ModHotReloadPlanDeltaHotSwapOutcome, ModHotReloadPlanDeltaBridgeError> {
        target.validate_integrity()?;
        self.ensure_workspace_and_plan_match(&target.workspace_id, &target.plan_id)?;
        let patch = plan_mod_hot_reload_plan_delta(&self.active_snapshot, target)?;
        self.apply_asset_patch(&patch, store, persist_req, fault)
    }

    /// 将持久化仓的单个补丁快照应用到运行时活跃态（不写盘）。
    pub fn apply_store_snapshot(
        &mut self,
        store_snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
        approval_token: Option<&str>,
        fault: ModHotReloadPlanDeltaHotSwapFault,
    ) -> Result<ModHotReloadPlanDeltaHotSwapOutcome, ModHotReloadPlanDeltaBridgeError> {
        store_snapshot.validate()?;
        self.ensure_workspace_and_plan_match(
            &store_snapshot.workspace_id,
            &store_snapshot.plan_id,
        )?;
        let base_persist = asset_snapshot_to_persist_baseline(&self.active_snapshot)?;
        let store_opts = self
            .policy
            .build_store_approval_options(approval_token, self.policy.allow_revision_rollback);
        let target_persist = store_snapshot.apply_to_baseline(&base_persist, &store_opts)?;
        let target_asset = persist_baseline_to_asset_snapshot(&target_persist)?;
        let patch = plan_mod_hot_reload_plan_delta(&self.active_snapshot, &target_asset)?;

        // 借用审批令牌通过预检，但不重复写盘
        let fake_req = approval_token.map(|tok| {
            ModHotReloadPlanDeltaPersistRequest::new(
                store_snapshot.patch_id.clone(),
                store_snapshot.sequence,
                store_snapshot.author.clone(),
                store_snapshot.reason.clone(),
            )
            .with_approval_token(tok)
        });
        let outcome = self.apply_asset_patch_in_memory_only(
            &patch,
            Some(store_snapshot.preflight_audit.verdict),
            fake_req.as_ref().and_then(|r| r.approval_token.as_deref()),
            Some(&store_snapshot.patch_id),
            fault,
        )?;
        self.last_persisted_sequence = Some(store_snapshot.sequence);
        self.last_audit_hash = Some(store_snapshot.audit_hash.clone());
        Ok(outcome)
    }

    /// 回滚最近一次已提交的内存热切换事务。
    pub fn rollback_last_transaction(
        &mut self,
        fault: ModHotReloadPlanDeltaHotSwapFault,
    ) -> Result<ModHotReloadPlanDeltaRollbackOutcome, ModHotReloadPlanDeltaBridgeError> {
        let entry = self
            .rollback_stack
            .back()
            .cloned()
            .ok_or(ModHotReloadPlanDeltaBridgeError::RollbackStackEmpty)?;

        if matches!(fault, ModHotReloadPlanDeltaHotSwapFault::FailBeforeApply) {
            return Err(self.record_fault(
                "FailBeforeApply",
                None,
                "injected failure before rollback execution",
            ));
        }

        let (restored_snapshot, _outcome) = apply_mod_hot_reload_plan_delta_rollback_cloned(
            &self.active_snapshot,
            &entry.rollback_plan,
        )?;
        restored_snapshot.validate_integrity()?;

        if restored_snapshot.snapshot_digest_blake3
            != entry.previous_snapshot.snapshot_digest_blake3
        {
            return Err(ModHotReloadPlanDeltaBridgeError::DigestMismatch {
                expected: entry.previous_snapshot.snapshot_digest_hex(),
                actual: restored_snapshot.snapshot_digest_hex(),
            });
        }

        if matches!(
            fault,
            ModHotReloadPlanDeltaHotSwapFault::FailAfterApplyBeforePersist
                | ModHotReloadPlanDeltaHotSwapFault::FailBeforeCommit
        ) {
            return Err(self.record_fault(
                "FailBeforeCommit",
                None,
                "injected failure before committing rollback",
            ));
        }

        let from_revision = self.active_snapshot.revision;
        let from_digest_hex = self.active_snapshot.snapshot_digest_hex();
        let restored_revision = restored_snapshot.revision;
        let restored_digest_hex = restored_snapshot.snapshot_digest_hex();
        let rollback_digest_hex = entry.rollback_plan.rollback_digest_hex();

        let _ = self.rollback_stack.pop_back();
        self.active_snapshot = restored_snapshot;
        self.last_persisted_sequence = entry.previous_persisted_sequence;
        self.last_audit_hash = entry.previous_audit_hash;

        let tx_id = self.allocate_tx_id();
        let tx_digest_hex = compute_tx_digest_hex(
            tx_id,
            self.logical_tick,
            ModHotReloadPlanDeltaTxStatus::RolledBack,
            from_revision,
            restored_revision,
            &from_digest_hex,
            &restored_digest_hex,
            &rollback_digest_hex,
            self.last_persisted_sequence,
        );

        self.push_history(ModHotReloadPlanDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status: ModHotReloadPlanDeltaTxStatus::RolledBack,
            patch_id: None,
            from_revision,
            to_revision: restored_revision,
            from_digest_hex,
            to_digest_hex: restored_digest_hex.clone(),
            patch_digest_hex: rollback_digest_hex.clone(),
            persisted_sequence: self.last_persisted_sequence,
            tx_digest_hex: tx_digest_hex.clone(),
        });
        self.push_diagnostic(
            ModHotReloadPlanDeltaDiagnosticSeverity::Info,
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::RollbackExecuted,
            self.active_snapshot.plan_id.clone(),
            format!(
                "rolled back tx#{} to revision {restored_revision}",
                entry.tx_id
            ),
        );
        self.push_event(
            ModHotReloadPlanDeltaEventKind::TransactionRolledBack,
            None,
            from_revision,
            restored_revision,
            format!("rolled back tx#{}", entry.tx_id),
        );

        Ok(ModHotReloadPlanDeltaRollbackOutcome {
            tx_id,
            logical_tick: self.logical_tick,
            restored_revision,
            restored_digest_hex,
            restored_sequence: self.last_persisted_sequence,
            restored_patch_id: None,
            rollback_digest_hex,
            persisted_new_sequence: None,
            tx_digest_hex,
        })
    }

    /// 通过持久化仓按目标历史序列号回滚，并同步更新运行时活跃态。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &ModHotReloadPlanDeltaPatchStore,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        approval_token: Option<&str>,
    ) -> Result<ModHotReloadPlanDeltaRollbackOutcome, ModHotReloadPlanDeltaBridgeError> {
        if self.is_pie_active() && self.policy.block_persistence_during_pie {
            return Err(ModHotReloadPlanDeltaBridgeError::PiePersistenceBlocked);
        }

        // 先验证历史重放到 target_sequence 可以还原有效基线
        let initial_base = asset_snapshot_to_persist_baseline(&self.initial_snapshot)?;
        let mut replay_opts = ModHotReloadPlanDeltaApprovalOptions::allow_all();
        replay_opts.allow_revision_regression = true;
        replay_opts.allow_noop_patch = true;
        let replay = store.replay_history_onto_baseline(
            &initial_base,
            Some(target_sequence),
            &replay_opts,
        )?;
        let target_asset = persist_baseline_to_asset_snapshot(&replay.resulting_snapshot)?;
        target_asset.validate_integrity()?;

        let store_opts = self
            .policy
            .build_store_approval_options(approval_token, true);
        let rb_report = store.rollback_to_sequence_with_options(
            target_sequence,
            rollback_patch_id,
            author,
            reason,
            &store_opts,
        )?;

        Ok(self.commit_store_rollback_state(
            target_asset,
            rb_report.restored_from_sequence,
            rb_report.restored_from_patch_id,
            rb_report.new_sequence,
            rb_report.snapshot.audit_hash,
        ))
    }

    /// 通过持久化仓按目标补丁 ID 回滚，并同步更新运行时活跃态。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &ModHotReloadPlanDeltaPatchStore,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        approval_token: Option<&str>,
    ) -> Result<ModHotReloadPlanDeltaRollbackOutcome, ModHotReloadPlanDeltaBridgeError> {
        if self.is_pie_active() && self.policy.block_persistence_during_pie {
            return Err(ModHotReloadPlanDeltaBridgeError::PiePersistenceBlocked);
        }

        let target_hist = store.load_by_patch_id(target_patch_id)?.ok_or_else(|| {
            ModHotReloadPlanDeltaBridgeError::StoreTargetNotFound(target_patch_id.to_string())
        })?;
        let target_sequence = target_hist.sequence;

        let initial_base = asset_snapshot_to_persist_baseline(&self.initial_snapshot)?;
        let mut replay_opts = ModHotReloadPlanDeltaApprovalOptions::allow_all();
        replay_opts.allow_revision_regression = true;
        replay_opts.allow_noop_patch = true;
        let replay = store.replay_history_onto_baseline(
            &initial_base,
            Some(target_sequence),
            &replay_opts,
        )?;
        let target_asset = persist_baseline_to_asset_snapshot(&replay.resulting_snapshot)?;
        target_asset.validate_integrity()?;

        let store_opts = self
            .policy
            .build_store_approval_options(approval_token, true);
        let rb_report = store.rollback_to_patch_id_with_options(
            target_patch_id,
            rollback_patch_id,
            author,
            reason,
            &store_opts,
        )?;

        Ok(self.commit_store_rollback_state(
            target_asset,
            rb_report.restored_from_sequence,
            rb_report.restored_from_patch_id,
            rb_report.new_sequence,
            rb_report.snapshot.audit_hash,
        ))
    }

    /// 验证持久化仓完整审计链并从初始基线确定性重放至指定序列号（或最新序列）。
    pub fn replay_store_history(
        &mut self,
        store: &ModHotReloadPlanDeltaPatchStore,
        up_to_sequence: Option<u64>,
    ) -> Result<ModHotReloadPlanDeltaReplayOutcome, ModHotReloadPlanDeltaBridgeError> {
        let _chain = store.verify_audit_chain()?;
        let initial_base = asset_snapshot_to_persist_baseline(&self.initial_snapshot)?;
        let mut replay_opts = ModHotReloadPlanDeltaApprovalOptions::allow_all();
        replay_opts.allow_revision_regression = true;
        replay_opts.allow_noop_patch = true;
        let report =
            store.replay_history_onto_baseline(&initial_base, up_to_sequence, &replay_opts)?;
        let resulting_asset = persist_baseline_to_asset_snapshot(&report.resulting_snapshot)?;
        resulting_asset.validate_integrity()?;

        let prev_rev = self.active_snapshot.revision;
        let final_rev = resulting_asset.revision;
        let active_digest_hex = resulting_asset.snapshot_digest_hex();
        self.active_snapshot = resulting_asset;
        self.last_persisted_sequence = report.applied_sequences.last().copied();
        self.last_audit_hash = Some(report.head_audit_hash.clone());
        self.rollback_stack.clear();

        self.push_diagnostic(
            ModHotReloadPlanDeltaDiagnosticSeverity::Info,
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::HistoryReplayed,
            self.active_snapshot.plan_id.clone(),
            format!(
                "replayed {} patches ({} -> {final_rev})",
                report.applied_sequences.len(),
                report.initial_revision
            ),
        );
        self.push_event(
            ModHotReloadPlanDeltaEventKind::HistoryReplayed,
            report.applied_patch_ids.last().cloned(),
            prev_rev,
            final_rev,
            format!("replayed {} patches", report.applied_sequences.len()),
        );

        Ok(ModHotReloadPlanDeltaReplayOutcome {
            initial_revision: report.initial_revision,
            final_revision: final_rev,
            replayed_patches: report.applied_sequences.len(),
            applied_sequences: report.applied_sequences,
            applied_patch_ids: report.applied_patch_ids,
            head_audit_hash: report.head_audit_hash,
            active_digest_hex,
        })
    }

    /// 生成运行时状态摘要。
    pub fn status_summary(&self) -> ModHotReloadPlanDeltaStatusSummary {
        let audit = self.active_snapshot.audit_summary();
        ModHotReloadPlanDeltaStatusSummary {
            workspace_id: self.active_snapshot.workspace_id.clone(),
            plan_id: self.active_snapshot.plan_id.clone(),
            active_revision: self.active_snapshot.revision,
            effective_strategy: self.active_snapshot.effective_strategy,
            stage_count: audit.total_stages,
            step_count: audit.total_steps,
            mount_edge_count: audit.total_mount_edges,
            protected_mod_count: audit.protected_mod_set_count,
            protected_stage_count: audit.protected_stage_set_count,
            require_atomic_checkpoint: self
                .active_snapshot
                .checkpoint_policy
                .require_atomic_checkpoint,
            active_digest_hex: audit.snapshot_digest_hex,
            logical_tick: self.logical_tick,
            pie_active: self.is_pie_active(),
            rollback_depth: self.rollback_stack.len(),
            history_len: self.history.len(),
            diagnostic_count: self.diagnostics.len(),
            event_count: self.events.len(),
            last_persisted_sequence: self.last_persisted_sequence,
            last_audit_hash: self.last_audit_hash.clone(),
        }
    }

    /// 捕获可序列化的自校验运行时快照。
    pub fn capture_runtime_snapshot(&self) -> ModHotReloadPlanDeltaRuntimeSnapshot {
        let audit = self.active_snapshot.audit_summary();
        let protected_mod_ids: BTreeSet<String> = self
            .active_snapshot
            .protected_mod_ids
            .iter()
            .map(|id| id.as_str().to_string())
            .collect();
        let mut snap = ModHotReloadPlanDeltaRuntimeSnapshot {
            schema_version: MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SCHEMA_VERSION,
            workspace_id: self.active_snapshot.workspace_id.clone(),
            plan_id: self.active_snapshot.plan_id.clone(),
            logical_tick: self.logical_tick,
            active_revision: self.active_snapshot.revision,
            effective_strategy: self.active_snapshot.effective_strategy.as_str().to_string(),
            active_digest_hex: audit.snapshot_digest_hex,
            state_hash_hex: bytes32_to_hex(&self.state_hash()),
            pie_active: self.is_pie_active(),
            rollback_depth: self.rollback_stack.len(),
            last_persisted_sequence: self.last_persisted_sequence,
            last_audit_hash: self.last_audit_hash.clone(),
            next_tx_id: self.next_tx_id,
            next_event_id: self.next_event_id,
            stage_count: audit.total_stages,
            step_count: audit.total_steps,
            mount_edge_count: audit.total_mount_edges,
            protected_mod_ids,
            protected_stage_ids: self.active_snapshot.protected_stage_ids.clone(),
            require_atomic_checkpoint: self
                .active_snapshot
                .checkpoint_policy
                .require_atomic_checkpoint,
            history_len: self.history.len(),
            diagnostic_count: self.diagnostics.len(),
            event_count: self.events.len(),
            self_digest_hex: String::new(),
        };
        snap.self_digest_hex = snap.compute_self_digest_hex();
        snap
    }

    fn apply_asset_patch_in_memory_only(
        &mut self,
        patch: &ModHotReloadPlanDeltaPatch,
        store_verdict: Option<ModHotReloadPlanDeltaPreflightVerdict>,
        approval_token: Option<&str>,
        patch_id: Option<&str>,
        fault: ModHotReloadPlanDeltaHotSwapFault,
    ) -> Result<ModHotReloadPlanDeltaHotSwapOutcome, ModHotReloadPlanDeltaBridgeError> {
        patch.validate_integrity()?;
        self.ensure_workspace_and_plan_match(&patch.workspace_id, &patch.plan_id)?;

        let preflight_opts = self.policy.build_preflight_options(approval_token);
        let report = preflight_mod_hot_reload_plan_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        );
        let gate = self.evaluate_gate(patch, &report, store_verdict, approval_token);
        match gate.verdict {
            ModHotReloadPlanDeltaGateVerdict::Blocked => {
                self.record_gate_rejection(&gate, patch_id, patch);
                return Err(ModHotReloadPlanDeltaBridgeError::GateBlocked(gate));
            }
            ModHotReloadPlanDeltaGateVerdict::ApprovalRequired => {
                self.record_gate_rejection(&gate, patch_id, patch);
                return Err(ModHotReloadPlanDeltaBridgeError::GateApprovalRequired(gate));
            }
            ModHotReloadPlanDeltaGateVerdict::Allow => {}
        }

        if matches!(fault, ModHotReloadPlanDeltaHotSwapFault::FailBeforeApply) {
            return Err(self.record_fault(
                "FailBeforeApply",
                patch_id,
                "injected failure before patch application",
            ));
        }

        let (candidate_snapshot, apply_outcome) =
            apply_mod_hot_reload_plan_delta_cloned_with_options(
                &self.active_snapshot,
                patch,
                &preflight_opts,
            )?;
        candidate_snapshot.validate_integrity()?;

        let rollback_plan = if apply_outcome.idempotent_replay {
            None
        } else {
            Some(build_mod_hot_reload_plan_rollback_plan(
                &self.active_snapshot,
                patch,
            )?)
        };

        if matches!(
            fault,
            ModHotReloadPlanDeltaHotSwapFault::FailAfterApplyBeforePersist
                | ModHotReloadPlanDeltaHotSwapFault::FailBeforeCommit
        ) {
            return Err(self.record_fault(
                "FailBeforeCommit",
                patch_id,
                "injected failure before in-memory commit",
            ));
        }

        let previous_snapshot = self.active_snapshot.clone();
        let previous_revision = previous_snapshot.revision;
        let previous_digest_hex = previous_snapshot.snapshot_digest_hex();
        let active_revision = candidate_snapshot.revision;
        let active_digest_hex = candidate_snapshot.snapshot_digest_hex();
        let patch_digest_hex = patch.patch_digest_hex();

        let tx_id = self.allocate_tx_id();
        let status = if apply_outcome.idempotent_replay {
            ModHotReloadPlanDeltaTxStatus::IdempotentNoop
        } else {
            ModHotReloadPlanDeltaTxStatus::Committed
        };

        if let Some(plan) = rollback_plan {
            self.push_rollback_entry(RollbackStackEntry {
                tx_id,
                rollback_plan: plan,
                previous_snapshot,
                previous_persisted_sequence: self.last_persisted_sequence,
                previous_audit_hash: self.last_audit_hash.clone(),
            });
        }

        self.active_snapshot = candidate_snapshot;
        let tx_digest_hex = compute_tx_digest_hex(
            tx_id,
            self.logical_tick,
            status,
            previous_revision,
            active_revision,
            &previous_digest_hex,
            &active_digest_hex,
            &patch_digest_hex,
            None,
        );

        self.push_history(ModHotReloadPlanDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status,
            patch_id: patch_id.map(String::from),
            from_revision: previous_revision,
            to_revision: active_revision,
            from_digest_hex: previous_digest_hex.clone(),
            to_digest_hex: active_digest_hex.clone(),
            patch_digest_hex: patch_digest_hex.clone(),
            persisted_sequence: None,
            tx_digest_hex: tx_digest_hex.clone(),
        });
        self.push_event(
            if apply_outcome.idempotent_replay {
                ModHotReloadPlanDeltaEventKind::HotSwapNoop
            } else {
                ModHotReloadPlanDeltaEventKind::HotSwapCommitted
            },
            patch_id.map(String::from),
            previous_revision,
            active_revision,
            format!("tx#{tx_id} in-memory store snapshot apply"),
        );

        Ok(ModHotReloadPlanDeltaHotSwapOutcome {
            tx_id,
            logical_tick: self.logical_tick,
            status,
            gate,
            previous_revision,
            active_revision,
            previous_digest_hex,
            active_digest_hex,
            patch_digest_hex,
            persisted: false,
            persisted_sequence: None,
            persisted_audit_hash: None,
            tx_digest_hex,
        })
    }

    fn commit_store_rollback_state(
        &mut self,
        target_asset: ModHotReloadPlanSnapshot,
        restored_from_sequence: u64,
        restored_from_patch_id: String,
        new_sequence: u64,
        new_audit_hash: String,
    ) -> ModHotReloadPlanDeltaRollbackOutcome {
        let from_revision = self.active_snapshot.revision;
        let from_digest_hex = self.active_snapshot.snapshot_digest_hex();
        let restored_revision = target_asset.revision;
        let restored_digest_hex = target_asset.snapshot_digest_hex();

        self.active_snapshot = target_asset;
        self.last_persisted_sequence = Some(new_sequence);
        self.last_audit_hash = Some(new_audit_hash.clone());
        self.rollback_stack.clear();

        let tx_id = self.allocate_tx_id();
        let tx_digest_hex = compute_tx_digest_hex(
            tx_id,
            self.logical_tick,
            ModHotReloadPlanDeltaTxStatus::RolledBack,
            from_revision,
            restored_revision,
            &from_digest_hex,
            &restored_digest_hex,
            &new_audit_hash,
            Some(new_sequence),
        );

        self.push_history(ModHotReloadPlanDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status: ModHotReloadPlanDeltaTxStatus::RolledBack,
            patch_id: Some(restored_from_patch_id.clone()),
            from_revision,
            to_revision: restored_revision,
            from_digest_hex,
            to_digest_hex: restored_digest_hex.clone(),
            patch_digest_hex: new_audit_hash.clone(),
            persisted_sequence: Some(new_sequence),
            tx_digest_hex: tx_digest_hex.clone(),
        });
        self.push_diagnostic(
            ModHotReloadPlanDeltaDiagnosticSeverity::Info,
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::RollbackExecuted,
            restored_from_patch_id.clone(),
            format!(
                "store rolled back to sequence {restored_from_sequence} (new_seq={new_sequence})"
            ),
        );
        self.push_event(
            ModHotReloadPlanDeltaEventKind::StoreRolledBack,
            Some(restored_from_patch_id.clone()),
            from_revision,
            restored_revision,
            format!("restored_seq={restored_from_sequence}, new_seq={new_sequence}"),
        );

        ModHotReloadPlanDeltaRollbackOutcome {
            tx_id,
            logical_tick: self.logical_tick,
            restored_revision,
            restored_digest_hex,
            restored_sequence: Some(restored_from_sequence),
            restored_patch_id: Some(restored_from_patch_id),
            rollback_digest_hex: new_audit_hash,
            persisted_new_sequence: Some(new_sequence),
            tx_digest_hex,
        }
    }

    fn evaluate_gate(
        &self,
        patch: &ModHotReloadPlanDeltaPatch,
        report: &ModHotReloadPlanDeltaDiagnosticReport,
        store_verdict: Option<ModHotReloadPlanDeltaPreflightVerdict>,
        approval_token: Option<&str>,
    ) -> ModHotReloadPlanDeltaGateDecision {
        let mut reasons = Vec::new();
        let mut touches_protected_mod = false;
        let mut touches_protected_stage = false;
        let mut downgrades_cold_restart = false;
        let mut weakens_atomic_checkpoint = false;

        // 1. 检测是否降级 ColdRestartRequired
        if let Some(sd) = &patch.strategy_delta
            && sd.before.requires_cold_restart()
            && !sd.after.requires_cold_restart()
        {
            downgrades_cold_restart = true;
        }
        for delta in &patch.stage_deltas {
            if let (Some(before), Some(after)) = (&delta.before, &delta.after)
                && before.strategy.requires_cold_restart()
                && !after.strategy.requires_cold_restart()
            {
                downgrades_cold_restart = true;
            }
            if delta.op == ModHotReloadPlanDeltaOpKind::Remove
                && delta
                    .before
                    .as_ref()
                    .is_some_and(|s| s.strategy.requires_cold_restart())
            {
                downgrades_cold_restart = true;
            }
        }

        // 2. 检测是否弱化原子检查点策略
        if let Some(cp) = &patch.checkpoint_policy_delta
            && cp.before.require_atomic_checkpoint
            && !cp.after.require_atomic_checkpoint
        {
            weakens_atomic_checkpoint = true;
        }
        for delta in &patch.stage_deltas {
            if let (Some(before), Some(after)) = (&delta.before, &delta.after)
                && before.atomic_checkpoint_barrier
                && !after.atomic_checkpoint_barrier
            {
                weakens_atomic_checkpoint = true;
            }
        }

        // 3. 检测是否触及受保护核心 Mod 或受保护阶段
        let mut touched_protected_mods = BTreeSet::new();
        let mut touched_protected_stages = BTreeSet::new();

        for pm in &patch.protected_mod_deltas {
            if pm.op == ModHotReloadPlanDeltaOpKind::Remove {
                touches_protected_mod = true;
                touched_protected_mods.insert(pm.mod_id.as_str().to_string());
            }
        }
        for ps in &patch.protected_stage_deltas {
            if ps.op == ModHotReloadPlanDeltaOpKind::Remove {
                touches_protected_stage = true;
                touched_protected_stages.insert(ps.stage_id.clone());
            }
        }
        for delta in &patch.stage_deltas {
            let is_stage_protected = self
                .active_snapshot
                .protected_stage_ids
                .contains(&delta.stage_id)
                || delta.before.as_ref().is_some_and(|s| s.protected);
            if is_stage_protected {
                touches_protected_stage = true;
                touched_protected_stages.insert(delta.stage_id.clone());
            }
            if let Some(before) = &delta.before {
                for step in before.steps.values() {
                    if step.protected
                        || self
                            .active_snapshot
                            .protected_mod_ids
                            .contains(&step.mod_id)
                    {
                        let changed = delta
                            .after
                            .as_ref()
                            .and_then(|s| s.steps.get(&step.step_id))
                            != Some(step);
                        if changed {
                            touches_protected_mod = true;
                            touched_protected_mods.insert(step.mod_id.as_str().to_string());
                        }
                    }
                }
            }
        }
        for edge in &patch.mount_edge_deltas {
            if let Some(before) = &edge.before {
                if self
                    .active_snapshot
                    .protected_mod_ids
                    .contains(&before.source_mod_id)
                {
                    touches_protected_mod = true;
                    touched_protected_mods.insert(before.source_mod_id.as_str().to_string());
                }
                if self
                    .active_snapshot
                    .protected_mod_ids
                    .contains(&before.target_mod_id)
                {
                    touches_protected_mod = true;
                    touched_protected_mods.insert(before.target_mod_id.as_str().to_string());
                }
            }
        }

        // 4. 硬错误（DAG 环、悬空依赖、摘要/版本/结构错误等）直接 Blocked；
        //    受保护区/冷重启降级/原子检查点/审批令牌类诊断则交由下方策略与令牌门禁统一裁决。
        let mut hard_blocked = false;
        for diag in &report.diagnostics {
            if matches!(
                diag.code,
                ModHotReloadPlanDeltaDiagnosticCode::StepDependencyCycleDetected
                    | ModHotReloadPlanDeltaDiagnosticCode::DanglingStepDependencyReference
                    | ModHotReloadPlanDeltaDiagnosticCode::SnapshotDigestTampered
                    | ModHotReloadPlanDeltaDiagnosticCode::PayloadDigestTampered
                    | ModHotReloadPlanDeltaDiagnosticCode::PatchDigestTampered
                    | ModHotReloadPlanDeltaDiagnosticCode::BaselineDigestDrift
                    | ModHotReloadPlanDeltaDiagnosticCode::TargetDigestMismatch
                    | ModHotReloadPlanDeltaDiagnosticCode::WorkspaceIdMismatch
                    | ModHotReloadPlanDeltaDiagnosticCode::PlanIdMismatch
                    | ModHotReloadPlanDeltaDiagnosticCode::SchemaVersionMismatch
                    | ModHotReloadPlanDeltaDiagnosticCode::RevisionConflict
                    | ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch
                    | ModHotReloadPlanDeltaDiagnosticCode::PatchIntegrityInvalid
            ) {
                hard_blocked = true;
                reasons.push(format!("{}: {}", diag.code.as_str(), diag.message));
            }
        }

        if hard_blocked {
            return ModHotReloadPlanDeltaGateDecision {
                verdict: ModHotReloadPlanDeltaGateVerdict::Blocked,
                policy: self.policy.audit_gate_policy,
                preflight_passed: report.passed,
                store_verdict,
                touches_protected_mod,
                touches_protected_stage,
                downgrades_cold_restart,
                weakens_atomic_checkpoint,
                approval_token_required: false,
                approval_token_rejected: false,
                reasons,
            };
        }

        if self.policy.audit_gate_policy == ModHotReloadPlanDeltaAuditGatePolicy::AllowAllValidated
        {
            return ModHotReloadPlanDeltaGateDecision {
                verdict: ModHotReloadPlanDeltaGateVerdict::Allow,
                policy: self.policy.audit_gate_policy,
                preflight_passed: report.passed,
                store_verdict,
                touches_protected_mod,
                touches_protected_stage,
                downgrades_cold_restart,
                weakens_atomic_checkpoint,
                approval_token_required: false,
                approval_token_rejected: false,
                reasons,
            };
        }

        let sensitive = touches_protected_mod
            || touches_protected_stage
            || downgrades_cold_restart
            || weakens_atomic_checkpoint;
        let requires_token = sensitive
            || (self.policy.require_atomic_checkpoint_integrity
                && self
                    .active_snapshot
                    .checkpoint_policy
                    .require_atomic_checkpoint
                && self.policy.required_approval_token.is_some());

        // StrictApprovedOnly 直接阻断一切敏感变更或降级
        if self.policy.audit_gate_policy == ModHotReloadPlanDeltaAuditGatePolicy::StrictApprovedOnly
        {
            if sensitive {
                if touches_protected_mod {
                    reasons.push(String::from("strict gate blocks protected mod mutation"));
                }
                if touches_protected_stage {
                    reasons.push(String::from("strict gate blocks protected stage mutation"));
                }
                if downgrades_cold_restart {
                    reasons.push(String::from(
                        "strict gate blocks ColdRestartRequired downgrade",
                    ));
                }
                if weakens_atomic_checkpoint {
                    reasons.push(String::from(
                        "strict gate blocks atomic checkpoint weakening",
                    ));
                }
                return ModHotReloadPlanDeltaGateDecision {
                    verdict: ModHotReloadPlanDeltaGateVerdict::Blocked,
                    policy: self.policy.audit_gate_policy,
                    preflight_passed: report.passed,
                    store_verdict,
                    touches_protected_mod,
                    touches_protected_stage,
                    downgrades_cold_restart,
                    weakens_atomic_checkpoint,
                    approval_token_required: false,
                    approval_token_rejected: false,
                    reasons,
                };
            }
            if store_verdict == Some(ModHotReloadPlanDeltaPreflightVerdict::Blocked) {
                reasons.push(String::from("store preflight audit verdict is Blocked"));
                return ModHotReloadPlanDeltaGateDecision {
                    verdict: ModHotReloadPlanDeltaGateVerdict::Blocked,
                    policy: self.policy.audit_gate_policy,
                    preflight_passed: report.passed,
                    store_verdict,
                    touches_protected_mod,
                    touches_protected_stage,
                    downgrades_cold_restart,
                    weakens_atomic_checkpoint,
                    approval_token_required: false,
                    approval_token_rejected: false,
                    reasons,
                };
            }
        }

        // AllowWarningWithPolicy: 逐项校验策略授权与审批令牌
        let mut approval_missing = false;
        let mut token_rejected = false;

        if downgrades_cold_restart && !self.policy.allow_cold_restart_downgrade {
            approval_missing = true;
            reasons.push(String::from(
                "ColdRestartRequired downgrade requires policy.allow_cold_restart_downgrade",
            ));
        }
        if weakens_atomic_checkpoint
            && self.policy.require_atomic_checkpoint_integrity
            && !self.policy.allow_protected_mutation
        {
            approval_missing = true;
            reasons.push(String::from(
                "weakening require_atomic_checkpoint requires allow_protected_mutation",
            ));
        }
        if touches_protected_mod && !self.policy.allow_protected_mutation {
            let unapproved: Vec<&String> = touched_protected_mods
                .iter()
                .filter(|id| !self.policy.approved_protected_mod_ids.contains(*id))
                .collect();
            if !unapproved.is_empty() {
                approval_missing = true;
                reasons.push(format!("unapproved protected mods: {unapproved:?}"));
            }
        }
        if touches_protected_stage && !self.policy.allow_protected_mutation {
            let unapproved: Vec<&String> = touched_protected_stages
                .iter()
                .filter(|id| !self.policy.approved_protected_stage_ids.contains(*id))
                .collect();
            if !unapproved.is_empty() {
                approval_missing = true;
                reasons.push(format!("unapproved protected stages: {unapproved:?}"));
            }
        }

        if requires_token {
            match (
                approval_token,
                self.policy.required_approval_token.as_deref(),
            ) {
                (None, _) => {
                    token_rejected = true;
                    reasons.push(String::from("approval_token is required but missing"));
                }
                (Some(tok), expected_opt) => {
                    if let Err(err) = validate_hot_reload_approval_token(tok) {
                        token_rejected = true;
                        reasons.push(format!("invalid approval_token: {err}"));
                    } else if let Some(expected) = expected_opt
                        && tok != expected
                    {
                        token_rejected = true;
                        reasons.push(String::from("approval_token does not match required token"));
                    }
                }
            }
        }

        let verdict = if approval_missing || token_rejected {
            ModHotReloadPlanDeltaGateVerdict::ApprovalRequired
        } else {
            ModHotReloadPlanDeltaGateVerdict::Allow
        };

        ModHotReloadPlanDeltaGateDecision {
            verdict,
            policy: self.policy.audit_gate_policy,
            preflight_passed: report.passed,
            store_verdict,
            touches_protected_mod,
            touches_protected_stage,
            downgrades_cold_restart,
            weakens_atomic_checkpoint,
            approval_token_required: requires_token,
            approval_token_rejected: token_rejected,
            reasons,
        }
    }

    fn record_gate_rejection(
        &mut self,
        gate: &ModHotReloadPlanDeltaGateDecision,
        patch_id: Option<&str>,
        patch: &ModHotReloadPlanDeltaPatch,
    ) {
        let code = if gate.approval_token_rejected {
            if gate.reasons.iter().any(|r| r.contains("missing")) {
                ModHotReloadPlanDeltaRuntimeDiagnosticCode::ApprovalTokenMissing
            } else {
                ModHotReloadPlanDeltaRuntimeDiagnosticCode::ApprovalTokenMismatch
            }
        } else if gate.downgrades_cold_restart {
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::ColdRestartDowngrade
        } else if gate.weakens_atomic_checkpoint {
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::AtomicCheckpointDegraded
        } else if gate.touches_protected_mod {
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::ProtectedModMutation
        } else if gate.touches_protected_stage {
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::ProtectedStageMutation
        } else if !gate.preflight_passed {
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::PreflightBlocked
        } else {
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::AuditGateBlocked
        };
        self.push_diagnostic(
            ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            code,
            patch.plan_id.clone(),
            gate.reasons.join("; "),
        );
        self.push_event(
            ModHotReloadPlanDeltaEventKind::HotSwapRejected,
            patch_id.map(String::from),
            self.active_snapshot.revision,
            self.active_snapshot.revision,
            format!(
                "gate={} reasons={}",
                gate.verdict.as_str(),
                gate.reasons.len()
            ),
        );
    }

    fn record_fault(
        &mut self,
        stage: &'static str,
        patch_id: Option<&str>,
        detail: &str,
    ) -> ModHotReloadPlanDeltaBridgeError {
        self.push_diagnostic(
            ModHotReloadPlanDeltaDiagnosticSeverity::Error,
            ModHotReloadPlanDeltaRuntimeDiagnosticCode::FaultInjected,
            stage.to_string(),
            detail.to_string(),
        );
        self.push_event(
            ModHotReloadPlanDeltaEventKind::HotSwapFaultRolledBack,
            patch_id.map(String::from),
            self.active_snapshot.revision,
            self.active_snapshot.revision,
            format!("fault injected at {stage}"),
        );
        ModHotReloadPlanDeltaBridgeError::FaultInjected {
            stage,
            detail: detail.to_string(),
        }
    }

    fn ensure_workspace_and_plan_match(
        &self,
        workspace_id: &str,
        plan_id: &str,
    ) -> Result<(), ModHotReloadPlanDeltaBridgeError> {
        if workspace_id != self.active_snapshot.workspace_id {
            return Err(ModHotReloadPlanDeltaBridgeError::WorkspaceMismatch {
                expected: self.active_snapshot.workspace_id.clone(),
                actual: workspace_id.to_string(),
            });
        }
        if plan_id != self.active_snapshot.plan_id {
            return Err(ModHotReloadPlanDeltaBridgeError::PlanIdMismatch {
                expected: self.active_snapshot.plan_id.clone(),
                actual: plan_id.to_string(),
            });
        }
        Ok(())
    }

    fn allocate_tx_id(&mut self) -> u64 {
        let id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        id
    }

    fn push_rollback_entry(&mut self, entry: RollbackStackEntry) {
        while self.rollback_stack.len() >= self.policy.max_rollback_stack_len {
            let _ = self.rollback_stack.pop_front();
        }
        self.rollback_stack.push_back(entry);
    }

    fn push_history(&mut self, record: ModHotReloadPlanDeltaTxRecord) {
        while self.history.len() >= self.policy.max_history_len {
            let _ = self.history.pop_front();
        }
        self.history.push_back(record);
    }

    fn push_diagnostic(
        &mut self,
        severity: ModHotReloadPlanDeltaDiagnosticSeverity,
        code: ModHotReloadPlanDeltaRuntimeDiagnosticCode,
        subject: String,
        message: String,
    ) {
        while self.diagnostics.len() >= self.policy.max_diagnostics_len {
            let _ = self.diagnostics.pop_front();
        }
        self.diagnostics
            .push_back(ModHotReloadPlanDeltaRuntimeDiagnostic {
                logical_tick: self.logical_tick,
                severity,
                code,
                subject,
                message,
            });
    }

    fn push_event(
        &mut self,
        kind: ModHotReloadPlanDeltaEventKind,
        patch_id: Option<String>,
        from_revision: u64,
        to_revision: u64,
        detail: String,
    ) {
        let event_id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        while self.events.len() >= self.policy.max_events_len {
            let _ = self.events.pop_front();
        }
        self.events.push_back(ModHotReloadPlanDeltaRuntimeEvent {
            event_id,
            logical_tick: self.logical_tick,
            kind,
            patch_id,
            from_revision,
            to_revision,
            detail,
        });
    }

    fn trim_bounded_queues(&mut self) {
        while self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let _ = self.rollback_stack.pop_front();
        }
        while self.history.len() > self.policy.max_history_len {
            let _ = self.history.pop_front();
        }
        while self.diagnostics.len() > self.policy.max_diagnostics_len {
            let _ = self.diagnostics.pop_front();
        }
        while self.events.len() > self.policy.max_events_len {
            let _ = self.events.pop_front();
        }
    }
}

impl PieParticipant for ModHotReloadPlanDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_baseline = Some(PieBaselineState {
            active_snapshot: self.active_snapshot.clone(),
            logical_tick: self.logical_tick,
            next_tx_id: self.next_tx_id,
            next_event_id: self.next_event_id,
            last_persisted_sequence: self.last_persisted_sequence,
            last_audit_hash: self.last_audit_hash.clone(),
            rollback_stack: self.rollback_stack.clone(),
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            events: self.events.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.rollback_stack.clear();
        self.diagnostics.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(base) = self.pie_baseline.take() {
            self.active_snapshot = base.active_snapshot;
            self.logical_tick = base.logical_tick;
            self.next_tx_id = base.next_tx_id;
            self.next_event_id = base.next_event_id;
            self.last_persisted_sequence = base.last_persisted_sequence;
            self.last_audit_hash = base.last_audit_hash;
            self.rollback_stack = base.rollback_stack;
            self.history = base.history;
            self.diagnostics = base.diagnostics;
            self.events = base.events;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.active_snapshot.workspace_id);
        hash_str(&mut hasher, &self.active_snapshot.plan_id);
        hasher.write_bytes(&self.active_snapshot.revision.to_le_bytes());
        hasher.write_bytes(&self.active_snapshot.snapshot_digest_blake3);
        hasher.write_bytes(&self.logical_tick.to_le_bytes());
        hasher.write_bytes(&self.next_tx_id.to_le_bytes());
        hasher.write_bytes(&self.next_event_id.to_le_bytes());
        hasher.write_bytes(&[u8::from(self.is_pie_active())]);
        hash_opt_u64(&mut hasher, self.last_persisted_sequence);
        hash_opt_str(&mut hasher, self.last_audit_hash.as_deref());
        hasher.write_bytes(&(self.rollback_stack.len() as u64).to_le_bytes());
        for entry in &self.rollback_stack {
            hasher.write_bytes(&entry.tx_id.to_le_bytes());
            hasher.write_bytes(&entry.rollback_plan.rollback_digest_blake3);
        }
        hasher.write_bytes(&(self.history.len() as u64).to_le_bytes());
        for rec in &self.history {
            hasher.write_bytes(&rec.tx_id.to_le_bytes());
            hash_str(&mut hasher, &rec.tx_digest_hex);
        }
        hasher.write_bytes(&(self.diagnostics.len() as u64).to_le_bytes());
        for diag in &self.diagnostics {
            hasher.write_bytes(&diag.logical_tick.to_le_bytes());
            hash_str(&mut hasher, diag.severity.as_str());
            hash_str(&mut hasher, diag.code.as_str());
            hash_str(&mut hasher, &diag.subject);
            hash_str(&mut hasher, &diag.message);
        }
        hasher.write_bytes(&(self.events.len() as u64).to_le_bytes());
        for ev in &self.events {
            hasher.write_bytes(&ev.event_id.to_le_bytes());
            hasher.write_bytes(&ev.logical_tick.to_le_bytes());
            hash_str(&mut hasher, ev.kind.as_str());
            hash_opt_str(&mut hasher, ev.patch_id.as_deref());
            hasher.write_bytes(&ev.from_revision.to_le_bytes());
            hasher.write_bytes(&ev.to_revision.to_le_bytes());
            hash_str(&mut hasher, &ev.detail);
        }
        hasher.finalize()
    }
}

// ============================================================================
// 资产层 <-> 持久化层双向确定性转换
// ============================================================================

fn asset_strategy_to_persist(
    s: ModHotReloadExecutionStrategy,
) -> ModHotReloadPlanExecutionStrategy {
    match s {
        ModHotReloadExecutionStrategy::HotSwap => ModHotReloadPlanExecutionStrategy::HotSwap,
        ModHotReloadExecutionStrategy::StageRestart => {
            ModHotReloadPlanExecutionStrategy::StageRestart
        }
        ModHotReloadExecutionStrategy::ColdRestartRequired => {
            ModHotReloadPlanExecutionStrategy::ColdRestartRequired
        }
    }
}

fn persist_strategy_to_asset(
    s: ModHotReloadPlanExecutionStrategy,
) -> ModHotReloadExecutionStrategy {
    match s {
        ModHotReloadPlanExecutionStrategy::HotSwap => ModHotReloadExecutionStrategy::HotSwap,
        ModHotReloadPlanExecutionStrategy::StageRestart => {
            ModHotReloadExecutionStrategy::StageRestart
        }
        ModHotReloadPlanExecutionStrategy::ColdRestartRequired => {
            ModHotReloadExecutionStrategy::ColdRestartRequired
        }
    }
}

fn asset_phase_to_persist(p: ModHotReloadStagePhase) -> ModHotReloadPlanStagePhase {
    match p {
        ModHotReloadStagePhase::PreValidate => ModHotReloadPlanStagePhase::PreValidate,
        ModHotReloadStagePhase::AssetInvalidate => ModHotReloadPlanStagePhase::AssetInvalidate,
        ModHotReloadStagePhase::ModRemount => ModHotReloadPlanStagePhase::ModRemount,
        ModHotReloadStagePhase::ScriptRebind => ModHotReloadPlanStagePhase::ScriptRebind,
        ModHotReloadStagePhase::PostCommit => ModHotReloadPlanStagePhase::PostCommit,
    }
}

fn persist_phase_to_asset(p: ModHotReloadPlanStagePhase) -> ModHotReloadStagePhase {
    match p {
        ModHotReloadPlanStagePhase::PreValidate => ModHotReloadStagePhase::PreValidate,
        ModHotReloadPlanStagePhase::AssetInvalidate => ModHotReloadStagePhase::AssetInvalidate,
        ModHotReloadPlanStagePhase::ModRemount => ModHotReloadStagePhase::ModRemount,
        ModHotReloadPlanStagePhase::ScriptRebind => ModHotReloadStagePhase::ScriptRebind,
        ModHotReloadPlanStagePhase::PostCommit => ModHotReloadStagePhase::PostCommit,
    }
}

fn asset_step_kind_to_persist(k: ModHotReloadStepKind) -> ModHotReloadPlanStepKind {
    match k {
        ModHotReloadStepKind::InvalidateAssets => ModHotReloadPlanStepKind::InvalidateAssets,
        ModHotReloadStepKind::ReloadConfigPatch => ModHotReloadPlanStepKind::ReloadConfigPatch,
        ModHotReloadStepKind::RemountModLayer => ModHotReloadPlanStepKind::RemountModLayer,
        ModHotReloadStepKind::RebindDependents => ModHotReloadPlanStepKind::RebindDependents,
        ModHotReloadStepKind::VerifyCheckpoint => ModHotReloadPlanStepKind::VerifyCheckpoint,
        ModHotReloadStepKind::ColdRestartBarrier => ModHotReloadPlanStepKind::ColdRestartBarrier,
    }
}

fn persist_step_kind_to_asset(k: ModHotReloadPlanStepKind) -> ModHotReloadStepKind {
    match k {
        ModHotReloadPlanStepKind::InvalidateAssets => ModHotReloadStepKind::InvalidateAssets,
        ModHotReloadPlanStepKind::ReloadConfigPatch => ModHotReloadStepKind::ReloadConfigPatch,
        ModHotReloadPlanStepKind::RemountModLayer => ModHotReloadStepKind::RemountModLayer,
        ModHotReloadPlanStepKind::RebindDependents => ModHotReloadStepKind::RebindDependents,
        ModHotReloadPlanStepKind::VerifyCheckpoint => ModHotReloadStepKind::VerifyCheckpoint,
        ModHotReloadPlanStepKind::ColdRestartBarrier => ModHotReloadStepKind::ColdRestartBarrier,
    }
}

fn asset_snapshot_to_persist_baseline(
    snap: &ModHotReloadPlanSnapshot,
) -> Result<ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanDeltaBridgeError> {
    let mut stages = BTreeMap::new();
    for (stage_id, stage) in &snap.stages {
        let mut steps = BTreeMap::new();
        for (step_id, step) in &stage.steps {
            steps.insert(
                step_id.clone(),
                ModHotReloadPlanStepSpec {
                    step_id: step.step_id.clone(),
                    stage_id: step.stage_id.clone(),
                    mod_id: step.mod_id.as_str().to_string(),
                    kind: asset_step_kind_to_persist(step.kind),
                    strategy: asset_strategy_to_persist(step.strategy),
                    depends_on_steps: step.depends_on_steps.clone(),
                    asset_paths: step.asset_paths.clone(),
                    rollback_checkpoint_required: step.rollback_checkpoint_required,
                    protected: step.protected,
                    tags: step.tags.clone(),
                    metadata: step.metadata.clone(),
                },
            );
        }
        stages.insert(
            stage_id.clone(),
            ModHotReloadPlanStageSpec {
                stage_id: stage.stage_id.clone(),
                phase: asset_phase_to_persist(stage.phase),
                order_index: stage.order_index,
                strategy: asset_strategy_to_persist(stage.strategy),
                atomic_checkpoint_barrier: stage.atomic_checkpoint_barrier,
                protected: stage.protected,
                steps,
                tags: stage.tags.clone(),
                metadata: stage.metadata.clone(),
            },
        );
    }

    let mut mount_edges = BTreeMap::new();
    for (edge_id, edge) in &snap.mount_edges {
        mount_edges.insert(
            edge_id.clone(),
            ModHotReloadPlanMountEdge {
                edge_id: edge.edge_id.clone(),
                source_mod_id: edge.source_mod_id.as_str().to_string(),
                target_mod_id: edge.target_mod_id.as_str().to_string(),
                mount_id: edge.mount_id.clone(),
                asset_path: edge.asset_path.clone(),
                hard_dependency: edge.hard_dependency,
            },
        );
    }

    let checkpoint_policy = ModHotReloadPlanCheckpointPolicy {
        require_atomic_checkpoint: snap.checkpoint_policy.require_atomic_checkpoint,
        baseline_load_plan_digest_hex: snap.checkpoint_policy.baseline_load_plan_digest_hex.clone(),
        baseline_overlay_digest_hex: snap.checkpoint_policy.baseline_overlay_digest_hex.clone(),
        expected_checkpoint_digest_hex: snap
            .checkpoint_policy
            .expected_checkpoint_digest_hex
            .clone(),
        guarded_mod_ids: snap
            .checkpoint_policy
            .guarded_mod_ids
            .iter()
            .map(|id| id.as_str().to_string())
            .collect(),
        rollback_asset_digests: snap.checkpoint_policy.rollback_asset_digests.clone(),
    };

    let baseline = ModHotReloadPlanBaselineSnapshot {
        workspace_id: snap.workspace_id.clone(),
        plan_id: snap.plan_id.clone(),
        revision: snap.revision,
        effective_strategy: asset_strategy_to_persist(snap.effective_strategy),
        stages,
        mount_edges,
        checkpoint_policy,
        protected_mod_ids: snap
            .protected_mod_ids
            .iter()
            .map(|id| id.as_str().to_string())
            .collect(),
        protected_stage_ids: snap.protected_stage_ids.clone(),
    };
    baseline.validate()?;
    Ok(baseline)
}

fn persist_baseline_to_asset_snapshot(
    base: &ModHotReloadPlanBaselineSnapshot,
) -> Result<ModHotReloadPlanSnapshot, ModHotReloadPlanDeltaBridgeError> {
    base.validate()?;
    let parse_mod_id = |raw: &str| -> Result<ModId, ModHotReloadPlanDeltaBridgeError> {
        ModId::parse(raw).map_err(|err| {
            ModHotReloadPlanDeltaBridgeError::InvalidSnapshot(format!(
                "invalid mod_id `{raw}` in persisted baseline: {err}"
            ))
        })
    };

    let mut guarded_mod_ids = BTreeSet::new();
    for raw in &base.checkpoint_policy.guarded_mod_ids {
        guarded_mod_ids.insert(parse_mod_id(raw)?);
    }
    let checkpoint_policy = ModHotReloadCheckpointPolicy {
        require_atomic_checkpoint: base.checkpoint_policy.require_atomic_checkpoint,
        baseline_load_plan_digest_hex: base.checkpoint_policy.baseline_load_plan_digest_hex.clone(),
        baseline_overlay_digest_hex: base.checkpoint_policy.baseline_overlay_digest_hex.clone(),
        expected_checkpoint_digest_hex: base
            .checkpoint_policy
            .expected_checkpoint_digest_hex
            .clone(),
        guarded_mod_ids,
        rollback_asset_digests: base.checkpoint_policy.rollback_asset_digests.clone(),
    };

    let mut builder = ModHotReloadPlanSnapshot::builder(
        base.workspace_id.clone(),
        base.plan_id.clone(),
        base.revision,
        persist_strategy_to_asset(base.effective_strategy),
        checkpoint_policy,
    );

    for stage in base.stages.values() {
        let mut steps = BTreeMap::new();
        for (step_id, step) in &stage.steps {
            steps.insert(
                step_id.clone(),
                ModHotReloadStepSpec {
                    step_id: step.step_id.clone(),
                    stage_id: step.stage_id.clone(),
                    mod_id: parse_mod_id(&step.mod_id)?,
                    kind: persist_step_kind_to_asset(step.kind),
                    strategy: persist_strategy_to_asset(step.strategy),
                    depends_on_steps: step.depends_on_steps.clone(),
                    asset_paths: step.asset_paths.clone(),
                    rollback_checkpoint_required: step.rollback_checkpoint_required,
                    protected: step.protected,
                    tags: step.tags.clone(),
                    metadata: step.metadata.clone(),
                },
            );
        }
        builder = builder.with_stage(ModHotReloadStageSpec {
            stage_id: stage.stage_id.clone(),
            phase: persist_phase_to_asset(stage.phase),
            order_index: stage.order_index,
            strategy: persist_strategy_to_asset(stage.strategy),
            atomic_checkpoint_barrier: stage.atomic_checkpoint_barrier,
            protected: stage.protected,
            steps,
            tags: stage.tags.clone(),
            metadata: stage.metadata.clone(),
        });
    }

    for edge in base.mount_edges.values() {
        builder = builder.with_mount_edge(ModHotReloadMountEdge {
            edge_id: edge.edge_id.clone(),
            source_mod_id: parse_mod_id(&edge.source_mod_id)?,
            target_mod_id: parse_mod_id(&edge.target_mod_id)?,
            mount_id: edge.mount_id.clone(),
            asset_path: edge.asset_path.clone(),
            hard_dependency: edge.hard_dependency,
        });
    }

    for raw in &base.protected_mod_ids {
        builder = builder.with_protected_mod(parse_mod_id(raw)?);
    }
    for stage_id in &base.protected_stage_ids {
        builder = builder.with_protected_stage(stage_id.clone());
    }

    Ok(builder.build()?)
}

// ============================================================================
// 运行时快照自校验与规范化 LF RON/JSON 零额外分配编解码
// ============================================================================

impl ModHotReloadPlanDeltaRuntimeSnapshot {
    /// 计算快照自校验 BLAKE3 十六进制摘要。
    pub fn compute_self_digest_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_bytes(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.workspace_id);
        hash_str(&mut hasher, &self.plan_id);
        hasher.write_bytes(&self.logical_tick.to_le_bytes());
        hasher.write_bytes(&self.active_revision.to_le_bytes());
        hash_str(&mut hasher, &self.effective_strategy);
        hash_str(&mut hasher, &self.active_digest_hex);
        hash_str(&mut hasher, &self.state_hash_hex);
        hasher.write_bytes(&[u8::from(self.pie_active)]);
        hasher.write_bytes(&(self.rollback_depth as u64).to_le_bytes());
        hash_opt_u64(&mut hasher, self.last_persisted_sequence);
        hash_opt_str(&mut hasher, self.last_audit_hash.as_deref());
        hasher.write_bytes(&self.next_tx_id.to_le_bytes());
        hasher.write_bytes(&self.next_event_id.to_le_bytes());
        hasher.write_bytes(&(self.stage_count as u64).to_le_bytes());
        hasher.write_bytes(&(self.step_count as u64).to_le_bytes());
        hasher.write_bytes(&(self.mount_edge_count as u64).to_le_bytes());
        hasher.write_bytes(&(self.protected_mod_ids.len() as u64).to_le_bytes());
        for id in &self.protected_mod_ids {
            hash_str(&mut hasher, id);
        }
        hasher.write_bytes(&(self.protected_stage_ids.len() as u64).to_le_bytes());
        for id in &self.protected_stage_ids {
            hash_str(&mut hasher, id);
        }
        hasher.write_bytes(&[u8::from(self.require_atomic_checkpoint)]);
        hasher.write_bytes(&(self.history_len as u64).to_le_bytes());
        hasher.write_bytes(&(self.diagnostic_count as u64).to_le_bytes());
        hasher.write_bytes(&(self.event_count as u64).to_le_bytes());
        hash_to_hex(&hasher.finalize())
    }

    /// 验证自校验摘要是否一致。
    pub fn verify_self_digest(&self) -> bool {
        self.self_digest_hex == self.compute_self_digest_hex()
    }

    /// 完整校验快照版本、字段与自校验摘要。
    pub fn validate_integrity(&self) -> Result<(), ModHotReloadPlanDeltaBridgeError> {
        if self.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.workspace_id.is_empty() || self.plan_id.is_empty() {
            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                "workspace_id and plan_id must be non-empty",
            )));
        }
        let expected = self.compute_self_digest_hex();
        if self.self_digest_hex != expected {
            return Err(ModHotReloadPlanDeltaBridgeError::DigestMismatch {
                expected,
                actual: self.self_digest_hex.clone(),
            });
        }
        Ok(())
    }

    /// 写入规范化 LF RON 到复用缓冲区（清空后覆盖写入，零额外中间分配）。
    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        push_ron_u32(out, "schema_version", self.schema_version);
        push_ron_str(out, "workspace_id", &self.workspace_id);
        push_ron_str(out, "plan_id", &self.plan_id);
        push_ron_u64(out, "logical_tick", self.logical_tick);
        push_ron_u64(out, "active_revision", self.active_revision);
        push_ron_str(out, "effective_strategy", &self.effective_strategy);
        push_ron_str(out, "active_digest_hex", &self.active_digest_hex);
        push_ron_str(out, "state_hash_hex", &self.state_hash_hex);
        push_ron_bool(out, "pie_active", self.pie_active);
        push_ron_u64(out, "rollback_depth", self.rollback_depth as u64);
        push_ron_opt_u64(out, "last_persisted_sequence", self.last_persisted_sequence);
        push_ron_opt_str(out, "last_audit_hash", self.last_audit_hash.as_deref());
        push_ron_u64(out, "next_tx_id", self.next_tx_id);
        push_ron_u64(out, "next_event_id", self.next_event_id);
        push_ron_u64(out, "stage_count", self.stage_count as u64);
        push_ron_u64(out, "step_count", self.step_count as u64);
        push_ron_u64(out, "mount_edge_count", self.mount_edge_count as u64);
        push_ron_str_set(out, "protected_mod_ids", &self.protected_mod_ids);
        push_ron_str_set(out, "protected_stage_ids", &self.protected_stage_ids);
        push_ron_bool(
            out,
            "require_atomic_checkpoint",
            self.require_atomic_checkpoint,
        );
        push_ron_u64(out, "history_len", self.history_len as u64);
        push_ron_u64(out, "diagnostic_count", self.diagnostic_count as u64);
        push_ron_u64(out, "event_count", self.event_count as u64);
        push_ron_str(out, "self_digest_hex", &self.self_digest_hex);
        out.push_str(")\n");
    }

    /// 序列化为规范化 LF RON 字符串。
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out);
        out
    }

    /// 从规范化 RON 严格反序列化（拒绝未知字段、重复键、尾随 token 与篡改摘要）。
    pub fn from_ron_str(raw: &str) -> Result<Self, ModHotReloadPlanDeltaBridgeError> {
        if raw.len() > MAX_RUNTIME_SNAPSHOT_BYTES {
            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                "RON payload exceeds maximum allowed size",
            )));
        }
        let mut parser = StrictParser::new(raw);
        parser.expect_char('(')?;
        let snap = parser.parse_snapshot_fields(false)?;
        parser.expect_char(')')?;
        parser.expect_eof()?;
        snap.validate_integrity()?;
        Ok(snap)
    }

    /// 写入确定性 LF JSON 到复用缓冲区（清空后覆盖写入，零额外中间分配）。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let nl = if pretty { "\n" } else { "" };
        let ind = if pretty { "  " } else { "" };
        let sep = if pretty { ": " } else { ":" };
        out.push('{');
        out.push_str(nl);
        push_json_u32(
            out,
            ind,
            sep,
            "schema_version",
            self.schema_version,
            true,
            nl,
        );
        push_json_str(out, ind, sep, "workspace_id", &self.workspace_id, true, nl);
        push_json_str(out, ind, sep, "plan_id", &self.plan_id, true, nl);
        push_json_u64(out, ind, sep, "logical_tick", self.logical_tick, true, nl);
        push_json_u64(
            out,
            ind,
            sep,
            "active_revision",
            self.active_revision,
            true,
            nl,
        );
        push_json_str(
            out,
            ind,
            sep,
            "effective_strategy",
            &self.effective_strategy,
            true,
            nl,
        );
        push_json_str(
            out,
            ind,
            sep,
            "active_digest_hex",
            &self.active_digest_hex,
            true,
            nl,
        );
        push_json_str(
            out,
            ind,
            sep,
            "state_hash_hex",
            &self.state_hash_hex,
            true,
            nl,
        );
        push_json_bool(out, ind, sep, "pie_active", self.pie_active, true, nl);
        push_json_u64(
            out,
            ind,
            sep,
            "rollback_depth",
            self.rollback_depth as u64,
            true,
            nl,
        );
        push_json_opt_u64(
            out,
            ind,
            sep,
            "last_persisted_sequence",
            self.last_persisted_sequence,
            true,
            nl,
        );
        push_json_opt_str(
            out,
            ind,
            sep,
            "last_audit_hash",
            self.last_audit_hash.as_deref(),
            true,
            nl,
        );
        push_json_u64(out, ind, sep, "next_tx_id", self.next_tx_id, true, nl);
        push_json_u64(out, ind, sep, "next_event_id", self.next_event_id, true, nl);
        push_json_u64(
            out,
            ind,
            sep,
            "stage_count",
            self.stage_count as u64,
            true,
            nl,
        );
        push_json_u64(
            out,
            ind,
            sep,
            "step_count",
            self.step_count as u64,
            true,
            nl,
        );
        push_json_u64(
            out,
            ind,
            sep,
            "mount_edge_count",
            self.mount_edge_count as u64,
            true,
            nl,
        );
        push_json_str_set(
            out,
            ind,
            sep,
            "protected_mod_ids",
            &self.protected_mod_ids,
            true,
            nl,
        );
        push_json_str_set(
            out,
            ind,
            sep,
            "protected_stage_ids",
            &self.protected_stage_ids,
            true,
            nl,
        );
        push_json_bool(
            out,
            ind,
            sep,
            "require_atomic_checkpoint",
            self.require_atomic_checkpoint,
            true,
            nl,
        );
        push_json_u64(
            out,
            ind,
            sep,
            "history_len",
            self.history_len as u64,
            true,
            nl,
        );
        push_json_u64(
            out,
            ind,
            sep,
            "diagnostic_count",
            self.diagnostic_count as u64,
            true,
            nl,
        );
        push_json_u64(
            out,
            ind,
            sep,
            "event_count",
            self.event_count as u64,
            true,
            nl,
        );
        push_json_str(
            out,
            ind,
            sep,
            "self_digest_hex",
            &self.self_digest_hex,
            false,
            nl,
        );
        out.push('}');
        if pretty {
            out.push('\n');
        }
    }

    /// 序列化为确定性 LF JSON 字符串。
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从确定性 JSON 严格反序列化（拒绝未知字段、重复键、浮点、尾随 token 与篡改摘要）。
    pub fn from_json_str(raw: &str) -> Result<Self, ModHotReloadPlanDeltaBridgeError> {
        if raw.len() > MAX_RUNTIME_SNAPSHOT_BYTES {
            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                "JSON payload exceeds maximum allowed size",
            )));
        }
        let mut parser = StrictParser::new(raw);
        parser.expect_char('{')?;
        let snap = parser.parse_snapshot_fields(true)?;
        parser.expect_char('}')?;
        parser.expect_eof()?;
        snap.validate_integrity()?;
        Ok(snap)
    }
}

// ============================================================================
// 哈希与序列化内部辅助
// ============================================================================

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hasher.write_bytes(&(s.len() as u64).to_le_bytes());
    hasher.write_bytes(s.as_bytes());
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, v: Option<u64>) {
    match v {
        Some(n) => {
            hasher.write_bytes(&[1]);
            hasher.write_bytes(&n.to_le_bytes());
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, v: Option<&str>) {
    match v {
        Some(s) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, s);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn bytes32_to_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[expect(clippy::too_many_arguments)]
fn compute_tx_digest_hex(
    tx_id: u64,
    logical_tick: u64,
    status: ModHotReloadPlanDeltaTxStatus,
    from_revision: u64,
    to_revision: u64,
    from_digest_hex: &str,
    to_digest_hex: &str,
    patch_digest_hex: &str,
    persisted_sequence: Option<u64>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_HOT_RELOAD_PLAN_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
    hasher.write_bytes(&tx_id.to_le_bytes());
    hasher.write_bytes(&logical_tick.to_le_bytes());
    hash_str(&mut hasher, status.as_str());
    hasher.write_bytes(&from_revision.to_le_bytes());
    hasher.write_bytes(&to_revision.to_le_bytes());
    hash_str(&mut hasher, from_digest_hex);
    hash_str(&mut hasher, to_digest_hex);
    hash_str(&mut hasher, patch_digest_hex);
    hash_opt_u64(&mut hasher, persisted_sequence);
    hash_to_hex(&hasher.finalize())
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
                let code = c as u32;
                let _ = fmt::write(out, format_args!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_u64_decimal(out: &mut String, val: u64) {
    let _ = fmt::write(out, format_args!("{val}"));
}

fn push_ron_u32(out: &mut String, key: &str, val: u32) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": ");
    push_u64_decimal(out, u64::from(val));
    out.push_str(",\n");
}

fn push_ron_u64(out: &mut String, key: &str, val: u64) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": ");
    push_u64_decimal(out, val);
    out.push_str(",\n");
}

fn push_ron_bool(out: &mut String, key: &str, val: bool) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": ");
    out.push_str(if val { "true" } else { "false" });
    out.push_str(",\n");
}

fn push_ron_str(out: &mut String, key: &str, val: &str) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": ");
    push_escaped_str(out, val);
    out.push_str(",\n");
}

fn push_ron_opt_u64(out: &mut String, key: &str, val: Option<u64>) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": ");
    match val {
        Some(n) => {
            out.push_str("Some(");
            push_u64_decimal(out, n);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
}

fn push_ron_opt_str(out: &mut String, key: &str, val: Option<&str>) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": ");
    match val {
        Some(s) => {
            out.push_str("Some(");
            push_escaped_str(out, s);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
}

fn push_ron_str_set(out: &mut String, key: &str, set: &BTreeSet<String>) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": [");
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_escaped_str(out, item);
    }
    out.push_str("],\n");
}

fn push_json_u32(
    out: &mut String,
    ind: &str,
    sep: &str,
    key: &str,
    val: u32,
    comma: bool,
    nl: &str,
) {
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    push_u64_decimal(out, u64::from(val));
    if comma {
        out.push(',');
    }
    out.push_str(nl);
}

fn push_json_u64(
    out: &mut String,
    ind: &str,
    sep: &str,
    key: &str,
    val: u64,
    comma: bool,
    nl: &str,
) {
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    push_u64_decimal(out, val);
    if comma {
        out.push(',');
    }
    out.push_str(nl);
}

fn push_json_bool(
    out: &mut String,
    ind: &str,
    sep: &str,
    key: &str,
    val: bool,
    comma: bool,
    nl: &str,
) {
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    out.push_str(if val { "true" } else { "false" });
    if comma {
        out.push(',');
    }
    out.push_str(nl);
}

fn push_json_str(
    out: &mut String,
    ind: &str,
    sep: &str,
    key: &str,
    val: &str,
    comma: bool,
    nl: &str,
) {
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    push_escaped_str(out, val);
    if comma {
        out.push(',');
    }
    out.push_str(nl);
}

fn push_json_opt_u64(
    out: &mut String,
    ind: &str,
    sep: &str,
    key: &str,
    val: Option<u64>,
    comma: bool,
    nl: &str,
) {
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    match val {
        Some(n) => push_u64_decimal(out, n),
        None => out.push_str("null"),
    }
    if comma {
        out.push(',');
    }
    out.push_str(nl);
}

fn push_json_opt_str(
    out: &mut String,
    ind: &str,
    sep: &str,
    key: &str,
    val: Option<&str>,
    comma: bool,
    nl: &str,
) {
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    match val {
        Some(s) => push_escaped_str(out, s),
        None => out.push_str("null"),
    }
    if comma {
        out.push(',');
    }
    out.push_str(nl);
}

fn push_json_str_set(
    out: &mut String,
    ind: &str,
    sep: &str,
    key: &str,
    set: &BTreeSet<String>,
    comma: bool,
    nl: &str,
) {
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_str(out, item);
    }
    out.push(']');
    if comma {
        out.push(',');
    }
    out.push_str(nl);
}

// ============================================================================
// 手写严格 RON / JSON 解析器（拒绝未知字段、重复键、浮点与尾随 token）
// ============================================================================

struct StrictParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictParser<'a> {
    const fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_char(&mut self, expected: char) -> Result<(), ModHotReloadPlanDeltaBridgeError> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(b) if b == expected as u8 => {
                self.pos += 1;
                Ok(())
            }
            Some(other) => Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                "expected `{expected}` at byte {}, got `{}`",
                self.pos, other as char
            ))),
            None => Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                "unexpected EOF waiting for `{expected}`"
            ))),
        }
    }

    fn expect_eof(&mut self) -> Result<(), ModHotReloadPlanDeltaBridgeError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                "unexpected trailing tokens at byte {}",
                self.pos
            )));
        }
        Ok(())
    }

    fn parse_ident(&mut self) -> Result<String, ModHotReloadPlanDeltaBridgeError> {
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
            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                "expected identifier at byte {}",
                self.pos
            )));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| ModHotReloadPlanDeltaBridgeError::CodecError(err.to_string()))?;
        Ok(slice.to_string())
    }

    fn parse_string(&mut self) -> Result<String, ModHotReloadPlanDeltaBridgeError> {
        self.expect_char('"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos).ok_or_else(|| {
                        ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                            "unterminated escape sequence",
                        ))
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err(ModHotReloadPlanDeltaBridgeError::CodecError(
                                    String::from("incomplete \\uXXXX escape"),
                                ));
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|err| {
                                    ModHotReloadPlanDeltaBridgeError::CodecError(err.to_string())
                                })?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16).map_err(|err| {
                                ModHotReloadPlanDeltaBridgeError::CodecError(err.to_string())
                            })?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                                    "invalid unicode scalar in \\uXXXX",
                                ))
                            })?;
                            out.push(ch);
                        }
                        other => {
                            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                                "unsupported escape \\{}",
                                other as char
                            )));
                        }
                    }
                }
                _ => {
                    // Decode UTF-8 char from current position
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..]).map_err(|err| {
                        ModHotReloadPlanDeltaBridgeError::CodecError(err.to_string())
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                            "unexpected EOF in string",
                        ))
                    })?;
                    self.pos = start + ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        Err(ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
            "unterminated string literal",
        )))
    }

    fn parse_u64(&mut self) -> Result<u64, ModHotReloadPlanDeltaBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                "expected unsigned integer at byte {}",
                self.pos
            )));
        }
        // 拒绝浮点小数点或科学计数法
        if let Some(&next) = self.bytes.get(self.pos)
            && matches!(next, b'.' | b'e' | b'E')
        {
            return Err(ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                "floating-point literals are forbidden in runtime snapshots",
            )));
        }
        let digits = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| ModHotReloadPlanDeltaBridgeError::CodecError(err.to_string()))?;
        digits
            .parse::<u64>()
            .map_err(|err| ModHotReloadPlanDeltaBridgeError::CodecError(err.to_string()))
    }

    fn parse_bool(&mut self) -> Result<bool, ModHotReloadPlanDeltaBridgeError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                "expected bool, got `{other}`"
            ))),
        }
    }

    fn parse_opt_u64(
        &mut self,
        is_json: bool,
    ) -> Result<Option<u64>, ModHotReloadPlanDeltaBridgeError> {
        if is_json {
            if self.peek() == Some(b'n') {
                let ident = self.parse_ident()?;
                if ident == "null" {
                    return Ok(None);
                }
                return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                    "expected null or integer, got `{ident}`"
                )));
            }
            Ok(Some(self.parse_u64()?))
        } else {
            let ident = self.parse_ident()?;
            match ident.as_str() {
                "None" => Ok(None),
                "Some" => {
                    self.expect_char('(')?;
                    let val = self.parse_u64()?;
                    self.expect_char(')')?;
                    Ok(Some(val))
                }
                other => Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                    "expected Some/None, got `{other}`"
                ))),
            }
        }
    }

    fn parse_opt_str(
        &mut self,
        is_json: bool,
    ) -> Result<Option<String>, ModHotReloadPlanDeltaBridgeError> {
        if is_json {
            if self.peek() == Some(b'n') {
                let ident = self.parse_ident()?;
                if ident == "null" {
                    return Ok(None);
                }
                return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                    "expected null or string, got `{ident}`"
                )));
            }
            Ok(Some(self.parse_string()?))
        } else {
            let ident = self.parse_ident()?;
            match ident.as_str() {
                "None" => Ok(None),
                "Some" => {
                    self.expect_char('(')?;
                    let val = self.parse_string()?;
                    self.expect_char(')')?;
                    Ok(Some(val))
                }
                other => Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                    "expected Some/None, got `{other}`"
                ))),
            }
        }
    }

    fn parse_str_set(&mut self) -> Result<BTreeSet<String>, ModHotReloadPlanDeltaBridgeError> {
        self.expect_char('[')?;
        let mut set = BTreeSet::new();
        loop {
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            let item = self.parse_string()?;
            set.insert(item);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                        "expected `,` or `]` in array at byte {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(set)
    }

    fn parse_snapshot_fields(
        &mut self,
        is_json: bool,
    ) -> Result<ModHotReloadPlanDeltaRuntimeSnapshot, ModHotReloadPlanDeltaBridgeError> {
        let closing = if is_json { b'}' } else { b')' };
        let mut seen = BTreeSet::new();

        let mut schema_version: Option<u32> = None;
        let mut workspace_id: Option<String> = None;
        let mut plan_id: Option<String> = None;
        let mut logical_tick: Option<u64> = None;
        let mut active_revision: Option<u64> = None;
        let mut effective_strategy: Option<String> = None;
        let mut active_digest_hex: Option<String> = None;
        let mut state_hash_hex: Option<String> = None;
        let mut pie_active: Option<bool> = None;
        let mut rollback_depth: Option<usize> = None;
        let mut last_persisted_sequence: Option<Option<u64>> = None;
        let mut last_audit_hash: Option<Option<String>> = None;
        let mut next_tx_id: Option<u64> = None;
        let mut next_event_id: Option<u64> = None;
        let mut stage_count: Option<usize> = None;
        let mut step_count: Option<usize> = None;
        let mut mount_edge_count: Option<usize> = None;
        let mut protected_mod_ids: Option<BTreeSet<String>> = None;
        let mut protected_stage_ids: Option<BTreeSet<String>> = None;
        let mut require_atomic_checkpoint: Option<bool> = None;
        let mut history_len: Option<usize> = None;
        let mut diagnostic_count: Option<usize> = None;
        let mut event_count: Option<usize> = None;
        let mut self_digest_hex: Option<String> = None;

        loop {
            if self.peek() == Some(closing) {
                break;
            }
            let key = if is_json {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            if !seen.insert(key.clone()) {
                return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                    "duplicate field `{key}`"
                )));
            }
            self.expect_char(':')?;
            match key.as_str() {
                "schema_version" => {
                    let v = self.parse_u64()?;
                    schema_version = Some(u32::try_from(v).map_err(|_| {
                        ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                            "schema_version overflow",
                        ))
                    })?);
                }
                "workspace_id" => workspace_id = Some(self.parse_string()?),
                "plan_id" => plan_id = Some(self.parse_string()?),
                "logical_tick" => logical_tick = Some(self.parse_u64()?),
                "active_revision" => active_revision = Some(self.parse_u64()?),
                "effective_strategy" => effective_strategy = Some(self.parse_string()?),
                "active_digest_hex" => active_digest_hex = Some(self.parse_string()?),
                "state_hash_hex" => state_hash_hex = Some(self.parse_string()?),
                "pie_active" => pie_active = Some(self.parse_bool()?),
                "rollback_depth" => rollback_depth = Some(self.parse_u64()? as usize),
                "last_persisted_sequence" => {
                    last_persisted_sequence = Some(self.parse_opt_u64(is_json)?)
                }
                "last_audit_hash" => last_audit_hash = Some(self.parse_opt_str(is_json)?),
                "next_tx_id" => next_tx_id = Some(self.parse_u64()?),
                "next_event_id" => next_event_id = Some(self.parse_u64()?),
                "stage_count" => stage_count = Some(self.parse_u64()? as usize),
                "step_count" => step_count = Some(self.parse_u64()? as usize),
                "mount_edge_count" => mount_edge_count = Some(self.parse_u64()? as usize),
                "protected_mod_ids" => protected_mod_ids = Some(self.parse_str_set()?),
                "protected_stage_ids" => protected_stage_ids = Some(self.parse_str_set()?),
                "require_atomic_checkpoint" => require_atomic_checkpoint = Some(self.parse_bool()?),
                "history_len" => history_len = Some(self.parse_u64()? as usize),
                "diagnostic_count" => diagnostic_count = Some(self.parse_u64()? as usize),
                "event_count" => event_count = Some(self.parse_u64()? as usize),
                "self_digest_hex" => self_digest_hex = Some(self.parse_string()?),
                unknown => {
                    return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                        "unknown field `{unknown}`"
                    )));
                }
            }
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if is_json && self.peek() == Some(closing) {
                        return Err(ModHotReloadPlanDeltaBridgeError::CodecError(String::from(
                            "trailing comma is forbidden in JSON",
                        )));
                    }
                }
                Some(b) if b == closing => break,
                _ => {
                    return Err(ModHotReloadPlanDeltaBridgeError::CodecError(format!(
                        "expected `,` or closing delimiter at byte {}",
                        self.pos
                    )));
                }
            }
        }

        let req = |name: &str| {
            ModHotReloadPlanDeltaBridgeError::CodecError(format!("missing required field `{name}`"))
        };

        Ok(ModHotReloadPlanDeltaRuntimeSnapshot {
            schema_version: schema_version.ok_or_else(|| req("schema_version"))?,
            workspace_id: workspace_id.ok_or_else(|| req("workspace_id"))?,
            plan_id: plan_id.ok_or_else(|| req("plan_id"))?,
            logical_tick: logical_tick.ok_or_else(|| req("logical_tick"))?,
            active_revision: active_revision.ok_or_else(|| req("active_revision"))?,
            effective_strategy: effective_strategy.ok_or_else(|| req("effective_strategy"))?,
            active_digest_hex: active_digest_hex.ok_or_else(|| req("active_digest_hex"))?,
            state_hash_hex: state_hash_hex.ok_or_else(|| req("state_hash_hex"))?,
            pie_active: pie_active.ok_or_else(|| req("pie_active"))?,
            rollback_depth: rollback_depth.ok_or_else(|| req("rollback_depth"))?,
            last_persisted_sequence: last_persisted_sequence
                .ok_or_else(|| req("last_persisted_sequence"))?,
            last_audit_hash: last_audit_hash.ok_or_else(|| req("last_audit_hash"))?,
            next_tx_id: next_tx_id.ok_or_else(|| req("next_tx_id"))?,
            next_event_id: next_event_id.ok_or_else(|| req("next_event_id"))?,
            stage_count: stage_count.ok_or_else(|| req("stage_count"))?,
            step_count: step_count.ok_or_else(|| req("step_count"))?,
            mount_edge_count: mount_edge_count.ok_or_else(|| req("mount_edge_count"))?,
            protected_mod_ids: protected_mod_ids.ok_or_else(|| req("protected_mod_ids"))?,
            protected_stage_ids: protected_stage_ids.ok_or_else(|| req("protected_stage_ids"))?,
            require_atomic_checkpoint: require_atomic_checkpoint
                .ok_or_else(|| req("require_atomic_checkpoint"))?,
            history_len: history_len.ok_or_else(|| req("history_len"))?,
            diagnostic_count: diagnostic_count.ok_or_else(|| req("diagnostic_count"))?,
            event_count: event_count.ok_or_else(|| req("event_count"))?,
            self_digest_hex: self_digest_hex.ok_or_else(|| req("self_digest_hex"))?,
        })
    }
}

// ============================================================================
// 单元测试
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn mod_id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn digest_hex(fill: char) -> String {
        std::iter::repeat_n(fill, 64).collect()
    }

    fn build_plan_snapshot(
        revision: u64,
        effective_strategy: ModHotReloadExecutionStrategy,
        require_atomic_checkpoint: bool,
        gameplay_asset: &str,
        core_asset: &str,
    ) -> ModHotReloadPlanSnapshot {
        let mut core_step_assets = BTreeSet::new();
        core_step_assets.insert(core_asset.to_string());
        let core_step = ModHotReloadStepSpec {
            step_id: String::from("step_core_remount"),
            stage_id: String::from("stage_core"),
            mod_id: mod_id("core.base"),
            kind: ModHotReloadStepKind::RemountModLayer,
            strategy: ModHotReloadExecutionStrategy::HotSwap,
            depends_on_steps: BTreeSet::new(),
            asset_paths: core_step_assets,
            rollback_checkpoint_required: true,
            protected: true,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        let mut core_steps = BTreeMap::new();
        core_steps.insert(core_step.step_id.clone(), core_step);
        let stage_core = ModHotReloadStageSpec {
            stage_id: String::from("stage_core"),
            phase: ModHotReloadStagePhase::ModRemount,
            order_index: 1,
            strategy: ModHotReloadExecutionStrategy::HotSwap,
            atomic_checkpoint_barrier: true,
            protected: true,
            steps: core_steps,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        let mut gp_deps = BTreeSet::new();
        gp_deps.insert(String::from("step_core_remount"));
        let mut gp_assets = BTreeSet::new();
        gp_assets.insert(gameplay_asset.to_string());
        let gp_step = ModHotReloadStepSpec {
            step_id: String::from("step_gameplay_patch"),
            stage_id: String::from("stage_gameplay"),
            mod_id: mod_id("mod.gameplay"),
            kind: ModHotReloadStepKind::ReloadConfigPatch,
            strategy: ModHotReloadExecutionStrategy::HotSwap,
            depends_on_steps: gp_deps,
            asset_paths: gp_assets,
            rollback_checkpoint_required: false,
            protected: false,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        let mut gp_steps = BTreeMap::new();
        gp_steps.insert(gp_step.step_id.clone(), gp_step);
        let stage_gameplay = ModHotReloadStageSpec {
            stage_id: String::from("stage_gameplay"),
            phase: ModHotReloadStagePhase::ScriptRebind,
            order_index: 2,
            strategy: ModHotReloadExecutionStrategy::HotSwap,
            atomic_checkpoint_barrier: false,
            protected: false,
            steps: gp_steps,
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };

        let mut guarded_mods = BTreeSet::new();
        guarded_mods.insert(mod_id("core.base"));
        let mut rollback_assets = BTreeMap::new();
        rollback_assets.insert(String::from("assets/core/base.ron"), digest_hex('a'));
        let cp_policy = ModHotReloadCheckpointPolicy {
            require_atomic_checkpoint,
            baseline_load_plan_digest_hex: digest_hex('1'),
            baseline_overlay_digest_hex: digest_hex('2'),
            expected_checkpoint_digest_hex: Some(digest_hex('3')),
            guarded_mod_ids: guarded_mods,
            rollback_asset_digests: rollback_assets,
        };

        ModHotReloadPlanSnapshot::builder(
            "ws.unit.hotreload",
            "plan.main",
            revision,
            effective_strategy,
            cp_policy,
        )
        .with_stage(stage_core)
        .with_stage(stage_gameplay)
        .with_mount_edge(ModHotReloadMountEdge {
            edge_id: String::from("edge_gp_to_core"),
            source_mod_id: mod_id("mod.gameplay"),
            target_mod_id: mod_id("core.base"),
            mount_id: String::from("mnt_gameplay"),
            asset_path: String::from("assets/gameplay/config.ron"),
            hard_dependency: true,
        })
        .with_protected_mod(mod_id("core.base"))
        .with_protected_stage("stage_core")
        .build()
        .expect("valid plan snapshot")
    }

    #[test]
    fn unit_hot_swap_and_in_memory_rollback_roundtrip() {
        let base = build_plan_snapshot(
            1,
            ModHotReloadExecutionStrategy::HotSwap,
            true,
            "assets/gameplay/v1.ron",
            "assets/core/v1.ron",
        );
        let v2 = build_plan_snapshot(
            2,
            ModHotReloadExecutionStrategy::HotSwap,
            true,
            "assets/gameplay/v2.ron",
            "assets/core/v1.ron",
        );

        let mut bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
            base.clone(),
            ModHotReloadPlanDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        bridge.advance_logical_tick(5);

        let out = bridge
            .hot_swap_to_target_snapshot(&v2, None, None, ModHotReloadPlanDeltaHotSwapFault::None)
            .expect("hot swap v2");
        assert_eq!(out.status, ModHotReloadPlanDeltaTxStatus::Committed);
        assert_eq!(out.active_revision, 2);
        assert_eq!(bridge.rollback_depth(), 1);

        let rb = bridge
            .rollback_last_transaction(ModHotReloadPlanDeltaHotSwapFault::None)
            .expect("rollback v2");
        assert_eq!(rb.restored_revision, 1);
        assert_eq!(rb.restored_digest_hex, base.snapshot_digest_hex());
        assert_eq!(bridge.rollback_depth(), 0);
    }

    #[test]
    fn unit_cold_restart_downgrade_and_token_gate_zero_side_effects() {
        let base = build_plan_snapshot(
            1,
            ModHotReloadExecutionStrategy::ColdRestartRequired,
            true,
            "assets/gameplay/v1.ron",
            "assets/core/v1.ron",
        );
        let downgraded = build_plan_snapshot(
            2,
            ModHotReloadExecutionStrategy::HotSwap,
            true,
            "assets/gameplay/v2.ron",
            "assets/core/v1.ron",
        );

        let policy = ModHotReloadPlanDeltaRuntimePolicy {
            required_approval_token: Some(String::from("HOTRELOAD-OK-99")),
            ..ModHotReloadPlanDeltaRuntimePolicy::default()
        };
        let mut bridge =
            ModHotReloadPlanDeltaPatchRuntimeBridge::new(base.clone(), policy).expect("init");

        // 未开启 allow_cold_restart_downgrade -> 拒绝且零副作用
        let err = bridge
            .hot_swap_to_target_snapshot(
                &downgraded,
                None,
                None,
                ModHotReloadPlanDeltaHotSwapFault::None,
            )
            .expect_err("downgrade must be rejected");
        assert!(matches!(
            err,
            ModHotReloadPlanDeltaBridgeError::GateApprovalRequired(ref d)
                if d.downgrades_cold_restart && d.approval_token_rejected
        ));
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_hex(),
            base.snapshot_digest_hex()
        );

        // 开启降级授权并携带正确令牌 -> 放行
        let mut ok_policy = bridge.policy().clone();
        ok_policy.allow_cold_restart_downgrade = true;
        bridge.set_policy(ok_policy).expect("set policy");
        let patch = plan_mod_hot_reload_plan_delta(&base, &downgraded).expect("plan patch");
        let preview = bridge
            .preview_asset_patch(&patch, Some("HOTRELOAD-OK-99"))
            .expect("preview");
        assert_eq!(
            preview.gate.verdict,
            ModHotReloadPlanDeltaGateVerdict::Allow
        );
    }

    #[test]
    fn unit_pie_isolation_restores_exact_state_hash() {
        let base = build_plan_snapshot(
            1,
            ModHotReloadExecutionStrategy::HotSwap,
            true,
            "assets/gameplay/v1.ron",
            "assets/core/v1.ron",
        );
        let v2 = build_plan_snapshot(
            2,
            ModHotReloadExecutionStrategy::HotSwap,
            true,
            "assets/gameplay/v2.ron",
            "assets/core/v1.ron",
        );

        let mut bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
            base,
            ModHotReloadPlanDeltaRuntimePolicy::default(),
        )
        .expect("init");
        let pre_hash = bridge.enter_pie_session().expect("enter pie");
        assert!(bridge.is_pie_active());
        bridge.advance_logical_tick(12);
        bridge
            .hot_swap_to_target_snapshot(&v2, None, None, ModHotReloadPlanDeltaHotSwapFault::None)
            .expect("in-memory PIE swap");
        assert_ne!(bridge.state_hash(), pre_hash);

        let post_hash = bridge.exit_pie_session().expect("exit pie");
        assert!(!bridge.is_pie_active());
        assert_eq!(post_hash, pre_hash);
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_eq!(bridge.logical_tick(), 0);
    }

    #[test]
    fn unit_snapshot_ron_and_json_roundtrip_and_tamper_rejection() {
        let base = build_plan_snapshot(
            1,
            ModHotReloadExecutionStrategy::HotSwap,
            true,
            "assets/gameplay/v1.ron",
            "assets/core/v1.ron",
        );
        let bridge = ModHotReloadPlanDeltaPatchRuntimeBridge::new(
            base,
            ModHotReloadPlanDeltaRuntimePolicy::default(),
        )
        .expect("init");
        let snap = bridge.capture_runtime_snapshot();
        assert!(snap.verify_self_digest());

        let mut buf = String::with_capacity(2048);
        snap.to_canonical_ron_into(&mut buf);
        assert!(!buf.contains("\r\n"));
        let ron_decoded =
            ModHotReloadPlanDeltaRuntimeSnapshot::from_ron_str(&buf).expect("decode ron");
        assert_eq!(ron_decoded, snap);

        snap.to_deterministic_json_into(&mut buf, true);
        assert!(!buf.contains("\r\n"));
        let json_decoded =
            ModHotReloadPlanDeltaRuntimeSnapshot::from_json_str(&buf).expect("decode json");
        assert_eq!(json_decoded, snap);

        // 篡改字段 -> 摘要校验失败
        let tampered = buf.replace("\"active_revision\": 1", "\"active_revision\": 99");
        assert!(matches!(
            ModHotReloadPlanDeltaRuntimeSnapshot::from_json_str(&tampered),
            Err(ModHotReloadPlanDeltaBridgeError::DigestMismatch { .. })
        ));

        // 未知字段 -> 拒绝
        let unknown_field = buf.replace(
            "\"schema_version\": 1,",
            "\"schema_version\": 1, \"unexpected_field\": 42,",
        );
        assert!(matches!(
            ModHotReloadPlanDeltaRuntimeSnapshot::from_json_str(&unknown_field),
            Err(ModHotReloadPlanDeltaBridgeError::CodecError(_))
        ));
    }
}
