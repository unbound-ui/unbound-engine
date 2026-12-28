//! 叙事任务增量补丁运行时热切换与 PIE 隔离桥接器（Spec #297）。
//!
//! 本模块桥接以下两个已合入上游子系统：
//! - 资产层：`unbound_engine_assets::narrative_quest_delta_patch`（PR #581）
//! - 持久化层：`unbound_engine_persist::narrative_quest_delta_patch_store`（PR #592）
//!
//! 核心保证：
//! 1. **零浮点与零系统时钟**：全部状态、序号、摘要、策略与诊断均保持跨平台位级确定性。
//! 2. **双层 BLAKE3 校验与预检审计门禁**：在任何内存切换或落盘写入之前，校验资产与持久化双层摘要、
//!    预检审计结论、锁定任务/受保护阶段/主线保护策略及可选审批令牌，拒绝时 100% 零副作用。
//! 3. **PIE（Play-In-Editor）严格会话隔离**：实现 `PieParticipant`，进入 PIE 捕获完整内存基线快照，
//!    试玩期间默认拦截持久化写盘（`block_persistence_during_pie = true`），退出 PIE 精确还原基线状态与摘要。
//! 4. **4 阶段故障注入钩子**：支持在 `FailBeforeApply`、`FailAfterApplyBeforePersist`、
//!    `FailDuringStorePersist` 与 `FailBeforeCommit` 阶段注入故障，验证内存与磁盘零污染。
//! 5. **规范化 LF RON / 严格确定性 JSON 序列化**：提供零额外分配 `*_into(&mut String)` 接口，
//!    反序列化拒绝未知字段、重复键、浮点字面量与篡改自校验摘要。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_assets::narrative_quest_delta_patch::{
    NarrativeQuestDeltaDiagnosticReport, NarrativeQuestDeltaError, NarrativeQuestDeltaPatch,
    NarrativeQuestDeltaPreflightOptions, NarrativeQuestDeltaRollbackPlan,
    NarrativeQuestGraphDeltaOp, NarrativeQuestSetSnapshot, QuestGraphRecord, QuestObjective,
    QuestProtectionPolicy, QuestStage, QuestStageKind, QuestTransition,
    apply_narrative_quest_delta_cloned_with_options, apply_narrative_quest_delta_rollback_cloned,
    build_narrative_quest_rollback_plan, plan_narrative_quest_delta,
    preflight_narrative_quest_delta_with_options, verify_narrative_quest_delta_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine_persist::narrative_quest_delta_patch_store::{
    NarrativeQuestDeltaApprovalOptions, NarrativeQuestDeltaGraphRecord,
    NarrativeQuestDeltaObjective, NarrativeQuestDeltaOpKind, NarrativeQuestDeltaPatchBuildParams,
    NarrativeQuestDeltaPatchFaultInjection, NarrativeQuestDeltaPatchRecoverySource,
    NarrativeQuestDeltaPatchSnapshot, NarrativeQuestDeltaPatchStore,
    NarrativeQuestDeltaPatchStoreError, NarrativeQuestDeltaPreflightVerdict,
    NarrativeQuestDeltaProtectionPolicy, NarrativeQuestDeltaStage, NarrativeQuestDeltaStageKind,
    NarrativeQuestDeltaTransition, NarrativeQuestSetBaselineSnapshot,
    apply_narrative_quest_delta_patch_to_baseline_with_options,
};

/// 桥接器运行时快照 Schema 版本号。
pub const NARRATIVE_QUEST_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者名称（静态唯一标识）。
pub const NARRATIVE_QUEST_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "narrative_quest_delta_patch_runtime_bridge";
/// 运行时状态 BLAKE3 域分离标签。
pub const NARRATIVE_QUEST_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-quest-delta-bridge:state:v1";
/// 运行时快照 BLAKE3 域分离标签。
pub const NARRATIVE_QUEST_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-quest-delta-bridge:snapshot:v1";
/// 事务记录 BLAKE3 域分离标签。
pub const NARRATIVE_QUEST_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-quest-delta-bridge:tx:v1";

/// 默认事务历史环形缓冲上限。
pub const DEFAULT_MAX_NARRATIVE_QUEST_DELTA_HISTORY_LEN: usize = 64;
/// 默认诊断环形缓冲上限。
pub const DEFAULT_MAX_NARRATIVE_QUEST_DELTA_DIAGNOSTICS_LEN: usize = 128;
/// 默认事件环形缓冲上限。
pub const DEFAULT_MAX_NARRATIVE_QUEST_DELTA_EVENTS_LEN: usize = 128;
/// 默认内存回滚栈深度上限。
pub const DEFAULT_MAX_NARRATIVE_QUEST_DELTA_ROLLBACK_STACK_LEN: usize = 32;

/// 预检审计门禁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeQuestDeltaAuditGatePolicy {
    /// 仅放行 `Clean`（无高风险/无需审批）补丁。
    StrictCleanOnly,
    /// 允许 `RequiresApproval` 补丁在满足策略白名单与审批令牌时放行（默认）。
    #[default]
    AllowRequiresApprovalWithPolicy,
    /// 放行所有通过结构与摘要校验的补丁（仅用于受控测试或显式运维覆盖）。
    AllowAllValidated,
}

impl NarrativeQuestDeltaAuditGatePolicy {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictCleanOnly => "strict_clean_only",
            Self::AllowRequiresApprovalWithPolicy => "allow_requires_approval_with_policy",
            Self::AllowAllValidated => "allow_all_validated",
        }
    }

    /// 由字符串解析门禁策略。
    #[must_use]
    pub fn from_str_token(raw: &str) -> Option<Self> {
        match raw {
            "strict_clean_only" => Some(Self::StrictCleanOnly),
            "allow_requires_approval_with_policy" => Some(Self::AllowRequiresApprovalWithPolicy),
            "allow_all_validated" => Some(Self::AllowAllValidated),
            _ => None,
        }
    }
}

/// 持久化存储加载模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeQuestDeltaStoreLoadMode {
    /// 严格模式：活跃文件损坏或缺失校验失败时直接返回错误，不自动恢复。
    Strict,
    /// 安全恢复模式：活跃文件损坏时自动从 `.bak` / 历史环恢复并隔离损坏文件（默认）。
    #[default]
    SafeRecover,
}

impl NarrativeQuestDeltaStoreLoadMode {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }
}

/// 运行时门禁裁决结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaGateVerdict {
    /// 门禁放行。
    Allow,
    /// 需要额外审批授权或有效审批令牌。
    ApprovalRequired,
    /// 预检阻断或存在完整性违规。
    Blocked,
}

impl NarrativeQuestDeltaGateVerdict {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::ApprovalRequired => "approval_required",
            Self::Blocked => "blocked",
        }
    }
}

/// 4 阶段热切换故障注入钩子。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeQuestDeltaHotSwapFault {
    /// 不注入任何故障（默认）。
    #[default]
    None,
    /// 阶段 1：在应用增量补丁到内存快照前失败。
    FailBeforeApply,
    /// 阶段 2：在应用到候选快照后、写入持久化存储前失败。
    FailAfterApplyBeforePersist,
    /// 阶段 3：在调用持久化存储原子落盘阶段注入指定底层故障。
    FailDuringStorePersist(NarrativeQuestDeltaPatchFaultInjection),
    /// 阶段 4：在持久化完成（或内存候选就绪）后、提交替换活跃运行态前失败。
    FailBeforeCommit,
}

/// 事务执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaTxStatus {
    /// 热切换已提交。
    Committed,
    /// 幂等空操作（状态未变化）。
    IdempotentNoop,
    /// 已回滚至前驱状态。
    RolledBack,
    /// 从持久化存储加载完成。
    LoadedFromStore,
    /// 从持久化历史重放完成。
    ReplayedFromStore,
    /// 被门禁或 PIE 约束拒绝（零副作用）。
    Rejected,
    /// 执行失败并已保持原状（零污染）。
    Failed,
}

impl NarrativeQuestDeltaTxStatus {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::IdempotentNoop => "idempotent_noop",
            Self::RolledBack => "rolled_back",
            Self::LoadedFromStore => "loaded_from_store",
            Self::ReplayedFromStore => "replayed_from_store",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
        }
    }

    /// 由字符串解析事务状态。
    #[must_use]
    pub fn from_str_token(raw: &str) -> Option<Self> {
        match raw {
            "committed" => Some(Self::Committed),
            "idempotent_noop" => Some(Self::IdempotentNoop),
            "rolled_back" => Some(Self::RolledBack),
            "loaded_from_store" => Some(Self::LoadedFromStore),
            "replayed_from_store" => Some(Self::ReplayedFromStore),
            "rejected" => Some(Self::Rejected),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// 运行期事件种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaEventKind {
    /// 从持久化存储加载活跃快照。
    StoreLoaded,
    /// 从备份或历史环自动恢复快照。
    StoreRecovered,
    /// 完成门禁预检评估。
    GateEvaluated,
    /// 热切换成功提交。
    HotSwapCommitted,
    /// 热切换为幂等空操作。
    HotSwapNoop,
    /// 热切换被门禁或策略拒绝。
    HotSwapRejected,
    /// 热切换执行失败（含故障注入）。
    HotSwapFailed,
    /// 内存事务栈回滚完成。
    RolledBack,
    /// 持久化存储回滚完成。
    StoreRolledBack,
    /// 持久化历史链重放完成。
    HistoryReplayed,
    /// 进入 PIE 隔离会话。
    PieEntered,
    /// 退出 PIE 隔离会话并还原基线。
    PieExited,
    /// 运行时策略已更新。
    PolicyUpdated,
}

impl NarrativeQuestDeltaEventKind {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoaded => "store_loaded",
            Self::StoreRecovered => "store_recovered",
            Self::GateEvaluated => "gate_evaluated",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::HotSwapNoop => "hot_swap_noop",
            Self::HotSwapRejected => "hot_swap_rejected",
            Self::HotSwapFailed => "hot_swap_failed",
            Self::RolledBack => "rolled_back",
            Self::StoreRolledBack => "store_rolled_back",
            Self::HistoryReplayed => "history_replayed",
            Self::PieEntered => "pie_entered",
            Self::PieExited => "pie_exited",
            Self::PolicyUpdated => "policy_updated",
        }
    }

    /// 由字符串解析事件种类。
    #[must_use]
    pub fn from_str_token(raw: &str) -> Option<Self> {
        match raw {
            "store_loaded" => Some(Self::StoreLoaded),
            "store_recovered" => Some(Self::StoreRecovered),
            "gate_evaluated" => Some(Self::GateEvaluated),
            "hot_swap_committed" => Some(Self::HotSwapCommitted),
            "hot_swap_noop" => Some(Self::HotSwapNoop),
            "hot_swap_rejected" => Some(Self::HotSwapRejected),
            "hot_swap_failed" => Some(Self::HotSwapFailed),
            "rolled_back" => Some(Self::RolledBack),
            "store_rolled_back" => Some(Self::StoreRolledBack),
            "history_replayed" => Some(Self::HistoryReplayed),
            "pie_entered" => Some(Self::PieEntered),
            "pie_exited" => Some(Self::PieExited),
            "policy_updated" => Some(Self::PolicyUpdated),
            _ => None,
        }
    }
}

/// 诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaDiagnosticSeverity {
    /// 信息。
    Info,
    /// 警告。
    Warning,
    /// 错误。
    Error,
}

impl NarrativeQuestDeltaDiagnosticSeverity {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    /// 由字符串解析严重级别。
    #[must_use]
    pub fn from_str_token(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// 结构化诊断代码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrativeQuestDeltaRuntimeDiagnosticCode {
    /// 存储加载成功且无需恢复。
    StoreLoadClean,
    /// 存储加载触发备份或历史恢复。
    StoreLoadRecovered,
    /// 存储为空，维持当前基线。
    StoreLoadEmpty,
    /// 存储加载失败。
    StoreLoadFailed,
    /// 资产层预检未通过。
    PreflightBlocked,
    /// 门禁判定需要审批授权。
    GateApprovalRequired,
    /// 门禁判定阻断。
    GateBlocked,
    /// 审批令牌缺失或不匹配。
    ApprovalTokenMissingOrInvalid,
    /// 双层 BLAKE3 摘要校验失败。
    DualLayerDigestMismatch,
    /// PIE 会话期间禁止持久化写入。
    PiePersistenceBlocked,
    /// PIE 会话状态不匹配（重复进入或未进入即退出）。
    PieSessionMismatch,
    /// 热切换已提交。
    HotSwapCommitted,
    /// 热切换为幂等空操作。
    HotSwapIdempotentNoop,
    /// 命中故障注入点并已安全中止。
    FaultInjected,
    /// 回滚已提交。
    RollbackCommitted,
    /// 历史重放已完成。
    HistoryReplayed,
    /// 运行时策略已更新。
    PolicyUpdated,
}

impl NarrativeQuestDeltaRuntimeDiagnosticCode {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoadClean => "store_load_clean",
            Self::StoreLoadRecovered => "store_load_recovered",
            Self::StoreLoadEmpty => "store_load_empty",
            Self::StoreLoadFailed => "store_load_failed",
            Self::PreflightBlocked => "preflight_blocked",
            Self::GateApprovalRequired => "gate_approval_required",
            Self::GateBlocked => "gate_blocked",
            Self::ApprovalTokenMissingOrInvalid => "approval_token_missing_or_invalid",
            Self::DualLayerDigestMismatch => "dual_layer_digest_mismatch",
            Self::PiePersistenceBlocked => "pie_persistence_blocked",
            Self::PieSessionMismatch => "pie_session_mismatch",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::HotSwapIdempotentNoop => "hot_swap_idempotent_noop",
            Self::FaultInjected => "fault_injected",
            Self::RollbackCommitted => "rollback_committed",
            Self::HistoryReplayed => "history_replayed",
            Self::PolicyUpdated => "policy_updated",
        }
    }

    /// 由字符串解析诊断代码。
    #[must_use]
    pub fn from_str_token(raw: &str) -> Option<Self> {
        match raw {
            "store_load_clean" => Some(Self::StoreLoadClean),
            "store_load_recovered" => Some(Self::StoreLoadRecovered),
            "store_load_empty" => Some(Self::StoreLoadEmpty),
            "store_load_failed" => Some(Self::StoreLoadFailed),
            "preflight_blocked" => Some(Self::PreflightBlocked),
            "gate_approval_required" => Some(Self::GateApprovalRequired),
            "gate_blocked" => Some(Self::GateBlocked),
            "approval_token_missing_or_invalid" => Some(Self::ApprovalTokenMissingOrInvalid),
            "dual_layer_digest_mismatch" => Some(Self::DualLayerDigestMismatch),
            "pie_persistence_blocked" => Some(Self::PiePersistenceBlocked),
            "pie_session_mismatch" => Some(Self::PieSessionMismatch),
            "hot_swap_committed" => Some(Self::HotSwapCommitted),
            "hot_swap_idempotent_noop" => Some(Self::HotSwapIdempotentNoop),
            "fault_injected" => Some(Self::FaultInjected),
            "rollback_committed" => Some(Self::RollbackCommitted),
            "history_replayed" => Some(Self::HistoryReplayed),
            "policy_updated" => Some(Self::PolicyUpdated),
            _ => None,
        }
    }
}

/// 叙事任务增量补丁运行时桥接策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaRuntimePolicy {
    /// 审计门禁策略。
    pub audit_gate_policy: NarrativeQuestDeltaAuditGatePolicy,
    /// 是否全局允许修改锁定/主线核心任务。
    pub allow_locked_quest_mutation: bool,
    /// 按 `quest_id` 显式授权修改的锁定任务白名单。
    pub approved_locked_quest_ids: BTreeSet<String>,
    /// 是否全局允许修改/移除受保护任务阶段。
    pub allow_protected_stage_mutation: bool,
    /// 按 `quest_id::stage_id` 或 `stage_id` 显式授权的受保护阶段白名单。
    pub approved_protected_stage_ids: BTreeSet<String>,
    /// 是否允许变更 `protected_mainline_quest_ids` 策略集合。
    pub allow_protected_mainline_policy_change: bool,
    /// 是否允许空补丁（无任何变更）。
    pub allow_noop_patch: bool,
    /// 是否允许幂等重放（目标摘要与当前活跃快照一致）。
    pub allow_idempotent_replay: bool,
    /// 是否要求 `target_revision > base_revision`。
    pub require_strictly_increasing_revision: bool,
    /// 可选审批令牌：配置后，凡涉及高风险审批的补丁必须在 `approval_notes["approval_token"]` 携带完全一致令牌。
    pub required_approval_token: Option<String>,
    /// PIE 会话期间是否阻断持久化落盘（默认 `true`）。
    pub block_persistence_during_pie: bool,
    /// 事务历史环形缓冲上限（必须 `>= 1`）。
    pub max_history_len: usize,
    /// 诊断环形缓冲上限（必须 `>= 1`）。
    pub max_diagnostics_len: usize,
    /// 事件环形缓冲上限（必须 `>= 1`）。
    pub max_events_len: usize,
    /// 内存回滚栈深度上限（必须 `>= 1`）。
    pub max_rollback_stack_len: usize,
}

impl Default for NarrativeQuestDeltaRuntimePolicy {
    fn default() -> Self {
        Self {
            audit_gate_policy: NarrativeQuestDeltaAuditGatePolicy::AllowRequiresApprovalWithPolicy,
            allow_locked_quest_mutation: false,
            approved_locked_quest_ids: BTreeSet::new(),
            allow_protected_stage_mutation: false,
            approved_protected_stage_ids: BTreeSet::new(),
            allow_protected_mainline_policy_change: false,
            allow_noop_patch: true,
            allow_idempotent_replay: true,
            require_strictly_increasing_revision: true,
            required_approval_token: None,
            block_persistence_during_pie: true,
            max_history_len: DEFAULT_MAX_NARRATIVE_QUEST_DELTA_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_NARRATIVE_QUEST_DELTA_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_NARRATIVE_QUEST_DELTA_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_NARRATIVE_QUEST_DELTA_ROLLBACK_STACK_LEN,
        }
    }
}

impl NarrativeQuestDeltaRuntimePolicy {
    /// 校验策略参数合法性。
    pub fn validate(&self) -> Result<(), NarrativeQuestDeltaBridgeError> {
        if self.max_history_len == 0
            || self.max_diagnostics_len == 0
            || self.max_events_len == 0
            || self.max_rollback_stack_len == 0
        {
            return Err(NarrativeQuestDeltaBridgeError::InvalidPolicy {
                reason: "ring buffer capacities must all be >= 1".to_string(),
            });
        }
        if let Some(token) = &self.required_approval_token
            && token.trim().is_empty()
        {
            return Err(NarrativeQuestDeltaBridgeError::InvalidPolicy {
                reason: "required_approval_token must not be empty or whitespace".to_string(),
            });
        }
        Ok(())
    }

    /// 转换为资产层预检选项。
    #[must_use]
    pub fn to_asset_preflight_options(&self) -> NarrativeQuestDeltaPreflightOptions {
        let allow_all =
            self.audit_gate_policy == NarrativeQuestDeltaAuditGatePolicy::AllowAllValidated;
        NarrativeQuestDeltaPreflightOptions {
            allow_locked_quest_mutation: allow_all || self.allow_locked_quest_mutation,
            allow_protected_stage_mutation: allow_all || self.allow_protected_stage_mutation,
            allow_protected_mainline_policy_change: allow_all
                || self.allow_protected_mainline_policy_change,
            allow_noop_patch: self.allow_noop_patch,
            allow_idempotent_replay: self.allow_idempotent_replay,
            require_strictly_increasing_revision: self.require_strictly_increasing_revision,
            approved_locked_quest_ids: self.approved_locked_quest_ids.clone(),
            approved_protected_stage_ids: self.approved_protected_stage_ids.clone(),
        }
    }

    /// 转换为持久化存储层审批选项。
    #[must_use]
    pub fn to_store_approval_options(&self) -> NarrativeQuestDeltaApprovalOptions {
        if self.audit_gate_policy == NarrativeQuestDeltaAuditGatePolicy::AllowAllValidated {
            return NarrativeQuestDeltaApprovalOptions::allow_all();
        }
        NarrativeQuestDeltaApprovalOptions {
            allow_locked_quest_mutation: self.allow_locked_quest_mutation,
            approved_locked_quest_ids: self.approved_locked_quest_ids.clone(),
            allow_protected_stage_mutation: self.allow_protected_stage_mutation,
            approved_protected_stage_ids: self.approved_protected_stage_ids.clone(),
            allow_protected_mainline_policy_change: self.allow_protected_mainline_policy_change,
        }
    }
}

/// 运行期诊断记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaRuntimeDiagnostic {
    /// 逻辑帧号。
    pub logical_tick: u64,
    /// 严重级别。
    pub severity: NarrativeQuestDeltaDiagnosticSeverity,
    /// 诊断代码。
    pub code: NarrativeQuestDeltaRuntimeDiagnosticCode,
    /// 关联目标（可选，如 `quest_id` 或 `patch_id`）。
    pub target: Option<String>,
    /// 人类可读诊断说明。
    pub message: String,
}

/// 运行期事件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaRuntimeEvent {
    /// 逻辑帧号。
    pub logical_tick: u64,
    /// 事件种类。
    pub kind: NarrativeQuestDeltaEventKind,
    /// 关联事务 ID（可选）。
    pub tx_id: Option<u64>,
    /// 关联补丁标识（可选）。
    pub patch_id: Option<String>,
    /// 事件详情。
    pub detail: String,
}

/// 门禁评估决策结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaGateDecision {
    /// 最终门禁裁决。
    pub verdict: NarrativeQuestDeltaGateVerdict,
    /// 受影响的锁定任务 ID 集合。
    pub locked_quest_ids: BTreeSet<String>,
    /// 受影响的受保护阶段标识集合。
    pub protected_stage_ids: BTreeSet<String>,
    /// 是否涉及主线任务保护策略变更。
    pub mainline_policy_changed: bool,
    /// 是否触发审批令牌校验且未通过。
    pub approval_token_rejected: bool,
    /// 详细原因列表。
    pub reasons: Vec<String>,
}

/// 热切换 / 回滚 / 加载事务记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaTxRecord {
    /// 单调递增事务 ID。
    pub tx_id: u64,
    /// 事务发生时的逻辑帧号。
    pub logical_tick: u64,
    /// 事务状态。
    pub status: NarrativeQuestDeltaTxStatus,
    /// 关联补丁标识（可选）。
    pub patch_id: Option<String>,
    /// 关联持久化序号（可选）。
    pub store_sequence: Option<u64>,
    /// 事务前快照修订号。
    pub from_revision: u64,
    /// 事务后快照修订号。
    pub to_revision: u64,
    /// 事务前快照 BLAKE3 十六进制摘要。
    pub from_digest_hex: String,
    /// 事务后快照 BLAKE3 十六进制摘要。
    pub to_digest_hex: String,
    /// 摘要说明。
    pub note: String,
    /// 事务记录自身 BLAKE3 十六进制摘要。
    pub tx_digest_hex: String,
}

impl NarrativeQuestDeltaTxRecord {
    /// 计算事务记录自身 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn compute_tx_digest_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_QUEST_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
        hash_u64(&mut hasher, self.tx_id);
        hash_u64(&mut hasher, self.logical_tick);
        hash_str(&mut hasher, self.status.as_str());
        hash_opt_str(&mut hasher, self.patch_id.as_deref());
        hash_opt_u64(&mut hasher, self.store_sequence);
        hash_u64(&mut hasher, self.from_revision);
        hash_u64(&mut hasher, self.to_revision);
        hash_str(&mut hasher, &self.from_digest_hex);
        hash_str(&mut hasher, &self.to_digest_hex);
        hash_str(&mut hasher, &self.note);
        hash_to_hex(&hasher.finalize())
    }

    /// 校验事务记录自校验摘要是否一致。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.tx_digest_hex == self.compute_tx_digest_hex()
    }
}

/// 持久化落盘附带元数据请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPersistRequest<'a> {
    /// 补丁唯一标识。
    pub patch_id: &'a str,
    /// 单调逻辑序号（`>= 1`）。
    pub sequence: u64,
    /// 提交作者。
    pub author: &'a str,
    /// 提交原因。
    pub reason: &'a str,
    /// 审批备注键值对（可包含 `approval_token`）。
    pub approval_notes: BTreeMap<String, String>,
}

impl<'a> NarrativeQuestDeltaPersistRequest<'a> {
    /// 构造持久化请求。
    #[must_use]
    pub fn new(patch_id: &'a str, sequence: u64, author: &'a str, reason: &'a str) -> Self {
        Self {
            patch_id,
            sequence,
            author,
            reason,
            approval_notes: BTreeMap::new(),
        }
    }

    /// 追加一条审批备注键值对。
    #[must_use]
    pub fn with_approval_note(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.approval_notes.insert(key.into(), value.into());
        self
    }

    /// 设置审批令牌（写入 `approval_notes["approval_token"]`）。
    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.approval_notes
            .insert("approval_token".to_string(), token.into());
        self
    }
}

/// 预检演练结果（只读，不修改运行时状态）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPreviewOutcome {
    /// 门禁评估结果。
    pub gate: NarrativeQuestDeltaGateDecision,
    /// 资产层预检诊断报告（应用资产补丁时填充）。
    pub preflight_report: Option<NarrativeQuestDeltaDiagnosticReport>,
    /// 预计目标修订号。
    pub target_revision: u64,
    /// 预计目标快照摘要（预检通过时可用）。
    pub target_digest_hex: Option<String>,
    /// 预计总变更操作数。
    pub total_operations: u32,
}

/// 持久化存储加载结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaStoreLoadOutcome {
    /// 加载模式。
    pub mode: NarrativeQuestDeltaStoreLoadMode,
    /// 恢复来源。
    pub recovery_source: NarrativeQuestDeltaPatchRecoverySource,
    /// 是否触发了自动恢复。
    pub recovered: bool,
    /// 被隔离的损坏文件数量。
    pub quarantined_file_count: usize,
    /// 加载后活跃补丁标识（为空存储时 `None`）。
    pub loaded_patch_id: Option<String>,
    /// 加载后活跃补丁序号。
    pub loaded_sequence: Option<u64>,
    /// 当前活跃快照修订号。
    pub active_revision: u64,
    /// 当前活跃快照 BLAKE3 十六进制摘要。
    pub active_digest_hex: String,
    /// 对应事务记录。
    pub tx_record: NarrativeQuestDeltaTxRecord,
}

/// 热切换结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaHotSwapOutcome {
    /// 门禁决策。
    pub gate: NarrativeQuestDeltaGateDecision,
    /// 是否为幂等空操作。
    pub idempotent_noop: bool,
    /// 是否已持久化写入磁盘。
    pub persisted: bool,
    /// 持久化后的快照序号（未持久化时为 `None`）。
    pub persisted_sequence: Option<u64>,
    /// 切换后活跃快照修订号。
    pub active_revision: u64,
    /// 切换后活跃快照 BLAKE3 十六进制摘要。
    pub active_digest_hex: String,
    /// 事务记录。
    pub tx_record: NarrativeQuestDeltaTxRecord,
}

/// 回滚结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaRollbackOutcome {
    /// 回滚后活跃快照修订号。
    pub restored_revision: u64,
    /// 回滚后活跃快照 BLAKE3 十六进制摘要。
    pub restored_digest_hex: String,
    /// 回滚后活跃补丁标识（若有）。
    pub restored_patch_id: Option<String>,
    /// 回滚后活跃持久化序号（若有）。
    pub restored_sequence: Option<u64>,
    /// 剩余内存回滚栈深度。
    pub remaining_rollback_depth: usize,
    /// 事务记录。
    pub tx_record: NarrativeQuestDeltaTxRecord,
}

/// 持久化历史链重放结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaReplayOutcome {
    /// 重放的补丁条数。
    pub replayed_patches: usize,
    /// 重放完成后的活跃修订号。
    pub active_revision: u64,
    /// 重放完成后的活跃快照摘要。
    pub active_digest_hex: String,
    /// 最后一条重放的补丁标识。
    pub last_patch_id: Option<String>,
    /// 最后一条重放的持久化序号。
    pub last_sequence: Option<u64>,
    /// 事务记录。
    pub tx_record: NarrativeQuestDeltaTxRecord,
}

/// 结构化运行时状态摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaStatusSummary {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 工作区标识。
    pub workspace_id: String,
    /// 默认语言区域。
    pub default_locale: String,
    /// 当前活跃快照修订号。
    pub active_revision: u64,
    /// 当前活跃快照 BLAKE3 十六进制摘要。
    pub active_digest_hex: String,
    /// 当前活跃任务数量。
    pub quest_count: usize,
    /// 受保护主线任务数量。
    pub protected_mainline_quest_count: usize,
    /// 当前活跃持久化补丁标识。
    pub active_patch_id: Option<String>,
    /// 当前活跃持久化序号。
    pub active_sequence: Option<u64>,
    /// 当前活跃内层载荷摘要。
    pub active_payload_blake3_hex: Option<String>,
    /// 当前活跃外层封装摘要。
    pub active_content_blake3_hex: Option<String>,
    /// 是否处于 PIE 隔离会话中。
    pub pie_active: bool,
    /// 当前逻辑帧号。
    pub logical_tick: u64,
    /// 内存回滚栈深度。
    pub rollback_depth: usize,
    /// 事务历史条数。
    pub history_len: usize,
    /// 诊断队列条数。
    pub diagnostics_len: usize,
    /// 事件队列条数。
    pub events_len: usize,
    /// 桥接器整体运行态 BLAKE3 十六进制摘要。
    pub runtime_state_digest_hex: String,
}

/// 叙事任务增量补丁运行时桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeQuestDeltaBridgeError {
    /// 策略配置非法。
    InvalidPolicy { reason: String },
    /// 资产层错误。
    AssetError(NarrativeQuestDeltaError),
    /// 持久化存储层错误。
    StoreError(NarrativeQuestDeltaPatchStoreError),
    /// 工作区标识不匹配。
    WorkspaceMismatch { expected: String, actual: String },
    /// 双层摘要校验失败。
    DualLayerDigestMismatch {
        layer: &'static str,
        expected: String,
        actual: String,
    },
    /// 门禁要求额外审批授权或审批令牌。
    GateApprovalRequired(Box<NarrativeQuestDeltaGateDecision>),
    /// 门禁阻断补丁执行。
    GateBlocked(Box<NarrativeQuestDeltaGateDecision>),
    /// PIE 会话期间禁止持久化写入。
    PiePersistenceBlocked,
    /// PIE 会话已在运行，禁止重复进入。
    PieSessionAlreadyActive,
    /// 当前未处于 PIE 会话中，无法退出。
    PieSessionNotActive,
    /// 内存回滚栈为空。
    EmptyRollbackStack,
    /// 命中 4 阶段故障注入点。
    FaultInjected { stage: &'static str },
    /// 快照序列化或反序列化错误。
    SerializationError {
        format: &'static str,
        message: String,
    },
    /// 快照自校验完整性失败。
    SnapshotIntegrityError { reason: String },
}

impl fmt::Display for NarrativeQuestDeltaBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => write!(f, "invalid runtime policy: {reason}"),
            Self::AssetError(err) => write!(f, "asset quest delta error: {err}"),
            Self::StoreError(err) => write!(f, "store quest delta error: {err}"),
            Self::WorkspaceMismatch { expected, actual } => {
                write!(
                    f,
                    "workspace mismatch: expected '{expected}', got '{actual}'"
                )
            }
            Self::DualLayerDigestMismatch {
                layer,
                expected,
                actual,
            } => write!(
                f,
                "dual-layer digest mismatch ({layer}): expected {expected}, actual {actual}"
            ),
            Self::GateApprovalRequired(decision) => write!(
                f,
                "narrative quest delta requires approval ({})",
                decision.reasons.join("; ")
            ),
            Self::GateBlocked(decision) => write!(
                f,
                "narrative quest delta blocked by gate ({})",
                decision.reasons.join("; ")
            ),
            Self::PiePersistenceBlocked => {
                write!(f, "persistence is blocked while PIE session is active")
            }
            Self::PieSessionAlreadyActive => write!(f, "PIE session is already active"),
            Self::PieSessionNotActive => write!(f, "PIE session is not active"),
            Self::EmptyRollbackStack => write!(f, "rollback stack is empty"),
            Self::FaultInjected { stage } => write!(f, "fault injected at stage '{stage}'"),
            Self::SerializationError { format, message } => {
                write!(f, "{format} serialization error: {message}")
            }
            Self::SnapshotIntegrityError { reason } => {
                write!(f, "runtime snapshot integrity error: {reason}")
            }
        }
    }
}

impl std::error::Error for NarrativeQuestDeltaBridgeError {}

impl From<NarrativeQuestDeltaError> for NarrativeQuestDeltaBridgeError {
    fn from(value: NarrativeQuestDeltaError) -> Self {
        Self::AssetError(value)
    }
}

impl From<NarrativeQuestDeltaPatchStoreError> for NarrativeQuestDeltaBridgeError {
    fn from(value: NarrativeQuestDeltaPatchStoreError) -> Self {
        Self::StoreError(value)
    }
}

/// 可持久化、可自校验的桥接器运行时诊断快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaRuntimeSnapshot {
    /// Schema 版本号。
    pub schema_version: u32,
    /// 工作区标识。
    pub workspace_id: String,
    /// 默认语言区域。
    pub default_locale: String,
    /// 逻辑帧号。
    pub logical_tick: u64,
    /// 当前活跃快照修订号。
    pub active_revision: u64,
    /// 当前活跃快照 BLAKE3 十六进制摘要。
    pub active_digest_hex: String,
    /// 基线快照修订号。
    pub baseline_revision: u64,
    /// 基线快照 BLAKE3 十六进制摘要。
    pub baseline_digest_hex: String,
    /// 当前活跃任务 ID 集合。
    pub active_quest_ids: BTreeSet<String>,
    /// 受保护主线任务 ID 集合。
    pub protected_mainline_quest_ids: BTreeSet<String>,
    /// 当前活跃补丁标识。
    pub active_patch_id: Option<String>,
    /// 当前活跃持久化序号。
    pub active_sequence: Option<u64>,
    /// 当前活跃内层载荷摘要。
    pub active_payload_blake3_hex: Option<String>,
    /// 当前活跃外层封装摘要。
    pub active_content_blake3_hex: Option<String>,
    /// 是否处于 PIE 隔离态。
    pub pie_active: bool,
    /// 当前内存回滚栈深度。
    pub rollback_depth: usize,
    /// 当前生效运行时策略。
    pub policy: NarrativeQuestDeltaRuntimePolicy,
    /// 事务历史记录。
    pub history: Vec<NarrativeQuestDeltaTxRecord>,
    /// 运行期诊断记录。
    pub diagnostics: Vec<NarrativeQuestDeltaRuntimeDiagnostic>,
    /// 运行期事件记录。
    pub events: Vec<NarrativeQuestDeltaRuntimeEvent>,
    /// 运行时状态 BLAKE3 十六进制摘要。
    pub runtime_state_digest_hex: String,
    /// 快照自身 BLAKE3 十六进制自校验摘要。
    pub snapshot_digest_hex: String,
}

impl NarrativeQuestDeltaRuntimeSnapshot {
    /// 计算快照自身 BLAKE3 十六进制自校验摘要。
    #[must_use]
    pub fn compute_self_digest_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_QUEST_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.workspace_id);
        hash_str(&mut hasher, &self.default_locale);
        hash_u64(&mut hasher, self.logical_tick);
        hash_u64(&mut hasher, self.active_revision);
        hash_str(&mut hasher, &self.active_digest_hex);
        hash_u64(&mut hasher, self.baseline_revision);
        hash_str(&mut hasher, &self.baseline_digest_hex);
        hash_u64(&mut hasher, self.active_quest_ids.len() as u64);
        for qid in &self.active_quest_ids {
            hash_str(&mut hasher, qid);
        }
        hash_u64(&mut hasher, self.protected_mainline_quest_ids.len() as u64);
        for qid in &self.protected_mainline_quest_ids {
            hash_str(&mut hasher, qid);
        }
        hash_opt_str(&mut hasher, self.active_patch_id.as_deref());
        hash_opt_u64(&mut hasher, self.active_sequence);
        hash_opt_str(&mut hasher, self.active_payload_blake3_hex.as_deref());
        hash_opt_str(&mut hasher, self.active_content_blake3_hex.as_deref());
        hash_bool(&mut hasher, self.pie_active);
        hash_u64(&mut hasher, self.rollback_depth as u64);
        hash_policy(&mut hasher, &self.policy);
        hash_u64(&mut hasher, self.history.len() as u64);
        for tx in &self.history {
            hash_str(&mut hasher, &tx.tx_digest_hex);
        }
        hash_u64(&mut hasher, self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_u64(&mut hasher, diag.logical_tick);
            hash_str(&mut hasher, diag.severity.as_str());
            hash_str(&mut hasher, diag.code.as_str());
            hash_opt_str(&mut hasher, diag.target.as_deref());
            hash_str(&mut hasher, &diag.message);
        }
        hash_u64(&mut hasher, self.events.len() as u64);
        for ev in &self.events {
            hash_u64(&mut hasher, ev.logical_tick);
            hash_str(&mut hasher, ev.kind.as_str());
            hash_opt_u64(&mut hasher, ev.tx_id);
            hash_opt_str(&mut hasher, ev.patch_id.as_deref());
            hash_str(&mut hasher, &ev.detail);
        }
        hash_str(&mut hasher, &self.runtime_state_digest_hex);
        hash_to_hex(&hasher.finalize())
    }

    /// 校验快照自身摘要是否匹配。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.snapshot_digest_hex == self.compute_self_digest_hex()
    }

    /// 完整校验快照结构、策略、事务自校验摘要与快照自校验摘要。
    pub fn validate_integrity(&self) -> Result<(), NarrativeQuestDeltaBridgeError> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(NarrativeQuestDeltaBridgeError::SnapshotIntegrityError {
                reason: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, NARRATIVE_QUEST_DELTA_BRIDGE_SCHEMA_VERSION
                ),
            });
        }
        self.policy.validate()?;
        for tx in &self.history {
            if !tx.verify_self_digest() {
                return Err(NarrativeQuestDeltaBridgeError::SnapshotIntegrityError {
                    reason: format!("tx {} digest mismatch", tx.tx_id),
                });
            }
        }
        if !self.verify_self_digest() {
            return Err(NarrativeQuestDeltaBridgeError::SnapshotIntegrityError {
                reason: "snapshot_digest_hex mismatch".to_string(),
            });
        }
        Ok(())
    }

    /// 写入规范化 LF 换行 RON 字符串到调用方提供的缓冲（零额外目标字符串分配）。
    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let mut writer = RonWriter::new(out);
        writer.write_snapshot(self);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }

    /// 序列化为规范化 LF 换行 RON 字符串。
    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out);
        out
    }

    /// 从规范化 RON 字符串解析并校验完整性（拒绝未知字段、重复字段、浮点字面量与篡改摘要）。
    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeQuestDeltaBridgeError> {
        let mut parser = StrictRonParser::new(raw);
        let value = parser.parse_value()?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(NarrativeQuestDeltaBridgeError::SerializationError {
                format: "ron",
                message: format!("unexpected trailing tokens at byte {}", parser.pos),
            });
        }
        let parsed = parse_snapshot_from_json(&value).map_err(|err| match err {
            NarrativeQuestDeltaBridgeError::SerializationError { message, .. } => {
                NarrativeQuestDeltaBridgeError::SerializationError {
                    format: "ron",
                    message,
                }
            }
            other => other,
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    /// 写入严格确定性 LF 换行 JSON 到调用方提供的缓冲（零额外目标字符串分配）。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        writer.write_snapshot(self);
        if pretty && !out.ends_with('\n') {
            out.push('\n');
        }
    }

    /// 序列化为严格确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从严格 JSON 字符串解析并校验完整性（拒绝未知字段、重复键、浮点字面量与篡改摘要）。
    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeQuestDeltaBridgeError> {
        let mut parser = StrictJsonParser::new(raw);
        let value = parser.parse_value()?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(NarrativeQuestDeltaBridgeError::SerializationError {
                format: "json",
                message: format!("unexpected trailing tokens at byte {}", parser.pos),
            });
        }
        let snapshot = parse_snapshot_from_json(&value)?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone)]
struct RollbackFrame {
    rollback_plan: NarrativeQuestDeltaRollbackPlan,
    previous_patch_id: Option<String>,
    previous_sequence: Option<u64>,
    previous_payload_blake3_hex: Option<String>,
    previous_content_blake3_hex: Option<String>,
}

#[derive(Debug, Clone)]
struct PieBackupState {
    active_snapshot: NarrativeQuestSetSnapshot,
    active_store_baseline: NarrativeQuestSetBaselineSnapshot,
    policy: NarrativeQuestDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    active_sequence: Option<u64>,
    active_patch_id: Option<String>,
    active_payload_blake3_hex: Option<String>,
    active_content_blake3_hex: Option<String>,
    rollback_stack: Vec<RollbackFrame>,
    history: Vec<NarrativeQuestDeltaTxRecord>,
    diagnostics: Vec<NarrativeQuestDeltaRuntimeDiagnostic>,
    events: Vec<NarrativeQuestDeltaRuntimeEvent>,
}

/// 叙事任务增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct NarrativeQuestDeltaPatchRuntimeBridge {
    baseline_snapshot: NarrativeQuestSetSnapshot,
    baseline_store_snapshot: NarrativeQuestSetBaselineSnapshot,
    active_snapshot: NarrativeQuestSetSnapshot,
    active_store_baseline: NarrativeQuestSetBaselineSnapshot,
    policy: NarrativeQuestDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    active_sequence: Option<u64>,
    active_patch_id: Option<String>,
    active_payload_blake3_hex: Option<String>,
    active_content_blake3_hex: Option<String>,
    rollback_stack: Vec<RollbackFrame>,
    history: Vec<NarrativeQuestDeltaTxRecord>,
    diagnostics: Vec<NarrativeQuestDeltaRuntimeDiagnostic>,
    events: Vec<NarrativeQuestDeltaRuntimeEvent>,
    pie_active: bool,
    pie_backup: Option<PieBackupState>,
}

impl NarrativeQuestDeltaPatchRuntimeBridge {
    /// 以单一已校验基线快照初始化运行时桥接器。
    pub fn new(
        baseline_snapshot: NarrativeQuestSetSnapshot,
        policy: NarrativeQuestDeltaRuntimePolicy,
    ) -> Result<Self, NarrativeQuestDeltaBridgeError> {
        Self::with_baseline_pair(baseline_snapshot.clone(), baseline_snapshot, policy)
    }

    /// 以显式基线快照与当前活跃快照初始化运行时桥接器。
    pub fn with_baseline_pair(
        baseline_snapshot: NarrativeQuestSetSnapshot,
        active_snapshot: NarrativeQuestSetSnapshot,
        policy: NarrativeQuestDeltaRuntimePolicy,
    ) -> Result<Self, NarrativeQuestDeltaBridgeError> {
        policy.validate()?;
        baseline_snapshot.validate_integrity()?;
        active_snapshot.validate_integrity()?;
        if baseline_snapshot.workspace_id != active_snapshot.workspace_id {
            return Err(NarrativeQuestDeltaBridgeError::WorkspaceMismatch {
                expected: baseline_snapshot.workspace_id,
                actual: active_snapshot.workspace_id,
            });
        }
        let baseline_store_snapshot = asset_to_store_baseline(&baseline_snapshot)?;
        let active_store_baseline = asset_to_store_baseline(&active_snapshot)?;
        Ok(Self {
            baseline_snapshot,
            baseline_store_snapshot,
            active_snapshot,
            active_store_baseline,
            policy,
            logical_tick: 0,
            next_tx_id: 1,
            active_sequence: None,
            active_patch_id: None,
            active_payload_blake3_hex: None,
            active_content_blake3_hex: None,
            rollback_stack: Vec::new(),
            history: Vec::new(),
            diagnostics: Vec::new(),
            events: Vec::new(),
            pie_active: false,
            pie_backup: None,
        })
    }

    /// 返回当前逻辑帧号。
    #[must_use]
    pub fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    /// 推进逻辑帧号（饱和加法）。
    pub fn advance_logical_tick(&mut self, delta: u64) {
        self.logical_tick = self.logical_tick.saturating_add(delta);
    }

    /// 返回当前生效策略。
    #[must_use]
    pub fn policy(&self) -> &NarrativeQuestDeltaRuntimePolicy {
        &self.policy
    }

    /// 更新运行时策略并裁剪有界队列。
    pub fn set_policy(
        &mut self,
        policy: NarrativeQuestDeltaRuntimePolicy,
    ) -> Result<(), NarrativeQuestDeltaBridgeError> {
        policy.validate()?;
        self.policy = policy;
        trim_ring(&mut self.history, self.policy.max_history_len);
        trim_ring(&mut self.diagnostics, self.policy.max_diagnostics_len);
        trim_ring(&mut self.events, self.policy.max_events_len);
        trim_ring(&mut self.rollback_stack, self.policy.max_rollback_stack_len);
        self.push_diagnostic(
            NarrativeQuestDeltaDiagnosticSeverity::Info,
            NarrativeQuestDeltaRuntimeDiagnosticCode::PolicyUpdated,
            None,
            format!(
                "policy updated (gate={}, block_pie_persist={})",
                self.policy.audit_gate_policy.as_str(),
                self.policy.block_persistence_during_pie
            ),
        );
        self.push_event(
            NarrativeQuestDeltaEventKind::PolicyUpdated,
            None,
            None,
            "runtime policy updated".to_string(),
        );
        Ok(())
    }

    /// 返回当前活跃资产快照。
    #[must_use]
    pub fn active_snapshot(&self) -> &NarrativeQuestSetSnapshot {
        &self.active_snapshot
    }

    /// 返回基线资产快照。
    #[must_use]
    pub fn baseline_snapshot(&self) -> &NarrativeQuestSetSnapshot {
        &self.baseline_snapshot
    }

    /// 返回当前活跃持久化基线表示。
    #[must_use]
    pub fn active_store_baseline(&self) -> &NarrativeQuestSetBaselineSnapshot {
        &self.active_store_baseline
    }

    /// 查询指定任务图记录。
    #[must_use]
    pub fn active_quest(&self, quest_id: &str) -> Option<&QuestGraphRecord> {
        self.active_snapshot.quests.get(quest_id)
    }

    /// 返回当前活跃任务 ID 集合。
    #[must_use]
    pub fn active_quest_ids(&self) -> BTreeSet<String> {
        self.active_snapshot.quests.keys().cloned().collect()
    }

    /// 计算指定活跃任务从入口阶段出发的可达阶段集合。
    #[must_use]
    pub fn active_quest_reachable_stage_ids(&self, quest_id: &str) -> BTreeSet<String> {
        self.active_snapshot
            .quests
            .get(quest_id)
            .map(QuestGraphRecord::reachable_stage_ids)
            .unwrap_or_default()
    }

    /// 返回当前活跃补丁标识。
    #[must_use]
    pub fn active_patch_id(&self) -> Option<&str> {
        self.active_patch_id.as_deref()
    }

    /// 返回当前活跃持久化序号。
    #[must_use]
    pub fn active_sequence(&self) -> Option<u64> {
        self.active_sequence
    }

    /// 返回当前活跃内层载荷 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn active_payload_blake3_hex(&self) -> Option<&str> {
        self.active_payload_blake3_hex.as_deref()
    }

    /// 返回当前活跃外层封装 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn active_content_blake3_hex(&self) -> Option<&str> {
        self.active_content_blake3_hex.as_deref()
    }

    /// 返回事务历史切片。
    #[must_use]
    pub fn history(&self) -> &[NarrativeQuestDeltaTxRecord] {
        &self.history
    }

    /// 返回诊断队列切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[NarrativeQuestDeltaRuntimeDiagnostic] {
        &self.diagnostics
    }

    /// 返回事件队列切片。
    #[must_use]
    pub fn events(&self) -> &[NarrativeQuestDeltaRuntimeEvent] {
        &self.events
    }

    /// 返回当前内存回滚栈深度。
    #[must_use]
    pub fn rollback_depth(&self) -> usize {
        self.rollback_stack.len()
    }

    /// 是否处于 PIE 会话隔离中。
    #[must_use]
    pub fn is_pie_active(&self) -> bool {
        self.pie_active
    }

    /// 进入 PIE 隔离会话并返回捕获时的运行时状态摘要。
    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], NarrativeQuestDeltaBridgeError> {
        if self.pie_active {
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Warning,
                NarrativeQuestDeltaRuntimeDiagnosticCode::PieSessionMismatch,
                None,
                "attempted to enter PIE while session is already active".to_string(),
            );
            return Err(NarrativeQuestDeltaBridgeError::PieSessionAlreadyActive);
        }
        let baseline_hash = self.runtime_state_digest_blake3();
        self.capture_pie_snapshot();
        self.push_event(
            NarrativeQuestDeltaEventKind::PieEntered,
            None,
            self.active_patch_id.clone(),
            format!("entered PIE at revision {}", self.active_snapshot.revision),
        );
        Ok(baseline_hash)
    }

    /// 退出 PIE 隔离会话并位级精确还原进入前基线状态。
    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], NarrativeQuestDeltaBridgeError> {
        if !self.pie_active {
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Warning,
                NarrativeQuestDeltaRuntimeDiagnosticCode::PieSessionMismatch,
                None,
                "attempted to exit PIE while no session is active".to_string(),
            );
            return Err(NarrativeQuestDeltaBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.runtime_state_digest_blake3())
    }

    /// 计算当前桥接器完整运行态 BLAKE3 32 字节摘要。
    #[must_use]
    pub fn runtime_state_digest_blake3(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NARRATIVE_QUEST_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        hash_u32(&mut hasher, NARRATIVE_QUEST_DELTA_BRIDGE_SCHEMA_VERSION);
        hash_str(&mut hasher, &self.active_snapshot.workspace_id);
        hash_str(&mut hasher, &self.active_snapshot.default_locale);
        hash_u64(&mut hasher, self.logical_tick);
        hash_u64(&mut hasher, self.next_tx_id);
        hash_u64(&mut hasher, self.active_snapshot.revision);
        hasher.write_bytes(&self.active_snapshot.snapshot_digest_blake3);
        hash_u64(&mut hasher, self.baseline_snapshot.revision);
        hasher.write_bytes(&self.baseline_snapshot.snapshot_digest_blake3);
        hash_opt_str(&mut hasher, self.active_patch_id.as_deref());
        hash_opt_u64(&mut hasher, self.active_sequence);
        hash_opt_str(&mut hasher, self.active_payload_blake3_hex.as_deref());
        hash_opt_str(&mut hasher, self.active_content_blake3_hex.as_deref());
        hash_bool(&mut hasher, self.pie_active);
        hash_u64(&mut hasher, self.rollback_stack.len() as u64);
        for frame in &self.rollback_stack {
            hasher.write_bytes(&frame.rollback_plan.rollback_digest_blake3);
        }
        hash_policy(&mut hasher, &self.policy);
        hash_u64(&mut hasher, self.history.len() as u64);
        for tx in &self.history {
            hash_str(&mut hasher, &tx.tx_digest_hex);
        }
        hash_u64(&mut hasher, self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hash_u64(&mut hasher, diag.logical_tick);
            hash_str(&mut hasher, diag.severity.as_str());
            hash_str(&mut hasher, diag.code.as_str());
            hash_opt_str(&mut hasher, diag.target.as_deref());
            hash_str(&mut hasher, &diag.message);
        }
        hash_u64(&mut hasher, self.events.len() as u64);
        for ev in &self.events {
            hash_u64(&mut hasher, ev.logical_tick);
            hash_str(&mut hasher, ev.kind.as_str());
            hash_opt_u64(&mut hasher, ev.tx_id);
            hash_opt_str(&mut hasher, ev.patch_id.as_deref());
            hash_str(&mut hasher, &ev.detail);
        }
        hasher.finalize()
    }

    /// 返回当前桥接器运行态 BLAKE3 十六进制摘要。
    #[must_use]
    pub fn runtime_state_digest_hex(&self) -> String {
        hex_encode_32(&self.runtime_state_digest_blake3())
    }

    /// 生成结构化状态摘要。
    #[must_use]
    pub fn status_summary(&self) -> NarrativeQuestDeltaStatusSummary {
        NarrativeQuestDeltaStatusSummary {
            schema_version: NARRATIVE_QUEST_DELTA_BRIDGE_SCHEMA_VERSION,
            workspace_id: self.active_snapshot.workspace_id.clone(),
            default_locale: self.active_snapshot.default_locale.clone(),
            active_revision: self.active_snapshot.revision,
            active_digest_hex: self.active_snapshot.snapshot_digest_hex(),
            quest_count: self.active_snapshot.quests.len(),
            protected_mainline_quest_count: self.active_snapshot.protected_mainline_quest_ids.len(),
            active_patch_id: self.active_patch_id.clone(),
            active_sequence: self.active_sequence,
            active_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            pie_active: self.pie_active,
            logical_tick: self.logical_tick,
            rollback_depth: self.rollback_stack.len(),
            history_len: self.history.len(),
            diagnostics_len: self.diagnostics.len(),
            events_len: self.events.len(),
            runtime_state_digest_hex: self.runtime_state_digest_hex(),
        }
    }

    /// 捕获带自校验摘要的运行时诊断快照。
    #[must_use]
    pub fn capture_runtime_snapshot(&self) -> NarrativeQuestDeltaRuntimeSnapshot {
        let mut snap = NarrativeQuestDeltaRuntimeSnapshot {
            schema_version: NARRATIVE_QUEST_DELTA_BRIDGE_SCHEMA_VERSION,
            workspace_id: self.active_snapshot.workspace_id.clone(),
            default_locale: self.active_snapshot.default_locale.clone(),
            logical_tick: self.logical_tick,
            active_revision: self.active_snapshot.revision,
            active_digest_hex: self.active_snapshot.snapshot_digest_hex(),
            baseline_revision: self.baseline_snapshot.revision,
            baseline_digest_hex: self.baseline_snapshot.snapshot_digest_hex(),
            active_quest_ids: self.active_quest_ids(),
            protected_mainline_quest_ids: self.active_snapshot.protected_mainline_quest_ids.clone(),
            active_patch_id: self.active_patch_id.clone(),
            active_sequence: self.active_sequence,
            active_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            pie_active: self.pie_active,
            rollback_depth: self.rollback_stack.len(),
            policy: self.policy.clone(),
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            events: self.events.clone(),
            runtime_state_digest_hex: self.runtime_state_digest_hex(),
            snapshot_digest_hex: String::new(),
        };
        snap.snapshot_digest_hex = snap.compute_self_digest_hex();
        snap
    }

    /// 只读预检资产层增量补丁（不修改运行时状态）。
    pub fn preview_asset_patch(
        &self,
        patch: &NarrativeQuestDeltaPatch,
        approval_token: Option<&str>,
    ) -> Result<NarrativeQuestDeltaPreviewOutcome, NarrativeQuestDeltaBridgeError> {
        patch.validate_integrity()?;
        if patch.workspace_id != self.active_snapshot.workspace_id {
            return Err(NarrativeQuestDeltaBridgeError::WorkspaceMismatch {
                expected: self.active_snapshot.workspace_id.clone(),
                actual: patch.workspace_id.clone(),
            });
        }
        let preflight_opts = self.policy.to_asset_preflight_options();
        let report = preflight_narrative_quest_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        );
        let gate = self.evaluate_asset_patch_gate(patch, approval_token)?;
        let target_digest_hex = if report.passed {
            Some(hex_encode_32(&patch.target_digest_blake3))
        } else {
            None
        };
        Ok(NarrativeQuestDeltaPreviewOutcome {
            gate,
            preflight_report: Some(report),
            target_revision: patch.target_revision,
            target_digest_hex,
            total_operations: patch.stats.total_operations,
        })
    }

    /// 只读预检目标资产快照与当前活跃快照之间的差异补丁。
    pub fn preview_target_snapshot(
        &self,
        target: &NarrativeQuestSetSnapshot,
        approval_token: Option<&str>,
    ) -> Result<NarrativeQuestDeltaPreviewOutcome, NarrativeQuestDeltaBridgeError> {
        let patch = plan_narrative_quest_delta(&self.active_snapshot, target)?;
        self.preview_asset_patch(&patch, approval_token)
    }

    /// 只读预检持久化补丁快照。
    pub fn preview_store_snapshot(
        &self,
        snapshot: &NarrativeQuestDeltaPatchSnapshot,
    ) -> Result<NarrativeQuestDeltaPreviewOutcome, NarrativeQuestDeltaBridgeError> {
        verify_store_snapshot_dual_digest(snapshot)?;
        if snapshot.workspace_id != self.active_snapshot.workspace_id {
            return Err(NarrativeQuestDeltaBridgeError::WorkspaceMismatch {
                expected: self.active_snapshot.workspace_id.clone(),
                actual: snapshot.workspace_id.clone(),
            });
        }
        let gate = self.evaluate_store_snapshot_gate(snapshot)?;
        let apply_opts = self.policy.to_store_approval_options();
        let target_digest_hex = apply_narrative_quest_delta_patch_to_baseline_with_options(
            &self.active_store_baseline,
            snapshot,
            &apply_opts,
        )
        .ok()
        .and_then(|next| store_to_asset_snapshot(&next).ok())
        .map(|asset| asset.snapshot_digest_hex());
        Ok(NarrativeQuestDeltaPreviewOutcome {
            gate,
            preflight_report: None,
            target_revision: snapshot.target_revision,
            target_digest_hex,
            total_operations: snapshot.stats.total_operations,
        })
    }

    /// 评估资产层增量补丁的审计门禁与审批令牌。
    pub fn evaluate_asset_patch_gate(
        &self,
        patch: &NarrativeQuestDeltaPatch,
        approval_token: Option<&str>,
    ) -> Result<NarrativeQuestDeltaGateDecision, NarrativeQuestDeltaBridgeError> {
        patch.validate_integrity()?;
        if patch.workspace_id != self.active_snapshot.workspace_id {
            return Err(NarrativeQuestDeltaBridgeError::WorkspaceMismatch {
                expected: self.active_snapshot.workspace_id.clone(),
                actual: patch.workspace_id.clone(),
            });
        }

        let mut locked_quest_ids = BTreeSet::new();
        let mut protected_stage_ids = BTreeSet::new();
        let mainline_policy_changed = !patch.protected_mainline_quest_deltas.is_empty();
        let mut reasons = Vec::new();
        let mut needs_approval = false;
        let mut blocked = false;

        for qdelta in &patch.quest_deltas {
            match &qdelta.op {
                NarrativeQuestGraphDeltaOp::Add { after } => {
                    if after.protection.is_protected() {
                        locked_quest_ids.insert(qdelta.quest_id.clone());
                        if !self.is_locked_quest_approved(&qdelta.quest_id) {
                            needs_approval = true;
                            reasons.push(format!(
                                "adding protected quest '{}' requires approval",
                                qdelta.quest_id
                            ));
                        }
                    }
                }
                NarrativeQuestGraphDeltaOp::Update { before, after } => {
                    if before.protection.is_protected() || after.protection.is_protected() {
                        locked_quest_ids.insert(qdelta.quest_id.clone());
                        if !self.is_locked_quest_approved(&qdelta.quest_id) {
                            needs_approval = true;
                            reasons.push(format!(
                                "updating protected quest '{}' requires approval",
                                qdelta.quest_id
                            ));
                        }
                    }
                    let before_protected = before.effective_protected_stages();
                    for stage_id in &before_protected {
                        let changed = match after.stages.get(stage_id) {
                            None => true,
                            Some(after_stage) => before.stages.get(stage_id) != Some(after_stage),
                        };
                        if changed {
                            let qualified = format!("{}::{stage_id}", qdelta.quest_id);
                            protected_stage_ids.insert(qualified.clone());
                            if !self.is_protected_stage_approved(&qdelta.quest_id, stage_id) {
                                needs_approval = true;
                                reasons.push(format!(
                                    "mutating protected stage '{qualified}' requires approval"
                                ));
                            }
                        }
                    }
                }
                NarrativeQuestGraphDeltaOp::Remove { before } => {
                    if before.protection.is_protected() {
                        locked_quest_ids.insert(qdelta.quest_id.clone());
                        if !self.is_locked_quest_approved(&qdelta.quest_id) {
                            needs_approval = true;
                            reasons.push(format!(
                                "removing protected quest '{}' requires approval",
                                qdelta.quest_id
                            ));
                        }
                    }
                    for stage_id in before.effective_protected_stages() {
                        let qualified = format!("{}::{stage_id}", qdelta.quest_id);
                        protected_stage_ids.insert(qualified.clone());
                        if !self.is_protected_stage_approved(&qdelta.quest_id, &stage_id) {
                            needs_approval = true;
                            reasons.push(format!(
                                "removing protected stage '{qualified}' requires approval"
                            ));
                        }
                    }
                }
            }
        }

        if mainline_policy_changed && !self.policy.allow_protected_mainline_policy_change {
            needs_approval = true;
            reasons.push(format!(
                "protected_mainline_quest_ids policy change ({} delta(s)) requires approval",
                patch.protected_mainline_quest_deltas.len()
            ));
        }

        let has_sensitive_mutation = !locked_quest_ids.is_empty()
            || !protected_stage_ids.is_empty()
            || mainline_policy_changed;

        let mut approval_token_rejected = false;
        if has_sensitive_mutation
            && self.policy.audit_gate_policy
                != NarrativeQuestDeltaAuditGatePolicy::AllowAllValidated
            && let Some(expected_token) = &self.policy.required_approval_token
            && approval_token != Some(expected_token.as_str())
        {
            approval_token_rejected = true;
            needs_approval = true;
            reasons.push(
                "approval_token is missing or does not match required policy token".to_string(),
            );
        }

        let preflight_opts = self.policy.to_asset_preflight_options();
        let report = preflight_narrative_quest_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        );
        if !report.passed {
            blocked = true;
            reasons.push(format!(
                "asset preflight failed with {} error(s)",
                report.summary.error_count
            ));
        }

        let verdict = match self.policy.audit_gate_policy {
            NarrativeQuestDeltaAuditGatePolicy::AllowAllValidated => {
                if blocked {
                    NarrativeQuestDeltaGateVerdict::Blocked
                } else {
                    NarrativeQuestDeltaGateVerdict::Allow
                }
            }
            NarrativeQuestDeltaAuditGatePolicy::StrictCleanOnly => {
                if blocked {
                    NarrativeQuestDeltaGateVerdict::Blocked
                } else if has_sensitive_mutation || needs_approval {
                    if reasons.is_empty() {
                        reasons
                            .push("StrictCleanOnly rejects sensitive quest mutations".to_string());
                    }
                    NarrativeQuestDeltaGateVerdict::Blocked
                } else {
                    NarrativeQuestDeltaGateVerdict::Allow
                }
            }
            NarrativeQuestDeltaAuditGatePolicy::AllowRequiresApprovalWithPolicy => {
                if blocked && !needs_approval {
                    NarrativeQuestDeltaGateVerdict::Blocked
                } else if needs_approval || approval_token_rejected {
                    NarrativeQuestDeltaGateVerdict::ApprovalRequired
                } else {
                    NarrativeQuestDeltaGateVerdict::Allow
                }
            }
        };

        Ok(NarrativeQuestDeltaGateDecision {
            verdict,
            locked_quest_ids,
            protected_stage_ids,
            mainline_policy_changed,
            approval_token_rejected,
            reasons,
        })
    }

    /// 评估持久化补丁快照的审计门禁与审批令牌。
    pub fn evaluate_store_snapshot_gate(
        &self,
        snapshot: &NarrativeQuestDeltaPatchSnapshot,
    ) -> Result<NarrativeQuestDeltaGateDecision, NarrativeQuestDeltaBridgeError> {
        verify_store_snapshot_dual_digest(snapshot)?;
        if snapshot.workspace_id != self.active_snapshot.workspace_id {
            return Err(NarrativeQuestDeltaBridgeError::WorkspaceMismatch {
                expected: self.active_snapshot.workspace_id.clone(),
                actual: snapshot.workspace_id.clone(),
            });
        }

        let mut locked_quest_ids = BTreeSet::new();
        let mut protected_stage_ids = BTreeSet::new();
        let mainline_policy_changed = !snapshot.protected_mainline_quest_deltas.is_empty();
        let mut reasons = Vec::new();
        let mut needs_approval = false;
        let blocked =
            snapshot.preflight_audit.verdict == NarrativeQuestDeltaPreflightVerdict::Blocked;
        if blocked {
            reasons.push("store preflight audit verdict is Blocked".to_string());
        }

        for (quest_id, change) in &snapshot.quest_deltas {
            let before_protected = change
                .before_protection
                .map(NarrativeQuestDeltaProtectionPolicy::is_protected)
                .unwrap_or(false);
            let after_protected = change
                .after
                .as_ref()
                .map(|q| q.protection.is_protected())
                .unwrap_or(false);
            if before_protected || after_protected {
                locked_quest_ids.insert(quest_id.clone());
                if !self.is_locked_quest_approved(quest_id) {
                    needs_approval = true;
                    reasons.push(format!(
                        "store delta mutates protected quest '{quest_id}' without approval"
                    ));
                }
            }
            for stage_id in &change.removed_protected_stage_ids {
                let qualified = format!("{quest_id}::{stage_id}");
                protected_stage_ids.insert(qualified.clone());
                if !self.is_protected_stage_approved(quest_id, stage_id) {
                    needs_approval = true;
                    reasons.push(format!(
                        "store delta removes protected stage '{qualified}' without approval"
                    ));
                }
            }
            if change.op == NarrativeQuestDeltaOpKind::Update
                && let (Some(before_q), Some(after_q)) = (
                    self.active_store_baseline.quests.get(quest_id),
                    &change.after,
                )
            {
                for stage_id in before_q.effective_protected_stages() {
                    let changed = match after_q.stages.get(&stage_id) {
                        None => true,
                        Some(after_s) => before_q.stages.get(&stage_id) != Some(after_s),
                    };
                    if changed {
                        let qualified = format!("{quest_id}::{stage_id}");
                        protected_stage_ids.insert(qualified.clone());
                        if !self.is_protected_stage_approved(quest_id, &stage_id) {
                            needs_approval = true;
                            reasons.push(format!(
                                "store delta modifies protected stage '{qualified}' without approval"
                            ));
                        }
                    }
                }
            }
        }

        if mainline_policy_changed && !self.policy.allow_protected_mainline_policy_change {
            needs_approval = true;
            reasons.push(format!(
                "store delta changes protected_mainline_quest_ids ({} entry/entries) without approval",
                snapshot.protected_mainline_quest_deltas.len()
            ));
        }

        let has_sensitive = !locked_quest_ids.is_empty()
            || !protected_stage_ids.is_empty()
            || mainline_policy_changed
            || snapshot.preflight_audit.requires_approval;

        let mut approval_token_rejected = false;
        if has_sensitive
            && self.policy.audit_gate_policy
                != NarrativeQuestDeltaAuditGatePolicy::AllowAllValidated
            && let Some(expected_token) = &self.policy.required_approval_token
        {
            let provided = snapshot
                .approval_notes
                .get("approval_token")
                .map(String::as_str);
            if provided != Some(expected_token.as_str()) {
                approval_token_rejected = true;
                needs_approval = true;
                reasons.push(
                    "store snapshot approval_notes['approval_token'] missing or invalid"
                        .to_string(),
                );
            }
        }

        let verdict = match self.policy.audit_gate_policy {
            NarrativeQuestDeltaAuditGatePolicy::AllowAllValidated => {
                if blocked {
                    NarrativeQuestDeltaGateVerdict::Blocked
                } else {
                    NarrativeQuestDeltaGateVerdict::Allow
                }
            }
            NarrativeQuestDeltaAuditGatePolicy::StrictCleanOnly => {
                if blocked || has_sensitive || needs_approval {
                    if reasons.is_empty() {
                        reasons.push(
                            "StrictCleanOnly rejects non-Clean store quest delta snapshot"
                                .to_string(),
                        );
                    }
                    NarrativeQuestDeltaGateVerdict::Blocked
                } else {
                    NarrativeQuestDeltaGateVerdict::Allow
                }
            }
            NarrativeQuestDeltaAuditGatePolicy::AllowRequiresApprovalWithPolicy => {
                if blocked {
                    NarrativeQuestDeltaGateVerdict::Blocked
                } else if needs_approval || approval_token_rejected {
                    NarrativeQuestDeltaGateVerdict::ApprovalRequired
                } else {
                    NarrativeQuestDeltaGateVerdict::Allow
                }
            }
        };

        Ok(NarrativeQuestDeltaGateDecision {
            verdict,
            locked_quest_ids,
            protected_stage_ids,
            mainline_policy_changed,
            approval_token_rejected,
            reasons,
        })
    }

    /// 从持久化存储加载活跃补丁并同步至运行时状态（支持 `Strict` 与 `SafeRecover` 模式）。
    pub fn load_from_store(
        &mut self,
        store: &NarrativeQuestDeltaPatchStore,
        mode: NarrativeQuestDeltaStoreLoadMode,
    ) -> Result<NarrativeQuestDeltaStoreLoadOutcome, NarrativeQuestDeltaBridgeError> {
        let from_rev = self.active_snapshot.revision;
        let from_digest = self.active_snapshot.snapshot_digest_hex();

        let (snapshot_opt, recovered, source, quarantined_count) = match mode {
            NarrativeQuestDeltaStoreLoadMode::Strict => match store.load_active() {
                Ok(Some(snap)) => (
                    Some(snap),
                    false,
                    NarrativeQuestDeltaPatchRecoverySource::Active,
                    0,
                ),
                Ok(None) => (
                    None,
                    false,
                    NarrativeQuestDeltaPatchRecoverySource::Empty,
                    0,
                ),
                Err(err) => {
                    self.push_diagnostic(
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaRuntimeDiagnosticCode::StoreLoadFailed,
                        None,
                        format!("strict store load failed: {err}"),
                    );
                    return Err(NarrativeQuestDeltaBridgeError::StoreError(err));
                }
            },
            NarrativeQuestDeltaStoreLoadMode::SafeRecover => match store.load_active_safe() {
                Ok(outcome) => (
                    outcome.snapshot,
                    outcome.recovered,
                    outcome.source,
                    outcome.quarantined_files.len(),
                ),
                Err(err) => {
                    self.push_diagnostic(
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaRuntimeDiagnosticCode::StoreLoadFailed,
                        None,
                        format!("safe_recover store load failed: {err}"),
                    );
                    return Err(NarrativeQuestDeltaBridgeError::StoreError(err));
                }
            },
        };

        let Some(snapshot) = snapshot_opt else {
            let tx_record = self.record_tx(
                NarrativeQuestDeltaTxStatus::LoadedFromStore,
                None,
                None,
                from_rev,
                from_rev,
                from_digest.clone(),
                from_digest.clone(),
                "store empty; retained current active snapshot".to_string(),
            );
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Info,
                NarrativeQuestDeltaRuntimeDiagnosticCode::StoreLoadEmpty,
                None,
                "store has no active snapshot; baseline retained".to_string(),
            );
            self.push_event(
                NarrativeQuestDeltaEventKind::StoreLoaded,
                Some(tx_record.tx_id),
                None,
                "store empty".to_string(),
            );
            return Ok(NarrativeQuestDeltaStoreLoadOutcome {
                mode,
                recovery_source: source,
                recovered,
                quarantined_file_count: quarantined_count,
                loaded_patch_id: None,
                loaded_sequence: None,
                active_revision: from_rev,
                active_digest_hex: from_digest,
                tx_record,
            });
        };

        verify_store_snapshot_dual_digest(&snapshot).inspect_err(|err| {
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Error,
                NarrativeQuestDeltaRuntimeDiagnosticCode::DualLayerDigestMismatch,
                Some(snapshot.patch_id.clone()),
                err.to_string(),
            );
        })?;

        let gate = self.evaluate_store_snapshot_gate(&snapshot)?;
        self.enforce_gate(&gate, Some(&snapshot.patch_id))?;

        let apply_opts = self.policy.to_store_approval_options();
        let next_store_baseline = if self.active_store_baseline.compute_blake3_hex()
            == snapshot.base_snapshot_blake3_hex
        {
            apply_narrative_quest_delta_patch_to_baseline_with_options(
                &self.active_store_baseline,
                &snapshot,
                &apply_opts,
            )?
        } else if self.baseline_store_snapshot.compute_blake3_hex()
            == snapshot.base_snapshot_blake3_hex
        {
            apply_narrative_quest_delta_patch_to_baseline_with_options(
                &self.baseline_store_snapshot,
                &snapshot,
                &apply_opts,
            )?
        } else {
            // 历史链恢复：尝试从基线重放完整历史，确保多步累积快照也可恢复。
            store.replay_history_onto_baseline(&self.baseline_store_snapshot, &apply_opts)?
        };

        let next_asset = store_to_asset_snapshot(&next_store_baseline)?;
        let rollback_plan =
            build_narrative_quest_rollback_plan(&self.active_snapshot, &next_asset)?;

        let prev_frame = RollbackFrame {
            rollback_plan,
            previous_patch_id: self.active_patch_id.clone(),
            previous_sequence: self.active_sequence,
            previous_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            previous_content_blake3_hex: self.active_content_blake3_hex.clone(),
        };
        self.active_snapshot = next_asset;
        self.active_store_baseline = next_store_baseline;
        self.active_patch_id = Some(snapshot.patch_id.clone());
        self.active_sequence = Some(snapshot.sequence);
        self.active_payload_blake3_hex = Some(snapshot.payload_blake3_hex.clone());
        self.active_content_blake3_hex = Some(snapshot.content_blake3_hex.clone());
        self.push_rollback_frame(prev_frame);

        let to_rev = self.active_snapshot.revision;
        let to_digest = self.active_snapshot.snapshot_digest_hex();
        let tx_record = self.record_tx(
            NarrativeQuestDeltaTxStatus::LoadedFromStore,
            Some(snapshot.patch_id.clone()),
            Some(snapshot.sequence),
            from_rev,
            to_rev,
            from_digest,
            to_digest.clone(),
            if recovered {
                format!(
                    "loaded & recovered from {:?} (quarantined={quarantined_count})",
                    source
                )
            } else {
                "loaded active store snapshot".to_string()
            },
        );
        self.push_diagnostic(
            if recovered {
                NarrativeQuestDeltaDiagnosticSeverity::Warning
            } else {
                NarrativeQuestDeltaDiagnosticSeverity::Info
            },
            if recovered {
                NarrativeQuestDeltaRuntimeDiagnosticCode::StoreLoadRecovered
            } else {
                NarrativeQuestDeltaRuntimeDiagnosticCode::StoreLoadClean
            },
            Some(snapshot.patch_id.clone()),
            format!(
                "loaded seq={} rev={to_rev} recovered={recovered}",
                snapshot.sequence
            ),
        );
        self.push_event(
            if recovered {
                NarrativeQuestDeltaEventKind::StoreRecovered
            } else {
                NarrativeQuestDeltaEventKind::StoreLoaded
            },
            Some(tx_record.tx_id),
            Some(snapshot.patch_id.clone()),
            format!("seq={} rev={to_rev}", snapshot.sequence),
        );

        Ok(NarrativeQuestDeltaStoreLoadOutcome {
            mode,
            recovery_source: source,
            recovered,
            quarantined_file_count: quarantined_count,
            loaded_patch_id: Some(snapshot.patch_id),
            loaded_sequence: Some(snapshot.sequence),
            active_revision: to_rev,
            active_digest_hex: to_digest,
            tx_record,
        })
    }

    /// 应用资产层增量补丁（支持可选原子落盘、审批令牌与 4 阶段故障注入）。
    pub fn apply_asset_patch(
        &mut self,
        patch: &NarrativeQuestDeltaPatch,
        store: Option<&NarrativeQuestDeltaPatchStore>,
        persist_req: Option<&NarrativeQuestDeltaPersistRequest<'_>>,
        fault: NarrativeQuestDeltaHotSwapFault,
    ) -> Result<NarrativeQuestDeltaHotSwapOutcome, NarrativeQuestDeltaBridgeError> {
        let patch_id_owned = persist_req.map(|r| r.patch_id.to_string());
        let approval_token = persist_req
            .and_then(|r| r.approval_notes.get("approval_token"))
            .map(String::as_str);

        if store.is_some()
            && persist_req.is_some()
            && self.pie_active
            && self.policy.block_persistence_during_pie
        {
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Warning,
                NarrativeQuestDeltaRuntimeDiagnosticCode::PiePersistenceBlocked,
                patch_id_owned.clone(),
                "blocked store persistence during active PIE session".to_string(),
            );
            self.push_event(
                NarrativeQuestDeltaEventKind::HotSwapRejected,
                None,
                patch_id_owned,
                "persistence blocked during PIE".to_string(),
            );
            return Err(NarrativeQuestDeltaBridgeError::PiePersistenceBlocked);
        }

        let gate = self.evaluate_asset_patch_gate(patch, approval_token)?;
        self.push_event(
            NarrativeQuestDeltaEventKind::GateEvaluated,
            None,
            patch_id_owned.clone(),
            format!("verdict={}", gate.verdict.as_str()),
        );
        self.enforce_gate(&gate, patch_id_owned.as_deref())?;

        if matches!(fault, NarrativeQuestDeltaHotSwapFault::FailBeforeApply) {
            return Err(self.record_fault("before_apply", patch_id_owned));
        }

        let preflight_opts = self.policy.to_asset_preflight_options();
        let _verified = verify_narrative_quest_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        )?;
        let apply_outcome = apply_narrative_quest_delta_cloned_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        )?;

        let next_asset = apply_outcome.applied_snapshot;
        let next_store_baseline = asset_to_store_baseline(&next_asset)?;

        if matches!(
            fault,
            NarrativeQuestDeltaHotSwapFault::FailAfterApplyBeforePersist
        ) {
            return Err(self.record_fault("after_apply_before_persist", patch_id_owned));
        }

        let mut persisted = false;
        let mut persisted_sequence = None;
        let mut next_patch_id = self.active_patch_id.clone();
        let mut next_payload_hex = Some(patch.payload_digest_hex());
        let mut next_content_hex = Some(patch.patch_digest_hex());

        if let (Some(store_ref), Some(req)) = (store, persist_req)
            && !apply_outcome.idempotent_noop
        {
            let build_params = NarrativeQuestDeltaPatchBuildParams {
                patch_id: req.patch_id,
                sequence: req.sequence,
                author: req.author,
                reason: req.reason,
                previous_snapshot_blake3_hex: self.active_content_blake3_hex.as_deref(),
                approval_notes: req.approval_notes.clone(),
            };
            let store_snap = NarrativeQuestDeltaPatchSnapshot::from_baselines(
                &build_params,
                &self.active_store_baseline,
                &next_store_baseline,
            )?;
            verify_store_snapshot_dual_digest(&store_snap)?;

            let store_fault = match fault {
                NarrativeQuestDeltaHotSwapFault::FailDuringStorePersist(f) => f,
                _ => NarrativeQuestDeltaPatchFaultInjection::None,
            };
            let save_report = store_ref
                .save_snapshot_with_fault(&store_snap, store_fault)
                .inspect_err(|err| {
                    self.push_diagnostic(
                        NarrativeQuestDeltaDiagnosticSeverity::Error,
                        NarrativeQuestDeltaRuntimeDiagnosticCode::FaultInjected,
                        Some(req.patch_id.to_string()),
                        format!("store persist failed: {err}"),
                    );
                    self.push_event(
                        NarrativeQuestDeltaEventKind::HotSwapFailed,
                        None,
                        Some(req.patch_id.to_string()),
                        format!("store persist failed: {err}"),
                    );
                })?;

            persisted = true;
            persisted_sequence = Some(save_report.sequence);
            next_patch_id = Some(store_snap.patch_id);
            next_payload_hex = Some(store_snap.payload_blake3_hex);
            next_content_hex = Some(save_report.content_blake3_hex);
        }

        if matches!(fault, NarrativeQuestDeltaHotSwapFault::FailBeforeCommit) {
            return Err(self.record_fault("before_commit", patch_id_owned));
        }

        let from_rev = self.active_snapshot.revision;
        let from_digest = self.active_snapshot.snapshot_digest_hex();

        if apply_outcome.idempotent_noop {
            let tx_record = self.record_tx(
                NarrativeQuestDeltaTxStatus::IdempotentNoop,
                patch_id_owned.clone(),
                self.active_sequence,
                from_rev,
                from_rev,
                from_digest.clone(),
                from_digest.clone(),
                "idempotent noop patch".to_string(),
            );
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Info,
                NarrativeQuestDeltaRuntimeDiagnosticCode::HotSwapIdempotentNoop,
                patch_id_owned.clone(),
                format!("noop at revision {from_rev}"),
            );
            self.push_event(
                NarrativeQuestDeltaEventKind::HotSwapNoop,
                Some(tx_record.tx_id),
                patch_id_owned,
                format!("noop at revision {from_rev}"),
            );
            return Ok(NarrativeQuestDeltaHotSwapOutcome {
                gate,
                idempotent_noop: true,
                persisted: false,
                persisted_sequence: None,
                active_revision: from_rev,
                active_digest_hex: from_digest,
                tx_record,
            });
        }

        let prev_frame = RollbackFrame {
            rollback_plan: apply_outcome.rollback_plan,
            previous_patch_id: self.active_patch_id.clone(),
            previous_sequence: self.active_sequence,
            previous_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            previous_content_blake3_hex: self.active_content_blake3_hex.clone(),
        };

        self.active_snapshot = next_asset;
        self.active_store_baseline = next_store_baseline;
        self.active_patch_id = next_patch_id;
        if let Some(seq) = persisted_sequence {
            self.active_sequence = Some(seq);
        }
        self.active_payload_blake3_hex = next_payload_hex;
        self.active_content_blake3_hex = next_content_hex;
        self.push_rollback_frame(prev_frame);

        let to_rev = self.active_snapshot.revision;
        let to_digest = self.active_snapshot.snapshot_digest_hex();
        let tx_record = self.record_tx(
            NarrativeQuestDeltaTxStatus::Committed,
            self.active_patch_id.clone(),
            persisted_sequence.or(self.active_sequence),
            from_rev,
            to_rev,
            from_digest,
            to_digest.clone(),
            format!(
                "committed {} op(s) (persisted={persisted})",
                patch.stats.total_operations
            ),
        );
        self.push_diagnostic(
            NarrativeQuestDeltaDiagnosticSeverity::Info,
            NarrativeQuestDeltaRuntimeDiagnosticCode::HotSwapCommitted,
            self.active_patch_id.clone(),
            format!("committed rev {from_rev} -> {to_rev}"),
        );
        self.push_event(
            NarrativeQuestDeltaEventKind::HotSwapCommitted,
            Some(tx_record.tx_id),
            self.active_patch_id.clone(),
            format!("rev {from_rev} -> {to_rev}"),
        );

        Ok(NarrativeQuestDeltaHotSwapOutcome {
            gate,
            idempotent_noop: false,
            persisted,
            persisted_sequence,
            active_revision: to_rev,
            active_digest_hex: to_digest,
            tx_record,
        })
    }

    /// 由目标资产快照自动规划增量补丁并执行热切换。
    pub fn hot_swap_to_target_snapshot(
        &mut self,
        target: &NarrativeQuestSetSnapshot,
        store: Option<&NarrativeQuestDeltaPatchStore>,
        persist_req: Option<&NarrativeQuestDeltaPersistRequest<'_>>,
        fault: NarrativeQuestDeltaHotSwapFault,
    ) -> Result<NarrativeQuestDeltaHotSwapOutcome, NarrativeQuestDeltaBridgeError> {
        let patch = plan_narrative_quest_delta(&self.active_snapshot, target)?;
        self.apply_asset_patch(&patch, store, persist_req, fault)
    }

    /// 直接应用持久化补丁快照（支持可选写入存储与 4 阶段故障注入）。
    pub fn apply_store_snapshot(
        &mut self,
        snapshot: &NarrativeQuestDeltaPatchSnapshot,
        store: Option<&NarrativeQuestDeltaPatchStore>,
        persist: bool,
        fault: NarrativeQuestDeltaHotSwapFault,
    ) -> Result<NarrativeQuestDeltaHotSwapOutcome, NarrativeQuestDeltaBridgeError> {
        let patch_id_owned = Some(snapshot.patch_id.clone());

        if persist && store.is_some() && self.pie_active && self.policy.block_persistence_during_pie
        {
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Warning,
                NarrativeQuestDeltaRuntimeDiagnosticCode::PiePersistenceBlocked,
                patch_id_owned.clone(),
                "blocked store snapshot persistence during active PIE session".to_string(),
            );
            return Err(NarrativeQuestDeltaBridgeError::PiePersistenceBlocked);
        }

        verify_store_snapshot_dual_digest(snapshot)?;
        let gate = self.evaluate_store_snapshot_gate(snapshot)?;
        self.push_event(
            NarrativeQuestDeltaEventKind::GateEvaluated,
            None,
            patch_id_owned.clone(),
            format!("store snapshot gate verdict={}", gate.verdict.as_str()),
        );
        self.enforce_gate(&gate, Some(&snapshot.patch_id))?;

        if matches!(fault, NarrativeQuestDeltaHotSwapFault::FailBeforeApply) {
            return Err(self.record_fault("before_apply", patch_id_owned));
        }

        let apply_opts = self.policy.to_store_approval_options();
        let next_store_baseline = apply_narrative_quest_delta_patch_to_baseline_with_options(
            &self.active_store_baseline,
            snapshot,
            &apply_opts,
        )?;
        let next_asset = store_to_asset_snapshot(&next_store_baseline)?;
        let rollback_plan =
            build_narrative_quest_rollback_plan(&self.active_snapshot, &next_asset)?;

        if matches!(
            fault,
            NarrativeQuestDeltaHotSwapFault::FailAfterApplyBeforePersist
        ) {
            return Err(self.record_fault("after_apply_before_persist", patch_id_owned));
        }

        let mut persisted = false;
        let mut persisted_sequence = None;
        if persist && let Some(store_ref) = store {
            let store_fault = match fault {
                NarrativeQuestDeltaHotSwapFault::FailDuringStorePersist(f) => f,
                _ => NarrativeQuestDeltaPatchFaultInjection::None,
            };
            let report = store_ref.save_snapshot_with_fault(snapshot, store_fault)?;
            persisted = true;
            persisted_sequence = Some(report.sequence);
        }

        if matches!(fault, NarrativeQuestDeltaHotSwapFault::FailBeforeCommit) {
            return Err(self.record_fault("before_commit", patch_id_owned));
        }

        let from_rev = self.active_snapshot.revision;
        let from_digest = self.active_snapshot.snapshot_digest_hex();

        let prev_frame = RollbackFrame {
            rollback_plan,
            previous_patch_id: self.active_patch_id.clone(),
            previous_sequence: self.active_sequence,
            previous_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            previous_content_blake3_hex: self.active_content_blake3_hex.clone(),
        };

        self.active_snapshot = next_asset;
        self.active_store_baseline = next_store_baseline;
        self.active_patch_id = Some(snapshot.patch_id.clone());
        self.active_sequence = persisted_sequence.or(Some(snapshot.sequence));
        self.active_payload_blake3_hex = Some(snapshot.payload_blake3_hex.clone());
        self.active_content_blake3_hex = Some(snapshot.content_blake3_hex.clone());
        self.push_rollback_frame(prev_frame);

        let to_rev = self.active_snapshot.revision;
        let to_digest = self.active_snapshot.snapshot_digest_hex();
        let tx_record = self.record_tx(
            NarrativeQuestDeltaTxStatus::Committed,
            Some(snapshot.patch_id.clone()),
            self.active_sequence,
            from_rev,
            to_rev,
            from_digest,
            to_digest.clone(),
            format!("applied store snapshot seq={}", snapshot.sequence),
        );
        self.push_diagnostic(
            NarrativeQuestDeltaDiagnosticSeverity::Info,
            NarrativeQuestDeltaRuntimeDiagnosticCode::HotSwapCommitted,
            Some(snapshot.patch_id.clone()),
            format!("store snapshot committed rev {from_rev} -> {to_rev}"),
        );
        self.push_event(
            NarrativeQuestDeltaEventKind::HotSwapCommitted,
            Some(tx_record.tx_id),
            Some(snapshot.patch_id.clone()),
            format!("rev {from_rev} -> {to_rev}"),
        );

        Ok(NarrativeQuestDeltaHotSwapOutcome {
            gate,
            idempotent_noop: false,
            persisted,
            persisted_sequence,
            active_revision: to_rev,
            active_digest_hex: to_digest,
            tx_record,
        })
    }

    /// 回滚最近一次已提交的内存热切换事务。
    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<NarrativeQuestDeltaRollbackOutcome, NarrativeQuestDeltaBridgeError> {
        let Some(frame) = self.rollback_stack.last().cloned() else {
            return Err(NarrativeQuestDeltaBridgeError::EmptyRollbackStack);
        };
        let from_rev = self.active_snapshot.revision;
        let from_digest = self.active_snapshot.snapshot_digest_hex();

        let (restored_asset, _verify) = apply_narrative_quest_delta_rollback_cloned(
            &self.active_snapshot,
            &frame.rollback_plan,
        )?;
        let restored_store = asset_to_store_baseline(&restored_asset)?;

        self.rollback_stack.pop();
        self.active_snapshot = restored_asset;
        self.active_store_baseline = restored_store;
        self.active_patch_id = frame.previous_patch_id;
        self.active_sequence = frame.previous_sequence;
        self.active_payload_blake3_hex = frame.previous_payload_blake3_hex;
        self.active_content_blake3_hex = frame.previous_content_blake3_hex;

        let to_rev = self.active_snapshot.revision;
        let to_digest = self.active_snapshot.snapshot_digest_hex();
        let tx_record = self.record_tx(
            NarrativeQuestDeltaTxStatus::RolledBack,
            self.active_patch_id.clone(),
            self.active_sequence,
            from_rev,
            to_rev,
            from_digest,
            to_digest.clone(),
            "rolled back last runtime transaction".to_string(),
        );
        self.push_diagnostic(
            NarrativeQuestDeltaDiagnosticSeverity::Info,
            NarrativeQuestDeltaRuntimeDiagnosticCode::RollbackCommitted,
            self.active_patch_id.clone(),
            format!("rolled back rev {from_rev} -> {to_rev}"),
        );
        self.push_event(
            NarrativeQuestDeltaEventKind::RolledBack,
            Some(tx_record.tx_id),
            self.active_patch_id.clone(),
            format!("rev {from_rev} -> {to_rev}"),
        );

        Ok(NarrativeQuestDeltaRollbackOutcome {
            restored_revision: to_rev,
            restored_digest_hex: to_digest,
            restored_patch_id: self.active_patch_id.clone(),
            restored_sequence: self.active_sequence,
            remaining_rollback_depth: self.rollback_stack.len(),
            tx_record,
        })
    }

    /// 在持久化存储中回滚到指定序号并同步刷新运行时状态（PIE 期间受 `block_persistence_during_pie` 保护）。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &NarrativeQuestDeltaPatchStore,
        target_sequence: u64,
    ) -> Result<NarrativeQuestDeltaRollbackOutcome, NarrativeQuestDeltaBridgeError> {
        if self.pie_active && self.policy.block_persistence_during_pie {
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Warning,
                NarrativeQuestDeltaRuntimeDiagnosticCode::PiePersistenceBlocked,
                None,
                format!("blocked store rollback to seq={target_sequence} during PIE"),
            );
            return Err(NarrativeQuestDeltaBridgeError::PiePersistenceBlocked);
        }
        let from_rev = self.active_snapshot.revision;
        let from_digest = self.active_snapshot.snapshot_digest_hex();

        let report = store.rollback_to_sequence(target_sequence)?;
        let active_snap = store.load_active()?.ok_or_else(|| {
            NarrativeQuestDeltaBridgeError::SnapshotIntegrityError {
                reason: "store active snapshot missing after rollback_to_sequence".to_string(),
            }
        })?;
        verify_store_snapshot_dual_digest(&active_snap)?;

        let apply_opts = self.policy.to_store_approval_options();
        let next_store_baseline = if self.baseline_store_snapshot.compute_blake3_hex()
            == active_snap.base_snapshot_blake3_hex
        {
            apply_narrative_quest_delta_patch_to_baseline_with_options(
                &self.baseline_store_snapshot,
                &active_snap,
                &apply_opts,
            )?
        } else {
            store.replay_history_onto_baseline(&self.baseline_store_snapshot, &apply_opts)?
        };
        let next_asset = store_to_asset_snapshot(&next_store_baseline)?;

        self.active_snapshot = next_asset;
        self.active_store_baseline = next_store_baseline;
        self.active_patch_id = Some(report.restored_patch_id.clone());
        self.active_sequence = Some(report.restored_sequence);
        self.active_payload_blake3_hex = Some(active_snap.payload_blake3_hex);
        self.active_content_blake3_hex = Some(report.content_blake3_hex);

        let to_rev = self.active_snapshot.revision;
        let to_digest = self.active_snapshot.snapshot_digest_hex();
        let tx_record = self.record_tx(
            NarrativeQuestDeltaTxStatus::RolledBack,
            Some(report.restored_patch_id.clone()),
            Some(report.restored_sequence),
            from_rev,
            to_rev,
            from_digest,
            to_digest.clone(),
            format!("store rolled back to sequence {}", report.restored_sequence),
        );
        self.push_diagnostic(
            NarrativeQuestDeltaDiagnosticSeverity::Info,
            NarrativeQuestDeltaRuntimeDiagnosticCode::RollbackCommitted,
            Some(report.restored_patch_id.clone()),
            format!(
                "store rollback seq={} rev={to_rev}",
                report.restored_sequence
            ),
        );
        self.push_event(
            NarrativeQuestDeltaEventKind::StoreRolledBack,
            Some(tx_record.tx_id),
            Some(report.restored_patch_id.clone()),
            format!("seq={} rev={to_rev}", report.restored_sequence),
        );

        Ok(NarrativeQuestDeltaRollbackOutcome {
            restored_revision: to_rev,
            restored_digest_hex: to_digest,
            restored_patch_id: Some(report.restored_patch_id),
            restored_sequence: Some(report.restored_sequence),
            remaining_rollback_depth: self.rollback_stack.len(),
            tx_record,
        })
    }

    /// 在持久化存储中回滚到指定 `patch_id` 并同步刷新运行时状态。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &NarrativeQuestDeltaPatchStore,
        target_patch_id: &str,
    ) -> Result<NarrativeQuestDeltaRollbackOutcome, NarrativeQuestDeltaBridgeError> {
        if self.pie_active && self.policy.block_persistence_during_pie {
            self.push_diagnostic(
                NarrativeQuestDeltaDiagnosticSeverity::Warning,
                NarrativeQuestDeltaRuntimeDiagnosticCode::PiePersistenceBlocked,
                Some(target_patch_id.to_string()),
                format!("blocked store rollback to patch '{target_patch_id}' during PIE"),
            );
            return Err(NarrativeQuestDeltaBridgeError::PiePersistenceBlocked);
        }
        let target = store.load_by_patch_id(target_patch_id)?;
        self.rollback_to_store_sequence(store, target.sequence)
    }

    /// 从基线快照按持久化历史链顺序确定性重放所有补丁并同步至运行时状态。
    pub fn replay_store_history(
        &mut self,
        store: &NarrativeQuestDeltaPatchStore,
    ) -> Result<NarrativeQuestDeltaReplayOutcome, NarrativeQuestDeltaBridgeError> {
        let from_rev = self.active_snapshot.revision;
        let from_digest = self.active_snapshot.snapshot_digest_hex();

        let history_entries = store.list_history()?;
        let active_opt = store.load_active()?;
        let mut ordered: BTreeMap<u64, NarrativeQuestDeltaPatchSnapshot> = BTreeMap::new();
        for summary in &history_entries {
            let snap = store.load_history_sequence(summary.sequence)?;
            verify_store_snapshot_dual_digest(&snap)?;
            ordered.insert(snap.sequence, snap);
        }
        if let Some(active) = active_opt {
            verify_store_snapshot_dual_digest(&active)?;
            ordered.insert(active.sequence, active);
        }

        let apply_opts = self.policy.to_store_approval_options();
        let mut cursor_baseline = self.baseline_store_snapshot.clone();
        let mut last_patch_id = None;
        let mut last_sequence = None;
        let mut last_payload_hex = None;
        let mut last_content_hex = None;

        for snap in ordered.values() {
            let gate = self.evaluate_store_snapshot_gate(snap)?;
            self.enforce_gate(&gate, Some(&snap.patch_id))?;
            cursor_baseline = apply_narrative_quest_delta_patch_to_baseline_with_options(
                &cursor_baseline,
                snap,
                &apply_opts,
            )?;
            last_patch_id = Some(snap.patch_id.clone());
            last_sequence = Some(snap.sequence);
            last_payload_hex = Some(snap.payload_blake3_hex.clone());
            last_content_hex = Some(snap.content_blake3_hex.clone());
        }

        let next_asset = store_to_asset_snapshot(&cursor_baseline)?;
        self.active_snapshot = next_asset;
        self.active_store_baseline = cursor_baseline;
        self.active_patch_id = last_patch_id.clone();
        self.active_sequence = last_sequence;
        self.active_payload_blake3_hex = last_payload_hex;
        self.active_content_blake3_hex = last_content_hex;

        let to_rev = self.active_snapshot.revision;
        let to_digest = self.active_snapshot.snapshot_digest_hex();
        let replayed_patches = ordered.len();
        let tx_record = self.record_tx(
            NarrativeQuestDeltaTxStatus::ReplayedFromStore,
            last_patch_id.clone(),
            last_sequence,
            from_rev,
            to_rev,
            from_digest,
            to_digest.clone(),
            format!("replayed {replayed_patches} store patch(es)"),
        );
        self.push_diagnostic(
            NarrativeQuestDeltaDiagnosticSeverity::Info,
            NarrativeQuestDeltaRuntimeDiagnosticCode::HistoryReplayed,
            last_patch_id.clone(),
            format!("replayed {replayed_patches} patch(es) -> rev={to_rev}"),
        );
        self.push_event(
            NarrativeQuestDeltaEventKind::HistoryReplayed,
            Some(tx_record.tx_id),
            last_patch_id.clone(),
            format!("replayed={replayed_patches} rev={to_rev}"),
        );

        Ok(NarrativeQuestDeltaReplayOutcome {
            replayed_patches,
            active_revision: to_rev,
            active_digest_hex: to_digest,
            last_patch_id,
            last_sequence,
            tx_record,
        })
    }

    fn is_locked_quest_approved(&self, quest_id: &str) -> bool {
        self.policy.allow_locked_quest_mutation
            || self.policy.approved_locked_quest_ids.contains(quest_id)
    }

    fn is_protected_stage_approved(&self, quest_id: &str, stage_id: &str) -> bool {
        if self.policy.allow_protected_stage_mutation {
            return true;
        }
        let qualified = format!("{quest_id}::{stage_id}");
        self.policy
            .approved_protected_stage_ids
            .contains(&qualified)
            || self.policy.approved_protected_stage_ids.contains(stage_id)
    }

    fn enforce_gate(
        &mut self,
        gate: &NarrativeQuestDeltaGateDecision,
        patch_id: Option<&str>,
    ) -> Result<(), NarrativeQuestDeltaBridgeError> {
        match gate.verdict {
            NarrativeQuestDeltaGateVerdict::Allow => Ok(()),
            NarrativeQuestDeltaGateVerdict::ApprovalRequired => {
                let code = if gate.approval_token_rejected {
                    NarrativeQuestDeltaRuntimeDiagnosticCode::ApprovalTokenMissingOrInvalid
                } else {
                    NarrativeQuestDeltaRuntimeDiagnosticCode::GateApprovalRequired
                };
                self.push_diagnostic(
                    NarrativeQuestDeltaDiagnosticSeverity::Warning,
                    code,
                    patch_id.map(str::to_string),
                    gate.reasons.join("; "),
                );
                self.push_event(
                    NarrativeQuestDeltaEventKind::HotSwapRejected,
                    None,
                    patch_id.map(str::to_string),
                    format!("approval_required: {}", gate.reasons.join("; ")),
                );
                Err(NarrativeQuestDeltaBridgeError::GateApprovalRequired(
                    Box::new(gate.clone()),
                ))
            }
            NarrativeQuestDeltaGateVerdict::Blocked => {
                self.push_diagnostic(
                    NarrativeQuestDeltaDiagnosticSeverity::Error,
                    NarrativeQuestDeltaRuntimeDiagnosticCode::GateBlocked,
                    patch_id.map(str::to_string),
                    gate.reasons.join("; "),
                );
                self.push_event(
                    NarrativeQuestDeltaEventKind::HotSwapRejected,
                    None,
                    patch_id.map(str::to_string),
                    format!("blocked: {}", gate.reasons.join("; ")),
                );
                Err(NarrativeQuestDeltaBridgeError::GateBlocked(Box::new(
                    gate.clone(),
                )))
            }
        }
    }

    fn record_fault(
        &mut self,
        stage: &'static str,
        patch_id: Option<String>,
    ) -> NarrativeQuestDeltaBridgeError {
        self.push_diagnostic(
            NarrativeQuestDeltaDiagnosticSeverity::Error,
            NarrativeQuestDeltaRuntimeDiagnosticCode::FaultInjected,
            patch_id.clone(),
            format!("fault injected at stage '{stage}'"),
        );
        self.push_event(
            NarrativeQuestDeltaEventKind::HotSwapFailed,
            None,
            patch_id,
            format!("fault injected at stage '{stage}'"),
        );
        NarrativeQuestDeltaBridgeError::FaultInjected { stage }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_tx(
        &mut self,
        status: NarrativeQuestDeltaTxStatus,
        patch_id: Option<String>,
        store_sequence: Option<u64>,
        from_revision: u64,
        to_revision: u64,
        from_digest_hex: String,
        to_digest_hex: String,
        note: String,
    ) -> NarrativeQuestDeltaTxRecord {
        let tx_id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        let mut record = NarrativeQuestDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status,
            patch_id,
            store_sequence,
            from_revision,
            to_revision,
            from_digest_hex,
            to_digest_hex,
            note,
            tx_digest_hex: String::new(),
        };
        record.tx_digest_hex = record.compute_tx_digest_hex();
        self.history.push(record.clone());
        trim_ring(&mut self.history, self.policy.max_history_len);
        record
    }

    fn push_diagnostic(
        &mut self,
        severity: NarrativeQuestDeltaDiagnosticSeverity,
        code: NarrativeQuestDeltaRuntimeDiagnosticCode,
        target: Option<String>,
        message: String,
    ) {
        self.diagnostics.push(NarrativeQuestDeltaRuntimeDiagnostic {
            logical_tick: self.logical_tick,
            severity,
            code,
            target,
            message,
        });
        trim_ring(&mut self.diagnostics, self.policy.max_diagnostics_len);
    }

    fn push_event(
        &mut self,
        kind: NarrativeQuestDeltaEventKind,
        tx_id: Option<u64>,
        patch_id: Option<String>,
        detail: String,
    ) {
        self.events.push(NarrativeQuestDeltaRuntimeEvent {
            logical_tick: self.logical_tick,
            kind,
            tx_id,
            patch_id,
            detail,
        });
        trim_ring(&mut self.events, self.policy.max_events_len);
    }

    fn push_rollback_frame(&mut self, frame: RollbackFrame) {
        self.rollback_stack.push(frame);
        trim_ring(&mut self.rollback_stack, self.policy.max_rollback_stack_len);
    }
}

impl PieParticipant for NarrativeQuestDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        "narrative_quest_delta_patch_runtime_bridge"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_backup = Some(PieBackupState {
            active_snapshot: self.active_snapshot.clone(),
            active_store_baseline: self.active_store_baseline.clone(),
            policy: self.policy.clone(),
            logical_tick: self.logical_tick,
            next_tx_id: self.next_tx_id,
            active_sequence: self.active_sequence,
            active_patch_id: self.active_patch_id.clone(),
            active_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            rollback_stack: self.rollback_stack.clone(),
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            events: self.events.clone(),
        });
        self.pie_active = true;
    }

    fn reset_pie_state(&mut self) {
        self.active_snapshot = self.baseline_snapshot.clone();
        self.active_store_baseline = self.baseline_store_snapshot.clone();
        self.active_sequence = None;
        self.active_patch_id = None;
        self.active_payload_blake3_hex = None;
        self.active_content_blake3_hex = None;
        self.rollback_stack.clear();
        self.history.clear();
        self.diagnostics.clear();
        self.events.clear();
        self.logical_tick = 0;
        self.next_tx_id = 1;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(backup) = self.pie_backup.take() {
            self.active_snapshot = backup.active_snapshot;
            self.active_store_baseline = backup.active_store_baseline;
            self.policy = backup.policy;
            self.logical_tick = backup.logical_tick;
            self.next_tx_id = backup.next_tx_id;
            self.active_sequence = backup.active_sequence;
            self.active_patch_id = backup.active_patch_id;
            self.active_payload_blake3_hex = backup.active_payload_blake3_hex;
            self.active_content_blake3_hex = backup.active_content_blake3_hex;
            self.rollback_stack = backup.rollback_stack;
            self.history = backup.history;
            self.diagnostics = backup.diagnostics;
            self.events = backup.events;
        }
        self.pie_active = false;
    }

    fn state_hash(&self) -> [u8; 32] {
        self.runtime_state_digest_blake3()
    }
}

fn verify_store_snapshot_dual_digest(
    snapshot: &NarrativeQuestDeltaPatchSnapshot,
) -> Result<(), NarrativeQuestDeltaBridgeError> {
    let expected_payload = snapshot.compute_payload_blake3_hex();
    if snapshot.payload_blake3_hex != expected_payload {
        return Err(NarrativeQuestDeltaBridgeError::DualLayerDigestMismatch {
            layer: "payload",
            expected: expected_payload,
            actual: snapshot.payload_blake3_hex.clone(),
        });
    }
    let expected_content = snapshot.compute_content_blake3_hex();
    if snapshot.content_blake3_hex != expected_content {
        return Err(NarrativeQuestDeltaBridgeError::DualLayerDigestMismatch {
            layer: "content",
            expected: expected_content,
            actual: snapshot.content_blake3_hex.clone(),
        });
    }
    snapshot.validate()?;
    Ok(())
}

fn map_protection_asset_to_store(
    policy: QuestProtectionPolicy,
) -> NarrativeQuestDeltaProtectionPolicy {
    match policy {
        QuestProtectionPolicy::Standard => NarrativeQuestDeltaProtectionPolicy::Standard,
        QuestProtectionPolicy::Locked => NarrativeQuestDeltaProtectionPolicy::Locked,
        QuestProtectionPolicy::MainlineCore => NarrativeQuestDeltaProtectionPolicy::MainlineCore,
    }
}

fn map_protection_store_to_asset(
    policy: NarrativeQuestDeltaProtectionPolicy,
) -> QuestProtectionPolicy {
    match policy {
        NarrativeQuestDeltaProtectionPolicy::Standard => QuestProtectionPolicy::Standard,
        NarrativeQuestDeltaProtectionPolicy::Locked => QuestProtectionPolicy::Locked,
        NarrativeQuestDeltaProtectionPolicy::MainlineCore => QuestProtectionPolicy::MainlineCore,
    }
}

fn map_stage_kind_asset_to_store(kind: QuestStageKind) -> NarrativeQuestDeltaStageKind {
    match kind {
        QuestStageKind::Start => NarrativeQuestDeltaStageKind::Start,
        QuestStageKind::Active => NarrativeQuestDeltaStageKind::Active,
        QuestStageKind::Checkpoint => NarrativeQuestDeltaStageKind::Checkpoint,
        QuestStageKind::Branch => NarrativeQuestDeltaStageKind::Branch,
        QuestStageKind::Completed => NarrativeQuestDeltaStageKind::Completed,
        QuestStageKind::Failed => NarrativeQuestDeltaStageKind::Failed,
        QuestStageKind::Abandoned => NarrativeQuestDeltaStageKind::Abandoned,
    }
}

fn map_stage_kind_store_to_asset(kind: NarrativeQuestDeltaStageKind) -> QuestStageKind {
    match kind {
        NarrativeQuestDeltaStageKind::Start => QuestStageKind::Start,
        NarrativeQuestDeltaStageKind::Active => QuestStageKind::Active,
        NarrativeQuestDeltaStageKind::Checkpoint => QuestStageKind::Checkpoint,
        NarrativeQuestDeltaStageKind::Branch => QuestStageKind::Branch,
        NarrativeQuestDeltaStageKind::Completed => QuestStageKind::Completed,
        NarrativeQuestDeltaStageKind::Failed => QuestStageKind::Failed,
        NarrativeQuestDeltaStageKind::Abandoned => QuestStageKind::Abandoned,
    }
}

fn asset_to_store_baseline(
    snapshot: &NarrativeQuestSetSnapshot,
) -> Result<NarrativeQuestSetBaselineSnapshot, NarrativeQuestDeltaBridgeError> {
    let mut quests = BTreeMap::new();
    for (quest_id, quest) in &snapshot.quests {
        let mut stages = BTreeMap::new();
        for (stage_id, stage) in &quest.stages {
            let objectives = stage
                .objectives
                .iter()
                .map(|obj| NarrativeQuestDeltaObjective {
                    objective_id: obj.objective_id.clone(),
                    label_loc_key: obj.label_loc_key.clone(),
                    required_count: obj.required_count,
                    optional: obj.optional,
                    required_flags: obj.required_flags.clone(),
                    forbidden_flags: obj.forbidden_flags.clone(),
                })
                .collect();
            let transitions = stage
                .transitions
                .iter()
                .map(|tr| NarrativeQuestDeltaTransition {
                    transition_id: tr.transition_id.clone(),
                    target_stage_id: tr.target_stage_id.clone(),
                    priority: tr.priority,
                    required_flags: tr.required_flags.clone(),
                    forbidden_flags: tr.forbidden_flags.clone(),
                    set_flags: tr.set_flags.clone(),
                    clear_flags: tr.clear_flags.clone(),
                    reward_tags: tr.reward_tags.clone(),
                })
                .collect();
            stages.insert(
                stage_id.clone(),
                NarrativeQuestDeltaStage {
                    stage_id: stage.stage_id.clone(),
                    kind: map_stage_kind_asset_to_store(stage.kind),
                    title_loc_key: stage.title_loc_key.clone(),
                    journal_loc_key: stage.journal_loc_key.clone(),
                    objectives,
                    transitions,
                    required_flags: stage.required_flags.clone(),
                    forbidden_flags: stage.forbidden_flags.clone(),
                    set_flags: stage.set_flags.clone(),
                    clear_flags: stage.clear_flags.clone(),
                    reward_tags: stage.reward_tags.clone(),
                    protected_milestone: stage.protected_milestone,
                    tags: stage.tags.clone(),
                    metadata: stage.metadata.clone(),
                },
            );
        }
        quests.insert(
            quest_id.clone(),
            NarrativeQuestDeltaGraphRecord {
                quest_id: quest.quest_id.clone(),
                title_loc_key: quest.title_loc_key.clone(),
                summary_loc_key: quest.summary_loc_key.clone(),
                protection: map_protection_asset_to_store(quest.protection),
                entry_stage_id: quest.entry_stage_id.clone(),
                protected_stage_ids: quest.protected_stage_ids.clone(),
                prerequisite_quest_ids: quest.prerequisite_quest_ids.clone(),
                reward_tags: quest.reward_tags.clone(),
                tags: quest.tags.clone(),
                metadata: quest.metadata.clone(),
                stages,
            },
        );
    }
    let baseline = NarrativeQuestSetBaselineSnapshot {
        workspace_id: snapshot.workspace_id.clone(),
        revision: snapshot.revision,
        default_locale: snapshot.default_locale.clone(),
        quests,
        protected_mainline_quest_ids: snapshot.protected_mainline_quest_ids.clone(),
    };
    baseline.validate()?;
    Ok(baseline)
}

fn store_to_asset_snapshot(
    baseline: &NarrativeQuestSetBaselineSnapshot,
) -> Result<NarrativeQuestSetSnapshot, NarrativeQuestDeltaBridgeError> {
    baseline.validate()?;
    let mut builder =
        NarrativeQuestSetSnapshot::builder(baseline.workspace_id.clone(), baseline.revision)
            .default_locale(baseline.default_locale.clone())
            .protected_mainline_quests(baseline.protected_mainline_quest_ids.iter().cloned());

    for quest in baseline.quests.values() {
        let mut record = QuestGraphRecord::new(
            quest.quest_id.clone(),
            quest.title_loc_key.clone(),
            quest.summary_loc_key.clone(),
            quest.entry_stage_id.clone(),
        )
        .with_protection(map_protection_store_to_asset(quest.protection));
        for ps in &quest.protected_stage_ids {
            record = record.with_protected_stage(ps.clone());
        }
        for pre in &quest.prerequisite_quest_ids {
            record = record.with_prerequisite_quest(pre.clone());
        }
        for rt in &quest.reward_tags {
            record = record.with_reward_tag(rt.clone());
        }
        for tag in &quest.tags {
            record = record.with_tag(tag.clone());
        }
        for (k, v) in &quest.metadata {
            record = record.with_metadata(k.clone(), v.clone());
        }
        for stage in quest.stages.values() {
            let mut st = QuestStage::new(
                stage.stage_id.clone(),
                map_stage_kind_store_to_asset(stage.kind),
                stage.title_loc_key.clone(),
                stage.journal_loc_key.clone(),
            );
            st.protected_milestone = stage.protected_milestone;
            st.required_flags = stage.required_flags.clone();
            st.forbidden_flags = stage.forbidden_flags.clone();
            st.set_flags = stage.set_flags.clone();
            st.clear_flags = stage.clear_flags.clone();
            st.reward_tags = stage.reward_tags.clone();
            st.tags = stage.tags.clone();
            st.metadata = stage.metadata.clone();
            for obj in &stage.objectives {
                let mut o = QuestObjective::new(
                    obj.objective_id.clone(),
                    obj.label_loc_key.clone(),
                    obj.required_count,
                )
                .with_optional(obj.optional);
                o.required_flags = obj.required_flags.clone();
                o.forbidden_flags = obj.forbidden_flags.clone();
                st = st.with_objective(o);
            }
            for tr in &stage.transitions {
                let mut t = QuestTransition::new(
                    tr.transition_id.clone(),
                    tr.target_stage_id.clone(),
                    tr.priority,
                );
                t.required_flags = tr.required_flags.clone();
                t.forbidden_flags = tr.forbidden_flags.clone();
                t.set_flags = tr.set_flags.clone();
                t.clear_flags = tr.clear_flags.clone();
                t.reward_tags = tr.reward_tags.clone();
                st = st.with_transition(t);
            }
            record = record.with_stage(st);
        }
        builder = builder.quest(record);
    }

    let asset = builder.build()?;
    asset.validate_integrity()?;
    Ok(asset)
}

fn trim_ring<T>(buf: &mut Vec<T>, max_len: usize) {
    if buf.len() > max_len {
        let excess = buf.len() - max_len;
        buf.drain(0..excess);
    }
}

fn hash_bool(hasher: &mut Blake3Hasher, value: bool) {
    hasher.write_bytes(&[u8::from(value)]);
}

fn hash_u32(hasher: &mut Blake3Hasher, value: u32) {
    hasher.write_u32(value);
}

fn hash_u64(hasher: &mut Blake3Hasher, value: u64) {
    hasher.write_u64(value);
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bytes(&[1]);
            hash_u64(hasher, v);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hash_u64(hasher, value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.write_bytes(&[1]);
            hash_str(hasher, s);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

fn hash_policy(hasher: &mut Blake3Hasher, policy: &NarrativeQuestDeltaRuntimePolicy) {
    hash_str(hasher, policy.audit_gate_policy.as_str());
    hash_bool(hasher, policy.allow_locked_quest_mutation);
    hash_u64(hasher, policy.approved_locked_quest_ids.len() as u64);
    for id in &policy.approved_locked_quest_ids {
        hash_str(hasher, id);
    }
    hash_bool(hasher, policy.allow_protected_stage_mutation);
    hash_u64(hasher, policy.approved_protected_stage_ids.len() as u64);
    for id in &policy.approved_protected_stage_ids {
        hash_str(hasher, id);
    }
    hash_bool(hasher, policy.allow_protected_mainline_policy_change);
    hash_bool(hasher, policy.allow_noop_patch);
    hash_bool(hasher, policy.allow_idempotent_replay);
    hash_bool(hasher, policy.require_strictly_increasing_revision);
    hash_opt_str(hasher, policy.required_approval_token.as_deref());
    hash_bool(hasher, policy.block_persistence_during_pie);
    hash_u64(hasher, policy.max_history_len as u64);
    hash_u64(hasher, policy.max_diagnostics_len as u64);
    hash_u64(hasher, policy.max_events_len as u64);
    hash_u64(hasher, policy.max_rollback_stack_len as u64);
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ============================================================================
// 规范化 LF RON 序列化与严格反序列化（零外部依赖、拒绝未知字段/重复键/浮点）
// ============================================================================

struct RonWriter<'a> {
    out: &'a mut String,
    indent: usize,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out, indent: 0 }
    }

    fn push_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn write_field_key(&mut self, key: &str) {
        self.push_indent();
        self.out.push_str(key);
        self.out.push_str(": ");
    }

    fn write_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let code = c as u32;
                    let _ = fmt::Write::write_fmt(self.out, format_args!("\\u{{{code:04x}}}"));
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, val: Option<&str>) {
        match val {
            Some(s) => {
                self.out.push_str("Some(");
                self.write_str(s);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_u64(&mut self, v: u64) {
        let _ = fmt::Write::write_fmt(self.out, format_args!("{v}"));
    }

    fn write_opt_u64(&mut self, val: Option<u64>) {
        match val {
            Some(v) => {
                self.out.push_str("Some(");
                self.write_u64(v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_bool(&mut self, v: bool) {
        self.out.push_str(if v { "true" } else { "false" });
    }

    fn write_str_set(&mut self, set: &BTreeSet<String>) {
        if set.is_empty() {
            self.out.push_str("[]");
            return;
        }
        self.out.push_str("[\n");
        self.indent += 1;
        for item in set {
            self.push_indent();
            self.write_str(item);
            self.out.push_str(",\n");
        }
        self.indent -= 1;
        self.push_indent();
        self.out.push(']');
    }

    fn write_policy(&mut self, policy: &NarrativeQuestDeltaRuntimePolicy) {
        self.out.push_str("(\n");
        self.indent += 1;
        self.write_field_key("allow_idempotent_replay");
        self.write_bool(policy.allow_idempotent_replay);
        self.out.push_str(",\n");
        self.write_field_key("allow_locked_quest_mutation");
        self.write_bool(policy.allow_locked_quest_mutation);
        self.out.push_str(",\n");
        self.write_field_key("allow_noop_patch");
        self.write_bool(policy.allow_noop_patch);
        self.out.push_str(",\n");
        self.write_field_key("allow_protected_mainline_policy_change");
        self.write_bool(policy.allow_protected_mainline_policy_change);
        self.out.push_str(",\n");
        self.write_field_key("allow_protected_stage_mutation");
        self.write_bool(policy.allow_protected_stage_mutation);
        self.out.push_str(",\n");
        self.write_field_key("approved_locked_quest_ids");
        self.write_str_set(&policy.approved_locked_quest_ids);
        self.out.push_str(",\n");
        self.write_field_key("approved_protected_stage_ids");
        self.write_str_set(&policy.approved_protected_stage_ids);
        self.out.push_str(",\n");
        self.write_field_key("audit_gate_policy");
        self.write_str(policy.audit_gate_policy.as_str());
        self.out.push_str(",\n");
        self.write_field_key("block_persistence_during_pie");
        self.write_bool(policy.block_persistence_during_pie);
        self.out.push_str(",\n");
        self.write_field_key("max_diagnostics_len");
        self.write_u64(policy.max_diagnostics_len as u64);
        self.out.push_str(",\n");
        self.write_field_key("max_events_len");
        self.write_u64(policy.max_events_len as u64);
        self.out.push_str(",\n");
        self.write_field_key("max_history_len");
        self.write_u64(policy.max_history_len as u64);
        self.out.push_str(",\n");
        self.write_field_key("max_rollback_stack_len");
        self.write_u64(policy.max_rollback_stack_len as u64);
        self.out.push_str(",\n");
        self.write_field_key("require_strictly_increasing_revision");
        self.write_bool(policy.require_strictly_increasing_revision);
        self.out.push_str(",\n");
        self.write_field_key("required_approval_token");
        self.write_opt_str(policy.required_approval_token.as_deref());
        self.out.push_str(",\n");
        self.indent -= 1;
        self.push_indent();
        self.out.push(')');
    }

    fn write_tx(&mut self, tx: &NarrativeQuestDeltaTxRecord) {
        self.out.push_str("(\n");
        self.indent += 1;
        self.write_field_key("from_digest_hex");
        self.write_str(&tx.from_digest_hex);
        self.out.push_str(",\n");
        self.write_field_key("from_revision");
        self.write_u64(tx.from_revision);
        self.out.push_str(",\n");
        self.write_field_key("logical_tick");
        self.write_u64(tx.logical_tick);
        self.out.push_str(",\n");
        self.write_field_key("note");
        self.write_str(&tx.note);
        self.out.push_str(",\n");
        self.write_field_key("patch_id");
        self.write_opt_str(tx.patch_id.as_deref());
        self.out.push_str(",\n");
        self.write_field_key("status");
        self.write_str(tx.status.as_str());
        self.out.push_str(",\n");
        self.write_field_key("store_sequence");
        self.write_opt_u64(tx.store_sequence);
        self.out.push_str(",\n");
        self.write_field_key("to_digest_hex");
        self.write_str(&tx.to_digest_hex);
        self.out.push_str(",\n");
        self.write_field_key("to_revision");
        self.write_u64(tx.to_revision);
        self.out.push_str(",\n");
        self.write_field_key("tx_digest_hex");
        self.write_str(&tx.tx_digest_hex);
        self.out.push_str(",\n");
        self.write_field_key("tx_id");
        self.write_u64(tx.tx_id);
        self.out.push_str(",\n");
        self.indent -= 1;
        self.push_indent();
        self.out.push(')');
    }

    fn write_diagnostic(&mut self, diag: &NarrativeQuestDeltaRuntimeDiagnostic) {
        self.out.push_str("(\n");
        self.indent += 1;
        self.write_field_key("code");
        self.write_str(diag.code.as_str());
        self.out.push_str(",\n");
        self.write_field_key("logical_tick");
        self.write_u64(diag.logical_tick);
        self.out.push_str(",\n");
        self.write_field_key("message");
        self.write_str(&diag.message);
        self.out.push_str(",\n");
        self.write_field_key("severity");
        self.write_str(diag.severity.as_str());
        self.out.push_str(",\n");
        self.write_field_key("target");
        self.write_opt_str(diag.target.as_deref());
        self.out.push_str(",\n");
        self.indent -= 1;
        self.push_indent();
        self.out.push(')');
    }

    fn write_event(&mut self, ev: &NarrativeQuestDeltaRuntimeEvent) {
        self.out.push_str("(\n");
        self.indent += 1;
        self.write_field_key("detail");
        self.write_str(&ev.detail);
        self.out.push_str(",\n");
        self.write_field_key("kind");
        self.write_str(ev.kind.as_str());
        self.out.push_str(",\n");
        self.write_field_key("logical_tick");
        self.write_u64(ev.logical_tick);
        self.out.push_str(",\n");
        self.write_field_key("patch_id");
        self.write_opt_str(ev.patch_id.as_deref());
        self.out.push_str(",\n");
        self.write_field_key("tx_id");
        self.write_opt_u64(ev.tx_id);
        self.out.push_str(",\n");
        self.indent -= 1;
        self.push_indent();
        self.out.push(')');
    }

    fn write_snapshot(&mut self, snap: &NarrativeQuestDeltaRuntimeSnapshot) {
        self.out.push_str("NarrativeQuestDeltaRuntimeSnapshot(\n");
        self.indent += 1;
        self.write_field_key("active_content_blake3_hex");
        self.write_opt_str(snap.active_content_blake3_hex.as_deref());
        self.out.push_str(",\n");
        self.write_field_key("active_digest_hex");
        self.write_str(&snap.active_digest_hex);
        self.out.push_str(",\n");
        self.write_field_key("active_patch_id");
        self.write_opt_str(snap.active_patch_id.as_deref());
        self.out.push_str(",\n");
        self.write_field_key("active_payload_blake3_hex");
        self.write_opt_str(snap.active_payload_blake3_hex.as_deref());
        self.out.push_str(",\n");
        self.write_field_key("active_quest_ids");
        self.write_str_set(&snap.active_quest_ids);
        self.out.push_str(",\n");
        self.write_field_key("active_revision");
        self.write_u64(snap.active_revision);
        self.out.push_str(",\n");
        self.write_field_key("active_sequence");
        self.write_opt_u64(snap.active_sequence);
        self.out.push_str(",\n");
        self.write_field_key("baseline_digest_hex");
        self.write_str(&snap.baseline_digest_hex);
        self.out.push_str(",\n");
        self.write_field_key("baseline_revision");
        self.write_u64(snap.baseline_revision);
        self.out.push_str(",\n");
        self.write_field_key("default_locale");
        self.write_str(&snap.default_locale);
        self.out.push_str(",\n");
        self.write_field_key("diagnostics");
        if snap.diagnostics.is_empty() {
            self.out.push_str("[]");
        } else {
            self.out.push_str("[\n");
            self.indent += 1;
            for diag in &snap.diagnostics {
                self.push_indent();
                self.write_diagnostic(diag);
                self.out.push_str(",\n");
            }
            self.indent -= 1;
            self.push_indent();
            self.out.push(']');
        }
        self.out.push_str(",\n");
        self.write_field_key("events");
        if snap.events.is_empty() {
            self.out.push_str("[]");
        } else {
            self.out.push_str("[\n");
            self.indent += 1;
            for ev in &snap.events {
                self.push_indent();
                self.write_event(ev);
                self.out.push_str(",\n");
            }
            self.indent -= 1;
            self.push_indent();
            self.out.push(']');
        }
        self.out.push_str(",\n");
        self.write_field_key("history");
        if snap.history.is_empty() {
            self.out.push_str("[]");
        } else {
            self.out.push_str("[\n");
            self.indent += 1;
            for tx in &snap.history {
                self.push_indent();
                self.write_tx(tx);
                self.out.push_str(",\n");
            }
            self.indent -= 1;
            self.push_indent();
            self.out.push(']');
        }
        self.out.push_str(",\n");
        self.write_field_key("logical_tick");
        self.write_u64(snap.logical_tick);
        self.out.push_str(",\n");
        self.write_field_key("pie_active");
        self.write_bool(snap.pie_active);
        self.out.push_str(",\n");
        self.write_field_key("policy");
        self.write_policy(&snap.policy);
        self.out.push_str(",\n");
        self.write_field_key("protected_mainline_quest_ids");
        self.write_str_set(&snap.protected_mainline_quest_ids);
        self.out.push_str(",\n");
        self.write_field_key("rollback_depth");
        self.write_u64(snap.rollback_depth as u64);
        self.out.push_str(",\n");
        self.write_field_key("runtime_state_digest_hex");
        self.write_str(&snap.runtime_state_digest_hex);
        self.out.push_str(",\n");
        self.write_field_key("schema_version");
        self.write_u64(u64::from(snap.schema_version));
        self.out.push_str(",\n");
        self.write_field_key("snapshot_digest_hex");
        self.write_str(&snap.snapshot_digest_hex);
        self.out.push_str(",\n");
        self.write_field_key("workspace_id");
        self.write_str(&snap.workspace_id);
        self.out.push_str(",\n");
        self.indent -= 1;
        self.push_indent();
        self.out.push(')');
    }
}

struct StrictRonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictRonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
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
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn err(&self, message: impl Into<String>) -> NarrativeQuestDeltaBridgeError {
        NarrativeQuestDeltaBridgeError::SerializationError {
            format: "ron",
            message: message.into(),
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), NarrativeQuestDeltaBridgeError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(self.err(format!(
                "expected '{}' at byte {}",
                expected as char, self.pos
            ))),
        }
    }

    fn parse_ident(&mut self) -> Result<String, NarrativeQuestDeltaBridgeError> {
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
            return Err(self.err(format!("expected identifier at byte {start}")));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_string)
            .map_err(|e| self.err(e.to_string()))
    }

    fn parse_value(&mut self) -> Result<JsonVal, NarrativeQuestDeltaBridgeError> {
        self.skip_ws();
        match self.peek() {
            Some(b'(') => self.parse_struct(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'0'..=b'9') => self.parse_u64().map(JsonVal::U64),
            Some(b'-') => Err(self.err(format!(
                "negative or non-unsigned number not allowed at byte {}",
                self.pos
            ))),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws();
                match ident.as_str() {
                    "true" => Ok(JsonVal::Bool(true)),
                    "false" => Ok(JsonVal::Bool(false)),
                    "None" => Ok(JsonVal::Null),
                    "Some" => {
                        self.expect_byte(b'(')?;
                        let inner = self.parse_value()?;
                        self.expect_byte(b')')?;
                        Ok(inner)
                    }
                    _ if self.peek() == Some(b'(') => self.parse_struct(),
                    _ => Err(self.err(format!("unexpected RON identifier '{ident}'"))),
                }
            }
            _ => Err(self.err(format!("unexpected RON token at byte {}", self.pos))),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, NarrativeQuestDeltaBridgeError> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err(format!(
                "floating-point literals are forbidden at byte {}",
                self.pos
            )));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| self.err(e.to_string()))?;
        slice
            .parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 literal '{slice}'")))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeQuestDeltaBridgeError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| self.err("unterminated escape sequence"))?;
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
                        while let Some(c) = self.peek() {
                            if c == b'}' {
                                break;
                            }
                            self.pos += 1;
                        }
                        let hex_str = std::str::from_utf8(&self.bytes[start..self.pos])
                            .map_err(|e| self.err(e.to_string()))?;
                        self.expect_byte(b'}')?;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| self.err("invalid \\u{...} hex"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| self.err("invalid unicode scalar"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("unsupported RON escape")),
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let segment = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|e| self.err(e.to_string()))?;
                out.push_str(segment);
            }
        }
        Err(self.err("unterminated RON string"))
    }

    fn parse_array(&mut self) -> Result<JsonVal, NarrativeQuestDeltaBridgeError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(JsonVal::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(self.err(format!("expected ',' or ']' at byte {}", self.pos))),
            }
        }
    }

    fn parse_struct(&mut self) -> Result<JsonVal, NarrativeQuestDeltaBridgeError> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(JsonVal::Object(map));
            }
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate RON field '{key}'")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b')') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(self.err(format!("expected ',' or ')' at byte {}", self.pos))),
            }
        }
    }
}

// ============================================================================
// 严格确定性 JSON 序列化与反序列化（零浮点、零外部依赖、拒绝重复键与未知字段）
// ============================================================================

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

    fn push_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn write_sep(&mut self, first: &mut bool) {
        if *first {
            *first = false;
        } else {
            self.out.push(',');
        }
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
    }

    fn write_key(&mut self, key: &str, first: &mut bool) {
        self.write_sep(first);
        self.write_str(key);
        self.out.push(':');
        if self.pretty {
            self.out.push(' ');
        }
    }

    fn write_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let code = c as u32;
                    let _ = fmt::Write::write_fmt(self.out, format_args!("\\u{code:04x}"));
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, val: Option<&str>) {
        match val {
            Some(s) => self.write_str(s),
            None => self.out.push_str("null"),
        }
    }

    fn write_u64(&mut self, v: u64) {
        let _ = fmt::Write::write_fmt(self.out, format_args!("{v}"));
    }

    fn write_opt_u64(&mut self, val: Option<u64>) {
        match val {
            Some(v) => self.write_u64(v),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, v: bool) {
        self.out.push_str(if v { "true" } else { "false" });
    }

    fn write_str_set(&mut self, set: &BTreeSet<String>) {
        if set.is_empty() {
            self.out.push_str("[]");
            return;
        }
        self.out.push('[');
        self.indent += 1;
        let mut first = true;
        for item in set {
            self.write_sep(&mut first);
            self.write_str(item);
        }
        self.indent -= 1;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push(']');
    }

    fn write_policy(&mut self, policy: &NarrativeQuestDeltaRuntimePolicy) {
        self.out.push('{');
        self.indent += 1;
        let mut first = true;
        self.write_key("allow_idempotent_replay", &mut first);
        self.write_bool(policy.allow_idempotent_replay);
        self.write_key("allow_locked_quest_mutation", &mut first);
        self.write_bool(policy.allow_locked_quest_mutation);
        self.write_key("allow_noop_patch", &mut first);
        self.write_bool(policy.allow_noop_patch);
        self.write_key("allow_protected_mainline_policy_change", &mut first);
        self.write_bool(policy.allow_protected_mainline_policy_change);
        self.write_key("allow_protected_stage_mutation", &mut first);
        self.write_bool(policy.allow_protected_stage_mutation);
        self.write_key("approved_locked_quest_ids", &mut first);
        self.write_str_set(&policy.approved_locked_quest_ids);
        self.write_key("approved_protected_stage_ids", &mut first);
        self.write_str_set(&policy.approved_protected_stage_ids);
        self.write_key("audit_gate_policy", &mut first);
        self.write_str(policy.audit_gate_policy.as_str());
        self.write_key("block_persistence_during_pie", &mut first);
        self.write_bool(policy.block_persistence_during_pie);
        self.write_key("max_diagnostics_len", &mut first);
        self.write_u64(policy.max_diagnostics_len as u64);
        self.write_key("max_events_len", &mut first);
        self.write_u64(policy.max_events_len as u64);
        self.write_key("max_history_len", &mut first);
        self.write_u64(policy.max_history_len as u64);
        self.write_key("max_rollback_stack_len", &mut first);
        self.write_u64(policy.max_rollback_stack_len as u64);
        self.write_key("require_strictly_increasing_revision", &mut first);
        self.write_bool(policy.require_strictly_increasing_revision);
        self.write_key("required_approval_token", &mut first);
        self.write_opt_str(policy.required_approval_token.as_deref());
        self.indent -= 1;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push('}');
    }

    fn write_tx(&mut self, tx: &NarrativeQuestDeltaTxRecord) {
        self.out.push('{');
        self.indent += 1;
        let mut first = true;
        self.write_key("from_digest_hex", &mut first);
        self.write_str(&tx.from_digest_hex);
        self.write_key("from_revision", &mut first);
        self.write_u64(tx.from_revision);
        self.write_key("logical_tick", &mut first);
        self.write_u64(tx.logical_tick);
        self.write_key("note", &mut first);
        self.write_str(&tx.note);
        self.write_key("patch_id", &mut first);
        self.write_opt_str(tx.patch_id.as_deref());
        self.write_key("status", &mut first);
        self.write_str(tx.status.as_str());
        self.write_key("store_sequence", &mut first);
        self.write_opt_u64(tx.store_sequence);
        self.write_key("to_digest_hex", &mut first);
        self.write_str(&tx.to_digest_hex);
        self.write_key("to_revision", &mut first);
        self.write_u64(tx.to_revision);
        self.write_key("tx_digest_hex", &mut first);
        self.write_str(&tx.tx_digest_hex);
        self.write_key("tx_id", &mut first);
        self.write_u64(tx.tx_id);
        self.indent -= 1;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push('}');
    }

    fn write_diagnostic(&mut self, diag: &NarrativeQuestDeltaRuntimeDiagnostic) {
        self.out.push('{');
        self.indent += 1;
        let mut first = true;
        self.write_key("code", &mut first);
        self.write_str(diag.code.as_str());
        self.write_key("logical_tick", &mut first);
        self.write_u64(diag.logical_tick);
        self.write_key("message", &mut first);
        self.write_str(&diag.message);
        self.write_key("severity", &mut first);
        self.write_str(diag.severity.as_str());
        self.write_key("target", &mut first);
        self.write_opt_str(diag.target.as_deref());
        self.indent -= 1;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push('}');
    }

    fn write_event(&mut self, ev: &NarrativeQuestDeltaRuntimeEvent) {
        self.out.push('{');
        self.indent += 1;
        let mut first = true;
        self.write_key("detail", &mut first);
        self.write_str(&ev.detail);
        self.write_key("kind", &mut first);
        self.write_str(ev.kind.as_str());
        self.write_key("logical_tick", &mut first);
        self.write_u64(ev.logical_tick);
        self.write_key("patch_id", &mut first);
        self.write_opt_str(ev.patch_id.as_deref());
        self.write_key("tx_id", &mut first);
        self.write_opt_u64(ev.tx_id);
        self.indent -= 1;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push('}');
    }

    fn write_snapshot(&mut self, snap: &NarrativeQuestDeltaRuntimeSnapshot) {
        self.out.push('{');
        self.indent += 1;
        let mut first = true;
        self.write_key("active_content_blake3_hex", &mut first);
        self.write_opt_str(snap.active_content_blake3_hex.as_deref());
        self.write_key("active_digest_hex", &mut first);
        self.write_str(&snap.active_digest_hex);
        self.write_key("active_patch_id", &mut first);
        self.write_opt_str(snap.active_patch_id.as_deref());
        self.write_key("active_payload_blake3_hex", &mut first);
        self.write_opt_str(snap.active_payload_blake3_hex.as_deref());
        self.write_key("active_quest_ids", &mut first);
        self.write_str_set(&snap.active_quest_ids);
        self.write_key("active_revision", &mut first);
        self.write_u64(snap.active_revision);
        self.write_key("active_sequence", &mut first);
        self.write_opt_u64(snap.active_sequence);
        self.write_key("baseline_digest_hex", &mut first);
        self.write_str(&snap.baseline_digest_hex);
        self.write_key("baseline_revision", &mut first);
        self.write_u64(snap.baseline_revision);
        self.write_key("default_locale", &mut first);
        self.write_str(&snap.default_locale);
        self.write_key("diagnostics", &mut first);
        if snap.diagnostics.is_empty() {
            self.out.push_str("[]");
        } else {
            self.out.push('[');
            self.indent += 1;
            let mut inner_first = true;
            for diag in &snap.diagnostics {
                self.write_sep(&mut inner_first);
                self.write_diagnostic(diag);
            }
            self.indent -= 1;
            if self.pretty {
                self.out.push('\n');
                self.push_indent();
            }
            self.out.push(']');
        }
        self.write_key("events", &mut first);
        if snap.events.is_empty() {
            self.out.push_str("[]");
        } else {
            self.out.push('[');
            self.indent += 1;
            let mut inner_first = true;
            for ev in &snap.events {
                self.write_sep(&mut inner_first);
                self.write_event(ev);
            }
            self.indent -= 1;
            if self.pretty {
                self.out.push('\n');
                self.push_indent();
            }
            self.out.push(']');
        }
        self.write_key("history", &mut first);
        if snap.history.is_empty() {
            self.out.push_str("[]");
        } else {
            self.out.push('[');
            self.indent += 1;
            let mut inner_first = true;
            for tx in &snap.history {
                self.write_sep(&mut inner_first);
                self.write_tx(tx);
            }
            self.indent -= 1;
            if self.pretty {
                self.out.push('\n');
                self.push_indent();
            }
            self.out.push(']');
        }
        self.write_key("logical_tick", &mut first);
        self.write_u64(snap.logical_tick);
        self.write_key("pie_active", &mut first);
        self.write_bool(snap.pie_active);
        self.write_key("policy", &mut first);
        self.write_policy(&snap.policy);
        self.write_key("protected_mainline_quest_ids", &mut first);
        self.write_str_set(&snap.protected_mainline_quest_ids);
        self.write_key("rollback_depth", &mut first);
        self.write_u64(snap.rollback_depth as u64);
        self.write_key("runtime_state_digest_hex", &mut first);
        self.write_str(&snap.runtime_state_digest_hex);
        self.write_key("schema_version", &mut first);
        self.write_u64(u64::from(snap.schema_version));
        self.write_key("snapshot_digest_hex", &mut first);
        self.write_str(&snap.snapshot_digest_hex);
        self.write_key("workspace_id", &mut first);
        self.write_str(&snap.workspace_id);
        self.indent -= 1;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push('}');
    }
}

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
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
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn err(&self, message: impl Into<String>) -> NarrativeQuestDeltaBridgeError {
        NarrativeQuestDeltaBridgeError::SerializationError {
            format: "json",
            message: message.into(),
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), NarrativeQuestDeltaBridgeError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(self.err(format!(
                "expected '{}' at byte {}",
                expected as char, self.pos
            ))),
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, NarrativeQuestDeltaBridgeError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.parse_literal(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JsonVal::Null),
            Some(b'0'..=b'9') => self.parse_u64().map(JsonVal::U64),
            Some(b'-') => Err(self.err(format!(
                "negative or non-unsigned number not allowed at byte {}",
                self.pos
            ))),
            _ => Err(self.err(format!("unexpected token at byte {}", self.pos))),
        }
    }

    fn parse_literal(
        &mut self,
        lit: &[u8],
        val: JsonVal,
    ) -> Result<JsonVal, NarrativeQuestDeltaBridgeError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err(format!("invalid literal at byte {}", self.pos)))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, NarrativeQuestDeltaBridgeError> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err(format!("leading zero not allowed at byte {start}")));
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err(format!(
                "floating-point literals are forbidden at byte {}",
                self.pos
            )));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| self.err(e.to_string()))?;
        slice
            .parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 literal '{slice}'")))
    }

    fn parse_string(&mut self) -> Result<String, NarrativeQuestDeltaBridgeError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| self.err("unterminated escape sequence"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| self.err("truncated \\u escape"))?;
                        self.pos += 4;
                        let hex_str =
                            std::str::from_utf8(hex).map_err(|e| self.err(e.to_string()))?;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| self.err("invalid \\u hex"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| self.err("invalid unicode scalar"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("unsupported escape character")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] >= 0x20
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let segment = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|e| self.err(e.to_string()))?;
                out.push_str(segment);
            }
        }
        Err(self.err("unterminated string literal"))
    }

    fn parse_array(&mut self) -> Result<JsonVal, NarrativeQuestDeltaBridgeError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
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
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err(self.err(format!("expected ',' or ']' at byte {}", self.pos))),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, NarrativeQuestDeltaBridgeError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate JSON key '{key}'")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err(self.err(format!("expected ',' or '}}' at byte {}", self.pos))),
            }
        }
    }
}

fn json_err(message: impl Into<String>) -> NarrativeQuestDeltaBridgeError {
    NarrativeQuestDeltaBridgeError::SerializationError {
        format: "json",
        message: message.into(),
    }
}

fn take_field<'a>(
    obj: &'a BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<&'a JsonVal, NarrativeQuestDeltaBridgeError> {
    obj.get(key)
        .ok_or_else(|| json_err(format!("missing required field '{key}'")))
}

fn ensure_only_keys(
    obj: &BTreeMap<String, JsonVal>,
    allowed: &[&str],
) -> Result<(), NarrativeQuestDeltaBridgeError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(format!("unknown field '{key}'")));
        }
    }
    Ok(())
}

fn as_object(val: &JsonVal) -> Result<&BTreeMap<String, JsonVal>, NarrativeQuestDeltaBridgeError> {
    match val {
        JsonVal::Object(m) => Ok(m),
        _ => Err(json_err("expected JSON object")),
    }
}

fn as_str(val: &JsonVal) -> Result<String, NarrativeQuestDeltaBridgeError> {
    match val {
        JsonVal::Str(s) => Ok(s.clone()),
        _ => Err(json_err("expected JSON string")),
    }
}

fn as_opt_str(val: &JsonVal) -> Result<Option<String>, NarrativeQuestDeltaBridgeError> {
    match val {
        JsonVal::Null => Ok(None),
        JsonVal::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err("expected JSON string or null")),
    }
}

fn as_bool(val: &JsonVal) -> Result<bool, NarrativeQuestDeltaBridgeError> {
    match val {
        JsonVal::Bool(b) => Ok(*b),
        _ => Err(json_err("expected JSON bool")),
    }
}

fn as_u64(val: &JsonVal) -> Result<u64, NarrativeQuestDeltaBridgeError> {
    match val {
        JsonVal::U64(n) => Ok(*n),
        _ => Err(json_err("expected JSON unsigned integer")),
    }
}

fn as_opt_u64(val: &JsonVal) -> Result<Option<u64>, NarrativeQuestDeltaBridgeError> {
    match val {
        JsonVal::Null => Ok(None),
        JsonVal::U64(n) => Ok(Some(*n)),
        _ => Err(json_err("expected JSON unsigned integer or null")),
    }
}

fn as_usize(val: &JsonVal) -> Result<usize, NarrativeQuestDeltaBridgeError> {
    let n = as_u64(val)?;
    usize::try_from(n).map_err(|_| json_err("integer overflows usize"))
}

fn as_str_set(val: &JsonVal) -> Result<BTreeSet<String>, NarrativeQuestDeltaBridgeError> {
    match val {
        JsonVal::Array(items) => {
            let mut out = BTreeSet::new();
            for item in items {
                out.insert(as_str(item)?);
            }
            Ok(out)
        }
        _ => Err(json_err("expected JSON array of strings")),
    }
}

fn parse_policy_from_json(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaRuntimePolicy, NarrativeQuestDeltaBridgeError> {
    let obj = as_object(val)?;
    ensure_only_keys(
        obj,
        &[
            "allow_idempotent_replay",
            "allow_locked_quest_mutation",
            "allow_noop_patch",
            "allow_protected_mainline_policy_change",
            "allow_protected_stage_mutation",
            "approved_locked_quest_ids",
            "approved_protected_stage_ids",
            "audit_gate_policy",
            "block_persistence_during_pie",
            "max_diagnostics_len",
            "max_events_len",
            "max_history_len",
            "max_rollback_stack_len",
            "require_strictly_increasing_revision",
            "required_approval_token",
        ],
    )?;
    let gate_raw = as_str(take_field(obj, "audit_gate_policy")?)?;
    let audit_gate_policy = NarrativeQuestDeltaAuditGatePolicy::from_str_token(&gate_raw)
        .ok_or_else(|| json_err(format!("invalid audit_gate_policy '{gate_raw}'")))?;
    Ok(NarrativeQuestDeltaRuntimePolicy {
        audit_gate_policy,
        allow_locked_quest_mutation: as_bool(take_field(obj, "allow_locked_quest_mutation")?)?,
        approved_locked_quest_ids: as_str_set(take_field(obj, "approved_locked_quest_ids")?)?,
        allow_protected_stage_mutation: as_bool(take_field(
            obj,
            "allow_protected_stage_mutation",
        )?)?,
        approved_protected_stage_ids: as_str_set(take_field(obj, "approved_protected_stage_ids")?)?,
        allow_protected_mainline_policy_change: as_bool(take_field(
            obj,
            "allow_protected_mainline_policy_change",
        )?)?,
        allow_noop_patch: as_bool(take_field(obj, "allow_noop_patch")?)?,
        allow_idempotent_replay: as_bool(take_field(obj, "allow_idempotent_replay")?)?,
        require_strictly_increasing_revision: as_bool(take_field(
            obj,
            "require_strictly_increasing_revision",
        )?)?,
        required_approval_token: as_opt_str(take_field(obj, "required_approval_token")?)?,
        block_persistence_during_pie: as_bool(take_field(obj, "block_persistence_during_pie")?)?,
        max_history_len: as_usize(take_field(obj, "max_history_len")?)?,
        max_diagnostics_len: as_usize(take_field(obj, "max_diagnostics_len")?)?,
        max_events_len: as_usize(take_field(obj, "max_events_len")?)?,
        max_rollback_stack_len: as_usize(take_field(obj, "max_rollback_stack_len")?)?,
    })
}

fn parse_tx_from_json(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaTxRecord, NarrativeQuestDeltaBridgeError> {
    let obj = as_object(val)?;
    ensure_only_keys(
        obj,
        &[
            "from_digest_hex",
            "from_revision",
            "logical_tick",
            "note",
            "patch_id",
            "status",
            "store_sequence",
            "to_digest_hex",
            "to_revision",
            "tx_digest_hex",
            "tx_id",
        ],
    )?;
    let status_raw = as_str(take_field(obj, "status")?)?;
    let status = NarrativeQuestDeltaTxStatus::from_str_token(&status_raw)
        .ok_or_else(|| json_err(format!("invalid tx status '{status_raw}'")))?;
    Ok(NarrativeQuestDeltaTxRecord {
        tx_id: as_u64(take_field(obj, "tx_id")?)?,
        logical_tick: as_u64(take_field(obj, "logical_tick")?)?,
        status,
        patch_id: as_opt_str(take_field(obj, "patch_id")?)?,
        store_sequence: as_opt_u64(take_field(obj, "store_sequence")?)?,
        from_revision: as_u64(take_field(obj, "from_revision")?)?,
        to_revision: as_u64(take_field(obj, "to_revision")?)?,
        from_digest_hex: as_str(take_field(obj, "from_digest_hex")?)?,
        to_digest_hex: as_str(take_field(obj, "to_digest_hex")?)?,
        note: as_str(take_field(obj, "note")?)?,
        tx_digest_hex: as_str(take_field(obj, "tx_digest_hex")?)?,
    })
}

fn parse_diag_from_json(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaRuntimeDiagnostic, NarrativeQuestDeltaBridgeError> {
    let obj = as_object(val)?;
    ensure_only_keys(
        obj,
        &["code", "logical_tick", "message", "severity", "target"],
    )?;
    let sev_raw = as_str(take_field(obj, "severity")?)?;
    let severity = NarrativeQuestDeltaDiagnosticSeverity::from_str_token(&sev_raw)
        .ok_or_else(|| json_err(format!("invalid severity '{sev_raw}'")))?;
    let code_raw = as_str(take_field(obj, "code")?)?;
    let code = NarrativeQuestDeltaRuntimeDiagnosticCode::from_str_token(&code_raw)
        .ok_or_else(|| json_err(format!("invalid diagnostic code '{code_raw}'")))?;
    Ok(NarrativeQuestDeltaRuntimeDiagnostic {
        logical_tick: as_u64(take_field(obj, "logical_tick")?)?,
        severity,
        code,
        target: as_opt_str(take_field(obj, "target")?)?,
        message: as_str(take_field(obj, "message")?)?,
    })
}

fn parse_event_from_json(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaRuntimeEvent, NarrativeQuestDeltaBridgeError> {
    let obj = as_object(val)?;
    ensure_only_keys(
        obj,
        &["detail", "kind", "logical_tick", "patch_id", "tx_id"],
    )?;
    let kind_raw = as_str(take_field(obj, "kind")?)?;
    let kind = NarrativeQuestDeltaEventKind::from_str_token(&kind_raw)
        .ok_or_else(|| json_err(format!("invalid event kind '{kind_raw}'")))?;
    Ok(NarrativeQuestDeltaRuntimeEvent {
        logical_tick: as_u64(take_field(obj, "logical_tick")?)?,
        kind,
        tx_id: as_opt_u64(take_field(obj, "tx_id")?)?,
        patch_id: as_opt_str(take_field(obj, "patch_id")?)?,
        detail: as_str(take_field(obj, "detail")?)?,
    })
}

fn parse_snapshot_from_json(
    val: &JsonVal,
) -> Result<NarrativeQuestDeltaRuntimeSnapshot, NarrativeQuestDeltaBridgeError> {
    let obj = as_object(val)?;
    ensure_only_keys(
        obj,
        &[
            "active_content_blake3_hex",
            "active_digest_hex",
            "active_patch_id",
            "active_payload_blake3_hex",
            "active_quest_ids",
            "active_revision",
            "active_sequence",
            "baseline_digest_hex",
            "baseline_revision",
            "default_locale",
            "diagnostics",
            "events",
            "history",
            "logical_tick",
            "pie_active",
            "policy",
            "protected_mainline_quest_ids",
            "rollback_depth",
            "runtime_state_digest_hex",
            "schema_version",
            "snapshot_digest_hex",
            "workspace_id",
        ],
    )?;

    let schema_version = u32::try_from(as_u64(take_field(obj, "schema_version")?)?)
        .map_err(|_| json_err("schema_version overflows u32"))?;

    let history_items = match take_field(obj, "history")? {
        JsonVal::Array(items) => items
            .iter()
            .map(parse_tx_from_json)
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(json_err("expected array for history")),
    };
    let diag_items = match take_field(obj, "diagnostics")? {
        JsonVal::Array(items) => items
            .iter()
            .map(parse_diag_from_json)
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(json_err("expected array for diagnostics")),
    };
    let event_items = match take_field(obj, "events")? {
        JsonVal::Array(items) => items
            .iter()
            .map(parse_event_from_json)
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(json_err("expected array for events")),
    };

    Ok(NarrativeQuestDeltaRuntimeSnapshot {
        schema_version,
        workspace_id: as_str(take_field(obj, "workspace_id")?)?,
        default_locale: as_str(take_field(obj, "default_locale")?)?,
        logical_tick: as_u64(take_field(obj, "logical_tick")?)?,
        active_revision: as_u64(take_field(obj, "active_revision")?)?,
        active_digest_hex: as_str(take_field(obj, "active_digest_hex")?)?,
        baseline_revision: as_u64(take_field(obj, "baseline_revision")?)?,
        baseline_digest_hex: as_str(take_field(obj, "baseline_digest_hex")?)?,
        active_quest_ids: as_str_set(take_field(obj, "active_quest_ids")?)?,
        protected_mainline_quest_ids: as_str_set(take_field(obj, "protected_mainline_quest_ids")?)?,
        active_patch_id: as_opt_str(take_field(obj, "active_patch_id")?)?,
        active_sequence: as_opt_u64(take_field(obj, "active_sequence")?)?,
        active_payload_blake3_hex: as_opt_str(take_field(obj, "active_payload_blake3_hex")?)?,
        active_content_blake3_hex: as_opt_str(take_field(obj, "active_content_blake3_hex")?)?,
        pie_active: as_bool(take_field(obj, "pie_active")?)?,
        rollback_depth: as_usize(take_field(obj, "rollback_depth")?)?,
        policy: parse_policy_from_json(take_field(obj, "policy")?)?,
        history: history_items,
        diagnostics: diag_items,
        events: event_items,
        runtime_state_digest_hex: as_str(take_field(obj, "runtime_state_digest_hex")?)?,
        snapshot_digest_hex: as_str(take_field(obj, "snapshot_digest_hex")?)?,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static UNIT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct UnitTempDir {
        path: PathBuf,
    }

    impl UnitTempDir {
        fn new(prefix: &str) -> Self {
            let id = UNIT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "unbound_engine_narrative_quest_unit_{prefix}_{}_{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create unit temp dir");
            Self { path }
        }

        fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_quest(
        quest_id: &str,
        protection: QuestProtectionPolicy,
        journal_suffix: &str,
        protected_milestone: bool,
    ) -> QuestGraphRecord {
        let start = QuestStage::new(
            "stage_start",
            QuestStageKind::Start,
            format!("quest.{quest_id}.start.title"),
            format!("quest.{quest_id}.start.journal.{journal_suffix}"),
        )
        .with_objective(QuestObjective::new(
            "obj_talk",
            format!("quest.{quest_id}.obj.talk"),
            1,
        ))
        .with_transition(QuestTransition::new("tr_to_end", "stage_end", 10));

        let mut end = QuestStage::new(
            "stage_end",
            QuestStageKind::Completed,
            format!("quest.{quest_id}.end.title"),
            format!("quest.{quest_id}.end.journal.{journal_suffix}"),
        );
        end.protected_milestone = protected_milestone;

        let mut record = QuestGraphRecord::new(
            quest_id,
            format!("quest.{quest_id}.title"),
            format!("quest.{quest_id}.summary"),
            "stage_start",
        )
        .with_protection(protection)
        .with_stage(start)
        .with_stage(end);
        if protected_milestone {
            record = record.with_protected_stage("stage_end");
        }
        record
    }

    fn build_snapshot(
        revision: u64,
        side_suffix: &str,
        main_suffix: &str,
    ) -> NarrativeQuestSetSnapshot {
        NarrativeQuestSetSnapshot::builder("ws.quest.runtime", revision)
            .default_locale("zh-CN")
            .quest(sample_quest(
                "q_main",
                QuestProtectionPolicy::MainlineCore,
                main_suffix,
                true,
            ))
            .quest(sample_quest(
                "q_side",
                QuestProtectionPolicy::Standard,
                side_suffix,
                false,
            ))
            .protected_mainline_quest("q_main")
            .build()
            .expect("valid quest set snapshot")
    }

    #[test]
    fn hot_swap_standard_quest_and_rollback_roundtrip() {
        let base = build_snapshot(1, "v1", "v1");
        let target = build_snapshot(2, "v2", "v1");
        let mut bridge = NarrativeQuestDeltaPatchRuntimeBridge::new(
            base.clone(),
            NarrativeQuestDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");

        let pre_hash = bridge.runtime_state_digest_blake3();
        bridge.advance_logical_tick(10);
        let outcome = bridge
            .hot_swap_to_target_snapshot(&target, None, None, NarrativeQuestDeltaHotSwapFault::None)
            .expect("hot swap standard quest");

        assert_eq!(outcome.gate.verdict, NarrativeQuestDeltaGateVerdict::Allow);
        assert_eq!(outcome.active_revision, 2);
        assert_eq!(outcome.active_digest_hex, target.snapshot_digest_hex());
        assert_eq!(bridge.rollback_depth(), 1);
        assert_ne!(bridge.runtime_state_digest_blake3(), pre_hash);

        let rb = bridge
            .rollback_last_transaction()
            .expect("rollback last tx");
        assert_eq!(rb.restored_revision, 1);
        assert_eq!(rb.restored_digest_hex, base.snapshot_digest_hex());
        assert_eq!(rb.remaining_rollback_depth, 0);
    }

    #[test]
    fn approval_gate_and_token_verification_zero_side_effects_on_reject() {
        let base = build_snapshot(1, "v1", "v1");
        let target = build_snapshot(2, "v1", "v2");

        let policy = NarrativeQuestDeltaRuntimePolicy {
            allow_locked_quest_mutation: true,
            allow_protected_stage_mutation: true,
            required_approval_token: Some("APPROVE-SPEC-297".to_string()),
            ..NarrativeQuestDeltaRuntimePolicy::default()
        };

        let mut bridge =
            NarrativeQuestDeltaPatchRuntimeBridge::new(base.clone(), policy).expect("init bridge");
        let rev_before = bridge.active_snapshot().revision;
        let digest_before = bridge.active_snapshot().snapshot_digest_hex();

        let bad_req =
            NarrativeQuestDeltaPersistRequest::new("patch_main_v2", 1, "dev", "edit main")
                .with_approval_token("WRONG-TOKEN");
        let err = bridge
            .hot_swap_to_target_snapshot(
                &target,
                None,
                Some(&bad_req),
                NarrativeQuestDeltaHotSwapFault::None,
            )
            .expect_err("wrong approval token must be rejected");
        assert!(matches!(
            err,
            NarrativeQuestDeltaBridgeError::GateApprovalRequired(ref d) if d.approval_token_rejected
        ));
        assert_eq!(bridge.active_snapshot().revision, rev_before);
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_hex(),
            digest_before
        );
        assert_eq!(bridge.rollback_depth(), 0);

        let good_req =
            NarrativeQuestDeltaPersistRequest::new("patch_main_v2", 1, "dev", "edit main")
                .with_approval_token("APPROVE-SPEC-297");
        let ok = bridge
            .hot_swap_to_target_snapshot(
                &target,
                None,
                Some(&good_req),
                NarrativeQuestDeltaHotSwapFault::None,
            )
            .expect("valid approval token must succeed");
        assert_eq!(ok.active_revision, 2);
    }

    #[test]
    fn pie_isolation_blocks_persistence_and_restores_exact_state_hash() {
        let base = build_snapshot(1, "v1", "v1");
        let target = build_snapshot(2, "v2", "v1");
        let mut bridge = NarrativeQuestDeltaPatchRuntimeBridge::new(
            base,
            NarrativeQuestDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");

        let dir = UnitTempDir::new("pie");
        let store = NarrativeQuestDeltaPatchStore::open(dir.path()).expect("open store");

        let pre_pie = bridge.enter_pie_session().expect("enter pie");
        assert!(bridge.is_pie_active());

        let req = NarrativeQuestDeltaPersistRequest::new("patch_pie_blocked", 1, "ed", "pie test");
        let err = bridge
            .hot_swap_to_target_snapshot(
                &target,
                Some(&store),
                Some(&req),
                NarrativeQuestDeltaHotSwapFault::None,
            )
            .expect_err("PIE must block persistence");
        assert_eq!(err, NarrativeQuestDeltaBridgeError::PiePersistenceBlocked);

        bridge
            .hot_swap_to_target_snapshot(&target, None, None, NarrativeQuestDeltaHotSwapFault::None)
            .expect("in-memory hot swap allowed during PIE");
        assert_eq!(bridge.active_snapshot().revision, 2);
        assert_ne!(bridge.state_hash(), pre_pie);

        bridge.reset_pie_state();
        assert_eq!(bridge.active_snapshot().revision, 1);

        let post_pie = bridge.exit_pie_session().expect("exit pie");
        assert!(!bridge.is_pie_active());
        assert_eq!(post_pie, pre_pie);
        assert_eq!(bridge.active_snapshot().revision, 1);
    }

    #[test]
    fn canonical_ron_and_strict_json_roundtrip_and_tamper_rejection() {
        let base = build_snapshot(1, "v1", "v1");
        let target = build_snapshot(2, "v2", "v1");
        let mut bridge = NarrativeQuestDeltaPatchRuntimeBridge::new(
            base,
            NarrativeQuestDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        bridge
            .hot_swap_to_target_snapshot(&target, None, None, NarrativeQuestDeltaHotSwapFault::None)
            .expect("commit");

        let snap = bridge.capture_runtime_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron_buf = String::with_capacity(2048);
        snap.to_canonical_ron_into(&mut ron_buf);
        assert!(!ron_buf.contains("\r\n"));
        assert_eq!(ron_buf, snap.to_canonical_ron());
        let from_ron =
            NarrativeQuestDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("parse ron");
        assert_eq!(from_ron, snap);

        let mut json_buf = String::with_capacity(2048);
        snap.to_deterministic_json_into(&mut json_buf, true);
        assert!(!json_buf.contains("\r\n"));
        assert_eq!(json_buf, snap.to_deterministic_json(true));
        let from_json =
            NarrativeQuestDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("parse json");
        assert_eq!(from_json, snap);

        let tampered_json = json_buf.replace("\"active_revision\": 2", "\"active_revision\": 99");
        assert!(matches!(
            NarrativeQuestDeltaRuntimeSnapshot::from_json_str(&tampered_json),
            Err(NarrativeQuestDeltaBridgeError::SnapshotIntegrityError { .. })
        ));

        let dup_json = "{\"a\": 1, \"a\": 2}";
        assert!(matches!(
            NarrativeQuestDeltaRuntimeSnapshot::from_json_str(dup_json),
            Err(NarrativeQuestDeltaBridgeError::SerializationError { format: "json", .. })
        ));

        let float_json = "{\"active_revision\": 2.5}";
        assert!(matches!(
            NarrativeQuestDeltaRuntimeSnapshot::from_json_str(float_json),
            Err(NarrativeQuestDeltaBridgeError::SerializationError { format: "json", .. })
        ));
    }
}
