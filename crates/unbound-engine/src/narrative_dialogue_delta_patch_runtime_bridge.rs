//! 叙事对话增量补丁运行时热切换与 PIE 隔离桥接器（Spec #297）。
//!
//! 本模块位于 `unbound-engine` Facade 层，桥接：
//! - `unbound_engine_assets::narrative_dialogue_delta_patch`（资产层对话图集合快照、增量补丁规划、预检、诊断、原子应用与逆补丁回滚）
//! - `unbound_engine_persist::narrative_dialogue_delta_patch_store`（持久化层双层 BLAKE3 校验、预检审计、原子写入、历史回滚、链式回放与损坏隔离恢复）
//! - `unbound_engine_core::PieParticipant`（PIE 会话快照捕获、重置与退出逐比特精确还原）
//!
//! 核心能力：
//! 1. **运行时热应用、预览规划（Dry-Run）、提交、回滚与状态查询**：支持资产层补丁、目标对话图集合快照与持久化补丁快照的无副作用预览规划（`preview_*`）与事务化热切换落盘；提供本地逆补丁栈单步回滚、按持久化序号/补丁标识回滚、历史链回放与结构化状态摘要查询；
//! 2. **Strict / SafeRecover 双加载策略**：从 `NarrativeDialogueDeltaPatchStore` 安全加载初始状态；
//!    `Strict` 下坏档、双层摘要失配或门禁拒绝直接报错（零副作用）；`SafeRecover` 下自动清理残留临时文件、隔离损坏文件并从 `.bak` / 历史环自愈恢复，若全部损坏或门禁拒绝则干净降级到初始基线并记录结构化诊断与审计事件；
//! 3. **受保护主线对话图与主线节点变更审批门禁**：结合双层 BLAKE3 摘要校验、受保护对话图（`Locked` / `MainlineCore` / `protected_mainline_graph_ids` 及策略扩展保护集）、受保护主线节点（图级 `protected_node_ids` + 节点 `protected_mainline` 及策略扩展保护集）移除/降级保护、主线图集合策略变更审批门禁与预检审计裁决，拒绝路径 100% 零副作用；
//! 4. **故障注入零污染原子回滚**：提供 `BeforeApply` / `AfterApplyBeforePersist` / `BeforeCommit` 与存储层 `DuringStorePersist` 故障注入钩子，确保失败时内存运行态（基线、历史、诊断、事件、回滚栈、状态摘要）与持久层存储 100% 零污染；
//! 5. **`PieParticipant` 会话隔离与退出逐比特精确还原**：进入 PIE 捕获完整宿主快照并默认阻断持久化写盘，允许内存沙箱试运行、热切换与重置，退出 PIE 后逐比特精确恢复主编辑器状态（零事件/诊断/事务泄露）；
//! 6. **确定性与规范序列化往返**：零浮点、零墙钟、全量 `BTreeMap`/`BTreeSet`；提供规范 LF 换行 RON 与确定性 JSON 双向编解码（含 `*_into(&mut String)` 缓冲复用），严格拒绝未知字段、重复键、浮点字面量与自摘要篡改。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::narrative_dialogue_delta_patch::{
    NarrativeDialogueChoice, NarrativeDialogueDeltaDiagnosticReport, NarrativeDialogueDeltaError,
    NarrativeDialogueDeltaPatch, NarrativeDialogueDeltaPreflightOptions,
    NarrativeDialogueDeltaRollbackPlan, NarrativeDialogueDeltaStats,
    NarrativeDialogueDeltaVerificationReport, NarrativeDialogueGraphDeltaOp,
    NarrativeDialogueGraphRecord, NarrativeDialogueNode, NarrativeDialogueNodeKind,
    NarrativeDialogueProtectionPolicy, NarrativeDialogueSetSnapshot,
    apply_narrative_dialogue_delta_cloned_with_options,
    apply_narrative_dialogue_delta_rollback_cloned, plan_narrative_dialogue_delta,
    preflight_narrative_dialogue_delta_with_options, verify_narrative_dialogue_delta_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine_persist::narrative_dialogue_delta_patch_store::{
    NarrativeDialogueDeltaApprovalOptions, NarrativeDialogueDeltaChoice,
    NarrativeDialogueDeltaGraphRecord, NarrativeDialogueDeltaNode, NarrativeDialogueDeltaNodeKind,
    NarrativeDialogueDeltaOpKind, NarrativeDialogueDeltaPatchBuildParams,
    NarrativeDialogueDeltaPatchFaultInjection, NarrativeDialogueDeltaPatchRecoverySource,
    NarrativeDialogueDeltaPatchRollbackReport, NarrativeDialogueDeltaPatchSnapshot,
    NarrativeDialogueDeltaPatchStore, NarrativeDialogueDeltaPreflightVerdict,
    NarrativeDialogueDeltaProtectionPolicy, NarrativeDialogueSetBaselineSnapshot,
    apply_narrative_dialogue_delta_patch_to_baseline_with_options,
};

/// 叙事对话增量补丁运行时桥接快照 Schema 版本。
pub const NARRATIVE_DIALOGUE_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者稳定名称。
pub const NARRATIVE_DIALOGUE_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "narrative_dialogue_delta_patch_runtime_bridge";
/// 运行时状态 BLAKE3 摘要域分隔前缀。
pub const NARRATIVE_DIALOGUE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-dialogue-delta-patch-runtime-state:v1\0";
/// 运行时快照 BLAKE3 摘要域分隔前缀。
pub const NARRATIVE_DIALOGUE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-dialogue-delta-patch-runtime-snapshot:v1\0";
/// 事务记录 BLAKE3 摘要域分隔前缀。
pub const NARRATIVE_DIALOGUE_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:narrative-dialogue-delta-patch-runtime-tx:v1\0";

/// 默认历史事务环形缓冲上限。
pub const DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_HISTORY_LEN: usize = 64;
/// 默认诊断日志环形缓冲上限。
pub const DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_DIAGNOSTICS_LEN: usize = 128;
/// 默认审计事件环形缓冲上限。
pub const DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_EVENTS_LEN: usize = 128;
/// 默认本地逆补丁回滚栈深度上限。
pub const DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

/// 持久化快照预检审计门禁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeDialogueDeltaAuditGatePolicy {
    /// 仅放行 `Approved` 审计裁决（`RequiresApproval` 触发需审批，`Rejected` 触发硬阻断）。
    StrictApprovedOnly,
    /// 放行 `Approved` 与 `RequiresApproval`（后者仍受受保护主线图/节点审批策略严格校验），硬阻断 `Rejected`（默认）。
    #[default]
    AllowRequiresApprovalWithPolicy,
    /// 放行所有通过结构与双层 BLAKE3 校验的审计裁决（仍受受保护图与主线节点门禁约束）。
    AllowAllValidated,
}

impl NarrativeDialogueDeltaAuditGatePolicy {
    /// 返回稳定小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictApprovedOnly => "strict_approved_only",
            Self::AllowRequiresApprovalWithPolicy => "allow_requires_approval_with_policy",
            Self::AllowAllValidated => "allow_all_validated",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "strict_approved_only" => Some(Self::StrictApprovedOnly),
            "allow_requires_approval_with_policy" => Some(Self::AllowRequiresApprovalWithPolicy),
            "allow_all_validated" => Some(Self::AllowAllValidated),
            _ => None,
        }
    }

    /// 检查给定预检审计裁决是否被当前策略放行。
    #[must_use]
    pub const fn allows_audit_verdict(
        self,
        verdict: NarrativeDialogueDeltaPreflightVerdict,
    ) -> bool {
        match self {
            Self::StrictApprovedOnly => {
                matches!(verdict, NarrativeDialogueDeltaPreflightVerdict::Approved)
            }
            Self::AllowRequiresApprovalWithPolicy => matches!(
                verdict,
                NarrativeDialogueDeltaPreflightVerdict::Approved
                    | NarrativeDialogueDeltaPreflightVerdict::RequiresApproval
            ),
            Self::AllowAllValidated => true,
        }
    }
}

/// 持久化存储加载策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeDialogueDeltaStoreLoadMode {
    /// 严格模式：坏档、双层摘要不匹配或门禁拒绝直接返回错误（零副作用）。
    Strict,
    /// 安全自愈模式：优先清理临时文件并从 `.bak` / 历史环自愈恢复，全部损坏或门禁拒绝时干净降级到基线并记录诊断与事件。
    #[default]
    SafeRecover,
}

impl NarrativeDialogueDeltaStoreLoadMode {
    /// 返回稳定小写蛇形标识符。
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
pub enum NarrativeDialogueDeltaGateVerdict {
    /// 通过所有校验与审批门禁，可直接应用。
    Allowed,
    /// 命中需显式审批的高风险策略（如受保护主线图/锁定图变更、主线节点移除/降级、主线保护策略变更或修订号回退）。
    ApprovalRequired,
    /// 命中硬性安全阻断规则（如双层摘要不匹配、结构不变量错误或审计状态阻断）。
    Blocked,
}

impl NarrativeDialogueDeltaGateVerdict {
    /// 返回稳定小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::ApprovalRequired => "approval_required",
            Self::Blocked => "blocked",
        }
    }
}

/// 热切换故障注入阶段钩子（用于验证失败时内存与持久层零污染原子回滚）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeDialogueDeltaHotSwapFault {
    /// 不注入故障。
    #[default]
    None,
    /// 在完成门禁校验后、执行补丁应用前中断（内存与存储均零污染）。
    BeforeApply,
    /// 在暂存区应用并验证补丁后、执行持久化写盘前中断（内存与存储均零污染）。
    AfterApplyBeforePersist,
    /// 在提交内存状态前中断（校验与暂存完成后、且若存在持久层则在未落盘前或回滚前中断，内存与存储均零污染）。
    BeforeCommit,
    /// 在持久化落盘阶段透传存储层故障注入（落盘失败后内存状态不提交且磁盘保持原状）。
    DuringStorePersist(NarrativeDialogueDeltaPatchFaultInjection),
}

/// 热切换或回滚事务执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaTxStatus {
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

impl NarrativeDialogueDeltaTxStatus {
    /// 返回稳定小写蛇形标识符。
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
pub enum NarrativeDialogueDeltaEventKind {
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
    ReplayedStoreHistory,
    PieEntered,
    PieReset,
    PieExited,
}

impl NarrativeDialogueDeltaEventKind {
    /// 返回稳定小写蛇形标识符。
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
            Self::ReplayedStoreHistory => "replayed_store_history",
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
            "replayed_store_history" => Some(Self::ReplayedStoreHistory),
            "pie_entered" => Some(Self::PieEntered),
            "pie_reset" => Some(Self::PieReset),
            "pie_exited" => Some(Self::PieExited),
            _ => None,
        }
    }
}

/// 诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl NarrativeDialogueDeltaDiagnosticSeverity {
    /// 返回稳定小写蛇形标识符。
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

/// 结构化运行时诊断码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeDialogueDeltaRuntimeDiagnosticCode {
    StoreEmptyBaselineActivated,
    StoreRecoveredFromBackup,
    StoreRecoveredFromHistory,
    StoreCorruptDegradedToBaseline,
    StoreSnapshotDigestMismatch,
    AssetPatchDigestMismatch,
    ProtectedGraphTouched,
    ProtectedMainlineNodeTouched,
    ProtectedMainlinePolicyMutationDetected,
    RevisionRegressionDetected,
    AuditVerdictGateRejected,
    PiePersistenceBlocked,
    FaultInjectedRollback,
    RollbackApplied,
    HistoryReplayed,
}

impl NarrativeDialogueDeltaRuntimeDiagnosticCode {
    /// 返回稳定小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreEmptyBaselineActivated => "store_empty_baseline_activated",
            Self::StoreRecoveredFromBackup => "store_recovered_from_backup",
            Self::StoreRecoveredFromHistory => "store_recovered_from_history",
            Self::StoreCorruptDegradedToBaseline => "store_corrupt_degraded_to_baseline",
            Self::StoreSnapshotDigestMismatch => "store_snapshot_digest_mismatch",
            Self::AssetPatchDigestMismatch => "asset_patch_digest_mismatch",
            Self::ProtectedGraphTouched => "protected_graph_touched",
            Self::ProtectedMainlineNodeTouched => "protected_mainline_node_touched",
            Self::ProtectedMainlinePolicyMutationDetected => {
                "protected_mainline_policy_mutation_detected"
            }
            Self::RevisionRegressionDetected => "revision_regression_detected",
            Self::AuditVerdictGateRejected => "audit_verdict_gate_rejected",
            Self::PiePersistenceBlocked => "pie_persistence_blocked",
            Self::FaultInjectedRollback => "fault_injected_rollback",
            Self::RollbackApplied => "rollback_applied",
            Self::HistoryReplayed => "history_replayed",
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
            "protected_graph_touched" => Some(Self::ProtectedGraphTouched),
            "protected_mainline_node_touched" => Some(Self::ProtectedMainlineNodeTouched),
            "protected_mainline_policy_mutation_detected" => {
                Some(Self::ProtectedMainlinePolicyMutationDetected)
            }
            "revision_regression_detected" => Some(Self::RevisionRegressionDetected),
            "audit_verdict_gate_rejected" => Some(Self::AuditVerdictGateRejected),
            "pie_persistence_blocked" => Some(Self::PiePersistenceBlocked),
            "fault_injected_rollback" => Some(Self::FaultInjectedRollback),
            "rollback_applied" => Some(Self::RollbackApplied),
            "history_replayed" => Some(Self::HistoryReplayed),
            _ => None,
        }
    }
}

/// 运行时审批门禁与环形缓冲策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaRuntimePolicy {
    /// 持久化预检审计门禁策略。
    pub audit_gate_policy: NarrativeDialogueDeltaAuditGatePolicy,
    /// 额外受保护的对话图 ID 集合（叠加在 `Locked` / `MainlineCore` 与 `protected_mainline_graph_ids` 之上）。
    pub protected_graph_ids: BTreeSet<String>,
    /// 额外受保护的主线节点引用集合（支持 `node_id` 或 `"{graph_id}::{node_id}"`）。
    pub protected_node_refs: BTreeSet<String>,
    /// 已显式审批放行的受保护对话图 ID 集合。
    pub approved_locked_graph_ids: BTreeSet<String>,
    /// 已显式审批放行的受保护主线节点标识集合（支持 `node_id` 或 `"{graph_id}::{node_id}"`）。
    pub approved_protected_node_ids: BTreeSet<String>,
    /// 是否全局允许修改受保护对话图（`Locked` / `MainlineCore` / `protected_mainline_graph_ids` / `protected_graph_ids`）。
    pub allow_locked_graph_mutation: bool,
    /// 是否全局允许移除或降级受保护主线节点。
    pub allow_protected_mainline_node_removal: bool,
    /// 是否允许变更受保护主线图集合策略（新增或移出 `protected_mainline_graph_ids`）。
    pub allow_protected_mainline_policy_change: bool,
    /// 是否允许空变更补丁（无任何字段或条目差异）。
    pub allow_noop_patch: bool,
    /// 是否允许修订号回退。
    pub allow_revision_regression: bool,
    /// PIE 会话期间是否默认阻断持久化写盘。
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

impl Default for NarrativeDialogueDeltaRuntimePolicy {
    fn default() -> Self {
        Self {
            audit_gate_policy:
                NarrativeDialogueDeltaAuditGatePolicy::AllowRequiresApprovalWithPolicy,
            protected_graph_ids: BTreeSet::new(),
            protected_node_refs: BTreeSet::new(),
            approved_locked_graph_ids: BTreeSet::new(),
            approved_protected_node_ids: BTreeSet::new(),
            allow_locked_graph_mutation: false,
            allow_protected_mainline_node_removal: false,
            allow_protected_mainline_policy_change: false,
            allow_noop_patch: true,
            allow_revision_regression: false,
            block_persistence_during_pie: true,
            max_history_len: DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_NARRATIVE_DIALOGUE_DELTA_ROLLBACK_STACK_LEN,
        }
    }
}

impl NarrativeDialogueDeltaRuntimePolicy {
    /// 校验策略环形缓冲上限合法性。
    ///
    /// # Errors
    ///
    /// 若任一环形缓冲上限为 `0`，返回 [`NarrativeDialogueDeltaBridgeError::InvalidPolicy`]。
    pub fn validate(&self) -> Result<(), NarrativeDialogueDeltaBridgeError> {
        if self.max_history_len == 0
            || self.max_diagnostics_len == 0
            || self.max_events_len == 0
            || self.max_rollback_stack_len == 0
        {
            return Err(NarrativeDialogueDeltaBridgeError::InvalidPolicy(
                String::from("ring buffer limits must all be >= 1"),
            ));
        }
        Ok(())
    }

    /// 转换为资产层增量补丁预检选项。
    #[must_use]
    pub fn to_asset_preflight_options(&self) -> NarrativeDialogueDeltaPreflightOptions {
        NarrativeDialogueDeltaPreflightOptions {
            allow_locked_graph_mutation: self.allow_locked_graph_mutation,
            allow_protected_mainline_node_removal: self.allow_protected_mainline_node_removal,
            allow_protected_mainline_policy_change: self.allow_protected_mainline_policy_change,
            allow_noop_patch: self.allow_noop_patch,
            require_strictly_increasing_revision: !self.allow_revision_regression,
            approved_locked_graph_ids: self.approved_locked_graph_ids.clone(),
            approved_protected_node_ids: self.approved_protected_node_ids.clone(),
        }
    }

    /// 转换为持久化层审批放行选项。
    #[must_use]
    pub fn to_store_approval_options(&self) -> NarrativeDialogueDeltaApprovalOptions {
        NarrativeDialogueDeltaApprovalOptions {
            allow_locked_graph_mutation: self.allow_locked_graph_mutation,
            approved_locked_graph_ids: self.approved_locked_graph_ids.clone(),
            allow_protected_mainline_node_removal: self.allow_protected_mainline_node_removal,
            approved_protected_node_ids: self.approved_protected_node_ids.clone(),
            allow_protected_mainline_policy_change: self.allow_protected_mainline_policy_change,
        }
    }

    fn is_node_approved(&self, node_ref: &str) -> bool {
        if self.allow_protected_mainline_node_removal
            || self.approved_protected_node_ids.contains(node_ref)
        {
            return true;
        }
        if let Some((_graph_id, node_id)) = node_ref.split_once("::") {
            return self.approved_protected_node_ids.contains(node_id);
        }
        false
    }

    fn is_extra_protected_node(&self, graph_id: &str, node_id: &str) -> bool {
        self.protected_node_refs.contains(node_id)
            || self
                .protected_node_refs
                .contains(&format!("{graph_id}::{node_id}"))
    }
}

/// 结构化运行时诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaRuntimeDiagnostic {
    pub seq: u64,
    pub logical_tick: u64,
    pub severity: NarrativeDialogueDeltaDiagnosticSeverity,
    pub code: NarrativeDialogueDeltaRuntimeDiagnosticCode,
    pub target_id: String,
    pub message: String,
}

/// 结构化运行时审计事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaRuntimeEvent {
    pub seq: u64,
    pub logical_tick: u64,
    pub kind: NarrativeDialogueDeltaEventKind,
    pub patch_id: Option<String>,
    pub store_sequence: Option<u64>,
    pub tx_id: Option<u64>,
    pub details: String,
}

/// 受保护主线对话图与主线节点审批门禁裁决报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaGateDecision {
    pub verdict: NarrativeDialogueDeltaGateVerdict,
    pub reasons: Vec<String>,
    pub protected_graphs_touched: BTreeSet<String>,
    pub protected_nodes_touched: BTreeSet<String>,
    pub mainline_policy_changes: BTreeSet<String>,
    pub revision_regression: bool,
    pub audit_verdict: Option<NarrativeDialogueDeltaPreflightVerdict>,
}

impl NarrativeDialogueDeltaGateDecision {
    /// 是否放行本次变更。
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self.verdict, NarrativeDialogueDeltaGateVerdict::Allowed)
    }
}

/// 热切换、回滚或历史回放事务记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaTxRecord {
    pub tx_id: u64,
    pub logical_tick: u64,
    pub patch_id: String,
    pub store_sequence: Option<u64>,
    pub status: NarrativeDialogueDeltaTxStatus,
    pub pre_snapshot_digest_hex: String,
    pub post_snapshot_digest_hex: String,
    pub patch_digest_hex: Option<String>,
    pub payload_blake3_hex: Option<String>,
    pub content_blake3_hex: Option<String>,
    pub persisted_to_store: bool,
    pub in_pie_session: bool,
    pub total_operations: u32,
    pub summary: String,
    pub tx_digest_hex: String,
}

impl NarrativeDialogueDeltaTxRecord {
    /// 重新计算事务记录自身的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_tx_digest_hex(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(NARRATIVE_DIALOGUE_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
        h.write_u64(self.tx_id);
        h.write_u64(self.logical_tick);
        hash_str(&mut h, &self.patch_id);
        hash_opt_u64(&mut h, self.store_sequence);
        hash_str(&mut h, self.status.as_str());
        hash_str(&mut h, &self.pre_snapshot_digest_hex);
        hash_str(&mut h, &self.post_snapshot_digest_hex);
        hash_opt_str(&mut h, self.patch_digest_hex.as_deref());
        hash_opt_str(&mut h, self.payload_blake3_hex.as_deref());
        hash_opt_str(&mut h, self.content_blake3_hex.as_deref());
        h.write_bytes(&[
            u8::from(self.persisted_to_store),
            u8::from(self.in_pie_session),
        ]);
        h.write_u32(self.total_operations);
        hash_str(&mut h, &self.summary);
        hash_to_hex(&h.finalize())
    }

    /// 校验事务记录自摘要是否完整。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.compute_tx_digest_hex() == self.tx_digest_hex
    }
}

/// 持久化提交参数（用于热切换时同步原子落盘）。
#[derive(Debug, Clone)]
pub struct NarrativeDialogueDeltaPersistRequest<'a> {
    pub store: &'a NarrativeDialogueDeltaPatchStore,
    pub patch_id: &'a str,
    pub sequence: u64,
    pub author: &'a str,
    pub reason: &'a str,
    pub approval_notes: BTreeMap<String, String>,
}

impl<'a> NarrativeDialogueDeltaPersistRequest<'a> {
    /// 构造持久化提交参数。
    #[must_use]
    pub fn new(
        store: &'a NarrativeDialogueDeltaPatchStore,
        patch_id: &'a str,
        sequence: u64,
        author: &'a str,
        reason: &'a str,
    ) -> Self {
        Self {
            store,
            patch_id,
            sequence,
            author,
            reason,
            approval_notes: BTreeMap::new(),
        }
    }

    /// 附加审批备注键值对。
    #[must_use]
    pub fn with_approval_note(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.approval_notes.insert(key.into(), value.into());
        self
    }
}

/// 无副作用预览规划（Dry-Run）结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaPreviewOutcome {
    pub gate_decision: NarrativeDialogueDeltaGateDecision,
    pub would_be_no_op: bool,
    pub stats: NarrativeDialogueDeltaStats,
    pub asset_diagnostics: Option<NarrativeDialogueDeltaDiagnosticReport>,
    pub asset_verification: Option<NarrativeDialogueDeltaVerificationReport>,
    pub projected_snapshot_digest_hex: Option<String>,
    pub projected_active_graph_id: Option<String>,
    pub projected_default_graph_id: Option<String>,
    pub projected_default_locale: Option<String>,
}

/// 持久化存储加载结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaStoreLoadOutcome {
    pub mode: NarrativeDialogueDeltaStoreLoadMode,
    pub loaded_snapshot_seq: Option<u64>,
    pub loaded_patch_id: Option<String>,
    pub recovery_source: Option<NarrativeDialogueDeltaPatchRecoverySource>,
    pub degraded_to_baseline: bool,
    pub quarantined_count: usize,
    pub cleaned_temp_files: usize,
    pub gate_decision: Option<NarrativeDialogueDeltaGateDecision>,
    pub active_snapshot_digest_hex: String,
}

/// 热切换结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaHotSwapOutcome {
    pub tx: NarrativeDialogueDeltaTxRecord,
    pub gate_decision: NarrativeDialogueDeltaGateDecision,
    pub asset_verification: Option<NarrativeDialogueDeltaVerificationReport>,
    pub rollback_plan_digest_hex: Option<String>,
    pub active_snapshot_digest_hex: String,
}

/// 回滚结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaRollbackOutcome {
    pub tx: NarrativeDialogueDeltaTxRecord,
    pub target_store_sequence: Option<u64>,
    pub target_patch_id: Option<String>,
    pub restored_snapshot_digest_hex: String,
    pub store_rollback_report: Option<NarrativeDialogueDeltaPatchRollbackReport>,
}

/// 历史回放结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaReplayOutcome {
    pub tx: NarrativeDialogueDeltaTxRecord,
    pub replayed_patch_count: usize,
    pub final_revision: u64,
    pub active_snapshot_digest_hex: String,
}

/// 轻量只读运行时状态摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaStatusSummary {
    pub workspace_id: String,
    pub revision: u64,
    pub default_locale: String,
    pub default_graph_id: String,
    pub active_graph_id: String,
    pub graph_count: u32,
    pub protected_mainline_graph_count: u32,
    pub active_graph_node_count: u32,
    pub active_snapshot_digest_hex: String,
    pub active_patch_id: Option<String>,
    pub active_store_sequence: Option<u64>,
    pub active_payload_blake3_hex: Option<String>,
    pub active_content_blake3_hex: Option<String>,
    pub in_pie_session: bool,
    pub logical_tick: u64,
    pub history_len: usize,
    pub diagnostics_len: usize,
    pub events_len: usize,
    pub rollback_stack_depth: usize,
    pub runtime_state_digest_hex: String,
}

/// 运行时桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeDialogueDeltaBridgeError {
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
    /// 审批门禁要求人工显式审批（拒绝路径零副作用）。
    ApprovalRequired(NarrativeDialogueDeltaGateDecision),
    /// 安全门禁硬阻断（拒绝路径零副作用）。
    GateBlocked(NarrativeDialogueDeltaGateDecision),
    /// PIE 会话期间禁止持久化写入。
    PiePersistenceBlocked,
    /// PIE 会话生命周期调用错误。
    PieSessionStateError(String),
    /// 故障注入触发的原子失败（内存与持久层零污染）。
    FaultInjected {
        stage: &'static str,
        message: String,
    },
    /// 本地逆补丁回滚栈为空。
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

impl fmt::Display for NarrativeDialogueDeltaBridgeError {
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
                "approval required by narrative dialogue delta gate: {}",
                decision.reasons.join("; ")
            ),
            Self::GateBlocked(decision) => write!(
                f,
                "blocked by narrative dialogue delta gate: {}",
                decision.reasons.join("; ")
            ),
            Self::PiePersistenceBlocked => {
                write!(
                    f,
                    "persistence writes are blocked during an active PIE session"
                )
            }
            Self::PieSessionStateError(msg) => write!(f, "PIE session state error: {msg}"),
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

impl std::error::Error for NarrativeDialogueDeltaBridgeError {}

impl From<NarrativeDialogueDeltaError> for NarrativeDialogueDeltaBridgeError {
    fn from(err: NarrativeDialogueDeltaError) -> Self {
        Self::AssetDeltaError(err.to_string())
    }
}

/// 可序列化、可验证自摘要的运行时快照（支持规范 LF RON 与确定性 JSON 双向编解码）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeDialogueDeltaRuntimeSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub default_locale: String,
    pub default_graph_id: String,
    pub active_graph_id: String,
    pub active_snapshot_digest_hex: String,
    pub graph_count: u32,
    pub protected_mainline_graph_count: u32,
    pub active_graph_node_count: u32,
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
    pub policy: NarrativeDialogueDeltaRuntimePolicy,
    pub history: Vec<NarrativeDialogueDeltaTxRecord>,
    pub diagnostics: Vec<NarrativeDialogueDeltaRuntimeDiagnostic>,
    pub events: Vec<NarrativeDialogueDeltaRuntimeEvent>,
    pub snapshot_digest_hex: String,
}

impl NarrativeDialogueDeltaRuntimeSnapshot {
    /// 计算快照自身的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_self_digest_hex(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(NARRATIVE_DIALOGUE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        h.write_u32(self.schema_version);
        hash_str(&mut h, &self.workspace_id);
        h.write_u64(self.revision);
        hash_str(&mut h, &self.default_locale);
        hash_str(&mut h, &self.default_graph_id);
        hash_str(&mut h, &self.active_graph_id);
        hash_str(&mut h, &self.active_snapshot_digest_hex);
        h.write_u32(self.graph_count);
        h.write_u32(self.protected_mainline_graph_count);
        h.write_u32(self.active_graph_node_count);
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
            .all(NarrativeDialogueDeltaTxRecord::verify_self_digest)
            && self.compute_self_digest_hex() == self.snapshot_digest_hex
    }

    /// 校验快照结构与自摘要完整性。
    ///
    /// # Errors
    ///
    /// 当 Schema 版本不受支持、策略非法或自摘要失配时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn validate_integrity(&self) -> Result<(), NarrativeDialogueDeltaBridgeError> {
        if self.schema_version != NARRATIVE_DIALOGUE_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(
                NarrativeDialogueDeltaBridgeError::UnsupportedSchemaVersion {
                    expected: NARRATIVE_DIALOGUE_DELTA_BRIDGE_SCHEMA_VERSION,
                    actual: self.schema_version,
                },
            );
        }
        self.policy.validate()?;
        for tx in &self.history {
            let computed_tx = tx.compute_tx_digest_hex();
            if computed_tx != tx.tx_digest_hex {
                return Err(NarrativeDialogueDeltaBridgeError::TamperedSnapshot {
                    expected: tx.tx_digest_hex.clone(),
                    actual: computed_tx,
                });
            }
        }
        let computed = self.compute_self_digest_hex();
        if computed != self.snapshot_digest_hex {
            return Err(NarrativeDialogueDeltaBridgeError::TamperedSnapshot {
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

    /// 从 RON 字符串严格反序列化并验证未知字段、重复键、禁用浮点与自摘要完整性。
    ///
    /// # Errors
    ///
    /// 若解析失败、存在未知字段/重复键/浮点或自摘要被篡改，返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(NarrativeDialogueDeltaBridgeError::ParseError {
                format: "RON",
                message: format!("payload exceeds maximum size of {MAX_SERIALIZED_BYTES} bytes"),
            });
        }
        let mut parser = RonParser::new(raw);
        let value = parser.parse_document().map_err(|message| {
            NarrativeDialogueDeltaBridgeError::ParseError {
                format: "RON",
                message,
            }
        })?;
        let snapshot = decode_snapshot_value(&value).map_err(|message| {
            NarrativeDialogueDeltaBridgeError::ParseError {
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

    /// 从 JSON 字符串严格反序列化并验证未知字段、重复键、禁用浮点与自摘要完整性。
    ///
    /// # Errors
    ///
    /// 若解析失败、存在未知字段/重复键/浮点或自摘要被篡改，返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeDialogueDeltaBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(NarrativeDialogueDeltaBridgeError::ParseError {
                format: "JSON",
                message: format!("payload exceeds maximum size of {MAX_SERIALIZED_BYTES} bytes"),
            });
        }
        let mut parser = JsonParser::new(raw);
        let value = parser.parse_document().map_err(|message| {
            NarrativeDialogueDeltaBridgeError::ParseError {
                format: "JSON",
                message,
            }
        })?;
        let snapshot = decode_snapshot_value(&value).map_err(|message| {
            NarrativeDialogueDeltaBridgeError::ParseError {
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
    rollback_plan: NarrativeDialogueDeltaRollbackPlan,
    previous_store_baseline: NarrativeDialogueSetBaselineSnapshot,
    previous_patch_id: Option<String>,
    previous_store_sequence: Option<u64>,
    previous_payload_blake3_hex: Option<String>,
    previous_content_blake3_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PieHostSnapshot {
    active_asset: NarrativeDialogueSetSnapshot,
    active_store: NarrativeDialogueSetBaselineSnapshot,
    active_patch_id: Option<String>,
    active_store_sequence: Option<u64>,
    active_payload_blake3_hex: Option<String>,
    active_content_blake3_hex: Option<String>,
    policy: NarrativeDialogueDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_diag_seq: u64,
    next_event_seq: u64,
    history: Vec<NarrativeDialogueDeltaTxRecord>,
    diagnostics: Vec<NarrativeDialogueDeltaRuntimeDiagnostic>,
    events: Vec<NarrativeDialogueDeltaRuntimeEvent>,
    rollback_stack: Vec<LocalRollbackEntry>,
    state_digest_blake3: [u8; 32],
}

/// 叙事对话增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct NarrativeDialogueDeltaPatchRuntimeBridge {
    baseline_asset: NarrativeDialogueSetSnapshot,
    baseline_store: NarrativeDialogueSetBaselineSnapshot,
    active_asset: NarrativeDialogueSetSnapshot,
    active_store: NarrativeDialogueSetBaselineSnapshot,
    active_patch_id: Option<String>,
    active_store_sequence: Option<u64>,
    active_payload_blake3_hex: Option<String>,
    active_content_blake3_hex: Option<String>,
    policy: NarrativeDialogueDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_diag_seq: u64,
    next_event_seq: u64,
    history: Vec<NarrativeDialogueDeltaTxRecord>,
    diagnostics: Vec<NarrativeDialogueDeltaRuntimeDiagnostic>,
    events: Vec<NarrativeDialogueDeltaRuntimeEvent>,
    rollback_stack: Vec<LocalRollbackEntry>,
    pie_snapshot: Option<Box<PieHostSnapshot>>,
    state_digest_blake3: [u8; 32],
}

impl NarrativeDialogueDeltaPatchRuntimeBridge {
    /// 以资产层对话图集合快照与策略初始化桥接器，并自动派生同构持久化基线快照。
    ///
    /// # Errors
    ///
    /// 当策略非法或基线快照完整性校验失败时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn new(
        baseline_asset: NarrativeDialogueSetSnapshot,
        policy: NarrativeDialogueDeltaRuntimePolicy,
    ) -> Result<Self, NarrativeDialogueDeltaBridgeError> {
        policy.validate()?;
        baseline_asset.validate_integrity()?;
        let baseline_store = asset_snapshot_to_store_baseline(&baseline_asset)?;
        Self::with_baseline_pair(baseline_asset, baseline_store, policy)
    }

    /// 以显式配对的资产层与持久化层基线快照初始化桥接器。
    ///
    /// # Errors
    ///
    /// 当策略非法、任一基线快照非法或两者工作区/修订号不一致时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn with_baseline_pair(
        baseline_asset: NarrativeDialogueSetSnapshot,
        baseline_store: NarrativeDialogueSetBaselineSnapshot,
        policy: NarrativeDialogueDeltaRuntimePolicy,
    ) -> Result<Self, NarrativeDialogueDeltaBridgeError> {
        policy.validate()?;
        baseline_asset.validate_integrity()?;
        baseline_store
            .validate()
            .map_err(|err| NarrativeDialogueDeltaBridgeError::BaselineMismatch(err.to_string()))?;
        if baseline_asset.workspace_id != baseline_store.workspace_id {
            return Err(NarrativeDialogueDeltaBridgeError::BaselineMismatch(
                format!(
                    "workspace_id mismatch: asset={} vs store={}",
                    baseline_asset.workspace_id, baseline_store.workspace_id
                ),
            ));
        }
        if baseline_asset.revision != baseline_store.revision {
            return Err(NarrativeDialogueDeltaBridgeError::BaselineMismatch(
                format!(
                    "baseline revision mismatch: asset={} vs store={}",
                    baseline_asset.revision, baseline_store.revision
                ),
            ));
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
    pub const fn policy(&self) -> &NarrativeDialogueDeltaRuntimePolicy {
        &self.policy
    }

    /// 更新运行时策略并刷新状态摘要。
    ///
    /// # Errors
    ///
    /// 当新策略的环形缓冲上限非法时返回 [`NarrativeDialogueDeltaBridgeError::InvalidPolicy`]。
    pub fn set_policy(
        &mut self,
        policy: NarrativeDialogueDeltaRuntimePolicy,
    ) -> Result<(), NarrativeDialogueDeltaBridgeError> {
        policy.validate()?;
        self.policy = policy;
        self.trim_rings();
        self.recompute_state_digest();
        Ok(())
    }

    /// 返回当前生效的资产层对话图集合快照。
    #[must_use]
    pub const fn active_asset_snapshot(&self) -> &NarrativeDialogueSetSnapshot {
        &self.active_asset
    }

    /// 返回当前生效的持久化层对话图基线快照。
    #[must_use]
    pub const fn active_store_baseline(&self) -> &NarrativeDialogueSetBaselineSnapshot {
        &self.active_store
    }

    /// 返回初始干净基线快照。
    #[must_use]
    pub const fn initial_asset_baseline(&self) -> &NarrativeDialogueSetSnapshot {
        &self.baseline_asset
    }

    /// 返回当前活跃对话图记录。
    #[must_use]
    pub fn active_graph(&self) -> Option<&NarrativeDialogueGraphRecord> {
        self.active_asset.active_graph()
    }

    /// 返回当前默认对话图记录。
    #[must_use]
    pub fn default_graph(&self) -> Option<&NarrativeDialogueGraphRecord> {
        self.active_asset.default_graph()
    }

    /// 返回当前活跃对话图从入口可达的节点 ID 集合。
    #[must_use]
    pub fn active_graph_reachable_node_ids(&self) -> BTreeSet<String> {
        self.active_asset
            .active_graph()
            .map(NarrativeDialogueGraphRecord::reachable_node_ids)
            .unwrap_or_default()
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
    pub fn history(&self) -> &[NarrativeDialogueDeltaTxRecord] {
        &self.history
    }

    /// 返回结构化诊断切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[NarrativeDialogueDeltaRuntimeDiagnostic] {
        &self.diagnostics
    }

    /// 返回审计事件切片。
    #[must_use]
    pub fn events(&self) -> &[NarrativeDialogueDeltaRuntimeEvent] {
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

    /// 显式进入 PIE 隔离会话（捕获宿主快照），返回进入前的 32 字节状态摘要。
    ///
    /// # Errors
    ///
    /// 若已处于 PIE 会话中返回 [`NarrativeDialogueDeltaBridgeError::PieSessionStateError`]。
    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], NarrativeDialogueDeltaBridgeError> {
        if self.pie_snapshot.is_some() {
            return Err(NarrativeDialogueDeltaBridgeError::PieSessionStateError(
                String::from("PIE session is already active"),
            ));
        }
        let pre = self.state_digest_blake3;
        self.capture_pie_snapshot();
        Ok(pre)
    }

    /// 显式退出 PIE 隔离会话并逐比特恢复进入前状态，返回恢复后的 32 字节状态摘要。
    ///
    /// # Errors
    ///
    /// 若当前未处于 PIE 会话中返回 [`NarrativeDialogueDeltaBridgeError::PieSessionStateError`]。
    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], NarrativeDialogueDeltaBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(NarrativeDialogueDeltaBridgeError::PieSessionStateError(
                String::from("PIE session is not active"),
            ));
        }
        self.restore_pie_snapshot();
        Ok(self.state_digest_blake3)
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

    /// 查询当前运行时状态摘要。
    #[must_use]
    pub fn status_summary(&self) -> NarrativeDialogueDeltaStatusSummary {
        let active_nodes = self
            .active_asset
            .active_graph()
            .map_or(0, |g| g.nodes.len() as u32);
        NarrativeDialogueDeltaStatusSummary {
            workspace_id: self.active_asset.workspace_id.clone(),
            revision: self.active_asset.revision,
            default_locale: self.active_asset.default_locale.clone(),
            default_graph_id: self.active_asset.default_graph_id.clone(),
            active_graph_id: self.active_asset.active_graph_id.clone(),
            graph_count: self.active_asset.graphs.len() as u32,
            protected_mainline_graph_count: self.active_asset.protected_mainline_graph_ids.len()
                as u32,
            active_graph_node_count: active_nodes,
            active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
            active_patch_id: self.active_patch_id.clone(),
            active_store_sequence: self.active_store_sequence,
            active_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            in_pie_session: self.is_in_pie_session(),
            logical_tick: self.logical_tick,
            history_len: self.history.len(),
            diagnostics_len: self.diagnostics.len(),
            events_len: self.events.len(),
            rollback_stack_depth: self.rollback_stack.len(),
            runtime_state_digest_hex: self.runtime_state_digest_hex(),
        }
    }

    /// 捕获可序列化且带自摘要的运行时快照。
    #[must_use]
    pub fn capture_runtime_snapshot(&self) -> NarrativeDialogueDeltaRuntimeSnapshot {
        let active_nodes = self
            .active_asset
            .active_graph()
            .map_or(0, |g| g.nodes.len() as u32);
        let mut snap = NarrativeDialogueDeltaRuntimeSnapshot {
            schema_version: NARRATIVE_DIALOGUE_DELTA_BRIDGE_SCHEMA_VERSION,
            workspace_id: self.active_asset.workspace_id.clone(),
            revision: self.active_asset.revision,
            default_locale: self.active_asset.default_locale.clone(),
            default_graph_id: self.active_asset.default_graph_id.clone(),
            active_graph_id: self.active_asset.active_graph_id.clone(),
            active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
            graph_count: self.active_asset.graphs.len() as u32,
            protected_mainline_graph_count: self.active_asset.protected_mainline_graph_ids.len()
                as u32,
            active_graph_node_count: active_nodes,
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

    /// 无副作用预览规划（Dry-Run）资产层增量补丁：校验双层摘要、评估审批门禁并预演应用后快照摘要。
    ///
    /// # Errors
    ///
    /// 当补丁自摘要损坏或基线摘要不匹配时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn preview_asset_patch(
        &self,
        patch: &NarrativeDialogueDeltaPatch,
    ) -> Result<NarrativeDialogueDeltaPreviewOutcome, NarrativeDialogueDeltaBridgeError> {
        let gate = self.evaluate_asset_patch_gate(patch)?;
        let opts = self.policy.to_asset_preflight_options();
        let asset_diagnostics =
            preflight_narrative_dialogue_delta_with_options(&self.active_asset, patch, &opts);
        let would_be_no_op = patch.stats.total_operations == 0;
        let (
            asset_verification,
            projected_snapshot_digest_hex,
            projected_active,
            projected_default,
            projected_locale,
        ) = if gate.is_allowed() && !would_be_no_op {
            match verify_narrative_dialogue_delta_with_options(&self.active_asset, patch, &opts) {
                Ok(verification) => {
                    let applied = apply_narrative_dialogue_delta_cloned_with_options(
                        &self.active_asset,
                        patch,
                        &opts,
                    )
                    .ok();
                    let (proj_hex, proj_act, proj_def, proj_loc) = match applied {
                        Some(outcome) => (
                            Some(outcome.applied_snapshot.snapshot_digest_hex()),
                            Some(outcome.applied_snapshot.active_graph_id),
                            Some(outcome.applied_snapshot.default_graph_id),
                            Some(outcome.applied_snapshot.default_locale),
                        ),
                        None => (None, None, None, None),
                    };
                    (Some(verification), proj_hex, proj_act, proj_def, proj_loc)
                }
                Err(_) => (None, None, None, None, None),
            }
        } else if would_be_no_op {
            (
                None,
                Some(self.active_asset.snapshot_digest_hex()),
                Some(self.active_asset.active_graph_id.clone()),
                Some(self.active_asset.default_graph_id.clone()),
                Some(self.active_asset.default_locale.clone()),
            )
        } else {
            (None, None, None, None, None)
        };

        Ok(NarrativeDialogueDeltaPreviewOutcome {
            gate_decision: gate,
            would_be_no_op,
            stats: patch.stats,
            asset_diagnostics: Some(asset_diagnostics),
            asset_verification,
            projected_snapshot_digest_hex,
            projected_active_graph_id: projected_active,
            projected_default_graph_id: projected_default,
            projected_default_locale: projected_locale,
        })
    }

    /// 无副作用预览规划（Dry-Run）目标对话图集合快照，返回自动规划补丁与预览报告。
    ///
    /// # Errors
    ///
    /// 当目标快照非法或工作区不匹配时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn preview_target_snapshot(
        &self,
        target_asset: &NarrativeDialogueSetSnapshot,
    ) -> Result<
        (
            NarrativeDialogueDeltaPatch,
            NarrativeDialogueDeltaPreviewOutcome,
        ),
        NarrativeDialogueDeltaBridgeError,
    > {
        let patch = plan_narrative_dialogue_delta(&self.active_asset, target_asset)?;
        let preview = self.preview_asset_patch(&patch)?;
        Ok((patch, preview))
    }

    /// 无副作用预览规划（Dry-Run）持久化补丁快照。
    ///
    /// # Errors
    ///
    /// 当持久化快照双层摘要损坏或基线不匹配时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn preview_store_snapshot(
        &self,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    ) -> Result<NarrativeDialogueDeltaPreviewOutcome, NarrativeDialogueDeltaBridgeError> {
        let base_store = self.select_store_base_for_snapshot(snapshot)?;
        let gate = self.evaluate_store_snapshot_gate_against(base_store, snapshot)?;
        let stats = store_stats_to_asset_stats(snapshot);
        let would_be_no_op = stats.total_operations == 0;
        let (projected_digest, projected_active, projected_default, projected_locale) =
            if gate.is_allowed() {
                match apply_narrative_dialogue_delta_patch_to_baseline_with_options(
                    base_store,
                    snapshot,
                    &self.policy.to_store_approval_options(),
                ) {
                    Ok(next_store) => match store_baseline_to_asset_snapshot(&next_store) {
                        Ok(next_asset) => (
                            Some(next_asset.snapshot_digest_hex()),
                            Some(next_asset.active_graph_id),
                            Some(next_asset.default_graph_id),
                            Some(next_asset.default_locale),
                        ),
                        Err(_) => (None, None, None, None),
                    },
                    Err(_) => (None, None, None, None),
                }
            } else {
                (None, None, None, None)
            };

        Ok(NarrativeDialogueDeltaPreviewOutcome {
            gate_decision: gate,
            would_be_no_op,
            stats,
            asset_diagnostics: None,
            asset_verification: None,
            projected_snapshot_digest_hex: projected_digest,
            projected_active_graph_id: projected_active,
            projected_default_graph_id: projected_default,
            projected_default_locale: projected_locale,
        })
    }

    /// 从持久化存储加载最新叙事对话补丁状态（支持 `Strict` 与 `SafeRecover` 双模式）。
    ///
    /// # Errors
    ///
    /// `Strict` 模式下遇到坏档、双层摘要不匹配或审批门禁拒绝时返回 [`NarrativeDialogueDeltaBridgeError`]（零副作用）。
    pub fn load_from_store(
        &mut self,
        store: &NarrativeDialogueDeltaPatchStore,
        mode: NarrativeDialogueDeltaStoreLoadMode,
    ) -> Result<NarrativeDialogueDeltaStoreLoadOutcome, NarrativeDialogueDeltaBridgeError> {
        match mode {
            NarrativeDialogueDeltaStoreLoadMode::Strict => self.load_from_store_strict(store),
            NarrativeDialogueDeltaStoreLoadMode::SafeRecover => {
                self.load_from_store_safe_recover(store)
            }
        }
    }

    fn load_from_store_strict(
        &mut self,
        store: &NarrativeDialogueDeltaPatchStore,
    ) -> Result<NarrativeDialogueDeltaStoreLoadOutcome, NarrativeDialogueDeltaBridgeError> {
        match store.load_active() {
            Ok(Some(snapshot)) => {
                let gate =
                    self.evaluate_store_snapshot_gate_against(&self.baseline_store, &snapshot)?;
                ensure_gate_allowed(&gate)?;
                let applied_store = apply_narrative_dialogue_delta_patch_to_baseline_with_options(
                    &self.baseline_store,
                    &snapshot,
                    &self.policy.to_store_approval_options(),
                )
                .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
                    operation: "apply_active_snapshot_strict",
                    message: err.to_string(),
                })?;
                let applied_asset = store_baseline_to_asset_snapshot(&applied_store)?;
                self.active_store = applied_store;
                self.active_asset = applied_asset;
                self.active_patch_id = Some(snapshot.patch_id.clone());
                self.active_store_sequence = Some(snapshot.sequence);
                self.active_payload_blake3_hex = Some(snapshot.payload_blake3_hex.clone());
                self.active_content_blake3_hex = Some(snapshot.content_blake3_hex.clone());
                self.rollback_stack.clear();
                self.record_event(
                    NarrativeDialogueDeltaEventKind::LoadedFromStore,
                    Some(snapshot.patch_id.clone()),
                    Some(snapshot.sequence),
                    None,
                    String::from(
                        "loaded active narrative dialogue delta patch snapshot in strict mode",
                    ),
                );
                self.recompute_state_digest();
                Ok(NarrativeDialogueDeltaStoreLoadOutcome {
                    mode: NarrativeDialogueDeltaStoreLoadMode::Strict,
                    loaded_snapshot_seq: Some(snapshot.sequence),
                    loaded_patch_id: Some(snapshot.patch_id),
                    recovery_source: Some(NarrativeDialogueDeltaPatchRecoverySource::Active),
                    degraded_to_baseline: false,
                    quarantined_count: 0,
                    cleaned_temp_files: 0,
                    gate_decision: Some(gate),
                    active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
                })
            }
            Ok(None) => {
                self.activate_clean_baseline();
                self.record_diagnostic(
                    NarrativeDialogueDeltaDiagnosticSeverity::Info,
                    NarrativeDialogueDeltaRuntimeDiagnosticCode::StoreEmptyBaselineActivated,
                    self.baseline_asset.workspace_id.clone(),
                    String::from("store has no active snapshot; clean baseline activated"),
                );
                self.record_event(
                    NarrativeDialogueDeltaEventKind::LoadedFromStore,
                    None,
                    None,
                    None,
                    String::from("empty store; activated clean baseline in strict mode"),
                );
                self.recompute_state_digest();
                Ok(NarrativeDialogueDeltaStoreLoadOutcome {
                    mode: NarrativeDialogueDeltaStoreLoadMode::Strict,
                    loaded_snapshot_seq: None,
                    loaded_patch_id: None,
                    recovery_source: Some(NarrativeDialogueDeltaPatchRecoverySource::Empty),
                    degraded_to_baseline: false,
                    quarantined_count: 0,
                    cleaned_temp_files: 0,
                    gate_decision: None,
                    active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
                })
            }
            Err(err) => Err(NarrativeDialogueDeltaBridgeError::StoreError {
                operation: "load_active_strict",
                message: err.to_string(),
            }),
        }
    }

    fn load_from_store_safe_recover(
        &mut self,
        store: &NarrativeDialogueDeltaPatchStore,
    ) -> Result<NarrativeDialogueDeltaStoreLoadOutcome, NarrativeDialogueDeltaBridgeError> {
        let report =
            store
                .recover()
                .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
                    operation: "recover_safe",
                    message: err.to_string(),
                })?;
        let quarantined_count = report.quarantined_files.len();
        let cleaned_temp_files = report.cleaned_temp_files;

        let Some(snapshot) = report.active_snapshot else {
            self.activate_clean_baseline();
            let degraded = quarantined_count > 0;
            if degraded {
                self.record_diagnostic(
                    NarrativeDialogueDeltaDiagnosticSeverity::Warning,
                    NarrativeDialogueDeltaRuntimeDiagnosticCode::StoreCorruptDegradedToBaseline,
                    self.baseline_asset.workspace_id.clone(),
                    format!(
                        "all store snapshots corrupt ({quarantined_count} quarantined); degraded cleanly to baseline"
                    ),
                );
                self.record_event(
                    NarrativeDialogueDeltaEventKind::DegradedToBaseline,
                    None,
                    None,
                    None,
                    format!(
                        "degraded cleanly to baseline after quarantining {quarantined_count} corrupt files"
                    ),
                );
            } else {
                self.record_diagnostic(
                    NarrativeDialogueDeltaDiagnosticSeverity::Info,
                    NarrativeDialogueDeltaRuntimeDiagnosticCode::StoreEmptyBaselineActivated,
                    self.baseline_asset.workspace_id.clone(),
                    String::from("store is empty; clean baseline activated"),
                );
                self.record_event(
                    NarrativeDialogueDeltaEventKind::LoadedFromStore,
                    None,
                    None,
                    None,
                    String::from("empty store; activated clean baseline in safe-recover mode"),
                );
            }
            self.recompute_state_digest();
            return Ok(NarrativeDialogueDeltaStoreLoadOutcome {
                mode: NarrativeDialogueDeltaStoreLoadMode::SafeRecover,
                loaded_snapshot_seq: None,
                loaded_patch_id: None,
                recovery_source: Some(report.source),
                degraded_to_baseline: degraded,
                quarantined_count,
                cleaned_temp_files,
                gate_decision: None,
                active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
            });
        };

        let gate_res = self.evaluate_store_snapshot_gate_against(&self.baseline_store, &snapshot);
        let applied_res = match &gate_res {
            Ok(gate) if gate.is_allowed() => {
                apply_narrative_dialogue_delta_patch_to_baseline_with_options(
                    &self.baseline_store,
                    &snapshot,
                    &self.policy.to_store_approval_options(),
                )
                .map_err(|err| err.to_string())
                .and_then(|st| {
                    store_baseline_to_asset_snapshot(&st)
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
                    NarrativeDialogueDeltaPatchRecoverySource::Backup => {
                        self.record_diagnostic(
                            NarrativeDialogueDeltaDiagnosticSeverity::Warning,
                            NarrativeDialogueDeltaRuntimeDiagnosticCode::StoreRecoveredFromBackup,
                            snapshot.patch_id.clone(),
                            format!(
                                "recovered snapshot seq={} from backup ({quarantined_count} quarantined)",
                                snapshot.sequence
                            ),
                        );
                        self.record_event(
                            NarrativeDialogueDeltaEventKind::RecoveredFromStore,
                            Some(snapshot.patch_id.clone()),
                            Some(snapshot.sequence),
                            None,
                            String::from(
                                "recovered active narrative dialogue delta snapshot from .bak",
                            ),
                        );
                    }
                    NarrativeDialogueDeltaPatchRecoverySource::History => {
                        self.record_diagnostic(
                            NarrativeDialogueDeltaDiagnosticSeverity::Warning,
                            NarrativeDialogueDeltaRuntimeDiagnosticCode::StoreRecoveredFromHistory,
                            snapshot.patch_id.clone(),
                            format!(
                                "recovered snapshot seq={} from history ring ({quarantined_count} quarantined)",
                                snapshot.sequence
                            ),
                        );
                        self.record_event(
                            NarrativeDialogueDeltaEventKind::RecoveredFromStore,
                            Some(snapshot.patch_id.clone()),
                            Some(snapshot.sequence),
                            None,
                            String::from(
                                "recovered active narrative dialogue delta snapshot from history ring",
                            ),
                        );
                    }
                    _ => {
                        self.record_event(
                            NarrativeDialogueDeltaEventKind::LoadedFromStore,
                            Some(snapshot.patch_id.clone()),
                            Some(snapshot.sequence),
                            None,
                            String::from(
                                "loaded active narrative dialogue delta snapshot in safe-recover mode",
                            ),
                        );
                    }
                }
                self.recompute_state_digest();
                Ok(NarrativeDialogueDeltaStoreLoadOutcome {
                    mode: NarrativeDialogueDeltaStoreLoadMode::SafeRecover,
                    loaded_snapshot_seq: Some(snapshot.sequence),
                    loaded_patch_id: Some(snapshot.patch_id),
                    recovery_source: Some(report.source),
                    degraded_to_baseline: false,
                    quarantined_count,
                    cleaned_temp_files,
                    gate_decision: gate,
                    active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
                })
            }
            Err(reason) => {
                self.activate_clean_baseline();
                self.record_diagnostic(
                    NarrativeDialogueDeltaDiagnosticSeverity::Warning,
                    NarrativeDialogueDeltaRuntimeDiagnosticCode::StoreCorruptDegradedToBaseline,
                    snapshot.patch_id.clone(),
                    format!("recovered snapshot rejected ({reason}); degraded cleanly to baseline"),
                );
                self.record_event(
                    NarrativeDialogueDeltaEventKind::DegradedToBaseline,
                    Some(snapshot.patch_id),
                    Some(snapshot.sequence),
                    None,
                    format!(
                        "degraded to baseline because recovered snapshot failed gate/apply: {reason}"
                    ),
                );
                self.recompute_state_digest();
                Ok(NarrativeDialogueDeltaStoreLoadOutcome {
                    mode: NarrativeDialogueDeltaStoreLoadMode::SafeRecover,
                    loaded_snapshot_seq: None,
                    loaded_patch_id: None,
                    recovery_source: Some(report.source),
                    degraded_to_baseline: true,
                    quarantined_count,
                    cleaned_temp_files,
                    gate_decision: gate_res.ok(),
                    active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
                })
            }
        }
    }

    /// 评估资产层增量补丁的双层 BLAKE3 校验与审批门禁裁决（纯只读、零副作用）。
    ///
    /// # Errors
    ///
    /// 当补丁自摘要损坏、载荷摘要失配或基线摘要不匹配时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn evaluate_asset_patch_gate(
        &self,
        patch: &NarrativeDialogueDeltaPatch,
    ) -> Result<NarrativeDialogueDeltaGateDecision, NarrativeDialogueDeltaBridgeError> {
        let mut scratch = Vec::new();
        let computed_payload = patch.compute_payload_digest_blake3_into(&mut scratch);
        if computed_payload != patch.payload_digest_blake3 {
            return Err(NarrativeDialogueDeltaBridgeError::DigestMismatch {
                subject: "asset patch payload_digest_blake3",
                expected: hash_to_hex(&patch.payload_digest_blake3),
                actual: hash_to_hex(&computed_payload),
            });
        }
        let computed_patch = patch.compute_patch_digest_blake3_into(&mut scratch);
        if computed_patch != patch.patch_digest_blake3 {
            return Err(NarrativeDialogueDeltaBridgeError::DigestMismatch {
                subject: "asset patch patch_digest_blake3",
                expected: hash_to_hex(&patch.patch_digest_blake3),
                actual: hash_to_hex(&computed_patch),
            });
        }
        patch.validate_integrity()?;
        let active_digest = self.active_asset.snapshot_digest_blake3;
        if patch.base_digest_blake3 != active_digest {
            return Err(NarrativeDialogueDeltaBridgeError::DigestMismatch {
                subject: "asset patch base_digest_blake3",
                expected: hash_to_hex(&active_digest),
                actual: hash_to_hex(&patch.base_digest_blake3),
            });
        }
        if patch.workspace_id != self.active_asset.workspace_id {
            return Err(NarrativeDialogueDeltaBridgeError::BaselineMismatch(
                format!(
                    "patch workspace_id={} != active={}",
                    patch.workspace_id, self.active_asset.workspace_id
                ),
            ));
        }

        let mut protected_graphs_touched = BTreeSet::new();
        let mut protected_nodes_touched = BTreeSet::new();
        let mut mainline_policy_changes = BTreeSet::new();
        let revision_regression = patch.target_revision <= patch.base_revision;

        for delta in &patch.graph_deltas {
            let gid = &delta.graph_id;
            let is_protected_graph = self.policy.protected_graph_ids.contains(gid)
                || self.active_asset.protected_mainline_graph_ids.contains(gid)
                || match &delta.op {
                    NarrativeDialogueGraphDeltaOp::Add { after } => after.protection.is_protected(),
                    NarrativeDialogueGraphDeltaOp::Update { before, after } => {
                        before.protection.is_protected() || after.protection.is_protected()
                    }
                    NarrativeDialogueGraphDeltaOp::Remove { before } => {
                        before.protection.is_protected()
                    }
                };
            if is_protected_graph {
                protected_graphs_touched.insert(gid.clone());
            }

            match &delta.op {
                NarrativeDialogueGraphDeltaOp::Update { before, after } => {
                    let mut before_protected = before.effective_protected_nodes();
                    for nid in before.nodes.keys() {
                        if self.policy.is_extra_protected_node(gid, nid) {
                            before_protected.insert(nid.clone());
                        }
                    }
                    for nid in &before_protected {
                        let removed = !after.nodes.contains_key(nid);
                        let protection_dropped = after.nodes.get(nid).is_some_and(|after_node| {
                            let was_explicit = before.protected_node_ids.contains(nid);
                            let now_explicit = after.protected_node_ids.contains(nid);
                            let was_flag =
                                before.nodes.get(nid).is_some_and(|n| n.protected_mainline);
                            (was_explicit && !now_explicit)
                                || (was_flag && !after_node.protected_mainline)
                        });
                        if removed || protection_dropped {
                            protected_nodes_touched.insert(format!("{gid}::{nid}"));
                        }
                    }
                }
                NarrativeDialogueGraphDeltaOp::Remove { before } => {
                    let mut before_protected = before.effective_protected_nodes();
                    for nid in before.nodes.keys() {
                        if self.policy.is_extra_protected_node(gid, nid) {
                            before_protected.insert(nid.clone());
                        }
                    }
                    for nid in before_protected {
                        protected_nodes_touched.insert(format!("{gid}::{nid}"));
                    }
                }
                NarrativeDialogueGraphDeltaOp::Add { .. } => {}
            }
        }

        for pg_delta in &patch.protected_mainline_graph_deltas {
            mainline_policy_changes.insert(pg_delta.graph_id.clone());
        }

        let mut decision = self.classify_gate_metrics(
            protected_graphs_touched,
            protected_nodes_touched,
            mainline_policy_changes,
            revision_regression,
            None,
        );

        let diag_report = preflight_narrative_dialogue_delta_with_options(
            &self.active_asset,
            patch,
            &self.policy.to_asset_preflight_options(),
        );
        if !diag_report.passed && decision.verdict == NarrativeDialogueDeltaGateVerdict::Allowed {
            decision.verdict = NarrativeDialogueDeltaGateVerdict::Blocked;
            decision.reasons.push(format!(
                "asset delta preflight failed with {} error(s)",
                diag_report.summary.error_count
            ));
        }

        Ok(decision)
    }

    /// 评估持久化补丁快照的双层 BLAKE3 摘要与审批门禁裁决（纯只读、零副作用）。
    ///
    /// # Errors
    ///
    /// 当快照双层摘要损坏或基线不匹配时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn evaluate_store_snapshot_gate(
        &self,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    ) -> Result<NarrativeDialogueDeltaGateDecision, NarrativeDialogueDeltaBridgeError> {
        let base_store = self.select_store_base_for_snapshot(snapshot)?;
        self.evaluate_store_snapshot_gate_against(base_store, snapshot)
    }

    fn select_store_base_for_snapshot(
        &self,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    ) -> Result<&NarrativeDialogueSetBaselineSnapshot, NarrativeDialogueDeltaBridgeError> {
        let active_digest = self.active_store.compute_blake3_hex();
        if snapshot.base_revision == self.active_store.revision
            && snapshot.base_snapshot_blake3_hex == active_digest
        {
            return Ok(&self.active_store);
        }
        let baseline_digest = self.baseline_store.compute_blake3_hex();
        if snapshot.base_revision == self.baseline_store.revision
            && snapshot.base_snapshot_blake3_hex == baseline_digest
        {
            return Ok(&self.baseline_store);
        }
        Err(NarrativeDialogueDeltaBridgeError::DigestMismatch {
            subject: "store snapshot base_snapshot_blake3_hex",
            expected: active_digest,
            actual: snapshot.base_snapshot_blake3_hex.clone(),
        })
    }

    fn evaluate_store_snapshot_gate_against(
        &self,
        base_store: &NarrativeDialogueSetBaselineSnapshot,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
    ) -> Result<NarrativeDialogueDeltaGateDecision, NarrativeDialogueDeltaBridgeError> {
        let computed_payload = snapshot.compute_payload_blake3_hex();
        if computed_payload != snapshot.payload_blake3_hex {
            return Err(NarrativeDialogueDeltaBridgeError::DigestMismatch {
                subject: "store snapshot payload_blake3_hex",
                expected: snapshot.payload_blake3_hex.clone(),
                actual: computed_payload,
            });
        }
        let computed_content = snapshot.compute_content_blake3_hex();
        if computed_content != snapshot.content_blake3_hex {
            return Err(NarrativeDialogueDeltaBridgeError::DigestMismatch {
                subject: "store snapshot content_blake3_hex",
                expected: snapshot.content_blake3_hex.clone(),
                actual: computed_content,
            });
        }
        snapshot
            .validate()
            .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
                operation: "validate_store_snapshot",
                message: err.to_string(),
            })?;
        if snapshot.workspace_id != base_store.workspace_id {
            return Err(NarrativeDialogueDeltaBridgeError::BaselineMismatch(
                format!(
                    "snapshot workspace_id={} != base={}",
                    snapshot.workspace_id, base_store.workspace_id
                ),
            ));
        }
        let base_digest = base_store.compute_blake3_hex();
        if snapshot.base_snapshot_blake3_hex != base_digest {
            return Err(NarrativeDialogueDeltaBridgeError::DigestMismatch {
                subject: "store snapshot base_snapshot_blake3_hex",
                expected: base_digest,
                actual: snapshot.base_snapshot_blake3_hex.clone(),
            });
        }

        let mut protected_graphs_touched = BTreeSet::new();
        let mut protected_nodes_touched = BTreeSet::new();
        let mut mainline_policy_changes = BTreeSet::new();
        let revision_regression = snapshot.target_revision <= snapshot.base_revision;

        for (gid, change) in &snapshot.graph_deltas {
            let is_protected = self.policy.protected_graph_ids.contains(gid)
                || base_store.protected_mainline_graph_ids.contains(gid)
                || change
                    .before_protection
                    .is_some_and(NarrativeDialogueDeltaProtectionPolicy::is_protected)
                || change
                    .after
                    .as_ref()
                    .is_some_and(|g| g.protection.is_protected());
            if is_protected {
                protected_graphs_touched.insert(gid.clone());
            }

            for nid in &change.removed_protected_node_ids {
                protected_nodes_touched.insert(format!("{gid}::{nid}"));
            }

            if let Some(before_graph) = base_store.graphs.get(gid) {
                let after_nodes = match change.op {
                    NarrativeDialogueDeltaOpKind::Update => change.after.as_ref().map(|g| &g.nodes),
                    NarrativeDialogueDeltaOpKind::Remove => None,
                    NarrativeDialogueDeltaOpKind::Add => continue,
                };
                for nid in before_graph.nodes.keys() {
                    if self.policy.is_extra_protected_node(gid, nid)
                        && !after_nodes.is_some_and(|m| m.contains_key(nid))
                    {
                        protected_nodes_touched.insert(format!("{gid}::{nid}"));
                    }
                }
            }
        }

        for gid in snapshot.protected_mainline_graph_deltas.keys() {
            mainline_policy_changes.insert(gid.clone());
        }

        Ok(self.classify_gate_metrics(
            protected_graphs_touched,
            protected_nodes_touched,
            mainline_policy_changes,
            revision_regression,
            Some(snapshot.preflight_audit.verdict),
        ))
    }

    fn classify_gate_metrics(
        &self,
        protected_graphs_touched: BTreeSet<String>,
        protected_nodes_touched: BTreeSet<String>,
        mainline_policy_changes: BTreeSet<String>,
        revision_regression: bool,
        audit_verdict: Option<NarrativeDialogueDeltaPreflightVerdict>,
    ) -> NarrativeDialogueDeltaGateDecision {
        let mut verdict = NarrativeDialogueDeltaGateVerdict::Allowed;
        let mut reasons = Vec::new();

        let promote =
            |current: &mut NarrativeDialogueDeltaGateVerdict,
             target: NarrativeDialogueDeltaGateVerdict| match (*current, target) {
                (_, NarrativeDialogueDeltaGateVerdict::Blocked) => {
                    *current = NarrativeDialogueDeltaGateVerdict::Blocked;
                }
                (
                    NarrativeDialogueDeltaGateVerdict::Allowed,
                    NarrativeDialogueDeltaGateVerdict::ApprovalRequired,
                ) => {
                    *current = NarrativeDialogueDeltaGateVerdict::ApprovalRequired;
                }
                _ => {}
            };

        if let Some(av) = audit_verdict
            && !self.policy.audit_gate_policy.allows_audit_verdict(av)
        {
            match av {
                NarrativeDialogueDeltaPreflightVerdict::Rejected => {
                    promote(&mut verdict, NarrativeDialogueDeltaGateVerdict::Blocked);
                    reasons.push(format!(
                        "preflight audit verdict Rejected blocked by policy {}",
                        self.policy.audit_gate_policy.as_str()
                    ));
                }
                NarrativeDialogueDeltaPreflightVerdict::RequiresApproval => {
                    promote(
                        &mut verdict,
                        NarrativeDialogueDeltaGateVerdict::ApprovalRequired,
                    );
                    reasons.push(format!(
                        "preflight audit verdict RequiresApproval rejected under policy {}",
                        self.policy.audit_gate_policy.as_str()
                    ));
                }
                NarrativeDialogueDeltaPreflightVerdict::Approved => {}
            }
        }

        let unapproved_graphs: Vec<&String> = protected_graphs_touched
            .iter()
            .filter(|gid| {
                !self.policy.allow_locked_graph_mutation
                    && !self.policy.approved_locked_graph_ids.contains(*gid)
            })
            .collect();
        if !unapproved_graphs.is_empty() {
            promote(
                &mut verdict,
                NarrativeDialogueDeltaGateVerdict::ApprovalRequired,
            );
            reasons.push(format!(
                "protected dialogue graph(s) mutated without approval: {}",
                unapproved_graphs
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let unapproved_nodes: Vec<&String> = protected_nodes_touched
            .iter()
            .filter(|nref| !self.policy.is_node_approved(nref))
            .collect();
        if !unapproved_nodes.is_empty() {
            promote(
                &mut verdict,
                NarrativeDialogueDeltaGateVerdict::ApprovalRequired,
            );
            reasons.push(format!(
                "protected mainline node(s) removed or downgraded without approval: {}",
                unapproved_nodes
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        if !mainline_policy_changes.is_empty()
            && !self.policy.allow_protected_mainline_policy_change
        {
            promote(
                &mut verdict,
                NarrativeDialogueDeltaGateVerdict::ApprovalRequired,
            );
            reasons.push(format!(
                "protected mainline graph policy set mutated without approval: {}",
                mainline_policy_changes
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        if revision_regression && !self.policy.allow_revision_regression {
            promote(
                &mut verdict,
                NarrativeDialogueDeltaGateVerdict::ApprovalRequired,
            );
            reasons.push(String::from(
                "dialogue set revision regression requires approval",
            ));
        }

        NarrativeDialogueDeltaGateDecision {
            verdict,
            reasons,
            protected_graphs_touched,
            protected_nodes_touched,
            mainline_policy_changes,
            revision_regression,
            audit_verdict,
        }
    }

    /// 事务化应用资产层增量补丁，可选同步落盘至持久化存储，支持多阶段故障注入验证零污染。
    ///
    /// 拒绝路径（审批门禁拒绝、双层摘要失配、PIE 阻断落盘、故障注入）均保持 100% 零副作用。
    ///
    /// # Errors
    ///
    /// 当 PIE 禁写盘、摘要失配、审批门禁拦截、故障注入或持久化失败时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn apply_asset_patch(
        &mut self,
        patch: &NarrativeDialogueDeltaPatch,
        persist_req: Option<&NarrativeDialogueDeltaPersistRequest<'_>>,
        fault: NarrativeDialogueDeltaHotSwapFault,
    ) -> Result<NarrativeDialogueDeltaHotSwapOutcome, NarrativeDialogueDeltaBridgeError> {
        if persist_req.is_some()
            && self.is_in_pie_session()
            && self.policy.block_persistence_during_pie
        {
            return Err(NarrativeDialogueDeltaBridgeError::PiePersistenceBlocked);
        }

        let gate = self.evaluate_asset_patch_gate(patch)?;
        ensure_gate_allowed(&gate)?;

        if matches!(fault, NarrativeDialogueDeltaHotSwapFault::BeforeApply) {
            return Err(NarrativeDialogueDeltaBridgeError::FaultInjected {
                stage: "before_apply",
                message: String::from("injected BeforeApply fault before staging delta apply"),
            });
        }

        let patch_label = persist_req
            .map(|r| r.patch_id.to_owned())
            .unwrap_or_else(|| format!("asset-dialogue-delta-r{}", patch.target_revision));
        let pre_digest = self.active_asset.snapshot_digest_hex();

        if patch.stats.total_operations == 0 {
            if matches!(
                fault,
                NarrativeDialogueDeltaHotSwapFault::AfterApplyBeforePersist
            ) {
                return Err(NarrativeDialogueDeltaBridgeError::FaultInjected {
                    stage: "after_apply_before_persist",
                    message: String::from("injected AfterApplyBeforePersist fault on no-op patch"),
                });
            }
            if matches!(fault, NarrativeDialogueDeltaHotSwapFault::BeforeCommit) {
                return Err(NarrativeDialogueDeltaBridgeError::FaultInjected {
                    stage: "before_commit",
                    message: String::from("injected BeforeCommit fault on no-op patch"),
                });
            }
            let tx = self.build_tx_record(
                patch_label.clone(),
                self.active_store_sequence,
                NarrativeDialogueDeltaTxStatus::NoOp,
                pre_digest.clone(),
                pre_digest.clone(),
                Some(patch.patch_digest_hex()),
                self.active_payload_blake3_hex.clone(),
                self.active_content_blake3_hex.clone(),
                false,
                0,
                String::from("no-op asset narrative dialogue delta patch"),
            );
            let tx_id = tx.tx_id;
            self.push_history(tx.clone());
            self.record_event(
                NarrativeDialogueDeltaEventKind::HotSwapNoOp,
                Some(patch_label),
                self.active_store_sequence,
                Some(tx_id),
                String::from("skipped no-op narrative dialogue delta patch"),
            );
            self.recompute_state_digest();
            return Ok(NarrativeDialogueDeltaHotSwapOutcome {
                tx,
                gate_decision: gate,
                asset_verification: None,
                rollback_plan_digest_hex: None,
                active_snapshot_digest_hex: pre_digest,
            });
        }

        let opts = self.policy.to_asset_preflight_options();
        let verification =
            verify_narrative_dialogue_delta_with_options(&self.active_asset, patch, &opts)?;
        let apply_outcome =
            apply_narrative_dialogue_delta_cloned_with_options(&self.active_asset, patch, &opts)?;
        let next_asset = apply_outcome.applied_snapshot;
        let next_store = asset_snapshot_to_store_baseline(&next_asset)?;

        if matches!(
            fault,
            NarrativeDialogueDeltaHotSwapFault::AfterApplyBeforePersist
        ) {
            return Err(NarrativeDialogueDeltaBridgeError::FaultInjected {
                stage: "after_apply_before_persist",
                message: String::from(
                    "injected AfterApplyBeforePersist fault after staging delta apply",
                ),
            });
        }

        if matches!(fault, NarrativeDialogueDeltaHotSwapFault::BeforeCommit) {
            return Err(NarrativeDialogueDeltaBridgeError::FaultInjected {
                stage: "before_commit",
                message: String::from("injected BeforeCommit fault before memory/store commit"),
            });
        }

        let (persisted_to_store, store_seq, payload_hex, content_hex) =
            if let Some(req) = persist_req {
                let build_params = NarrativeDialogueDeltaPatchBuildParams {
                    patch_id: req.patch_id,
                    sequence: req.sequence,
                    author: req.author,
                    reason: req.reason,
                    previous_snapshot_blake3_hex: self.active_content_blake3_hex.as_deref(),
                    approval_notes: req.approval_notes.clone(),
                };
                let store_snap = NarrativeDialogueDeltaPatchSnapshot::from_baselines(
                    &build_params,
                    &self.baseline_store,
                    &next_store,
                )
                .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
                    operation: "build_store_snapshot_from_baselines",
                    message: err.to_string(),
                })?;
                let payload_digest = store_snap.payload_blake3_hex.clone();
                let store_fault = match fault {
                    NarrativeDialogueDeltaHotSwapFault::DuringStorePersist(f) => f,
                    _ => NarrativeDialogueDeltaPatchFaultInjection::None,
                };
                let save_report = req
                    .store
                    .save_snapshot_with_fault(&store_snap, store_fault)
                    .map_err(|err| {
                        if store_fault != NarrativeDialogueDeltaPatchFaultInjection::None {
                            NarrativeDialogueDeltaBridgeError::FaultInjected {
                                stage: "store_persist",
                                message: err.to_string(),
                            }
                        } else {
                            NarrativeDialogueDeltaBridgeError::StoreError {
                                operation: "save_snapshot_with_fault",
                                message: err.to_string(),
                            }
                        }
                    })?;
                (
                    true,
                    Some(save_report.sequence),
                    Some(payload_digest),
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

        let rollback_digest_hex = apply_outcome.rollback_plan.rollback_digest_hex();
        self.push_rollback_entry(LocalRollbackEntry {
            rollback_plan: apply_outcome.rollback_plan,
            previous_store_baseline: self.active_store.clone(),
            previous_patch_id: self.active_patch_id.clone(),
            previous_store_sequence: self.active_store_sequence,
            previous_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            previous_content_blake3_hex: self.active_content_blake3_hex.clone(),
        });

        let post_digest = next_asset.snapshot_digest_hex();
        self.active_asset = next_asset;
        self.active_store = next_store;
        self.active_patch_id = Some(patch_label.clone());
        self.active_store_sequence = store_seq;
        self.active_payload_blake3_hex = payload_hex.clone();
        self.active_content_blake3_hex = content_hex.clone();

        let total_ops = patch.stats.total_operations;
        let status = if persisted_to_store {
            NarrativeDialogueDeltaTxStatus::Committed
        } else {
            NarrativeDialogueDeltaTxStatus::CommittedInMemoryOnly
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
            total_ops,
            format!("applied asset narrative dialogue delta patch ({total_ops} ops)"),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_event(
            NarrativeDialogueDeltaEventKind::HotSwapped,
            Some(patch_label),
            store_seq,
            Some(tx_id),
            format!("hot-swapped narrative dialogue set ({total_ops} ops)"),
        );
        self.recompute_state_digest();

        Ok(NarrativeDialogueDeltaHotSwapOutcome {
            tx,
            gate_decision: gate,
            asset_verification: Some(verification),
            rollback_plan_digest_hex: Some(rollback_digest_hex),
            active_snapshot_digest_hex: post_digest,
        })
    }

    /// 自动规划并热切换至新的目标对话图集合快照（执行完整预检、门禁与可选落盘）。
    ///
    /// # Errors
    ///
    /// 当规划、校验、门禁、故障注入或落盘失败时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn hot_swap_to_target_snapshot(
        &mut self,
        target_asset: &NarrativeDialogueSetSnapshot,
        persist_req: Option<&NarrativeDialogueDeltaPersistRequest<'_>>,
        fault: NarrativeDialogueDeltaHotSwapFault,
    ) -> Result<NarrativeDialogueDeltaHotSwapOutcome, NarrativeDialogueDeltaBridgeError> {
        let patch = plan_narrative_dialogue_delta(&self.active_asset, target_asset)?;
        self.apply_asset_patch(&patch, persist_req, fault)
    }

    /// 直接应用持久化补丁快照并可选原子落盘，验证双层 BLAKE3 摘要与审批门禁（拒绝路径零副作用）。
    ///
    /// # Errors
    ///
    /// 当 PIE 禁写盘、摘要失配、审批门禁拦截、故障注入或持久化失败时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn apply_store_snapshot(
        &mut self,
        snapshot: &NarrativeDialogueDeltaPatchSnapshot,
        persist_to: Option<&NarrativeDialogueDeltaPatchStore>,
        fault: NarrativeDialogueDeltaHotSwapFault,
    ) -> Result<NarrativeDialogueDeltaHotSwapOutcome, NarrativeDialogueDeltaBridgeError> {
        if persist_to.is_some()
            && self.is_in_pie_session()
            && self.policy.block_persistence_during_pie
        {
            return Err(NarrativeDialogueDeltaBridgeError::PiePersistenceBlocked);
        }

        let base_store = self.select_store_base_for_snapshot(snapshot)?.clone();
        let gate = self.evaluate_store_snapshot_gate_against(&base_store, snapshot)?;
        ensure_gate_allowed(&gate)?;

        if matches!(fault, NarrativeDialogueDeltaHotSwapFault::BeforeApply) {
            return Err(NarrativeDialogueDeltaBridgeError::FaultInjected {
                stage: "before_apply",
                message: String::from(
                    "injected BeforeApply fault before staging store snapshot apply",
                ),
            });
        }

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let next_store = apply_narrative_dialogue_delta_patch_to_baseline_with_options(
            &base_store,
            snapshot,
            &self.policy.to_store_approval_options(),
        )
        .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
            operation: "apply_store_snapshot",
            message: err.to_string(),
        })?;
        let next_asset = store_baseline_to_asset_snapshot(&next_store)?;

        let fwd_patch = plan_narrative_dialogue_delta(&self.active_asset, &next_asset)?;
        let apply_outcome = apply_narrative_dialogue_delta_cloned_with_options(
            &self.active_asset,
            &fwd_patch,
            &NarrativeDialogueDeltaPreflightOptions::for_rollback(),
        )?;

        if matches!(
            fault,
            NarrativeDialogueDeltaHotSwapFault::AfterApplyBeforePersist
        ) {
            return Err(NarrativeDialogueDeltaBridgeError::FaultInjected {
                stage: "after_apply_before_persist",
                message: String::from(
                    "injected AfterApplyBeforePersist fault after staging store snapshot apply",
                ),
            });
        }

        if matches!(fault, NarrativeDialogueDeltaHotSwapFault::BeforeCommit) {
            return Err(NarrativeDialogueDeltaBridgeError::FaultInjected {
                stage: "before_commit",
                message: String::from("injected BeforeCommit fault before store snapshot commit"),
            });
        }

        let persisted_to_store = if let Some(store) = persist_to {
            let store_fault = match fault {
                NarrativeDialogueDeltaHotSwapFault::DuringStorePersist(f) => f,
                _ => NarrativeDialogueDeltaPatchFaultInjection::None,
            };
            store
                .save_snapshot_with_fault(snapshot, store_fault)
                .map_err(|err| {
                    if store_fault != NarrativeDialogueDeltaPatchFaultInjection::None {
                        NarrativeDialogueDeltaBridgeError::FaultInjected {
                            stage: "store_persist",
                            message: err.to_string(),
                        }
                    } else {
                        NarrativeDialogueDeltaBridgeError::StoreError {
                            operation: "save_store_snapshot",
                            message: err.to_string(),
                        }
                    }
                })?;
            true
        } else {
            false
        };

        let rollback_digest_hex = apply_outcome.rollback_plan.rollback_digest_hex();
        self.push_rollback_entry(LocalRollbackEntry {
            rollback_plan: apply_outcome.rollback_plan,
            previous_store_baseline: self.active_store.clone(),
            previous_patch_id: self.active_patch_id.clone(),
            previous_store_sequence: self.active_store_sequence,
            previous_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            previous_content_blake3_hex: self.active_content_blake3_hex.clone(),
        });

        let post_digest = next_asset.snapshot_digest_hex();
        self.active_asset = next_asset;
        self.active_store = next_store;
        self.active_patch_id = Some(snapshot.patch_id.clone());
        self.active_store_sequence = Some(snapshot.sequence);
        self.active_payload_blake3_hex = Some(snapshot.payload_blake3_hex.clone());
        self.active_content_blake3_hex = Some(snapshot.content_blake3_hex.clone());

        let total_ops = store_stats_to_asset_stats(snapshot).total_operations;
        let status = if persisted_to_store {
            NarrativeDialogueDeltaTxStatus::Committed
        } else {
            NarrativeDialogueDeltaTxStatus::CommittedInMemoryOnly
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
            total_ops,
            format!(
                "applied store snapshot seq={} ({total_ops} ops)",
                snapshot.sequence
            ),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_event(
            NarrativeDialogueDeltaEventKind::HotSwapped,
            Some(snapshot.patch_id.clone()),
            Some(snapshot.sequence),
            Some(tx_id),
            format!("applied store snapshot seq={}", snapshot.sequence),
        );
        self.recompute_state_digest();

        Ok(NarrativeDialogueDeltaHotSwapOutcome {
            tx,
            gate_decision: gate,
            asset_verification: Some(apply_outcome.verification_report),
            rollback_plan_digest_hex: Some(rollback_digest_hex),
            active_snapshot_digest_hex: post_digest,
        })
    }

    /// 使用本地逆补丁回滚栈执行单步原子逆向回滚。
    ///
    /// # Errors
    ///
    /// 若回滚栈为空或逆补丁应用失败（失败时自动复原栈顶）则返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<NarrativeDialogueDeltaRollbackOutcome, NarrativeDialogueDeltaBridgeError> {
        let entry = self
            .rollback_stack
            .pop()
            .ok_or(NarrativeDialogueDeltaBridgeError::EmptyRollbackStack)?;
        let pre_digest = self.active_asset.snapshot_digest_hex();
        let (restored_asset, _verification_report) =
            match apply_narrative_dialogue_delta_rollback_cloned(
                &self.active_asset,
                &entry.rollback_plan,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    self.rollback_stack.push(entry);
                    return Err(err.into());
                }
            };

        let post_digest = restored_asset.snapshot_digest_hex();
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
            NarrativeDialogueDeltaTxStatus::RolledBack,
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
            NarrativeDialogueDeltaDiagnosticSeverity::Info,
            NarrativeDialogueDeltaRuntimeDiagnosticCode::RollbackApplied,
            patch_label.clone(),
            String::from("local inverse-patch rollback applied"),
        );
        self.record_event(
            NarrativeDialogueDeltaEventKind::RolledBackLocal,
            Some(patch_label),
            entry.previous_store_sequence,
            Some(tx_id),
            String::from("rolled back local narrative dialogue set via inverse patch"),
        );
        self.recompute_state_digest();

        Ok(NarrativeDialogueDeltaRollbackOutcome {
            tx,
            target_store_sequence: entry.previous_store_sequence,
            target_patch_id: entry.previous_patch_id,
            restored_snapshot_digest_hex: post_digest,
            store_rollback_report: None,
        })
    }

    /// 按持久化历史序号 `target_seq` 执行确定性回滚，同步更新活跃存储文件与内存对话图状态。
    ///
    /// # Errors
    ///
    /// 当 PIE 禁写盘、目标序号不存在、门禁拒绝或存储回滚失败时返回 [`NarrativeDialogueDeltaBridgeError`]（拒绝路径零副作用）。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &NarrativeDialogueDeltaPatchStore,
        target_seq: u64,
    ) -> Result<NarrativeDialogueDeltaRollbackOutcome, NarrativeDialogueDeltaBridgeError> {
        if self.is_in_pie_session() && self.policy.block_persistence_during_pie {
            return Err(NarrativeDialogueDeltaBridgeError::PiePersistenceBlocked);
        }

        let target_snapshot = store.load_history_sequence(target_seq).map_err(|err| {
            NarrativeDialogueDeltaBridgeError::StoreError {
                operation: "load_history_sequence",
                message: err.to_string(),
            }
        })?;
        let gate =
            self.evaluate_store_snapshot_gate_against(&self.baseline_store, &target_snapshot)?;
        ensure_gate_allowed(&gate)?;

        let restored_store = apply_narrative_dialogue_delta_patch_to_baseline_with_options(
            &self.baseline_store,
            &target_snapshot,
            &self.policy.to_store_approval_options(),
        )
        .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
            operation: "apply_rollback_target_seq",
            message: err.to_string(),
        })?;
        let restored_asset = store_baseline_to_asset_snapshot(&restored_store)?;

        let report = store.rollback_to_sequence(target_seq).map_err(|err| {
            NarrativeDialogueDeltaBridgeError::StoreError {
                operation: "rollback_to_sequence",
                message: err.to_string(),
            }
        })?;

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let post_digest = restored_asset.snapshot_digest_hex();
        let restored_seq = report.restored_sequence;
        let restored_patch_id = report.restored_patch_id.clone();
        let restored_payload_hex = target_snapshot.payload_blake3_hex.clone();
        let restored_content_hex = report.content_blake3_hex.clone();

        self.active_asset = restored_asset;
        self.active_store = restored_store;
        self.active_patch_id = Some(restored_patch_id.clone());
        self.active_store_sequence = Some(restored_seq);
        self.active_payload_blake3_hex = Some(restored_payload_hex.clone());
        self.active_content_blake3_hex = Some(restored_content_hex.clone());
        self.rollback_stack.clear();

        let total_ops = store_stats_to_asset_stats(&target_snapshot).total_operations;
        let tx = self.build_tx_record(
            restored_patch_id.clone(),
            Some(restored_seq),
            NarrativeDialogueDeltaTxStatus::RolledBack,
            pre_digest,
            post_digest.clone(),
            None,
            Some(restored_payload_hex),
            Some(restored_content_hex),
            true,
            total_ops,
            format!("rolled back store and runtime to seq={target_seq}"),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            NarrativeDialogueDeltaDiagnosticSeverity::Info,
            NarrativeDialogueDeltaRuntimeDiagnosticCode::RollbackApplied,
            restored_patch_id.clone(),
            format!("rolled back to store seq={target_seq}"),
        );
        self.record_event(
            NarrativeDialogueDeltaEventKind::RolledBackToStoreSequence,
            Some(restored_patch_id.clone()),
            Some(restored_seq),
            Some(tx_id),
            format!("rolled back store and runtime to seq={target_seq}"),
        );
        self.recompute_state_digest();

        Ok(NarrativeDialogueDeltaRollbackOutcome {
            tx,
            target_store_sequence: Some(restored_seq),
            target_patch_id: Some(restored_patch_id),
            restored_snapshot_digest_hex: post_digest,
            store_rollback_report: Some(report),
        })
    }

    /// 按持久化历史 `target_patch_id` 执行确定性回滚，同步更新活跃存储文件与内存对话图状态。
    ///
    /// # Errors
    ///
    /// 当 PIE 禁写盘、目标补丁标识不存在、门禁拒绝或存储回滚失败时返回 [`NarrativeDialogueDeltaBridgeError`]（拒绝路径零副作用）。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &NarrativeDialogueDeltaPatchStore,
        target_patch_id: &str,
    ) -> Result<NarrativeDialogueDeltaRollbackOutcome, NarrativeDialogueDeltaBridgeError> {
        if self.is_in_pie_session() && self.policy.block_persistence_during_pie {
            return Err(NarrativeDialogueDeltaBridgeError::PiePersistenceBlocked);
        }

        let target_snapshot = store.load_by_patch_id(target_patch_id).map_err(|err| {
            NarrativeDialogueDeltaBridgeError::StoreError {
                operation: "load_by_patch_id",
                message: err.to_string(),
            }
        })?;
        let gate =
            self.evaluate_store_snapshot_gate_against(&self.baseline_store, &target_snapshot)?;
        ensure_gate_allowed(&gate)?;

        let restored_store = apply_narrative_dialogue_delta_patch_to_baseline_with_options(
            &self.baseline_store,
            &target_snapshot,
            &self.policy.to_store_approval_options(),
        )
        .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
            operation: "apply_rollback_target_patch_id",
            message: err.to_string(),
        })?;
        let restored_asset = store_baseline_to_asset_snapshot(&restored_store)?;

        let report = store.rollback_to_patch_id(target_patch_id).map_err(|err| {
            NarrativeDialogueDeltaBridgeError::StoreError {
                operation: "rollback_to_patch_id",
                message: err.to_string(),
            }
        })?;

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let post_digest = restored_asset.snapshot_digest_hex();
        let restored_seq = report.restored_sequence;
        let restored_patch_id = report.restored_patch_id.clone();
        let restored_payload_hex = target_snapshot.payload_blake3_hex.clone();
        let restored_content_hex = report.content_blake3_hex.clone();

        self.active_asset = restored_asset;
        self.active_store = restored_store;
        self.active_patch_id = Some(restored_patch_id.clone());
        self.active_store_sequence = Some(restored_seq);
        self.active_payload_blake3_hex = Some(restored_payload_hex.clone());
        self.active_content_blake3_hex = Some(restored_content_hex.clone());
        self.rollback_stack.clear();

        let total_ops = store_stats_to_asset_stats(&target_snapshot).total_operations;
        let tx = self.build_tx_record(
            restored_patch_id.clone(),
            Some(restored_seq),
            NarrativeDialogueDeltaTxStatus::RolledBack,
            pre_digest,
            post_digest.clone(),
            None,
            Some(restored_payload_hex),
            Some(restored_content_hex),
            true,
            total_ops,
            format!("rolled back store and runtime to patch_id={target_patch_id}"),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            NarrativeDialogueDeltaDiagnosticSeverity::Info,
            NarrativeDialogueDeltaRuntimeDiagnosticCode::RollbackApplied,
            restored_patch_id.clone(),
            format!("rolled back to store patch_id={target_patch_id} (seq={restored_seq})"),
        );
        self.record_event(
            NarrativeDialogueDeltaEventKind::RolledBackToStorePatchId,
            Some(restored_patch_id.clone()),
            Some(restored_seq),
            Some(tx_id),
            format!("rolled back store and runtime to patch_id={target_patch_id}"),
        );
        self.recompute_state_digest();

        Ok(NarrativeDialogueDeltaRollbackOutcome {
            tx,
            target_store_sequence: Some(restored_seq),
            target_patch_id: Some(restored_patch_id),
            restored_snapshot_digest_hex: post_digest,
            store_rollback_report: Some(report),
        })
    }

    /// 将持久化存储中从初始基线开始的链式历史补丁重放至最新活跃快照。
    ///
    /// # Errors
    ///
    /// 当历史回放失败或基线转换失败时返回 [`NarrativeDialogueDeltaBridgeError`]。
    pub fn replay_store_history(
        &mut self,
        store: &NarrativeDialogueDeltaPatchStore,
    ) -> Result<NarrativeDialogueDeltaReplayOutcome, NarrativeDialogueDeltaBridgeError> {
        let history_list =
            store
                .list_history()
                .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
                    operation: "list_history",
                    message: err.to_string(),
                })?;
        let replayed_store = store
            .replay_history_onto_baseline(
                &self.baseline_store,
                &self.policy.to_store_approval_options(),
            )
            .map_err(|err| NarrativeDialogueDeltaBridgeError::StoreError {
                operation: "replay_history_onto_baseline",
                message: err.to_string(),
            })?;
        let replayed_asset = store_baseline_to_asset_snapshot(&replayed_store)?;

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let post_digest = replayed_asset.snapshot_digest_hex();
        let last_summary = history_list.last();
        let last_seq = last_summary.map(|s| s.sequence);
        let last_patch_id = last_summary.map(|s| s.patch_id.clone());
        let final_revision = replayed_store.revision;
        let replayed_count = history_list.len();

        self.active_asset = replayed_asset;
        self.active_store = replayed_store;
        self.active_patch_id = last_patch_id.clone();
        self.active_store_sequence = last_seq;
        self.active_payload_blake3_hex = None;
        self.active_content_blake3_hex = last_summary.map(|s| s.content_blake3_hex.clone());
        self.rollback_stack.clear();

        let label = last_patch_id
            .clone()
            .unwrap_or_else(|| String::from("replay-baseline"));
        let tx = self.build_tx_record(
            label.clone(),
            last_seq,
            NarrativeDialogueDeltaTxStatus::CommittedInMemoryOnly,
            pre_digest,
            post_digest.clone(),
            None,
            None,
            self.active_content_blake3_hex.clone(),
            false,
            u32::try_from(replayed_count).unwrap_or(u32::MAX),
            format!("replayed {replayed_count} store history patch(es) up to rev={final_revision}"),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            NarrativeDialogueDeltaDiagnosticSeverity::Info,
            NarrativeDialogueDeltaRuntimeDiagnosticCode::HistoryReplayed,
            label,
            format!("replayed {replayed_count} patch(es) to revision {final_revision}"),
        );
        self.record_event(
            NarrativeDialogueDeltaEventKind::ReplayedStoreHistory,
            last_patch_id,
            last_seq,
            Some(tx_id),
            format!("replayed {replayed_count} store history patch(es)"),
        );
        self.recompute_state_digest();

        Ok(NarrativeDialogueDeltaReplayOutcome {
            tx,
            replayed_patch_count: replayed_count,
            final_revision,
            active_snapshot_digest_hex: post_digest,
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
        status: NarrativeDialogueDeltaTxStatus,
        pre_snapshot_digest_hex: String,
        post_snapshot_digest_hex: String,
        patch_digest_hex: Option<String>,
        payload_blake3_hex: Option<String>,
        content_blake3_hex: Option<String>,
        persisted_to_store: bool,
        total_operations: u32,
        summary: String,
    ) -> NarrativeDialogueDeltaTxRecord {
        let tx_id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        let mut rec = NarrativeDialogueDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            patch_id,
            store_sequence,
            status,
            pre_snapshot_digest_hex,
            post_snapshot_digest_hex,
            patch_digest_hex,
            payload_blake3_hex,
            content_blake3_hex,
            persisted_to_store,
            in_pie_session: self.is_in_pie_session(),
            total_operations,
            summary,
            tx_digest_hex: String::new(),
        };
        rec.tx_digest_hex = rec.compute_tx_digest_hex();
        rec
    }

    fn push_history(&mut self, record: NarrativeDialogueDeltaTxRecord) {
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
        severity: NarrativeDialogueDeltaDiagnosticSeverity,
        code: NarrativeDialogueDeltaRuntimeDiagnosticCode,
        target_id: String,
        message: String,
    ) {
        let seq = self.next_diag_seq;
        self.next_diag_seq = self.next_diag_seq.saturating_add(1);
        self.diagnostics
            .push(NarrativeDialogueDeltaRuntimeDiagnostic {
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
        kind: NarrativeDialogueDeltaEventKind,
        patch_id: Option<String>,
        store_sequence: Option<u64>,
        tx_id: Option<u64>,
        details: String,
    ) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.events.push(NarrativeDialogueDeltaRuntimeEvent {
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
        h.write_bytes(NARRATIVE_DIALOGUE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        h.write_bytes(&self.active_asset.snapshot_digest_blake3);
        let store_digest = self.active_store.compute_blake3_hex();
        hash_str(&mut h, &store_digest);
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

impl PieParticipant for NarrativeDialogueDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        NARRATIVE_DIALOGUE_DELTA_BRIDGE_PARTICIPANT_NAME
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
                NarrativeDialogueDeltaEventKind::PieReset,
                self.active_patch_id.clone(),
                self.active_store_sequence,
                None,
                String::from(
                    "reset PIE sandbox narrative dialogue state to captured host snapshot",
                ),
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

fn ensure_gate_allowed(
    decision: &NarrativeDialogueDeltaGateDecision,
) -> Result<(), NarrativeDialogueDeltaBridgeError> {
    match decision.verdict {
        NarrativeDialogueDeltaGateVerdict::Allowed => Ok(()),
        NarrativeDialogueDeltaGateVerdict::ApprovalRequired => Err(
            NarrativeDialogueDeltaBridgeError::ApprovalRequired(decision.clone()),
        ),
        NarrativeDialogueDeltaGateVerdict::Blocked => Err(
            NarrativeDialogueDeltaBridgeError::GateBlocked(decision.clone()),
        ),
    }
}

fn store_stats_to_asset_stats(
    snapshot: &NarrativeDialogueDeltaPatchSnapshot,
) -> NarrativeDialogueDeltaStats {
    let default_locale_changed = snapshot.default_locale_delta.is_some();
    let default_graph_changed = snapshot.default_graph_delta.is_some();
    let active_graph_changed = snapshot.active_graph_delta.is_some();
    let scalar_ops = u32::from(default_locale_changed)
        + u32::from(default_graph_changed)
        + u32::from(active_graph_changed);
    let total_operations = scalar_ops
        .saturating_add(snapshot.stats.added_graphs)
        .saturating_add(snapshot.stats.updated_graphs)
        .saturating_add(snapshot.stats.removed_graphs)
        .saturating_add(snapshot.stats.added_protected_mainline_graphs)
        .saturating_add(snapshot.stats.removed_protected_mainline_graphs);
    NarrativeDialogueDeltaStats {
        default_locale_changed,
        default_graph_changed,
        active_graph_changed,
        added_graphs: snapshot.stats.added_graphs,
        updated_graphs: snapshot.stats.updated_graphs,
        removed_graphs: snapshot.stats.removed_graphs,
        protected_graphs_added: snapshot.stats.added_protected_mainline_graphs,
        protected_graphs_removed: snapshot.stats.removed_protected_mainline_graphs,
        total_operations,
    }
}

// ============================================================================
// 资产层 <-> 持久化层同构转换辅助函数
// ============================================================================

const fn asset_protection_to_store(
    policy: NarrativeDialogueProtectionPolicy,
) -> NarrativeDialogueDeltaProtectionPolicy {
    match policy {
        NarrativeDialogueProtectionPolicy::Standard => {
            NarrativeDialogueDeltaProtectionPolicy::Standard
        }
        NarrativeDialogueProtectionPolicy::Locked => NarrativeDialogueDeltaProtectionPolicy::Locked,
        NarrativeDialogueProtectionPolicy::MainlineCore => {
            NarrativeDialogueDeltaProtectionPolicy::MainlineCore
        }
    }
}

const fn store_protection_to_asset(
    policy: NarrativeDialogueDeltaProtectionPolicy,
) -> NarrativeDialogueProtectionPolicy {
    match policy {
        NarrativeDialogueDeltaProtectionPolicy::Standard => {
            NarrativeDialogueProtectionPolicy::Standard
        }
        NarrativeDialogueDeltaProtectionPolicy::Locked => NarrativeDialogueProtectionPolicy::Locked,
        NarrativeDialogueDeltaProtectionPolicy::MainlineCore => {
            NarrativeDialogueProtectionPolicy::MainlineCore
        }
    }
}

const fn asset_node_kind_to_store(
    kind: NarrativeDialogueNodeKind,
) -> NarrativeDialogueDeltaNodeKind {
    match kind {
        NarrativeDialogueNodeKind::Line => NarrativeDialogueDeltaNodeKind::Line,
        NarrativeDialogueNodeKind::Choice => NarrativeDialogueDeltaNodeKind::Choice,
        NarrativeDialogueNodeKind::Branch => NarrativeDialogueDeltaNodeKind::Branch,
        NarrativeDialogueNodeKind::Jump => NarrativeDialogueDeltaNodeKind::Jump,
        NarrativeDialogueNodeKind::End => NarrativeDialogueDeltaNodeKind::End,
    }
}

const fn store_node_kind_to_asset(
    kind: NarrativeDialogueDeltaNodeKind,
) -> NarrativeDialogueNodeKind {
    match kind {
        NarrativeDialogueDeltaNodeKind::Line => NarrativeDialogueNodeKind::Line,
        NarrativeDialogueDeltaNodeKind::Choice => NarrativeDialogueNodeKind::Choice,
        NarrativeDialogueDeltaNodeKind::Branch => NarrativeDialogueNodeKind::Branch,
        NarrativeDialogueDeltaNodeKind::Jump => NarrativeDialogueNodeKind::Jump,
        NarrativeDialogueDeltaNodeKind::End => NarrativeDialogueNodeKind::End,
    }
}

fn asset_snapshot_to_store_baseline(
    asset: &NarrativeDialogueSetSnapshot,
) -> Result<NarrativeDialogueSetBaselineSnapshot, NarrativeDialogueDeltaBridgeError> {
    let mut graphs = BTreeMap::new();
    for (gid, graph) in &asset.graphs {
        let mut nodes = BTreeMap::new();
        for (nid, node) in &graph.nodes {
            let mut choices = Vec::with_capacity(node.choices.len());
            for ch in &node.choices {
                let store_ch = NarrativeDialogueDeltaChoice {
                    choice_id: ch.choice_id.clone(),
                    label_loc_key: ch.label_loc_key.clone(),
                    target_node_id: ch.target_node_id.clone(),
                    priority: ch.priority,
                    required_flags: ch.required_flags.clone(),
                    forbidden_flags: ch.forbidden_flags.clone(),
                    set_flags: ch.set_flags.clone(),
                    clear_flags: ch.clear_flags.clone(),
                };
                store_ch.validate().map_err(|err| {
                    NarrativeDialogueDeltaBridgeError::BaselineMismatch(err.to_string())
                })?;
                choices.push(store_ch);
            }
            let store_node = NarrativeDialogueDeltaNode {
                node_id: node.node_id.clone(),
                kind: asset_node_kind_to_store(node.kind),
                speaker_id: node.speaker_id.clone(),
                text_loc_key: node.text_loc_key.clone(),
                next_node_id: node.next_node_id.clone(),
                choices,
                required_flags: node.required_flags.clone(),
                forbidden_flags: node.forbidden_flags.clone(),
                set_flags: node.set_flags.clone(),
                clear_flags: node.clear_flags.clone(),
                protected_mainline: node.protected_mainline,
                tags: node.tags.clone(),
                metadata: node.metadata.clone(),
            };
            store_node.validate().map_err(|err| {
                NarrativeDialogueDeltaBridgeError::BaselineMismatch(err.to_string())
            })?;
            nodes.insert(nid.clone(), store_node);
        }
        let store_graph = NarrativeDialogueDeltaGraphRecord {
            graph_id: graph.graph_id.clone(),
            display_name: graph.display_name.clone(),
            description: graph.description.clone(),
            protection: asset_protection_to_store(graph.protection),
            entry_node_id: graph.entry_node_id.clone(),
            protected_node_ids: graph.protected_node_ids.clone(),
            tags: graph.tags.clone(),
            metadata: graph.metadata.clone(),
            nodes,
        };
        store_graph
            .validate()
            .map_err(|err| NarrativeDialogueDeltaBridgeError::BaselineMismatch(err.to_string()))?;
        graphs.insert(gid.clone(), store_graph);
    }

    let baseline = NarrativeDialogueSetBaselineSnapshot {
        workspace_id: asset.workspace_id.clone(),
        revision: asset.revision,
        default_locale: asset.default_locale.clone(),
        default_graph_id: asset.default_graph_id.clone(),
        active_graph_id: asset.active_graph_id.clone(),
        graphs,
        protected_mainline_graph_ids: asset.protected_mainline_graph_ids.clone(),
    };
    baseline
        .validate()
        .map_err(|err| NarrativeDialogueDeltaBridgeError::BaselineMismatch(err.to_string()))?;
    Ok(baseline)
}

fn store_baseline_to_asset_snapshot(
    store: &NarrativeDialogueSetBaselineSnapshot,
) -> Result<NarrativeDialogueSetSnapshot, NarrativeDialogueDeltaBridgeError> {
    let mut builder =
        NarrativeDialogueSetSnapshot::builder(store.workspace_id.clone(), store.revision)
            .default_locale(store.default_locale.clone())
            .default_graph_id(store.default_graph_id.clone())
            .active_graph_id(store.active_graph_id.clone());

    for graph in store.graphs.values() {
        let mut asset_graph = NarrativeDialogueGraphRecord::new(
            graph.graph_id.clone(),
            graph.display_name.clone(),
            graph.entry_node_id.clone(),
        )
        .with_description(graph.description.clone())
        .with_protection(store_protection_to_asset(graph.protection));

        for p_nid in &graph.protected_node_ids {
            asset_graph = asset_graph.with_protected_node(p_nid.clone());
        }
        for tag in &graph.tags {
            asset_graph = asset_graph.with_tag(tag.clone());
        }
        for (k, v) in &graph.metadata {
            asset_graph = asset_graph.with_metadata(k.clone(), v.clone());
        }

        for node in graph.nodes.values() {
            let mut asset_node = NarrativeDialogueNode::new(
                node.node_id.clone(),
                store_node_kind_to_asset(node.kind),
                node.text_loc_key.clone(),
            );
            if let Some(speaker) = &node.speaker_id {
                asset_node = asset_node.with_speaker(speaker.clone());
            }
            if let Some(next_id) = &node.next_node_id {
                asset_node = asset_node.with_next_node(next_id.clone());
            }
            for ch in &node.choices {
                let mut asset_ch = NarrativeDialogueChoice::new(
                    ch.choice_id.clone(),
                    ch.label_loc_key.clone(),
                    ch.target_node_id.clone(),
                    ch.priority,
                );
                for f in &ch.required_flags {
                    asset_ch = asset_ch.with_required_flag(f.clone());
                }
                for f in &ch.forbidden_flags {
                    asset_ch = asset_ch.with_forbidden_flag(f.clone());
                }
                for f in &ch.set_flags {
                    asset_ch = asset_ch.with_set_flag(f.clone());
                }
                for f in &ch.clear_flags {
                    asset_ch = asset_ch.with_clear_flag(f.clone());
                }
                asset_node = asset_node.with_choice(asset_ch);
            }
            for f in &node.required_flags {
                asset_node = asset_node.with_required_flag(f.clone());
            }
            for f in &node.forbidden_flags {
                asset_node = asset_node.with_forbidden_flag(f.clone());
            }
            for f in &node.set_flags {
                asset_node = asset_node.with_set_flag(f.clone());
            }
            for f in &node.clear_flags {
                asset_node = asset_node.with_clear_flag(f.clone());
            }
            asset_node.protected_mainline = node.protected_mainline;
            for tag in &node.tags {
                asset_node = asset_node.with_tag(tag.clone());
            }
            for (k, v) in &node.metadata {
                asset_node = asset_node.with_metadata(k.clone(), v.clone());
            }
            asset_graph = asset_graph.with_node(asset_node);
        }

        builder = builder.graph(asset_graph);
    }

    for protected_gid in &store.protected_mainline_graph_ids {
        builder = builder.protected_mainline_graph(protected_gid.clone());
    }

    Ok(builder.build()?)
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

fn hash_policy(h: &mut Blake3Hasher, policy: &NarrativeDialogueDeltaRuntimePolicy) {
    hash_str(h, policy.audit_gate_policy.as_str());
    hash_string_set(h, &policy.protected_graph_ids);
    hash_string_set(h, &policy.protected_node_refs);
    hash_string_set(h, &policy.approved_locked_graph_ids);
    hash_string_set(h, &policy.approved_protected_node_ids);
    h.write_bytes(&[
        u8::from(policy.allow_locked_graph_mutation),
        u8::from(policy.allow_protected_mainline_node_removal),
        u8::from(policy.allow_protected_mainline_policy_change),
        u8::from(policy.allow_noop_patch),
        u8::from(policy.allow_revision_regression),
        u8::from(policy.block_persistence_during_pie),
    ]);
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

fn write_snapshot_ron(snap: &NarrativeDialogueDeltaRuntimeSnapshot, out: &mut String) {
    out.push_str("(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    out.push_str("    workspace_id: ");
    write_escaped_str(out, &snap.workspace_id);
    out.push_str(",\n");
    let _ = writeln!(out, "    revision: {},", snap.revision);
    out.push_str("    default_locale: ");
    write_escaped_str(out, &snap.default_locale);
    out.push_str(",\n");
    out.push_str("    default_graph_id: ");
    write_escaped_str(out, &snap.default_graph_id);
    out.push_str(",\n");
    out.push_str("    active_graph_id: ");
    write_escaped_str(out, &snap.active_graph_id);
    out.push_str(",\n");
    out.push_str("    active_snapshot_digest_hex: ");
    write_escaped_str(out, &snap.active_snapshot_digest_hex);
    out.push_str(",\n");
    let _ = writeln!(out, "    graph_count: {},", snap.graph_count);
    let _ = writeln!(
        out,
        "    protected_mainline_graph_count: {},",
        snap.protected_mainline_graph_count
    );
    let _ = writeln!(
        out,
        "    active_graph_node_count: {},",
        snap.active_graph_node_count
    );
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
    out.push_str("        protected_graph_ids: ");
    write_ron_str_list(out, &snap.policy.protected_graph_ids);
    out.push_str(",\n");
    out.push_str("        protected_node_refs: ");
    write_ron_str_list(out, &snap.policy.protected_node_refs);
    out.push_str(",\n");
    out.push_str("        approved_locked_graph_ids: ");
    write_ron_str_list(out, &snap.policy.approved_locked_graph_ids);
    out.push_str(",\n");
    out.push_str("        approved_protected_node_ids: ");
    write_ron_str_list(out, &snap.policy.approved_protected_node_ids);
    out.push_str(",\n");
    let _ = writeln!(
        out,
        "        allow_locked_graph_mutation: {},",
        snap.policy.allow_locked_graph_mutation
    );
    let _ = writeln!(
        out,
        "        allow_protected_mainline_node_removal: {},",
        snap.policy.allow_protected_mainline_node_removal
    );
    let _ = writeln!(
        out,
        "        allow_protected_mainline_policy_change: {},",
        snap.policy.allow_protected_mainline_policy_change
    );
    let _ = writeln!(
        out,
        "        allow_noop_patch: {},",
        snap.policy.allow_noop_patch
    );
    let _ = writeln!(
        out,
        "        allow_revision_regression: {},",
        snap.policy.allow_revision_regression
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
        out.push_str("            pre_snapshot_digest_hex: ");
        write_escaped_str(out, &tx.pre_snapshot_digest_hex);
        out.push_str(",\n");
        out.push_str("            post_snapshot_digest_hex: ");
        write_escaped_str(out, &tx.post_snapshot_digest_hex);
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
        let _ = writeln!(
            out,
            "            total_operations: {},",
            tx.total_operations
        );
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

fn write_snapshot_json(snap: &NarrativeDialogueDeltaRuntimeSnapshot, w: &mut JsonWriter<'_>) {
    w.begin_object();
    let mut first = true;
    w.field(&mut first, "schema_version");
    w.write_u64(u64::from(snap.schema_version));
    w.field(&mut first, "workspace_id");
    w.write_str(&snap.workspace_id);
    w.field(&mut first, "revision");
    w.write_u64(snap.revision);
    w.field(&mut first, "default_locale");
    w.write_str(&snap.default_locale);
    w.field(&mut first, "default_graph_id");
    w.write_str(&snap.default_graph_id);
    w.field(&mut first, "active_graph_id");
    w.write_str(&snap.active_graph_id);
    w.field(&mut first, "active_snapshot_digest_hex");
    w.write_str(&snap.active_snapshot_digest_hex);
    w.field(&mut first, "graph_count");
    w.write_u64(u64::from(snap.graph_count));
    w.field(&mut first, "protected_mainline_graph_count");
    w.write_u64(u64::from(snap.protected_mainline_graph_count));
    w.field(&mut first, "active_graph_node_count");
    w.write_u64(u64::from(snap.active_graph_node_count));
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
    w.field(&mut pf, "protected_graph_ids");
    w.write_str_set(&snap.policy.protected_graph_ids);
    w.field(&mut pf, "protected_node_refs");
    w.write_str_set(&snap.policy.protected_node_refs);
    w.field(&mut pf, "approved_locked_graph_ids");
    w.write_str_set(&snap.policy.approved_locked_graph_ids);
    w.field(&mut pf, "approved_protected_node_ids");
    w.write_str_set(&snap.policy.approved_protected_node_ids);
    w.field(&mut pf, "allow_locked_graph_mutation");
    w.write_bool(snap.policy.allow_locked_graph_mutation);
    w.field(&mut pf, "allow_protected_mainline_node_removal");
    w.write_bool(snap.policy.allow_protected_mainline_node_removal);
    w.field(&mut pf, "allow_protected_mainline_policy_change");
    w.write_bool(snap.policy.allow_protected_mainline_policy_change);
    w.field(&mut pf, "allow_noop_patch");
    w.write_bool(snap.policy.allow_noop_patch);
    w.field(&mut pf, "allow_revision_regression");
    w.write_bool(snap.policy.allow_revision_regression);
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
        w.field(&mut tf, "pre_snapshot_digest_hex");
        w.write_str(&tx.pre_snapshot_digest_hex);
        w.field(&mut tf, "post_snapshot_digest_hex");
        w.write_str(&tx.post_snapshot_digest_hex);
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
        w.field(&mut tf, "total_operations");
        w.write_u64(u64::from(tx.total_operations));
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
        self.pos += 1;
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
        self.pos += 1;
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
        self.pos += 1;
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
        self.pos += 1;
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

fn decode_policy_value(val: &DocValue) -> Result<NarrativeDialogueDeltaRuntimePolicy, String> {
    let map = expect_obj(val, "policy")?;
    const ALLOWED: &[&str] = &[
        "audit_gate_policy",
        "protected_graph_ids",
        "protected_node_refs",
        "approved_locked_graph_ids",
        "approved_protected_node_ids",
        "allow_locked_graph_mutation",
        "allow_protected_mainline_node_removal",
        "allow_protected_mainline_policy_change",
        "allow_noop_patch",
        "allow_revision_regression",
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
    let audit_gate_policy = NarrativeDialogueDeltaAuditGatePolicy::parse_str(&audit_str)
        .ok_or_else(|| format!("unknown audit_gate_policy `{audit_str}`"))?;

    Ok(NarrativeDialogueDeltaRuntimePolicy {
        audit_gate_policy,
        protected_graph_ids: as_str_set(
            req_field(map, "protected_graph_ids", "policy")?,
            "protected_graph_ids",
        )?,
        protected_node_refs: as_str_set(
            req_field(map, "protected_node_refs", "policy")?,
            "protected_node_refs",
        )?,
        approved_locked_graph_ids: as_str_set(
            req_field(map, "approved_locked_graph_ids", "policy")?,
            "approved_locked_graph_ids",
        )?,
        approved_protected_node_ids: as_str_set(
            req_field(map, "approved_protected_node_ids", "policy")?,
            "approved_protected_node_ids",
        )?,
        allow_locked_graph_mutation: as_bool(
            req_field(map, "allow_locked_graph_mutation", "policy")?,
            "allow_locked_graph_mutation",
        )?,
        allow_protected_mainline_node_removal: as_bool(
            req_field(map, "allow_protected_mainline_node_removal", "policy")?,
            "allow_protected_mainline_node_removal",
        )?,
        allow_protected_mainline_policy_change: as_bool(
            req_field(map, "allow_protected_mainline_policy_change", "policy")?,
            "allow_protected_mainline_policy_change",
        )?,
        allow_noop_patch: as_bool(
            req_field(map, "allow_noop_patch", "policy")?,
            "allow_noop_patch",
        )?,
        allow_revision_regression: as_bool(
            req_field(map, "allow_revision_regression", "policy")?,
            "allow_revision_regression",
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

fn decode_tx_value(val: &DocValue) -> Result<NarrativeDialogueDeltaTxRecord, String> {
    let map = expect_obj(val, "tx_record")?;
    const ALLOWED: &[&str] = &[
        "tx_id",
        "logical_tick",
        "patch_id",
        "store_sequence",
        "status",
        "pre_snapshot_digest_hex",
        "post_snapshot_digest_hex",
        "patch_digest_hex",
        "payload_blake3_hex",
        "content_blake3_hex",
        "persisted_to_store",
        "in_pie_session",
        "total_operations",
        "summary",
        "tx_digest_hex",
    ];
    check_allowed_keys(map, ALLOWED, "tx_record")?;

    let status_str = as_str(req_field(map, "status", "tx_record")?, "status")?;
    let status = NarrativeDialogueDeltaTxStatus::parse_str(&status_str)
        .ok_or_else(|| format!("unknown tx status `{status_str}`"))?;

    Ok(NarrativeDialogueDeltaTxRecord {
        tx_id: as_u64(req_field(map, "tx_id", "tx_record")?, "tx_id")?,
        logical_tick: as_u64(req_field(map, "logical_tick", "tx_record")?, "logical_tick")?,
        patch_id: as_str(req_field(map, "patch_id", "tx_record")?, "patch_id")?,
        store_sequence: as_opt_u64(
            req_field(map, "store_sequence", "tx_record")?,
            "store_sequence",
        )?,
        status,
        pre_snapshot_digest_hex: as_str(
            req_field(map, "pre_snapshot_digest_hex", "tx_record")?,
            "pre_snapshot_digest_hex",
        )?,
        post_snapshot_digest_hex: as_str(
            req_field(map, "post_snapshot_digest_hex", "tx_record")?,
            "post_snapshot_digest_hex",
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
        total_operations: as_u32(
            req_field(map, "total_operations", "tx_record")?,
            "total_operations",
        )?,
        summary: as_str(req_field(map, "summary", "tx_record")?, "summary")?,
        tx_digest_hex: as_str(
            req_field(map, "tx_digest_hex", "tx_record")?,
            "tx_digest_hex",
        )?,
    })
}

fn decode_diag_value(val: &DocValue) -> Result<NarrativeDialogueDeltaRuntimeDiagnostic, String> {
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
    let severity = NarrativeDialogueDeltaDiagnosticSeverity::parse_str(&sev_str)
        .ok_or_else(|| format!("unknown diagnostic severity `{sev_str}`"))?;
    let code_str = as_str(req_field(map, "code", "diagnostic")?, "code")?;
    let code = NarrativeDialogueDeltaRuntimeDiagnosticCode::parse_str(&code_str)
        .ok_or_else(|| format!("unknown diagnostic code `{code_str}`"))?;

    Ok(NarrativeDialogueDeltaRuntimeDiagnostic {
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

fn decode_event_value(val: &DocValue) -> Result<NarrativeDialogueDeltaRuntimeEvent, String> {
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
    let kind = NarrativeDialogueDeltaEventKind::parse_str(&kind_str)
        .ok_or_else(|| format!("unknown event kind `{kind_str}`"))?;

    Ok(NarrativeDialogueDeltaRuntimeEvent {
        seq: as_u64(req_field(map, "seq", "event")?, "seq")?,
        logical_tick: as_u64(req_field(map, "logical_tick", "event")?, "logical_tick")?,
        kind,
        patch_id: as_opt_str(req_field(map, "patch_id", "event")?, "patch_id")?,
        store_sequence: as_opt_u64(req_field(map, "store_sequence", "event")?, "store_sequence")?,
        tx_id: as_opt_u64(req_field(map, "tx_id", "event")?, "tx_id")?,
        details: as_str(req_field(map, "details", "event")?, "details")?,
    })
}

fn decode_snapshot_value(val: &DocValue) -> Result<NarrativeDialogueDeltaRuntimeSnapshot, String> {
    let map = expect_obj(val, "runtime_snapshot")?;
    const ALLOWED: &[&str] = &[
        "schema_version",
        "workspace_id",
        "revision",
        "default_locale",
        "default_graph_id",
        "active_graph_id",
        "active_snapshot_digest_hex",
        "graph_count",
        "protected_mainline_graph_count",
        "active_graph_node_count",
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

    let history_items = match req_field(map, "history", "runtime_snapshot")? {
        DocValue::Array(items) => items,
        _ => return Err(String::from("field `history` must be an array")),
    };
    let mut history = Vec::with_capacity(history_items.len());
    for item in history_items {
        history.push(decode_tx_value(item)?);
    }

    let diag_items = match req_field(map, "diagnostics", "runtime_snapshot")? {
        DocValue::Array(items) => items,
        _ => return Err(String::from("field `diagnostics` must be an array")),
    };
    let mut diagnostics = Vec::with_capacity(diag_items.len());
    for item in diag_items {
        diagnostics.push(decode_diag_value(item)?);
    }

    let event_items = match req_field(map, "events", "runtime_snapshot")? {
        DocValue::Array(items) => items,
        _ => return Err(String::from("field `events` must be an array")),
    };
    let mut events = Vec::with_capacity(event_items.len());
    for item in event_items {
        events.push(decode_event_value(item)?);
    }

    Ok(NarrativeDialogueDeltaRuntimeSnapshot {
        schema_version: as_u32(
            req_field(map, "schema_version", "runtime_snapshot")?,
            "schema_version",
        )?,
        workspace_id: as_str(
            req_field(map, "workspace_id", "runtime_snapshot")?,
            "workspace_id",
        )?,
        revision: as_u64(req_field(map, "revision", "runtime_snapshot")?, "revision")?,
        default_locale: as_str(
            req_field(map, "default_locale", "runtime_snapshot")?,
            "default_locale",
        )?,
        default_graph_id: as_str(
            req_field(map, "default_graph_id", "runtime_snapshot")?,
            "default_graph_id",
        )?,
        active_graph_id: as_str(
            req_field(map, "active_graph_id", "runtime_snapshot")?,
            "active_graph_id",
        )?,
        active_snapshot_digest_hex: as_str(
            req_field(map, "active_snapshot_digest_hex", "runtime_snapshot")?,
            "active_snapshot_digest_hex",
        )?,
        graph_count: as_u32(
            req_field(map, "graph_count", "runtime_snapshot")?,
            "graph_count",
        )?,
        protected_mainline_graph_count: as_u32(
            req_field(map, "protected_mainline_graph_count", "runtime_snapshot")?,
            "protected_mainline_graph_count",
        )?,
        active_graph_node_count: as_u32(
            req_field(map, "active_graph_node_count", "runtime_snapshot")?,
            "active_graph_node_count",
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

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dialogue_graph(
        graph_id: &str,
        display_name: &str,
        protection: NarrativeDialogueProtectionPolicy,
        text_key: &str,
        protect_intro: bool,
    ) -> NarrativeDialogueGraphRecord {
        let mut intro =
            NarrativeDialogueNode::new("n_intro", NarrativeDialogueNodeKind::Line, text_key)
                .with_speaker("npc_guide")
                .with_next_node("n_end");
        intro.protected_mainline = protect_intro;

        let end =
            NarrativeDialogueNode::new("n_end", NarrativeDialogueNodeKind::End, "dlg.common.end");

        let mut graph = NarrativeDialogueGraphRecord::new(graph_id, display_name, "n_intro")
            .with_description("unit test dialogue graph")
            .with_protection(protection)
            .with_node(intro)
            .with_node(end);
        if protect_intro {
            graph = graph.with_protected_node("n_intro");
        }
        graph
    }

    fn build_baseline_set(revision: u64) -> NarrativeDialogueSetSnapshot {
        let mainline = build_dialogue_graph(
            "g_mainline",
            "Mainline Intro",
            NarrativeDialogueProtectionPolicy::MainlineCore,
            "dlg.mainline.intro",
            true,
        );
        let side = build_dialogue_graph(
            "g_side_tavern",
            "Tavern Side Quest",
            NarrativeDialogueProtectionPolicy::Standard,
            "dlg.side.tavern.v1",
            false,
        );

        NarrativeDialogueSetSnapshot::builder("ws-dialogue-unit", revision)
            .default_locale("en-US")
            .default_graph_id("g_mainline")
            .active_graph_id("g_side_tavern")
            .graph(mainline)
            .graph(side)
            .protected_mainline_graph("g_mainline")
            .build()
            .expect("build baseline dialogue set")
    }

    fn build_side_v2_set() -> NarrativeDialogueSetSnapshot {
        let base = build_baseline_set(1);
        let side_v2 = build_dialogue_graph(
            "g_side_tavern",
            "Tavern Side Quest v2",
            NarrativeDialogueProtectionPolicy::Standard,
            "dlg.side.tavern.v2",
            false,
        );
        NarrativeDialogueSetSnapshot::builder("ws-dialogue-unit", 2)
            .default_locale("en-US")
            .default_graph_id("g_mainline")
            .active_graph_id("g_side_tavern")
            .graph(base.graphs.get("g_mainline").expect("mainline").clone())
            .graph(side_v2)
            .protected_mainline_graph("g_mainline")
            .build()
            .expect("build v2 dialogue set")
    }

    #[test]
    fn unit_preview_hot_swap_and_local_inverse_rollback() {
        let base = build_baseline_set(1);
        let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
            base.clone(),
            NarrativeDialogueDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        bridge.advance_logical_tick(5);

        let v2 = build_side_v2_set();
        let pre_digest = bridge.runtime_state_digest_blake3();
        let (patch, preview) = bridge.preview_target_snapshot(&v2).expect("preview v2");
        assert!(preview.gate_decision.is_allowed());
        assert!(!preview.would_be_no_op);
        assert_eq!(
            preview.projected_snapshot_digest_hex.as_deref(),
            Some(v2.snapshot_digest_hex().as_str())
        );
        // dry-run zero side effects
        assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);

        let outcome = bridge
            .apply_asset_patch(&patch, None, NarrativeDialogueDeltaHotSwapFault::None)
            .expect("apply v2");
        assert_eq!(
            outcome.tx.status,
            NarrativeDialogueDeltaTxStatus::CommittedInMemoryOnly
        );
        assert_eq!(bridge.active_asset_snapshot().revision, 2);
        assert_eq!(bridge.rollback_depth(), 1);

        let rb = bridge.rollback_last_transaction().expect("rollback local");
        assert_eq!(rb.restored_snapshot_digest_hex, base.snapshot_digest_hex());
        assert_eq!(bridge.active_asset_snapshot().revision, 1);
        assert_eq!(bridge.rollback_depth(), 0);
    }

    #[test]
    fn unit_protected_mainline_graph_gate_zero_side_effects_on_reject() {
        let base = build_baseline_set(1);
        let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
            base.clone(),
            NarrativeDialogueDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");

        let mainline_v2 = build_dialogue_graph(
            "g_mainline",
            "Mainline Intro Modified",
            NarrativeDialogueProtectionPolicy::MainlineCore,
            "dlg.mainline.intro.v2",
            true,
        );
        let target = NarrativeDialogueSetSnapshot::builder("ws-dialogue-unit", 2)
            .default_locale("en-US")
            .default_graph_id("g_mainline")
            .active_graph_id("g_side_tavern")
            .graph(mainline_v2)
            .graph(base.graphs.get("g_side_tavern").expect("side").clone())
            .protected_mainline_graph("g_mainline")
            .build()
            .expect("target");
        let patch = plan_narrative_dialogue_delta(&base, &target).expect("plan");

        let pre_digest = bridge.runtime_state_digest_blake3();
        let err = bridge
            .apply_asset_patch(&patch, None, NarrativeDialogueDeltaHotSwapFault::None)
            .expect_err("must require approval");
        match err {
            NarrativeDialogueDeltaBridgeError::ApprovalRequired(decision) => {
                assert!(decision.protected_graphs_touched.contains("g_mainline"));
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);
        assert!(bridge.history().is_empty());
        assert!(bridge.events().is_empty());
        assert!(bridge.diagnostics().is_empty());

        // Approve specific graph and apply cleanly
        let mut approved_policy = NarrativeDialogueDeltaRuntimePolicy::default();
        approved_policy
            .approved_locked_graph_ids
            .insert(String::from("g_mainline"));
        bridge.set_policy(approved_policy).expect("set policy");
        let applied = bridge
            .apply_asset_patch(&patch, None, NarrativeDialogueDeltaHotSwapFault::None)
            .expect("apply approved");
        assert_eq!(
            applied.active_snapshot_digest_hex,
            target.snapshot_digest_hex()
        );
    }

    #[test]
    fn unit_fault_injection_stages_zero_pollution() {
        let base = build_baseline_set(1);
        let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
            base.clone(),
            NarrativeDialogueDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        let v2 = build_side_v2_set();
        let patch = plan_narrative_dialogue_delta(&base, &v2).expect("plan");

        for (fault, expected_stage) in [
            (
                NarrativeDialogueDeltaHotSwapFault::BeforeApply,
                "before_apply",
            ),
            (
                NarrativeDialogueDeltaHotSwapFault::AfterApplyBeforePersist,
                "after_apply_before_persist",
            ),
            (
                NarrativeDialogueDeltaHotSwapFault::BeforeCommit,
                "before_commit",
            ),
        ] {
            let pre_digest = bridge.runtime_state_digest_blake3();
            let err = bridge
                .apply_asset_patch(&patch, None, fault)
                .expect_err("fault must abort");
            match err {
                NarrativeDialogueDeltaBridgeError::FaultInjected { stage, .. } => {
                    assert_eq!(stage, expected_stage);
                }
                other => panic!("unexpected error: {other:?}"),
            }
            assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);
            assert_eq!(bridge.active_asset_snapshot().revision, 1);
            assert_eq!(bridge.rollback_depth(), 0);
        }
    }

    #[test]
    fn unit_pie_isolation_and_exact_restore() {
        let base = build_baseline_set(1);
        let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
            base,
            NarrativeDialogueDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        bridge.advance_logical_tick(12);

        let host_hash_before = bridge.state_hash();
        let entered_hash = bridge.enter_pie_session().expect("enter pie");
        assert_eq!(entered_hash, host_hash_before);
        assert!(bridge.is_in_pie_session());

        let v2 = build_side_v2_set();
        bridge
            .hot_swap_to_target_snapshot(&v2, None, NarrativeDialogueDeltaHotSwapFault::None)
            .expect("in-memory hot swap during PIE");
        assert_eq!(bridge.active_asset_snapshot().revision, 2);

        bridge.reset_pie_state();
        assert_eq!(bridge.active_asset_snapshot().revision, 1);
        assert!(!bridge.events().is_empty());

        let restored_hash = bridge.exit_pie_session().expect("exit pie");
        assert!(!bridge.is_in_pie_session());
        assert_eq!(restored_hash, host_hash_before);
        assert_eq!(bridge.state_hash(), host_hash_before);
        assert!(bridge.history().is_empty());
        assert!(bridge.events().is_empty());
    }

    #[test]
    fn unit_ron_and_json_roundtrip_and_strict_rejections() {
        let base = build_baseline_set(1);
        let mut bridge = NarrativeDialogueDeltaPatchRuntimeBridge::new(
            base,
            NarrativeDialogueDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        let v2 = build_side_v2_set();
        bridge
            .hot_swap_to_target_snapshot(&v2, None, NarrativeDialogueDeltaHotSwapFault::None)
            .expect("apply v2");

        let snap = bridge.capture_runtime_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron_buf = String::from("stale");
        snap.to_canonical_ron_into(&mut ron_buf);
        assert!(ron_buf.ends_with('\n'));
        assert!(!ron_buf.contains("\r\n"));
        assert_eq!(ron_buf, snap.to_canonical_ron());
        let from_ron =
            NarrativeDialogueDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("parse ron");
        assert_eq!(from_ron, snap);

        let mut json_buf = String::from("stale");
        snap.to_deterministic_json_into(&mut json_buf, true);
        assert!(json_buf.ends_with('\n'));
        assert!(!json_buf.contains("\r\n"));
        let from_json =
            NarrativeDialogueDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("parse json");
        assert_eq!(from_json, snap);

        // Reject unknown field
        let unknown_json = json_buf.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1,\n  \"unknown_extra\": 1,",
            1,
        );
        assert!(matches!(
            NarrativeDialogueDeltaRuntimeSnapshot::from_json_str(&unknown_json),
            Err(NarrativeDialogueDeltaBridgeError::ParseError { format: "JSON", .. })
        ));

        // Reject duplicate key
        let dup_json = json_buf.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1,\n  \"schema_version\": 1,",
            1,
        );
        assert!(matches!(
            NarrativeDialogueDeltaRuntimeSnapshot::from_json_str(&dup_json),
            Err(NarrativeDialogueDeltaBridgeError::ParseError { format: "JSON", .. })
        ));

        // Reject float literal
        let float_ron = ron_buf.replacen("revision: 2,", "revision: 2.5,", 1);
        assert!(matches!(
            NarrativeDialogueDeltaRuntimeSnapshot::from_ron_str(&float_ron),
            Err(NarrativeDialogueDeltaBridgeError::ParseError { format: "RON", .. })
        ));

        // Reject tampered self-digest
        let tampered_ron = ron_buf.replacen("logical_tick: 0,", "logical_tick: 99,", 1);
        assert!(matches!(
            NarrativeDialogueDeltaRuntimeSnapshot::from_ron_str(&tampered_ron),
            Err(NarrativeDialogueDeltaBridgeError::TamperedSnapshot { .. })
        ));
    }
}
