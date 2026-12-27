//! Mod 隔离区增量补丁运行时热切换与 PIE 隔离桥接器（Spec #293）。
//!
//! 本模块位于 `unbound-engine` Facade 层，端到端桥接：
//! - `unbound_engine_assets::mod_quarantine_delta_patch`（资产层隔离区快照、增量补丁规划、预检、诊断、原子应用与逆补丁回滚）
//! - `unbound_engine_persist::mod_quarantine_delta_patch_store`（持久化层双层 BLAKE3 校验、预检审计、原子写入、历史回滚、链式回放与损坏隔离恢复）
//! - `unbound_engine_core::PieParticipant`（PIE 会话快照捕获、重置与退出逐比特精确还原）
//!
//! 核心能力：
//! 1. **双源预览（Dry-Run）、热切换与原子持久化提交**：支持资产层补丁、目标快照与持久化补丁快照的无副作用预览规划（`preview_*`）与事务化热切换落盘；提供本地逆补丁栈单步原子回滚、按持久化 `sequence` / `patch_id` 确定性回滚、历史链回放（`replay_store_history`）与状态摘要查询；
//! 2. **Strict / SafeRecover 双加载模式**：从 `ModQuarantineDeltaPatchStore` 加载状态；`Strict` 模式下损坏、双层摘要失配或门禁拒绝直接返回错误；`SafeRecover` 模式下自动从 `.bak` / 历史环自愈恢复，若全部损坏或门禁拒绝则干净降级至初始基线并记录结构化诊断与审计事件；
//! 3. **安全审批令牌门禁（拒绝路径零副作用）**：严格校验双层域分离 BLAKE3 摘要；对锁定隔离条目解除/降级/修改、永久或受保护封禁规则放宽/移除、核心 Mod 误隔离/封禁以及受保护规则集合变更实施审批令牌门禁，所有拒绝路径均保持运行态与存储零副作用；
//! 4. **确定性故障注入与零污染回滚**：支持 `BeforeApply` / `AfterApplyBeforePersist` / `BeforeCommit` / `DuringStorePersist` 四阶段故障注入，触发故障时保证运行时状态与持久化存储 100% 零污染；
//! 5. **PIE 隔离**：实现 `unbound_engine_core::PieParticipant`，PIE 期间拦截存储写盘、支持内存沙箱试运行与重置，退出 PIE 后逐比特精确恢复主编辑器状态与摘要；
//! 6. **规范化编解码**：全量 `BTreeMap`/`BTreeSet`、零浮点、零墙钟、零随机源、生产路径零 `unwrap`/`expect`；提供规范 LF 换行 RON 与严格确定性 JSON 双向编解码（含 `*_into(&mut String)` 缓冲复用，拒绝未知字段、重复键、浮点数与自摘要篡改）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::ModId;
use unbound_engine_assets::mod_quarantine_delta_patch::{
    ModBlocklistEnforcement, ModBlocklistEntry, ModBlocklistEntryDeltaOp, ModBlocklistScope,
    ModQuarantineDeltaDiagnosticReport, ModQuarantineDeltaError, ModQuarantineDeltaPatch,
    ModQuarantineDeltaPreflightOptions, ModQuarantineDeltaRollbackPlan, ModQuarantineDeltaStats,
    ModQuarantineDeltaVerificationReport, ModQuarantineEntry, ModQuarantineEntryDeltaOp,
    ModQuarantineReasonKind, ModQuarantineSeverity, ModQuarantineSnapshot, ModQuarantineStatus,
    apply_mod_quarantine_delta_cloned_with_options, apply_mod_quarantine_delta_rollback_cloned,
    plan_mod_quarantine_delta, preflight_mod_quarantine_delta_with_options,
    verify_mod_quarantine_delta_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine_persist::mod_quarantine_delta_patch_store::{
    ModQuarantineBaselineSnapshot, ModQuarantineDeltaApprovalOptions,
    ModQuarantineDeltaBlocklistEnforcement, ModQuarantineDeltaBlocklistRuleRecord,
    ModQuarantineDeltaBlocklistScope, ModQuarantineDeltaEntryRecord, ModQuarantineDeltaOpKind,
    ModQuarantineDeltaPatchFaultInjection, ModQuarantineDeltaPatchRecoverySource,
    ModQuarantineDeltaPatchReplayReport, ModQuarantineDeltaPatchRollbackReport,
    ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStore,
    ModQuarantineDeltaPreflightVerdict, ModQuarantineDeltaReasonKind, ModQuarantineDeltaSeverity,
    ModQuarantineDeltaStatus,
};

/// Mod 隔离区增量补丁运行时桥接快照 Schema 版本。
pub const MOD_QUARANTINE_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者稳定名称。
pub const MOD_QUARANTINE_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "mod_quarantine_delta_patch_runtime_bridge";
/// 运行时状态 BLAKE3 摘要域分隔前缀。
pub const MOD_QUARANTINE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-quarantine-delta-patch-runtime-state:v1\0";
/// 运行时快照 BLAKE3 摘要域分隔前缀。
pub const MOD_QUARANTINE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-quarantine-delta-patch-runtime-snapshot:v1\0";
/// 事务记录 BLAKE3 摘要域分隔前缀。
pub const MOD_QUARANTINE_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-quarantine-delta-patch-runtime-tx:v1\0";

/// 默认历史事务环形缓冲上限。
pub const DEFAULT_MAX_MOD_QUARANTINE_DELTA_HISTORY_LEN: usize = 64;
/// 默认诊断日志环形缓冲上限。
pub const DEFAULT_MAX_MOD_QUARANTINE_DELTA_DIAGNOSTICS_LEN: usize = 128;
/// 默认审计事件环形缓冲上限。
pub const DEFAULT_MAX_MOD_QUARANTINE_DELTA_EVENTS_LEN: usize = 128;
/// 默认本地逆补丁回滚栈深度上限。
pub const DEFAULT_MAX_MOD_QUARANTINE_DELTA_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

/// 持久化快照预检审计门禁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModQuarantineDeltaAuditGatePolicy {
    /// 仅放行 `Approved` 审计裁决（`Warning` 触发需审批，`Blocked` 触发硬阻断）。
    StrictApprovedOnly,
    /// 放行 `Approved` 与 `Warning` 审计裁决，硬阻断 `Blocked`（默认）。
    #[default]
    AllowWarning,
    /// 放行所有通过结构与双层 BLAKE3 校验的审计裁决（仍受安全审批门禁约束）。
    AllowAllValidated,
}

impl ModQuarantineDeltaAuditGatePolicy {
    /// 返回稳定小写蛇形标识符。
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

    /// 检查给定预检审计裁决是否被当前策略放行。
    #[must_use]
    pub const fn allows_audit_verdict(self, verdict: ModQuarantineDeltaPreflightVerdict) -> bool {
        match self {
            Self::StrictApprovedOnly => {
                matches!(verdict, ModQuarantineDeltaPreflightVerdict::Approved)
            }
            Self::AllowWarning => matches!(
                verdict,
                ModQuarantineDeltaPreflightVerdict::Approved
                    | ModQuarantineDeltaPreflightVerdict::Warning
            ),
            Self::AllowAllValidated => true,
        }
    }
}

/// 持久化存储加载策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ModQuarantineDeltaStoreLoadMode {
    /// 严格模式：坏档、双层摘要失配或门禁拒绝直接返回错误（零副作用）。
    Strict,
    /// 安全自愈模式：优先从 `.bak` / 历史环自愈恢复，全部损坏或门禁拒绝时干净降级到基线并记录诊断与事件。
    #[default]
    SafeRecover,
}

impl ModQuarantineDeltaStoreLoadMode {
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
pub enum ModQuarantineDeltaGateVerdict {
    /// 通过所有校验与审批门禁，可直接应用。
    Allowed,
    /// 命中需显式审批令牌的高风险策略（锁定隔离条目解除/降级、永久封禁放宽、核心 Mod 误隔离、受保护规则变更或版本回退）。
    ApprovalRequired,
    /// 命中硬性安全阻断规则（如双层摘要不匹配、结构不变量错误或审计状态阻断）。
    Blocked,
}

impl ModQuarantineDeltaGateVerdict {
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
pub enum ModQuarantineDeltaHotSwapFault {
    /// 不注入故障。
    #[default]
    None,
    /// 在完成门禁校验后、执行补丁应用前中断（内存与存储均零污染）。
    BeforeApply,
    /// 在暂存区应用并验证补丁后、执行持久化写盘前中断（内存与存储均零污染）。
    AfterApplyBeforePersist,
    /// 在提交内存状态前中断（校验与暂存完成后、持久化写盘前中断，内存与存储均零污染）。
    BeforeCommit,
    /// 在持久化落盘阶段透传存储层故障注入（落盘失败后内存状态不提交且磁盘保持原状）。
    DuringStorePersist(ModQuarantineDeltaPatchFaultInjection),
}

/// 热切换或回滚事务执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineDeltaTxStatus {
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

impl ModQuarantineDeltaTxStatus {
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

/// 运行时审计事件类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineDeltaEventKind {
    LoadedFromStore,
    LoadedBaselineEmptyStore,
    RecoveredFromStore,
    DegradedToBaseline,
    HotSwappedFromAssetPatch,
    HotSwappedFromStoreSnapshot,
    HotSwapNoOp,
    RolledBackLocal,
    RolledBackToStoreSequence,
    RolledBackToStorePatchId,
    ReplayedStoreHistory,
    PolicyUpdated,
    PieEntered,
    PieReset,
    PieExited,
}

impl ModQuarantineDeltaEventKind {
    /// 返回稳定小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoadedFromStore => "loaded_from_store",
            Self::LoadedBaselineEmptyStore => "loaded_baseline_empty_store",
            Self::RecoveredFromStore => "recovered_from_store",
            Self::DegradedToBaseline => "degraded_to_baseline",
            Self::HotSwappedFromAssetPatch => "hot_swapped_from_asset_patch",
            Self::HotSwappedFromStoreSnapshot => "hot_swapped_from_store_snapshot",
            Self::HotSwapNoOp => "hot_swap_no_op",
            Self::RolledBackLocal => "rolled_back_local",
            Self::RolledBackToStoreSequence => "rolled_back_to_store_sequence",
            Self::RolledBackToStorePatchId => "rolled_back_to_store_patch_id",
            Self::ReplayedStoreHistory => "replayed_store_history",
            Self::PolicyUpdated => "policy_updated",
            Self::PieEntered => "pie_entered",
            Self::PieReset => "pie_reset",
            Self::PieExited => "pie_exited",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "loaded_from_store" => Some(Self::LoadedFromStore),
            "loaded_baseline_empty_store" => Some(Self::LoadedBaselineEmptyStore),
            "recovered_from_store" => Some(Self::RecoveredFromStore),
            "degraded_to_baseline" => Some(Self::DegradedToBaseline),
            "hot_swapped_from_asset_patch" => Some(Self::HotSwappedFromAssetPatch),
            "hot_swapped_from_store_snapshot" => Some(Self::HotSwappedFromStoreSnapshot),
            "hot_swap_no_op" => Some(Self::HotSwapNoOp),
            "rolled_back_local" => Some(Self::RolledBackLocal),
            "rolled_back_to_store_sequence" => Some(Self::RolledBackToStoreSequence),
            "rolled_back_to_store_patch_id" => Some(Self::RolledBackToStorePatchId),
            "replayed_store_history" => Some(Self::ReplayedStoreHistory),
            "policy_updated" => Some(Self::PolicyUpdated),
            "pie_entered" => Some(Self::PieEntered),
            "pie_reset" => Some(Self::PieReset),
            "pie_exited" => Some(Self::PieExited),
            _ => None,
        }
    }
}

/// 运行时诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModQuarantineDeltaDiagnosticSeverity {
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

/// 运行时诊断结构化错误码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModQuarantineDeltaRuntimeDiagnosticCode {
    StoreRecovered,
    StoreDegradedToBaseline,
    StoreEmptyBaseline,
    DigestMismatch,
    GateApprovalRequired,
    GateBlocked,
    PiePersistenceBlocked,
    FaultInjected,
    HotSwapCommitted,
    RollbackCompleted,
    HistoryReplayed,
}

impl ModQuarantineDeltaRuntimeDiagnosticCode {
    /// 返回稳定小写蛇形标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreRecovered => "store_recovered",
            Self::StoreDegradedToBaseline => "store_degraded_to_baseline",
            Self::StoreEmptyBaseline => "store_empty_baseline",
            Self::DigestMismatch => "digest_mismatch",
            Self::GateApprovalRequired => "gate_approval_required",
            Self::GateBlocked => "gate_blocked",
            Self::PiePersistenceBlocked => "pie_persistence_blocked",
            Self::FaultInjected => "fault_injected",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::RollbackCompleted => "rollback_completed",
            Self::HistoryReplayed => "history_replayed",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "store_recovered" => Some(Self::StoreRecovered),
            "store_degraded_to_baseline" => Some(Self::StoreDegradedToBaseline),
            "store_empty_baseline" => Some(Self::StoreEmptyBaseline),
            "digest_mismatch" => Some(Self::DigestMismatch),
            "gate_approval_required" => Some(Self::GateApprovalRequired),
            "gate_blocked" => Some(Self::GateBlocked),
            "pie_persistence_blocked" => Some(Self::PiePersistenceBlocked),
            "fault_injected" => Some(Self::FaultInjected),
            "hot_swap_committed" => Some(Self::HotSwapCommitted),
            "rollback_completed" => Some(Self::RollbackCompleted),
            "history_replayed" => Some(Self::HistoryReplayed),
            _ => None,
        }
    }
}

/// 运行时安全审批门禁与环形缓冲策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaRuntimePolicy {
    /// 持久化预检审计门禁策略。
    pub audit_gate_policy: ModQuarantineDeltaAuditGatePolicy,
    /// 核心 Mod ID 保护集合（默认禁止误隔离或封禁，需审批令牌放行）。
    pub protected_core_mod_ids: BTreeSet<String>,
    /// 策略额外锁定的隔离条目 ID 集合（叠加在 `entry.locked` 之上）。
    pub protected_quarantine_entry_ids: BTreeSet<String>,
    /// 策略额外保护的封禁规则 ID 集合（叠加在 `rule.permanent` 与 `snapshot.protected_rule_ids` 之上）。
    pub protected_blocklist_rule_ids: BTreeSet<String>,
    /// 已显式审批令牌放行的锁定隔离条目 ID 集合。
    pub approved_locked_entry_ids: BTreeSet<String>,
    /// 已显式审批令牌放行的永久/受保护封禁规则 ID 集合。
    pub approved_permanent_rule_ids: BTreeSet<String>,
    /// 已显式审批令牌放行的核心 Mod ID 集合。
    pub approved_core_mod_ids: BTreeSet<String>,
    /// 是否全局允许锁定隔离条目解除、降级、修改或移除。
    pub allow_locked_quarantine_mutation: bool,
    /// 是否全局允许永久或受保护封禁规则放宽或移除。
    pub allow_permanent_blocklist_relaxation: bool,
    /// 是否允许变更受保护规则集合（`protected_rule_ids`）。
    pub allow_protected_rule_policy_change: bool,
    /// 是否全局允许核心 Mod 隔离或封禁。
    pub allow_core_mod_quarantine: bool,
    /// 是否允许空变更补丁（无任何条目或规则差异）。
    pub allow_noop_patch: bool,
    /// 是否允许修订号或存储序号回退。
    pub allow_revision_regression: bool,
    /// 是否允许策略纪元（`policy_epoch`）回退。
    pub allow_policy_epoch_regression: bool,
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

impl Default for ModQuarantineDeltaRuntimePolicy {
    fn default() -> Self {
        Self {
            audit_gate_policy: ModQuarantineDeltaAuditGatePolicy::AllowWarning,
            protected_core_mod_ids: BTreeSet::new(),
            protected_quarantine_entry_ids: BTreeSet::new(),
            protected_blocklist_rule_ids: BTreeSet::new(),
            approved_locked_entry_ids: BTreeSet::new(),
            approved_permanent_rule_ids: BTreeSet::new(),
            approved_core_mod_ids: BTreeSet::new(),
            allow_locked_quarantine_mutation: false,
            allow_permanent_blocklist_relaxation: false,
            allow_protected_rule_policy_change: false,
            allow_core_mod_quarantine: false,
            allow_noop_patch: true,
            allow_revision_regression: false,
            allow_policy_epoch_regression: false,
            block_persistence_during_pie: true,
            max_history_len: DEFAULT_MAX_MOD_QUARANTINE_DELTA_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_MOD_QUARANTINE_DELTA_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_MOD_QUARANTINE_DELTA_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_MOD_QUARANTINE_DELTA_ROLLBACK_STACK_LEN,
        }
    }
}

impl ModQuarantineDeltaRuntimePolicy {
    /// 校验策略环形缓冲上限合法性。
    ///
    /// # Errors
    ///
    /// 若任一环形缓冲上限为 `0`，返回 [`ModQuarantineDeltaBridgeError::InvalidPolicy`]。
    pub fn validate(&self) -> Result<(), ModQuarantineDeltaBridgeError> {
        if self.max_history_len == 0
            || self.max_diagnostics_len == 0
            || self.max_events_len == 0
            || self.max_rollback_stack_len == 0
        {
            return Err(ModQuarantineDeltaBridgeError::InvalidPolicy(String::from(
                "ring buffer limits must all be >= 1",
            )));
        }
        Ok(())
    }

    /// 转换为资产层增量补丁预检选项。
    #[must_use]
    pub fn to_asset_preflight_options(&self) -> ModQuarantineDeltaPreflightOptions {
        ModQuarantineDeltaPreflightOptions {
            allow_locked_quarantine_mutation: self.allow_locked_quarantine_mutation,
            allow_permanent_blocklist_relaxation: self.allow_permanent_blocklist_relaxation,
            allow_protected_rule_policy_change: self.allow_protected_rule_policy_change,
            allow_noop_patch: self.allow_noop_patch,
            allow_idempotent_replay: false,
            require_strictly_increasing_revision: !self.allow_revision_regression,
            require_non_decreasing_policy_epoch: !self.allow_policy_epoch_regression,
            approved_locked_entry_ids: self.approved_locked_entry_ids.clone(),
            approved_permanent_rule_ids: self.approved_permanent_rule_ids.clone(),
        }
    }

    /// 转换为持久化层审批放行选项。
    #[must_use]
    pub fn to_store_approval_options(&self) -> ModQuarantineDeltaApprovalOptions {
        ModQuarantineDeltaApprovalOptions {
            allow_locked_quarantine_mutation: self.allow_locked_quarantine_mutation,
            approved_locked_entry_ids: self.approved_locked_entry_ids.clone(),
            allow_permanent_blocklist_relaxation: self.allow_permanent_blocklist_relaxation,
            approved_permanent_rule_ids: self.approved_permanent_rule_ids.clone(),
            allow_protected_rule_policy_change: self.allow_protected_rule_policy_change,
            allow_sequence_regression: self.allow_revision_regression,
            allow_policy_epoch_regression: self.allow_policy_epoch_regression,
            allow_noop_patch: self.allow_noop_patch,
        }
    }

    fn is_locked_entry_approved(&self, entry_id: &str) -> bool {
        self.allow_locked_quarantine_mutation || self.approved_locked_entry_ids.contains(entry_id)
    }

    fn is_permanent_rule_approved(&self, rule_id: &str) -> bool {
        self.allow_permanent_blocklist_relaxation
            || self.approved_permanent_rule_ids.contains(rule_id)
    }

    fn is_core_mod_approved(&self, mod_id: &str) -> bool {
        self.allow_core_mod_quarantine || self.approved_core_mod_ids.contains(mod_id)
    }
}

/// 结构化运行时诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaRuntimeDiagnostic {
    pub seq: u64,
    pub logical_tick: u64,
    pub severity: ModQuarantineDeltaDiagnosticSeverity,
    pub code: ModQuarantineDeltaRuntimeDiagnosticCode,
    pub target_id: String,
    pub message: String,
}

/// 结构化运行时审计事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaRuntimeEvent {
    pub seq: u64,
    pub logical_tick: u64,
    pub kind: ModQuarantineDeltaEventKind,
    pub patch_id: Option<String>,
    pub store_sequence: Option<u64>,
    pub tx_id: Option<u64>,
    pub details: String,
}

/// 安全审批门禁裁决报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaGateDecision {
    pub verdict: ModQuarantineDeltaGateVerdict,
    pub reasons: Vec<String>,
    pub locked_entries_touched: BTreeSet<String>,
    pub permanent_rules_relaxed: BTreeSet<String>,
    pub core_mods_quarantined: BTreeSet<String>,
    pub protected_rule_policy_changes: BTreeSet<String>,
    pub revision_regression: bool,
    pub policy_epoch_regression: bool,
    pub audit_verdict: Option<ModQuarantineDeltaPreflightVerdict>,
}

impl ModQuarantineDeltaGateDecision {
    /// 是否放行本次变更。
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self.verdict, ModQuarantineDeltaGateVerdict::Allowed)
    }
}

/// 热切换、回滚或历史回放事务记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaTxRecord {
    pub tx_id: u64,
    pub logical_tick: u64,
    pub patch_id: String,
    pub store_sequence: Option<u64>,
    pub status: ModQuarantineDeltaTxStatus,
    pub pre_snapshot_digest_hex: String,
    pub post_snapshot_digest_hex: String,
    pub patch_digest_hex: Option<String>,
    pub payload_blake3_hex: Option<String>,
    pub content_blake3_hex: Option<String>,
    pub persisted_to_store: bool,
    pub total_operations: u32,
    pub summary: String,
    pub tx_digest_hex: String,
}

impl ModQuarantineDeltaTxRecord {
    /// 重新计算事务记录的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_tx_digest_hex(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(MOD_QUARANTINE_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
        hash_u64(&mut h, self.tx_id);
        hash_u64(&mut h, self.logical_tick);
        hash_str(&mut h, &self.patch_id);
        hash_opt_u64(&mut h, self.store_sequence);
        hash_str(&mut h, self.status.as_str());
        hash_str(&mut h, &self.pre_snapshot_digest_hex);
        hash_str(&mut h, &self.post_snapshot_digest_hex);
        hash_opt_str(&mut h, self.patch_digest_hex.as_deref());
        hash_opt_str(&mut h, self.payload_blake3_hex.as_deref());
        hash_opt_str(&mut h, self.content_blake3_hex.as_deref());
        hash_bool(&mut h, self.persisted_to_store);
        hash_u32(&mut h, self.total_operations);
        hash_str(&mut h, &self.summary);
        hash_to_hex(&h.finalize())
    }

    /// 校验事务记录自摘要是否一致。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.tx_digest_hex == self.compute_tx_digest_hex()
    }
}

/// 持久化落盘请求参数（借用调用方持有的 `ModQuarantineDeltaPatchStore`）。
#[derive(Debug, Clone)]
pub struct ModQuarantineDeltaPersistRequest<'a> {
    pub store: &'a ModQuarantineDeltaPatchStore,
    pub patch_id: &'a str,
    pub sequence: u64,
    pub author: &'a str,
    pub reason: &'a str,
    pub approval_notes: BTreeMap<String, String>,
}

impl<'a> ModQuarantineDeltaPersistRequest<'a> {
    /// 构造持久化落盘请求。
    #[must_use]
    pub fn new(
        store: &'a ModQuarantineDeltaPatchStore,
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

    /// 附加确定性审批说明键值对。
    #[must_use]
    pub fn with_approval_note(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.approval_notes.insert(key.into(), value.into());
        self
    }
}

/// 无副作用预览规划（Dry-Run）结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPreviewOutcome {
    pub gate_decision: ModQuarantineDeltaGateDecision,
    pub would_be_no_op: bool,
    pub stats: ModQuarantineDeltaStats,
    pub asset_diagnostics: Option<ModQuarantineDeltaDiagnosticReport>,
    pub asset_verification: Option<ModQuarantineDeltaVerificationReport>,
    pub projected_snapshot_digest_hex: Option<String>,
    pub projected_active_quarantine_count: Option<u32>,
    pub projected_blocklist_rule_count: Option<u32>,
    pub projected_policy_epoch: Option<u64>,
}

/// 持久化存储加载结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaStoreLoadOutcome {
    pub mode: ModQuarantineDeltaStoreLoadMode,
    pub loaded_snapshot_seq: Option<u64>,
    pub loaded_patch_id: Option<String>,
    pub recovery_source: Option<ModQuarantineDeltaPatchRecoverySource>,
    pub degraded_to_baseline: bool,
    pub quarantined_count: usize,
    pub cleaned_temp_files: usize,
    pub gate_decision: Option<ModQuarantineDeltaGateDecision>,
    pub active_snapshot_digest_hex: String,
}

/// 热切换结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaHotSwapOutcome {
    pub tx: ModQuarantineDeltaTxRecord,
    pub gate_decision: ModQuarantineDeltaGateDecision,
    pub asset_verification: Option<ModQuarantineDeltaVerificationReport>,
    pub rollback_plan_digest_hex: Option<String>,
    pub active_snapshot_digest_hex: String,
}

/// 回滚结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaRollbackOutcome {
    pub tx: ModQuarantineDeltaTxRecord,
    pub target_store_sequence: Option<u64>,
    pub target_patch_id: Option<String>,
    pub restored_snapshot_digest_hex: String,
    pub store_rollback_report: Option<ModQuarantineDeltaPatchRollbackReport>,
}

/// 历史回放结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaReplayOutcome {
    pub tx: ModQuarantineDeltaTxRecord,
    pub store_replay_report: ModQuarantineDeltaPatchReplayReport,
    pub active_snapshot_digest_hex: String,
}

/// 轻量只读运行时状态摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaStatusSummary {
    pub workspace_id: String,
    pub revision: u64,
    pub policy_epoch: u64,
    pub total_quarantine_entries: u32,
    pub active_quarantine_entries: u32,
    pub locked_quarantine_entries: u32,
    pub total_blocklist_rules: u32,
    pub permanent_blocklist_rules: u32,
    pub protected_rule_count: u32,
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
pub enum ModQuarantineDeltaBridgeError {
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
    /// 审批门禁要求人工显式审批令牌。
    ApprovalRequired(Box<ModQuarantineDeltaGateDecision>),
    /// 安全门禁硬阻断。
    GateBlocked(Box<ModQuarantineDeltaGateDecision>),
    /// PIE 会话期间禁止持久化写入。
    PiePersistenceBlocked,
    /// PIE 会话生命周期调用错误。
    PieSessionStateError(String),
    /// 故障注入触发的原子失败。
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

impl fmt::Display for ModQuarantineDeltaBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "invalid runtime policy: {msg}"),
            Self::BaselineMismatch(msg) => write!(f, "baseline mismatch: {msg}"),
            Self::AssetDeltaError(msg) => write!(f, "asset mod quarantine delta error: {msg}"),
            Self::StoreError { operation, message } => {
                write!(f, "store error during {operation}: {message}")
            }
            Self::DigestMismatch {
                subject,
                expected,
                actual,
            } => write!(
                f,
                "digest mismatch for {subject}: expected {expected}, actual {actual}"
            ),
            Self::ApprovalRequired(decision) => write!(
                f,
                "mod quarantine delta requires approval ({})",
                decision.reasons.join("; ")
            ),
            Self::GateBlocked(decision) => write!(
                f,
                "mod quarantine delta blocked by safety gate ({})",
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
                write!(f, "fault injected at stage {stage}: {message}")
            }
            Self::EmptyRollbackStack => write!(f, "local inverse-patch rollback stack is empty"),
            Self::ParseError { format, message } => {
                write!(f, "{format} parse error: {message}")
            }
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported bridge snapshot schema_version {actual} (expected {expected})"
            ),
            Self::TamperedSnapshot { expected, actual } => write!(
                f,
                "bridge snapshot self-digest mismatch: expected {expected}, actual {actual}"
            ),
        }
    }
}

impl std::error::Error for ModQuarantineDeltaBridgeError {}

impl From<ModQuarantineDeltaError> for ModQuarantineDeltaBridgeError {
    fn from(err: ModQuarantineDeltaError) -> Self {
        Self::AssetDeltaError(err.to_string())
    }
}

/// 可规范序列化、自摘要防篡改的运行时诊断快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaRuntimeSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub policy_epoch: u64,
    pub total_quarantine_entries: u32,
    pub active_quarantine_entries: u32,
    pub locked_quarantine_entries: u32,
    pub total_blocklist_rules: u32,
    pub permanent_blocklist_rules: u32,
    pub protected_rule_count: u32,
    pub active_snapshot_digest_hex: String,
    pub active_patch_id: Option<String>,
    pub active_store_sequence: Option<u64>,
    pub active_payload_blake3_hex: Option<String>,
    pub active_content_blake3_hex: Option<String>,
    pub in_pie_session: bool,
    pub logical_tick: u64,
    pub rollback_stack_depth: u32,
    pub policy: ModQuarantineDeltaRuntimePolicy,
    pub history: Vec<ModQuarantineDeltaTxRecord>,
    pub diagnostics: Vec<ModQuarantineDeltaRuntimeDiagnostic>,
    pub events: Vec<ModQuarantineDeltaRuntimeEvent>,
    pub runtime_state_digest_hex: String,
    pub snapshot_digest_hex: String,
}

impl ModQuarantineDeltaRuntimeSnapshot {
    /// 计算域分离 BLAKE3 自摘要。
    #[must_use]
    pub fn compute_self_digest_hex(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(MOD_QUARANTINE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hash_u32(&mut h, self.schema_version);
        hash_str(&mut h, &self.workspace_id);
        hash_u64(&mut h, self.revision);
        hash_u64(&mut h, self.policy_epoch);
        hash_u32(&mut h, self.total_quarantine_entries);
        hash_u32(&mut h, self.active_quarantine_entries);
        hash_u32(&mut h, self.locked_quarantine_entries);
        hash_u32(&mut h, self.total_blocklist_rules);
        hash_u32(&mut h, self.permanent_blocklist_rules);
        hash_u32(&mut h, self.protected_rule_count);
        hash_str(&mut h, &self.active_snapshot_digest_hex);
        hash_opt_str(&mut h, self.active_patch_id.as_deref());
        hash_opt_u64(&mut h, self.active_store_sequence);
        hash_opt_str(&mut h, self.active_payload_blake3_hex.as_deref());
        hash_opt_str(&mut h, self.active_content_blake3_hex.as_deref());
        hash_bool(&mut h, self.in_pie_session);
        hash_u64(&mut h, self.logical_tick);
        hash_u32(&mut h, self.rollback_stack_depth);
        hash_policy(&mut h, &self.policy);
        hash_usize(&mut h, self.history.len());
        for rec in &self.history {
            hash_tx_record(&mut h, rec);
        }
        hash_usize(&mut h, self.diagnostics.len());
        for diag in &self.diagnostics {
            hash_diagnostic(&mut h, diag);
        }
        hash_usize(&mut h, self.events.len());
        for ev in &self.events {
            hash_event(&mut h, ev);
        }
        hash_str(&mut h, &self.runtime_state_digest_hex);
        hash_to_hex(&h.finalize())
    }

    /// 校验快照自摘要及所有内嵌事务记录自摘要是否一致。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.snapshot_digest_hex == self.compute_self_digest_hex()
            && self
                .history
                .iter()
                .all(ModQuarantineDeltaTxRecord::verify_self_digest)
    }

    /// 校验快照 Schema 版本、策略合法性与自摘要完整性。
    ///
    /// # Errors
    ///
    /// 若 Schema 版本不匹配、策略非法或自摘要被篡改则返回错误。
    pub fn validate_integrity(&self) -> Result<(), ModQuarantineDeltaBridgeError> {
        if self.schema_version != MOD_QUARANTINE_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(ModQuarantineDeltaBridgeError::UnsupportedSchemaVersion {
                expected: MOD_QUARANTINE_DELTA_BRIDGE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        self.policy.validate()?;
        for rec in &self.history {
            let expected = rec.compute_tx_digest_hex();
            if rec.tx_digest_hex != expected {
                return Err(ModQuarantineDeltaBridgeError::TamperedSnapshot {
                    expected,
                    actual: rec.tx_digest_hex.clone(),
                });
            }
        }
        let expected = self.compute_self_digest_hex();
        if self.snapshot_digest_hex != expected {
            return Err(ModQuarantineDeltaBridgeError::TamperedSnapshot {
                expected,
                actual: self.snapshot_digest_hex.clone(),
            });
        }
        Ok(())
    }

    /// 序列化为规范 LF 换行 RON 并写入复用缓冲区（先清空 `out`）。
    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        write_snapshot_ron(self, out);
    }

    /// 序列化为规范 LF 换行 RON 字符串。
    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(2048);
        self.to_canonical_ron_into(&mut out);
        out
    }

    /// 从严格规范 RON 字符串反序列化并校验 Schema 版本与自摘要。
    ///
    /// # Errors
    ///
    /// 若超限、存在未知字段/重复键/浮点字面量/尾随垃圾、Schema 不匹配或自摘要被篡改则返回错误。
    pub fn from_ron_str(raw: &str) -> Result<Self, ModQuarantineDeltaBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(ModQuarantineDeltaBridgeError::ParseError {
                format: "RON",
                message: format!(
                    "payload size {} exceeds max {} bytes",
                    raw.len(),
                    MAX_SERIALIZED_BYTES
                ),
            });
        }
        let mut parser = RonParser::new(raw);
        let snap = parser.parse_snapshot()?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(ModQuarantineDeltaBridgeError::ParseError {
                format: "RON",
                message: format!("unexpected trailing tokens at byte {}", parser.pos),
            });
        }
        snap.validate_integrity()?;
        Ok(snap)
    }

    /// 序列化为严格确定性 JSON 并写入复用缓冲区（先清空 `out`）。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        writer.write_snapshot(self);
    }

    /// 序列化为严格确定性 JSON 字符串。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(2048);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从严格确定性 JSON 字符串反序列化并校验 Schema 版本与自摘要。
    ///
    /// # Errors
    ///
    /// 若超限、存在未知字段/重复键/浮点字面量/尾随垃圾、Schema 不匹配或自摘要被篡改则返回错误。
    pub fn from_json_str(raw: &str) -> Result<Self, ModQuarantineDeltaBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(ModQuarantineDeltaBridgeError::ParseError {
                format: "JSON",
                message: format!(
                    "payload size {} exceeds max {} bytes",
                    raw.len(),
                    MAX_SERIALIZED_BYTES
                ),
            });
        }
        let mut parser = JsonParser::new(raw);
        let snap = parser.parse_snapshot()?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(ModQuarantineDeltaBridgeError::ParseError {
                format: "JSON",
                message: format!("unexpected trailing tokens at byte {}", parser.pos),
            });
        }
        snap.validate_integrity()?;
        Ok(snap)
    }
}

#[derive(Debug, Clone)]
struct LocalRollbackEntry {
    tx_id: u64,
    patch_id: String,
    rollback_plan: ModQuarantineDeltaRollbackPlan,
    prev_patch_id: Option<String>,
    prev_store_sequence: Option<u64>,
    prev_payload_blake3_hex: Option<String>,
    prev_content_blake3_hex: Option<String>,
}

#[derive(Debug, Clone)]
struct PieHostSnapshot {
    active_asset: ModQuarantineSnapshot,
    active_store: ModQuarantineBaselineSnapshot,
    active_patch_id: Option<String>,
    active_store_sequence: Option<u64>,
    active_payload_blake3_hex: Option<String>,
    active_content_blake3_hex: Option<String>,
    policy: ModQuarantineDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_diag_seq: u64,
    next_event_seq: u64,
    history: Vec<ModQuarantineDeltaTxRecord>,
    diagnostics: Vec<ModQuarantineDeltaRuntimeDiagnostic>,
    events: Vec<ModQuarantineDeltaRuntimeEvent>,
    rollback_stack: Vec<LocalRollbackEntry>,
    state_digest_blake3: [u8; 32],
}

/// Mod 隔离区增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct ModQuarantineDeltaPatchRuntimeBridge {
    baseline_asset: ModQuarantineSnapshot,
    baseline_store: ModQuarantineBaselineSnapshot,
    active_asset: ModQuarantineSnapshot,
    active_store: ModQuarantineBaselineSnapshot,
    active_patch_id: Option<String>,
    active_store_sequence: Option<u64>,
    active_payload_blake3_hex: Option<String>,
    active_content_blake3_hex: Option<String>,
    policy: ModQuarantineDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_diag_seq: u64,
    next_event_seq: u64,
    history: Vec<ModQuarantineDeltaTxRecord>,
    diagnostics: Vec<ModQuarantineDeltaRuntimeDiagnostic>,
    events: Vec<ModQuarantineDeltaRuntimeEvent>,
    rollback_stack: Vec<LocalRollbackEntry>,
    pie_snapshot: Option<Box<PieHostSnapshot>>,
    state_digest_blake3: [u8; 32],
}

impl ModQuarantineDeltaPatchRuntimeBridge {
    /// 以资产层基线快照与运行时策略构造桥接器（自动推导对应持久化基线快照）。
    ///
    /// # Errors
    ///
    /// 当策略非法或资产基线完整性校验失败时返回错误。
    pub fn new(
        baseline: ModQuarantineSnapshot,
        policy: ModQuarantineDeltaRuntimePolicy,
    ) -> Result<Self, ModQuarantineDeltaBridgeError> {
        policy.validate()?;
        baseline.validate_integrity()?;
        let store_baseline = asset_snapshot_to_store_baseline(&baseline)?;
        Self::with_baseline_pair(baseline, store_baseline, policy)
    }

    /// 以显式配对的资产层与持久化层基线快照构造桥接器并校验二者语义一致。
    ///
    /// # Errors
    ///
    /// 当策略非法、任一基线校验失败或双基线内容不一致时返回错误。
    pub fn with_baseline_pair(
        baseline_asset: ModQuarantineSnapshot,
        baseline_store: ModQuarantineBaselineSnapshot,
        policy: ModQuarantineDeltaRuntimePolicy,
    ) -> Result<Self, ModQuarantineDeltaBridgeError> {
        policy.validate()?;
        baseline_asset.validate_integrity()?;
        baseline_store
            .validate()
            .map_err(|err| ModQuarantineDeltaBridgeError::BaselineMismatch(err.to_string()))?;
        let derived_store = asset_snapshot_to_store_baseline(&baseline_asset)?;
        if derived_store != baseline_store {
            return Err(ModQuarantineDeltaBridgeError::BaselineMismatch(
                String::from(
                    "asset ModQuarantineSnapshot and store ModQuarantineBaselineSnapshot diverge",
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
            state_digest_blake3: [0u8; 32],
        };
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    /// 推进确定性逻辑时钟（零墙钟依赖）。
    pub fn advance_logical_tick(&mut self, delta: u64) {
        self.logical_tick = self.logical_tick.saturating_add(delta);
        self.recompute_state_digest();
    }

    /// 读取当前确定性逻辑时钟。
    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    /// 读取当前运行时策略。
    #[must_use]
    pub const fn policy(&self) -> &ModQuarantineDeltaRuntimePolicy {
        &self.policy
    }

    /// 热更新运行时审批门禁与环形缓冲策略（超长缓冲会按新上限裁剪）。
    ///
    /// # Errors
    ///
    /// 若新策略环形缓冲上限为 `0` 则返回 [`ModQuarantineDeltaBridgeError::InvalidPolicy`]（零副作用）。
    pub fn set_policy(
        &mut self,
        policy: ModQuarantineDeltaRuntimePolicy,
    ) -> Result<(), ModQuarantineDeltaBridgeError> {
        policy.validate()?;
        self.policy = policy;
        trim_ring(&mut self.history, self.policy.max_history_len);
        trim_ring(&mut self.diagnostics, self.policy.max_diagnostics_len);
        trim_ring(&mut self.events, self.policy.max_events_len);
        trim_ring(&mut self.rollback_stack, self.policy.max_rollback_stack_len);
        self.record_event(
            ModQuarantineDeltaEventKind::PolicyUpdated,
            self.active_patch_id.clone(),
            self.active_store_sequence,
            None,
            format!(
                "updated runtime policy (audit_gate={})",
                self.policy.audit_gate_policy.as_str()
            ),
        );
        self.recompute_state_digest();
        Ok(())
    }

    /// 读取当前激活的资产层隔离区快照。
    #[must_use]
    pub const fn active_asset_snapshot(&self) -> &ModQuarantineSnapshot {
        &self.active_asset
    }

    /// 读取当前激活的持久化层隔离区基线快照。
    #[must_use]
    pub const fn active_store_baseline(&self) -> &ModQuarantineBaselineSnapshot {
        &self.active_store
    }

    /// 读取初始基线资产快照。
    #[must_use]
    pub const fn initial_asset_baseline(&self) -> &ModQuarantineSnapshot {
        &self.baseline_asset
    }

    /// 判断指定 Mod 当前是否处于激活隔离状态。
    #[must_use]
    pub fn is_mod_quarantined(&self, mod_id: &ModId) -> bool {
        self.active_asset.is_mod_quarantined(mod_id)
    }

    /// 判断指定 Mod 当前是否被封禁规则阻断加载。
    #[must_use]
    pub fn is_mod_blocked(&self, mod_id: &ModId) -> bool {
        self.active_asset.is_mod_blocked(mod_id)
    }

    /// 返回当前所有处于激活隔离状态的 Mod ID 有序集合。
    #[must_use]
    pub fn active_quarantined_mod_ids(&self) -> BTreeSet<ModId> {
        self.active_asset
            .quarantine_entries
            .values()
            .filter(|entry| {
                matches!(
                    entry.status,
                    ModQuarantineStatus::Active | ModQuarantineStatus::EscalatedToBlocklist
                )
            })
            .map(|entry| entry.mod_id.clone())
            .collect()
    }

    /// 返回当前所有处于 `BlockLoad` / `HardRevoke` 状态的 `ModId` 作用域封禁目标有序集合。
    #[must_use]
    pub fn active_blocked_mod_ids(&self) -> BTreeSet<String> {
        self.active_asset
            .blocklist_entries
            .values()
            .filter(|rule| {
                rule.scope == ModBlocklistScope::ModId
                    && matches!(
                        rule.enforcement,
                        ModBlocklistEnforcement::BlockLoad | ModBlocklistEnforcement::HardRevoke
                    )
            })
            .map(|rule| rule.target_value.clone())
            .collect()
    }

    /// 读取当前已激活的补丁 ID。
    #[must_use]
    pub fn active_patch_id(&self) -> Option<&str> {
        self.active_patch_id.as_deref()
    }

    /// 读取当前已激活的持久化存储序号。
    #[must_use]
    pub const fn active_store_sequence(&self) -> Option<u64> {
        self.active_store_sequence
    }

    /// 读取当前已激活持久化补丁的载荷 BLAKE3 摘要。
    #[must_use]
    pub fn active_payload_blake3_hex(&self) -> Option<&str> {
        self.active_payload_blake3_hex.as_deref()
    }

    /// 读取当前已激活持久化补丁的内容 BLAKE3 摘要。
    #[must_use]
    pub fn active_content_blake3_hex(&self) -> Option<&str> {
        self.active_content_blake3_hex.as_deref()
    }

    /// 读取历史事务记录切片。
    #[must_use]
    pub fn history(&self) -> &[ModQuarantineDeltaTxRecord] {
        &self.history
    }

    /// 读取运行时诊断条目切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[ModQuarantineDeltaRuntimeDiagnostic] {
        &self.diagnostics
    }

    /// 读取运行时审计事件切片。
    #[must_use]
    pub fn events(&self) -> &[ModQuarantineDeltaRuntimeEvent] {
        &self.events
    }

    /// 读取本地逆补丁回滚栈深度。
    #[must_use]
    pub fn rollback_depth(&self) -> usize {
        self.rollback_stack.len()
    }

    /// 当前是否处于 PIE 隔离会话中。
    #[must_use]
    pub const fn is_in_pie_session(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    /// 显式进入 PIE 会话，捕获宿主完整快照并返回进入前的运行时状态摘要。
    ///
    /// # Errors
    ///
    /// 若已处于 PIE 会话中则返回 [`ModQuarantineDeltaBridgeError::PieSessionStateError`]。
    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], ModQuarantineDeltaBridgeError> {
        if self.is_in_pie_session() {
            return Err(ModQuarantineDeltaBridgeError::PieSessionStateError(
                String::from("PIE session is already active"),
            ));
        }
        let pre_hash = self.state_digest_blake3;
        self.capture_pie_snapshot();
        self.record_event(
            ModQuarantineDeltaEventKind::PieEntered,
            self.active_patch_id.clone(),
            self.active_store_sequence,
            None,
            String::from("entered PIE isolation session"),
        );
        self.recompute_state_digest();
        Ok(pre_hash)
    }

    /// 显式退出 PIE 会话，逐比特恢复宿主进入 PIE 前的完整状态并返回恢复后的摘要。
    ///
    /// # Errors
    ///
    /// 若当前不在 PIE 会话中则返回 [`ModQuarantineDeltaBridgeError::PieSessionStateError`]。
    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], ModQuarantineDeltaBridgeError> {
        if !self.is_in_pie_session() {
            return Err(ModQuarantineDeltaBridgeError::PieSessionStateError(
                String::from("no active PIE session to exit"),
            ));
        }
        self.restore_pie_snapshot();
        Ok(self.state_digest_blake3)
    }

    /// 读取当前运行时状态域分离 BLAKE3 摘要（原始 32 字节）。
    #[must_use]
    pub const fn runtime_state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest_blake3
    }

    /// 读取当前运行时状态域分离 BLAKE3 摘要（小写 64 字符十六进制）。
    #[must_use]
    pub fn runtime_state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    /// 生成只读状态摘要。
    #[must_use]
    pub fn status_summary(&self) -> ModQuarantineDeltaStatusSummary {
        let audit = self.active_asset.audit_summary();
        ModQuarantineDeltaStatusSummary {
            workspace_id: self.active_asset.workspace_id.clone(),
            revision: self.active_asset.revision,
            policy_epoch: self.active_asset.policy_epoch,
            total_quarantine_entries: audit.total_quarantine_entries,
            active_quarantine_entries: audit.active_quarantine_entries,
            locked_quarantine_entries: audit.locked_quarantine_entries,
            total_blocklist_rules: audit.total_blocklist_rules,
            permanent_blocklist_rules: audit.permanent_blocklist_rules,
            protected_rule_count: audit.protected_rule_count,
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

    /// 捕获带域分离自摘要的运行时诊断快照。
    #[must_use]
    pub fn capture_runtime_snapshot(&self) -> ModQuarantineDeltaRuntimeSnapshot {
        let audit = self.active_asset.audit_summary();
        let mut snap = ModQuarantineDeltaRuntimeSnapshot {
            schema_version: MOD_QUARANTINE_DELTA_BRIDGE_SCHEMA_VERSION,
            workspace_id: self.active_asset.workspace_id.clone(),
            revision: self.active_asset.revision,
            policy_epoch: self.active_asset.policy_epoch,
            total_quarantine_entries: audit.total_quarantine_entries,
            active_quarantine_entries: audit.active_quarantine_entries,
            locked_quarantine_entries: audit.locked_quarantine_entries,
            total_blocklist_rules: audit.total_blocklist_rules,
            permanent_blocklist_rules: audit.permanent_blocklist_rules,
            protected_rule_count: audit.protected_rule_count,
            active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
            active_patch_id: self.active_patch_id.clone(),
            active_store_sequence: self.active_store_sequence,
            active_payload_blake3_hex: self.active_payload_blake3_hex.clone(),
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            in_pie_session: self.is_in_pie_session(),
            logical_tick: self.logical_tick,
            rollback_stack_depth: u32::try_from(self.rollback_stack.len()).unwrap_or(u32::MAX),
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

    /// 无副作用预览资产层增量补丁（Dry-Run）。
    ///
    /// # Errors
    ///
    /// 当补丁双层摘要损坏时返回 [`ModQuarantineDeltaBridgeError::DigestMismatch`]。
    pub fn preview_asset_patch(
        &self,
        patch: &ModQuarantineDeltaPatch,
    ) -> Result<ModQuarantineDeltaPreviewOutcome, ModQuarantineDeltaBridgeError> {
        let gate_decision = self.evaluate_asset_patch_gate(patch)?;
        let opts = self.policy.to_asset_preflight_options();
        let asset_diagnostics =
            preflight_mod_quarantine_delta_with_options(&self.active_asset, patch, &opts);
        let would_be_no_op = patch.stats.total_operations == 0;

        let (asset_verification, projected_snapshot) =
            if gate_decision.is_allowed() && asset_diagnostics.passed {
                match verify_mod_quarantine_delta_with_options(&self.active_asset, patch, &opts) {
                    Ok(verification) => {
                        let applied = apply_mod_quarantine_delta_cloned_with_options(
                            &self.active_asset,
                            patch,
                            &opts,
                        )
                        .ok()
                        .map(|o| o.applied_snapshot);
                        (Some(verification), applied)
                    }
                    Err(_) => (None, None),
                }
            } else {
                (None, None)
            };

        let projected_audit = projected_snapshot
            .as_ref()
            .map(ModQuarantineSnapshot::audit_summary);
        Ok(ModQuarantineDeltaPreviewOutcome {
            gate_decision,
            would_be_no_op,
            stats: patch.stats,
            asset_diagnostics: Some(asset_diagnostics),
            asset_verification,
            projected_snapshot_digest_hex: projected_snapshot
                .as_ref()
                .map(ModQuarantineSnapshot::snapshot_digest_hex),
            projected_active_quarantine_count: projected_audit.map(|a| a.active_quarantine_entries),
            projected_blocklist_rule_count: projected_audit.map(|a| a.total_blocklist_rules),
            projected_policy_epoch: projected_snapshot.as_ref().map(|s| s.policy_epoch),
        })
    }

    /// 无副作用预览目标隔离区快照（自动从当前激活状态规划增量补丁）。
    ///
    /// # Errors
    ///
    /// 当目标快照非法或无法规划补丁时返回错误。
    pub fn preview_target_snapshot(
        &self,
        target: &ModQuarantineSnapshot,
    ) -> Result<ModQuarantineDeltaPreviewOutcome, ModQuarantineDeltaBridgeError> {
        let patch = plan_mod_quarantine_delta(&self.active_asset, target)?;
        self.preview_asset_patch(&patch)
    }

    /// 无副作用预览持久化存储补丁快照（Dry-Run）。
    ///
    /// # Errors
    ///
    /// 当持久化快照双层 BLAKE3 摘要不匹配时返回 [`ModQuarantineDeltaBridgeError::DigestMismatch`]。
    pub fn preview_store_snapshot(
        &self,
        store_snapshot: &ModQuarantineDeltaPatchSnapshot,
    ) -> Result<ModQuarantineDeltaPreviewOutcome, ModQuarantineDeltaBridgeError> {
        let gate_decision = self.evaluate_store_snapshot_gate(store_snapshot)?;
        let would_be_no_op = store_snapshot.stats.total_changes == 0;
        let stats = store_stats_to_asset_stats(&store_snapshot.stats);

        let projected_asset = if gate_decision.is_allowed() {
            let apply_opts = self.policy.to_store_approval_options();
            store_snapshot
                .apply_to_baseline(&self.baseline_store, &apply_opts)
                .ok()
                .and_then(|s| store_baseline_to_asset_snapshot(&s).ok())
        } else {
            None
        };

        let projected_audit = projected_asset
            .as_ref()
            .map(ModQuarantineSnapshot::audit_summary);
        Ok(ModQuarantineDeltaPreviewOutcome {
            gate_decision,
            would_be_no_op,
            stats,
            asset_diagnostics: None,
            asset_verification: None,
            projected_snapshot_digest_hex: projected_asset
                .as_ref()
                .map(ModQuarantineSnapshot::snapshot_digest_hex),
            projected_active_quarantine_count: projected_audit.map(|a| a.active_quarantine_entries),
            projected_blocklist_rule_count: projected_audit.map(|a| a.total_blocklist_rules),
            projected_policy_epoch: projected_asset.as_ref().map(|s| s.policy_epoch),
        })
    }

    /// 按 `Strict` 或 `SafeRecover` 模式从持久化存储加载初始运行态。
    ///
    /// # Errors
    ///
    /// 在 `Strict` 模式下遇到损坏、双层摘要失配或门禁拒绝时直接返回错误（零副作用）。
    pub fn load_from_store(
        &mut self,
        store: &ModQuarantineDeltaPatchStore,
        mode: ModQuarantineDeltaStoreLoadMode,
    ) -> Result<ModQuarantineDeltaStoreLoadOutcome, ModQuarantineDeltaBridgeError> {
        match mode {
            ModQuarantineDeltaStoreLoadMode::Strict => self.load_from_store_strict(store),
            ModQuarantineDeltaStoreLoadMode::SafeRecover => {
                self.load_from_store_safe_recover(store)
            }
        }
    }

    fn load_from_store_strict(
        &mut self,
        store: &ModQuarantineDeltaPatchStore,
    ) -> Result<ModQuarantineDeltaStoreLoadOutcome, ModQuarantineDeltaBridgeError> {
        let maybe_snap =
            store
                .load_active()
                .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                    operation: "load_active",
                    message: err.to_string(),
                })?;

        let Some(store_snap) = maybe_snap else {
            self.activate_clean_baseline();
            self.record_diagnostic(
                ModQuarantineDeltaDiagnosticSeverity::Info,
                ModQuarantineDeltaRuntimeDiagnosticCode::StoreEmptyBaseline,
                self.baseline_asset.workspace_id.clone(),
                String::from("store has no active snapshot; staying on clean baseline"),
            );
            self.record_event(
                ModQuarantineDeltaEventKind::LoadedBaselineEmptyStore,
                None,
                None,
                None,
                String::from("strict load on empty store stayed on baseline"),
            );
            self.recompute_state_digest();
            return Ok(ModQuarantineDeltaStoreLoadOutcome {
                mode: ModQuarantineDeltaStoreLoadMode::Strict,
                loaded_snapshot_seq: None,
                loaded_patch_id: None,
                recovery_source: None,
                degraded_to_baseline: false,
                quarantined_count: 0,
                cleaned_temp_files: 0,
                gate_decision: None,
                active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
            });
        };

        let gate = self.evaluate_store_snapshot_gate(&store_snap)?;
        ensure_gate_allowed(&gate)?;

        let apply_opts = self.policy.to_store_approval_options();
        let next_store = store_snap
            .apply_to_baseline(&self.baseline_store, &apply_opts)
            .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                operation: "apply_to_baseline",
                message: err.to_string(),
            })?;
        let next_asset = store_baseline_to_asset_snapshot(&next_store)?;

        let seq = store_snap.sequence;
        let patch_id = store_snap.patch_id.clone();
        let payload_hex = store_snap.payload_blake3_hex.clone();
        let content_hex = store_snap.content_blake3_hex.clone();

        self.active_asset = next_asset;
        self.active_store = next_store;
        self.active_patch_id = Some(patch_id.clone());
        self.active_store_sequence = Some(seq);
        self.active_payload_blake3_hex = Some(payload_hex);
        self.active_content_blake3_hex = Some(content_hex);
        self.rollback_stack.clear();

        self.record_event(
            ModQuarantineDeltaEventKind::LoadedFromStore,
            Some(patch_id.clone()),
            Some(seq),
            None,
            format!("strictly loaded store snapshot seq={seq} patch_id={patch_id}"),
        );
        self.recompute_state_digest();

        Ok(ModQuarantineDeltaStoreLoadOutcome {
            mode: ModQuarantineDeltaStoreLoadMode::Strict,
            loaded_snapshot_seq: Some(seq),
            loaded_patch_id: Some(patch_id),
            recovery_source: Some(ModQuarantineDeltaPatchRecoverySource::Active),
            degraded_to_baseline: false,
            quarantined_count: 0,
            cleaned_temp_files: 0,
            gate_decision: Some(gate),
            active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
        })
    }

    fn load_from_store_safe_recover(
        &mut self,
        store: &ModQuarantineDeltaPatchStore,
    ) -> Result<ModQuarantineDeltaStoreLoadOutcome, ModQuarantineDeltaBridgeError> {
        let safe_outcome = match store.load_active_safe() {
            Ok(outcome) => outcome,
            Err(err) => {
                self.activate_clean_baseline();
                self.record_diagnostic(
                    ModQuarantineDeltaDiagnosticSeverity::Warning,
                    ModQuarantineDeltaRuntimeDiagnosticCode::StoreDegradedToBaseline,
                    self.baseline_asset.workspace_id.clone(),
                    format!("safe_recover store error ({err}); degraded to clean baseline"),
                );
                self.record_event(
                    ModQuarantineDeltaEventKind::DegradedToBaseline,
                    None,
                    None,
                    None,
                    format!("store safe_recover error degraded to baseline: {err}"),
                );
                self.recompute_state_digest();
                return Ok(ModQuarantineDeltaStoreLoadOutcome {
                    mode: ModQuarantineDeltaStoreLoadMode::SafeRecover,
                    loaded_snapshot_seq: None,
                    loaded_patch_id: None,
                    recovery_source: None,
                    degraded_to_baseline: true,
                    quarantined_count: 0,
                    cleaned_temp_files: 0,
                    gate_decision: None,
                    active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
                });
            }
        };

        let quarantined_count = safe_outcome.recovery.quarantined_files.len();
        let cleaned_temp_files = safe_outcome.recovery.removed_temp_files.len();
        let had_recovery = safe_outcome.recovery.had_recovery_actions();

        let Some(store_snap) = safe_outcome.snapshot else {
            self.activate_clean_baseline();
            let degraded = quarantined_count > 0;
            if degraded {
                self.record_diagnostic(
                    ModQuarantineDeltaDiagnosticSeverity::Warning,
                    ModQuarantineDeltaRuntimeDiagnosticCode::StoreDegradedToBaseline,
                    self.baseline_asset.workspace_id.clone(),
                    format!(
                        "all store snapshots corrupted (quarantined={quarantined_count}); degraded to clean baseline"
                    ),
                );
                self.record_event(
                    ModQuarantineDeltaEventKind::DegradedToBaseline,
                    None,
                    None,
                    None,
                    format!(
                        "safe_recover quarantined {quarantined_count} corrupt file(s) and degraded to clean baseline"
                    ),
                );
            } else {
                self.record_diagnostic(
                    ModQuarantineDeltaDiagnosticSeverity::Info,
                    ModQuarantineDeltaRuntimeDiagnosticCode::StoreEmptyBaseline,
                    self.baseline_asset.workspace_id.clone(),
                    String::from("store has no active snapshot; staying on clean baseline"),
                );
                self.record_event(
                    ModQuarantineDeltaEventKind::LoadedBaselineEmptyStore,
                    None,
                    None,
                    None,
                    String::from("safe_recover on empty store stayed on baseline"),
                );
            }
            self.recompute_state_digest();
            return Ok(ModQuarantineDeltaStoreLoadOutcome {
                mode: ModQuarantineDeltaStoreLoadMode::SafeRecover,
                loaded_snapshot_seq: None,
                loaded_patch_id: None,
                recovery_source: safe_outcome.source,
                degraded_to_baseline: degraded,
                quarantined_count,
                cleaned_temp_files,
                gate_decision: None,
                active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
            });
        };

        let gate = match self.evaluate_store_snapshot_gate(&store_snap) {
            Ok(decision) => decision,
            Err(err) => {
                self.activate_clean_baseline();
                self.record_diagnostic(
                    ModQuarantineDeltaDiagnosticSeverity::Warning,
                    ModQuarantineDeltaRuntimeDiagnosticCode::StoreDegradedToBaseline,
                    store_snap.patch_id.clone(),
                    format!(
                        "safe_recover rejected snapshot '{}' ({err}); degraded to baseline",
                        store_snap.patch_id
                    ),
                );
                self.record_event(
                    ModQuarantineDeltaEventKind::DegradedToBaseline,
                    Some(store_snap.patch_id.clone()),
                    Some(store_snap.sequence),
                    None,
                    format!("safe_recover digest/validation failure degraded to baseline: {err}"),
                );
                self.recompute_state_digest();
                return Ok(ModQuarantineDeltaStoreLoadOutcome {
                    mode: ModQuarantineDeltaStoreLoadMode::SafeRecover,
                    loaded_snapshot_seq: None,
                    loaded_patch_id: None,
                    recovery_source: safe_outcome.source,
                    degraded_to_baseline: true,
                    quarantined_count,
                    cleaned_temp_files,
                    gate_decision: None,
                    active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
                });
            }
        };

        if !gate.is_allowed() {
            self.activate_clean_baseline();
            self.record_diagnostic(
                ModQuarantineDeltaDiagnosticSeverity::Warning,
                ModQuarantineDeltaRuntimeDiagnosticCode::StoreDegradedToBaseline,
                store_snap.patch_id.clone(),
                format!(
                    "safe_recover gate verdict={} for '{}'; degraded to clean baseline",
                    gate.verdict.as_str(),
                    store_snap.patch_id
                ),
            );
            self.record_event(
                ModQuarantineDeltaEventKind::DegradedToBaseline,
                Some(store_snap.patch_id.clone()),
                Some(store_snap.sequence),
                None,
                format!(
                    "safe_recover gate rejected ({}) and degraded to baseline",
                    gate.reasons.join("; ")
                ),
            );
            self.recompute_state_digest();
            return Ok(ModQuarantineDeltaStoreLoadOutcome {
                mode: ModQuarantineDeltaStoreLoadMode::SafeRecover,
                loaded_snapshot_seq: None,
                loaded_patch_id: None,
                recovery_source: safe_outcome.source,
                degraded_to_baseline: true,
                quarantined_count,
                cleaned_temp_files,
                gate_decision: Some(gate),
                active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
            });
        }

        let apply_opts = self.policy.to_store_approval_options();
        let next_store = match store_snap.apply_to_baseline(&self.baseline_store, &apply_opts) {
            Ok(s) => s,
            Err(err) => {
                self.activate_clean_baseline();
                self.record_diagnostic(
                    ModQuarantineDeltaDiagnosticSeverity::Warning,
                    ModQuarantineDeltaRuntimeDiagnosticCode::StoreDegradedToBaseline,
                    store_snap.patch_id.clone(),
                    format!(
                        "safe_recover apply_to_baseline failed ({err}); degraded to clean baseline"
                    ),
                );
                self.record_event(
                    ModQuarantineDeltaEventKind::DegradedToBaseline,
                    Some(store_snap.patch_id.clone()),
                    Some(store_snap.sequence),
                    None,
                    format!("safe_recover apply failed and degraded to baseline: {err}"),
                );
                self.recompute_state_digest();
                return Ok(ModQuarantineDeltaStoreLoadOutcome {
                    mode: ModQuarantineDeltaStoreLoadMode::SafeRecover,
                    loaded_snapshot_seq: None,
                    loaded_patch_id: None,
                    recovery_source: safe_outcome.source,
                    degraded_to_baseline: true,
                    quarantined_count,
                    cleaned_temp_files,
                    gate_decision: Some(gate),
                    active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
                });
            }
        };

        let next_asset = match store_baseline_to_asset_snapshot(&next_store) {
            Ok(a) => a,
            Err(err) => {
                self.activate_clean_baseline();
                self.record_diagnostic(
                    ModQuarantineDeltaDiagnosticSeverity::Warning,
                    ModQuarantineDeltaRuntimeDiagnosticCode::StoreDegradedToBaseline,
                    store_snap.patch_id.clone(),
                    format!(
                        "safe_recover baseline conversion failed ({err}); degraded to baseline"
                    ),
                );
                self.record_event(
                    ModQuarantineDeltaEventKind::DegradedToBaseline,
                    Some(store_snap.patch_id.clone()),
                    Some(store_snap.sequence),
                    None,
                    format!("safe_recover conversion failed and degraded to baseline: {err}"),
                );
                self.recompute_state_digest();
                return Ok(ModQuarantineDeltaStoreLoadOutcome {
                    mode: ModQuarantineDeltaStoreLoadMode::SafeRecover,
                    loaded_snapshot_seq: None,
                    loaded_patch_id: None,
                    recovery_source: safe_outcome.source,
                    degraded_to_baseline: true,
                    quarantined_count,
                    cleaned_temp_files,
                    gate_decision: Some(gate),
                    active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
                });
            }
        };

        let seq = store_snap.sequence;
        let patch_id = store_snap.patch_id.clone();
        self.active_asset = next_asset;
        self.active_store = next_store;
        self.active_patch_id = Some(patch_id.clone());
        self.active_store_sequence = Some(seq);
        self.active_payload_blake3_hex = Some(store_snap.payload_blake3_hex.clone());
        self.active_content_blake3_hex = Some(store_snap.content_blake3_hex.clone());
        self.rollback_stack.clear();

        if had_recovery {
            self.record_diagnostic(
                ModQuarantineDeltaDiagnosticSeverity::Warning,
                ModQuarantineDeltaRuntimeDiagnosticCode::StoreRecovered,
                patch_id.clone(),
                format!(
                    "recovered store snapshot seq={seq} (source={:?}, quarantined={quarantined_count}, cleaned_tmp={cleaned_temp_files})",
                    safe_outcome.source
                ),
            );
            self.record_event(
                ModQuarantineDeltaEventKind::RecoveredFromStore,
                Some(patch_id.clone()),
                Some(seq),
                None,
                format!(
                    "safe_recover restored snapshot seq={seq} from {:?}",
                    safe_outcome.source
                ),
            );
        } else {
            self.record_event(
                ModQuarantineDeltaEventKind::LoadedFromStore,
                Some(patch_id.clone()),
                Some(seq),
                None,
                format!("safe_recover loaded active snapshot seq={seq} patch_id={patch_id}"),
            );
        }
        self.recompute_state_digest();

        Ok(ModQuarantineDeltaStoreLoadOutcome {
            mode: ModQuarantineDeltaStoreLoadMode::SafeRecover,
            loaded_snapshot_seq: Some(seq),
            loaded_patch_id: Some(patch_id),
            recovery_source: safe_outcome.source,
            degraded_to_baseline: false,
            quarantined_count,
            cleaned_temp_files,
            gate_decision: Some(gate),
            active_snapshot_digest_hex: self.active_asset.snapshot_digest_hex(),
        })
    }

    /// 评估资产层增量补丁的双层摘要与安全审批门禁（纯只读、零副作用）。
    ///
    /// # Errors
    ///
    /// 当补丁的 `payload_digest_blake3`、`patch_digest_blake3` 或 `base_digest_blake3` 校验不匹配时返回 [`ModQuarantineDeltaBridgeError::DigestMismatch`]。
    pub fn evaluate_asset_patch_gate(
        &self,
        patch: &ModQuarantineDeltaPatch,
    ) -> Result<ModQuarantineDeltaGateDecision, ModQuarantineDeltaBridgeError> {
        let mut scratch = Vec::with_capacity(512);
        let expected_payload = patch.compute_payload_digest_blake3_into(&mut scratch);
        if expected_payload != patch.payload_digest_blake3 {
            return Err(ModQuarantineDeltaBridgeError::DigestMismatch {
                subject: "asset_patch.payload_digest_blake3",
                expected: hash_to_hex(&expected_payload),
                actual: patch.payload_digest_hex(),
            });
        }
        let expected_patch = patch.compute_patch_digest_blake3_into(&mut scratch);
        if expected_patch != patch.patch_digest_blake3 {
            return Err(ModQuarantineDeltaBridgeError::DigestMismatch {
                subject: "asset_patch.patch_digest_blake3",
                expected: hash_to_hex(&expected_patch),
                actual: patch.patch_digest_hex(),
            });
        }
        if patch.base_digest_blake3 != self.active_asset.snapshot_digest_blake3 {
            return Err(ModQuarantineDeltaBridgeError::DigestMismatch {
                subject: "asset_patch.base_digest_blake3",
                expected: self.active_asset.snapshot_digest_hex(),
                actual: hash_to_hex(&patch.base_digest_blake3),
            });
        }

        let mut reasons = Vec::new();
        let mut locked_entries_touched = BTreeSet::new();
        let mut permanent_rules_relaxed = BTreeSet::new();
        let mut core_mods_quarantined = BTreeSet::new();
        let mut protected_rule_policy_changes = BTreeSet::new();
        let mut blocked = false;
        let mut approval_required = false;

        if patch.workspace_id != self.active_asset.workspace_id {
            blocked = true;
            reasons.push(format!(
                "workspace_id mismatch: patch '{}' != active '{}'",
                patch.workspace_id, self.active_asset.workspace_id
            ));
        }

        if patch.stats.total_operations == 0 && !self.policy.allow_noop_patch {
            blocked = true;
            reasons.push(String::from("no-op patch rejected by runtime policy"));
        }

        let revision_regression = patch.target_revision <= self.active_asset.revision;
        if revision_regression && !self.policy.allow_revision_regression {
            approval_required = true;
            reasons.push(format!(
                "revision does not strictly advance (active={}, target={})",
                self.active_asset.revision, patch.target_revision
            ));
        }

        let policy_epoch_regression = patch.target_policy_epoch < self.active_asset.policy_epoch;
        if policy_epoch_regression && !self.policy.allow_policy_epoch_regression {
            approval_required = true;
            reasons.push(format!(
                "policy_epoch regresses (active={}, target={})",
                self.active_asset.policy_epoch, patch.target_policy_epoch
            ));
        }

        for delta in &patch.quarantine_deltas {
            let policy_locked = self
                .policy
                .protected_quarantine_entry_ids
                .contains(&delta.entry_id);
            match &delta.op {
                ModQuarantineEntryDeltaOp::Add { after } => {
                    if is_quarantine_entry_confining(after.status)
                        && self
                            .policy
                            .protected_core_mod_ids
                            .contains(after.mod_id.as_str())
                        && !self.policy.is_core_mod_approved(after.mod_id.as_str())
                    {
                        approval_required = true;
                        core_mods_quarantined.insert(after.mod_id.as_str().to_owned());
                        reasons.push(format!(
                            "core mod '{}' quarantine '{}' requires approval token",
                            after.mod_id.as_str(),
                            delta.entry_id
                        ));
                    }
                }
                ModQuarantineEntryDeltaOp::Update { before, after } => {
                    let is_locked = before.locked
                        || policy_locked
                        || self
                            .active_asset
                            .quarantine_entries
                            .get(&delta.entry_id)
                            .is_some_and(|e| e.locked);
                    if is_locked && !self.policy.is_locked_entry_approved(&delta.entry_id) {
                        approval_required = true;
                        locked_entries_touched.insert(delta.entry_id.clone());
                        reasons.push(format!(
                            "locked quarantine entry '{}' mutation/downgrade requires approval token",
                            delta.entry_id
                        ));
                    }
                    if is_quarantine_entry_confining(after.status)
                        && self
                            .policy
                            .protected_core_mod_ids
                            .contains(after.mod_id.as_str())
                        && !self.policy.is_core_mod_approved(after.mod_id.as_str())
                    {
                        approval_required = true;
                        core_mods_quarantined.insert(after.mod_id.as_str().to_owned());
                        reasons.push(format!(
                            "core mod '{}' quarantine update '{}' requires approval token",
                            after.mod_id.as_str(),
                            delta.entry_id
                        ));
                    }
                }
                ModQuarantineEntryDeltaOp::Remove { before } => {
                    let is_locked = before.locked
                        || policy_locked
                        || self
                            .active_asset
                            .quarantine_entries
                            .get(&delta.entry_id)
                            .is_some_and(|e| e.locked);
                    if is_locked && !self.policy.is_locked_entry_approved(&delta.entry_id) {
                        approval_required = true;
                        locked_entries_touched.insert(delta.entry_id.clone());
                        reasons.push(format!(
                            "locked quarantine entry '{}' removal requires approval token",
                            delta.entry_id
                        ));
                    }
                }
            }
        }

        for delta in &patch.blocklist_deltas {
            let is_protected = self
                .active_asset
                .protected_rule_ids
                .contains(&delta.rule_id)
                || self
                    .policy
                    .protected_blocklist_rule_ids
                    .contains(&delta.rule_id);
            match &delta.op {
                ModBlocklistEntryDeltaOp::Add { after } => {
                    if is_blocklist_rule_blocking_core_mod(
                        after.scope,
                        after.enforcement,
                        &after.target_value,
                        &self.policy.protected_core_mod_ids,
                    ) && !self.policy.is_core_mod_approved(&after.target_value)
                    {
                        approval_required = true;
                        core_mods_quarantined.insert(after.target_value.clone());
                        reasons.push(format!(
                            "core mod '{}' blocklist rule '{}' requires approval token",
                            after.target_value, delta.rule_id
                        ));
                    }
                }
                ModBlocklistEntryDeltaOp::Update { before, after } => {
                    let existing_permanent = before.permanent
                        || self
                            .active_asset
                            .blocklist_entries
                            .get(&delta.rule_id)
                            .is_some_and(|r| r.permanent);
                    let is_relaxation = after.enforcement.strictness_rank()
                        < before.enforcement.strictness_rank()
                        || (existing_permanent && !after.permanent);
                    if (existing_permanent || is_protected)
                        && is_relaxation
                        && !self.policy.is_permanent_rule_approved(&delta.rule_id)
                    {
                        approval_required = true;
                        permanent_rules_relaxed.insert(delta.rule_id.clone());
                        reasons.push(format!(
                            "permanent/protected blocklist rule '{}' relaxation requires approval token",
                            delta.rule_id
                        ));
                    }
                    if is_blocklist_rule_blocking_core_mod(
                        after.scope,
                        after.enforcement,
                        &after.target_value,
                        &self.policy.protected_core_mod_ids,
                    ) && !self.policy.is_core_mod_approved(&after.target_value)
                    {
                        approval_required = true;
                        core_mods_quarantined.insert(after.target_value.clone());
                        reasons.push(format!(
                            "core mod '{}' blocklist update '{}' requires approval token",
                            after.target_value, delta.rule_id
                        ));
                    }
                }
                ModBlocklistEntryDeltaOp::Remove { before } => {
                    let existing_permanent = before.permanent
                        || self
                            .active_asset
                            .blocklist_entries
                            .get(&delta.rule_id)
                            .is_some_and(|r| r.permanent);
                    if (existing_permanent || is_protected)
                        && !self.policy.is_permanent_rule_approved(&delta.rule_id)
                    {
                        approval_required = true;
                        permanent_rules_relaxed.insert(delta.rule_id.clone());
                        reasons.push(format!(
                            "permanent/protected blocklist rule '{}' removal requires approval token",
                            delta.rule_id
                        ));
                    }
                }
            }
        }

        if !patch.protected_rule_deltas.is_empty()
            && !self.policy.allow_protected_rule_policy_change
        {
            approval_required = true;
            for delta in &patch.protected_rule_deltas {
                protected_rule_policy_changes.insert(delta.rule_id.clone());
            }
            reasons.push(format!(
                "protected_rule_ids policy mutation ({} rule(s)) requires approval",
                patch.protected_rule_deltas.len()
            ));
        }

        let verdict = if blocked {
            ModQuarantineDeltaGateVerdict::Blocked
        } else if approval_required {
            ModQuarantineDeltaGateVerdict::ApprovalRequired
        } else {
            ModQuarantineDeltaGateVerdict::Allowed
        };

        Ok(ModQuarantineDeltaGateDecision {
            verdict,
            reasons,
            locked_entries_touched,
            permanent_rules_relaxed,
            core_mods_quarantined,
            protected_rule_policy_changes,
            revision_regression,
            policy_epoch_regression,
            audit_verdict: None,
        })
    }

    /// 评估持久化补丁快照的双层 BLAKE3 摘要与安全审批门禁（纯只读、零副作用）。
    ///
    /// # Errors
    ///
    /// 当持久化快照的 `payload_blake3_hex` 或 `content_blake3_hex` 与重算值不一致时返回 [`ModQuarantineDeltaBridgeError::DigestMismatch`]。
    pub fn evaluate_store_snapshot_gate(
        &self,
        store_snapshot: &ModQuarantineDeltaPatchSnapshot,
    ) -> Result<ModQuarantineDeltaGateDecision, ModQuarantineDeltaBridgeError> {
        let expected_payload = store_snapshot.compute_payload_blake3_hex().map_err(|err| {
            ModQuarantineDeltaBridgeError::StoreError {
                operation: "compute_payload_blake3_hex",
                message: err.to_string(),
            }
        })?;
        if expected_payload != store_snapshot.payload_blake3_hex {
            return Err(ModQuarantineDeltaBridgeError::DigestMismatch {
                subject: "store_snapshot.payload_blake3_hex",
                expected: expected_payload,
                actual: store_snapshot.payload_blake3_hex.clone(),
            });
        }
        let expected_content = store_snapshot.compute_content_blake3_hex().map_err(|err| {
            ModQuarantineDeltaBridgeError::StoreError {
                operation: "compute_content_blake3_hex",
                message: err.to_string(),
            }
        })?;
        if expected_content != store_snapshot.content_blake3_hex {
            return Err(ModQuarantineDeltaBridgeError::DigestMismatch {
                subject: "store_snapshot.content_blake3_hex",
                expected: expected_content,
                actual: store_snapshot.content_blake3_hex.clone(),
            });
        }

        let mut reasons = Vec::new();
        let mut locked_entries_touched = BTreeSet::new();
        let mut permanent_rules_relaxed = BTreeSet::new();
        let mut core_mods_quarantined = BTreeSet::new();
        let mut protected_rule_policy_changes = BTreeSet::new();
        let mut blocked = false;
        let mut approval_required = false;

        if let Err(err) = store_snapshot.validate() {
            blocked = true;
            reasons.push(format!("store snapshot validation failed: {err}"));
        }

        if store_snapshot.workspace_id != self.baseline_store.workspace_id {
            blocked = true;
            reasons.push(format!(
                "workspace_id mismatch: snapshot '{}' != baseline '{}'",
                store_snapshot.workspace_id, self.baseline_store.workspace_id
            ));
        }

        let baseline_digest = self.baseline_store.compute_digest_hex().map_err(|err| {
            ModQuarantineDeltaBridgeError::StoreError {
                operation: "baseline_compute_digest_hex",
                message: err.to_string(),
            }
        })?;
        if store_snapshot.base_snapshot_blake3_hex != baseline_digest {
            return Err(ModQuarantineDeltaBridgeError::DigestMismatch {
                subject: "store_snapshot.base_snapshot_blake3_hex",
                expected: baseline_digest,
                actual: store_snapshot.base_snapshot_blake3_hex.clone(),
            });
        }

        let audit_verdict = store_snapshot.preflight_audit.verdict;
        if !self
            .policy
            .audit_gate_policy
            .allows_audit_verdict(audit_verdict)
        {
            match audit_verdict {
                ModQuarantineDeltaPreflightVerdict::Blocked => {
                    blocked = true;
                    reasons.push(String::from(
                        "store preflight audit verdict is Blocked under current policy",
                    ));
                }
                ModQuarantineDeltaPreflightVerdict::Warning => {
                    approval_required = true;
                    reasons.push(String::from(
                        "store preflight audit verdict is Warning under StrictApprovedOnly policy",
                    ));
                }
                ModQuarantineDeltaPreflightVerdict::Approved => {}
            }
        }

        if store_snapshot.stats.total_changes == 0 && !self.policy.allow_noop_patch {
            blocked = true;
            reasons.push(String::from(
                "no-op store snapshot rejected by runtime policy",
            ));
        }

        let revision_regression = store_snapshot.target_revision <= self.baseline_store.revision;
        if revision_regression && !self.policy.allow_revision_regression {
            approval_required = true;
            reasons.push(format!(
                "store snapshot revision does not strictly advance (base={}, target={})",
                self.baseline_store.revision, store_snapshot.target_revision
            ));
        }

        let policy_epoch_regression =
            store_snapshot.target_policy_epoch < self.baseline_store.policy_epoch;
        if policy_epoch_regression && !self.policy.allow_policy_epoch_regression {
            approval_required = true;
            reasons.push(format!(
                "store snapshot policy_epoch regresses (base={}, target={})",
                self.baseline_store.policy_epoch, store_snapshot.target_policy_epoch
            ));
        }

        for (entry_id, change) in &store_snapshot.quarantine_deltas {
            let policy_locked = self
                .policy
                .protected_quarantine_entry_ids
                .contains(entry_id);
            let baseline_locked = self
                .baseline_store
                .quarantine_entries
                .get(entry_id)
                .is_some_and(|e| e.locked);
            match change.kind {
                ModQuarantineDeltaOpKind::Add => {
                    if let Some(after) = change.after.as_ref()
                        && is_store_quarantine_confining(after.status)
                        && self.policy.protected_core_mod_ids.contains(&after.mod_id)
                        && !self.policy.is_core_mod_approved(&after.mod_id)
                    {
                        approval_required = true;
                        core_mods_quarantined.insert(after.mod_id.clone());
                        reasons.push(format!(
                            "core mod '{}' quarantine '{}' requires approval token",
                            after.mod_id, entry_id
                        ));
                    }
                }
                ModQuarantineDeltaOpKind::Update => {
                    let is_locked = baseline_locked
                        || policy_locked
                        || change.before.as_ref().is_some_and(|b| b.locked);
                    if is_locked && !self.policy.is_locked_entry_approved(entry_id) {
                        approval_required = true;
                        locked_entries_touched.insert(entry_id.clone());
                        reasons.push(format!(
                            "locked quarantine entry '{}' mutation requires approval token",
                            entry_id
                        ));
                    }
                    if let Some(after) = change.after.as_ref()
                        && is_store_quarantine_confining(after.status)
                        && self.policy.protected_core_mod_ids.contains(&after.mod_id)
                        && !self.policy.is_core_mod_approved(&after.mod_id)
                    {
                        approval_required = true;
                        core_mods_quarantined.insert(after.mod_id.clone());
                        reasons.push(format!(
                            "core mod '{}' quarantine update '{}' requires approval token",
                            after.mod_id, entry_id
                        ));
                    }
                }
                ModQuarantineDeltaOpKind::Remove => {
                    let is_locked = baseline_locked
                        || policy_locked
                        || change.before.as_ref().is_some_and(|b| b.locked);
                    if is_locked && !self.policy.is_locked_entry_approved(entry_id) {
                        approval_required = true;
                        locked_entries_touched.insert(entry_id.clone());
                        reasons.push(format!(
                            "locked quarantine entry '{}' removal requires approval token",
                            entry_id
                        ));
                    }
                }
            }
        }

        for (rule_id, change) in &store_snapshot.blocklist_deltas {
            let is_protected = self.baseline_store.protected_rule_ids.contains(rule_id)
                || self.policy.protected_blocklist_rule_ids.contains(rule_id);
            let baseline_permanent = self
                .baseline_store
                .blocklist_entries
                .get(rule_id)
                .is_some_and(|r| r.permanent);
            match change.kind {
                ModQuarantineDeltaOpKind::Add => {
                    if let Some(after) = change.after.as_ref()
                        && after.scope == ModQuarantineDeltaBlocklistScope::ModId
                        && matches!(
                            after.enforcement,
                            ModQuarantineDeltaBlocklistEnforcement::BlockLoad
                                | ModQuarantineDeltaBlocklistEnforcement::HardRevoke
                        )
                        && self
                            .policy
                            .protected_core_mod_ids
                            .contains(&after.target_value)
                        && !self.policy.is_core_mod_approved(&after.target_value)
                    {
                        approval_required = true;
                        core_mods_quarantined.insert(after.target_value.clone());
                        reasons.push(format!(
                            "core mod '{}' blocklist rule '{}' requires approval token",
                            after.target_value, rule_id
                        ));
                    }
                }
                ModQuarantineDeltaOpKind::Update => {
                    let existing_permanent =
                        baseline_permanent || change.before.as_ref().is_some_and(|b| b.permanent);
                    if let (Some(before), Some(after)) =
                        (change.before.as_ref(), change.after.as_ref())
                    {
                        let is_relaxation = after.enforcement.strictness_rank()
                            < before.enforcement.strictness_rank()
                            || (existing_permanent && !after.permanent);
                        if (existing_permanent || is_protected)
                            && is_relaxation
                            && !self.policy.is_permanent_rule_approved(rule_id)
                        {
                            approval_required = true;
                            permanent_rules_relaxed.insert(rule_id.clone());
                            reasons.push(format!(
                                "permanent/protected blocklist rule '{}' relaxation requires approval token",
                                rule_id
                            ));
                        }
                        if after.scope == ModQuarantineDeltaBlocklistScope::ModId
                            && matches!(
                                after.enforcement,
                                ModQuarantineDeltaBlocklistEnforcement::BlockLoad
                                    | ModQuarantineDeltaBlocklistEnforcement::HardRevoke
                            )
                            && self
                                .policy
                                .protected_core_mod_ids
                                .contains(&after.target_value)
                            && !self.policy.is_core_mod_approved(&after.target_value)
                        {
                            approval_required = true;
                            core_mods_quarantined.insert(after.target_value.clone());
                            reasons.push(format!(
                                "core mod '{}' blocklist update '{}' requires approval token",
                                after.target_value, rule_id
                            ));
                        }
                    }
                }
                ModQuarantineDeltaOpKind::Remove => {
                    let existing_permanent =
                        baseline_permanent || change.before.as_ref().is_some_and(|b| b.permanent);
                    if (existing_permanent || is_protected)
                        && !self.policy.is_permanent_rule_approved(rule_id)
                    {
                        approval_required = true;
                        permanent_rules_relaxed.insert(rule_id.clone());
                        reasons.push(format!(
                            "permanent/protected blocklist rule '{}' removal requires approval token",
                            rule_id
                        ));
                    }
                }
            }
        }

        if !store_snapshot.protected_rule_deltas.is_empty()
            && !self.policy.allow_protected_rule_policy_change
        {
            approval_required = true;
            for rule_id in store_snapshot.protected_rule_deltas.keys() {
                protected_rule_policy_changes.insert(rule_id.clone());
            }
            reasons.push(format!(
                "protected_rule_ids policy mutation ({} rule(s)) requires approval",
                store_snapshot.protected_rule_deltas.len()
            ));
        }

        let verdict = if blocked {
            ModQuarantineDeltaGateVerdict::Blocked
        } else if approval_required {
            ModQuarantineDeltaGateVerdict::ApprovalRequired
        } else {
            ModQuarantineDeltaGateVerdict::Allowed
        };

        Ok(ModQuarantineDeltaGateDecision {
            verdict,
            reasons,
            locked_entries_touched,
            permanent_rules_relaxed,
            core_mods_quarantined,
            protected_rule_policy_changes,
            revision_regression,
            policy_epoch_regression,
            audit_verdict: Some(audit_verdict),
        })
    }

    /// 事务化热应用资产层增量补丁，并可选同步原子写入持久化存储（所有拒绝/故障路径严格零副作用）。
    ///
    /// # Errors
    ///
    /// 当 PIE 禁写盘、摘要失配、审批门禁拦截、故障注入或持久化失败时返回 [`ModQuarantineDeltaBridgeError`]（零副作用）。
    pub fn apply_asset_patch(
        &mut self,
        patch: &ModQuarantineDeltaPatch,
        persist_req: Option<&ModQuarantineDeltaPersistRequest<'_>>,
        fault: ModQuarantineDeltaHotSwapFault,
    ) -> Result<ModQuarantineDeltaHotSwapOutcome, ModQuarantineDeltaBridgeError> {
        if persist_req.is_some()
            && self.is_in_pie_session()
            && self.policy.block_persistence_during_pie
        {
            return Err(ModQuarantineDeltaBridgeError::PiePersistenceBlocked);
        }

        let gate = self.evaluate_asset_patch_gate(patch)?;
        ensure_gate_allowed(&gate)?;

        if matches!(fault, ModQuarantineDeltaHotSwapFault::BeforeApply) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "before_apply",
                message: String::from("injected BeforeApply fault before staging delta apply"),
            });
        }

        let patch_label = persist_req
            .map(|r| r.patch_id.to_owned())
            .unwrap_or_else(|| format!("asset-quarantine-delta-r{}", patch.target_revision));
        let pre_digest = self.active_asset.snapshot_digest_hex();

        if patch.stats.total_operations == 0 {
            if matches!(
                fault,
                ModQuarantineDeltaHotSwapFault::AfterApplyBeforePersist
            ) {
                return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                    stage: "after_apply_before_persist",
                    message: String::from("injected AfterApplyBeforePersist fault on no-op patch"),
                });
            }
            if matches!(fault, ModQuarantineDeltaHotSwapFault::BeforeCommit) {
                return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                    stage: "before_commit",
                    message: String::from("injected BeforeCommit fault on no-op patch"),
                });
            }
            let tx = self.build_tx_record(
                patch_label.clone(),
                self.active_store_sequence,
                ModQuarantineDeltaTxStatus::NoOp,
                pre_digest.clone(),
                pre_digest.clone(),
                Some(patch.patch_digest_hex()),
                self.active_payload_blake3_hex.clone(),
                self.active_content_blake3_hex.clone(),
                false,
                0,
                String::from("no-op asset mod quarantine delta patch"),
            );
            let tx_id = tx.tx_id;
            self.push_history(tx.clone());
            self.record_event(
                ModQuarantineDeltaEventKind::HotSwapNoOp,
                Some(patch_label),
                self.active_store_sequence,
                Some(tx_id),
                String::from("skipped no-op mod quarantine delta patch"),
            );
            self.recompute_state_digest();
            return Ok(ModQuarantineDeltaHotSwapOutcome {
                tx,
                gate_decision: gate,
                asset_verification: None,
                rollback_plan_digest_hex: None,
                active_snapshot_digest_hex: pre_digest,
            });
        }

        let opts = self.policy.to_asset_preflight_options();
        let verification =
            verify_mod_quarantine_delta_with_options(&self.active_asset, patch, &opts)?;
        let apply_outcome =
            apply_mod_quarantine_delta_cloned_with_options(&self.active_asset, patch, &opts)?;
        let next_asset = apply_outcome.applied_snapshot;
        let next_store = asset_snapshot_to_store_baseline(&next_asset)?;

        if matches!(
            fault,
            ModQuarantineDeltaHotSwapFault::AfterApplyBeforePersist
        ) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "after_apply_before_persist",
                message: String::from(
                    "injected AfterApplyBeforePersist fault after staging delta apply",
                ),
            });
        }

        if matches!(fault, ModQuarantineDeltaHotSwapFault::BeforeCommit) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "before_commit",
                message: String::from("injected BeforeCommit fault before memory/store commit"),
            });
        }

        let (persisted_to_store, store_seq, payload_hex, content_hex) =
            if let Some(req) = persist_req {
                let store_snap = ModQuarantineDeltaPatchSnapshot::from_baselines(
                    req.patch_id,
                    req.sequence,
                    req.author,
                    req.reason,
                    self.active_content_blake3_hex.clone(),
                    &self.baseline_store,
                    &next_store,
                    req.approval_notes.clone(),
                )
                .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                    operation: "build_store_snapshot_from_baselines",
                    message: err.to_string(),
                })?;
                let store_fault = match fault {
                    ModQuarantineDeltaHotSwapFault::DuringStorePersist(f) => f,
                    _ => ModQuarantineDeltaPatchFaultInjection::None,
                };
                let save_report = req
                    .store
                    .save_snapshot_with_fault(&store_snap, store_fault)
                    .map_err(|err| {
                        if store_fault != ModQuarantineDeltaPatchFaultInjection::None {
                            ModQuarantineDeltaBridgeError::FaultInjected {
                                stage: "store_persist",
                                message: err.to_string(),
                            }
                        } else {
                            ModQuarantineDeltaBridgeError::StoreError {
                                operation: "save_snapshot_with_fault",
                                message: err.to_string(),
                            }
                        }
                    })?;
                (
                    true,
                    Some(save_report.saved_sequence),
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

        let post_digest = next_asset.snapshot_digest_hex();
        let rollback_digest = apply_outcome.rollback_plan.rollback_digest_hex();
        let prev_patch_id = self.active_patch_id.clone();
        let prev_store_sequence = self.active_store_sequence;
        let prev_payload_hex = self.active_payload_blake3_hex.clone();
        let prev_content_hex = self.active_content_blake3_hex.clone();

        let tx_status = if persisted_to_store {
            ModQuarantineDeltaTxStatus::Committed
        } else {
            ModQuarantineDeltaTxStatus::CommittedInMemoryOnly
        };
        let tx = self.build_tx_record(
            patch_label.clone(),
            store_seq,
            tx_status,
            pre_digest,
            post_digest.clone(),
            Some(patch.patch_digest_hex()),
            payload_hex.clone(),
            content_hex.clone(),
            persisted_to_store,
            patch.stats.total_operations,
            format!(
                "applied asset mod quarantine delta patch (rev {} -> {}, ops={})",
                patch.base_revision, patch.target_revision, patch.stats.total_operations
            ),
        );
        let tx_id = tx.tx_id;

        self.active_asset = next_asset;
        self.active_store = next_store;
        self.active_patch_id = Some(patch_label.clone());
        self.active_store_sequence = store_seq;
        self.active_payload_blake3_hex = payload_hex;
        self.active_content_blake3_hex = content_hex;
        self.push_rollback_entry(LocalRollbackEntry {
            tx_id,
            patch_id: patch_label.clone(),
            rollback_plan: apply_outcome.rollback_plan,
            prev_patch_id,
            prev_store_sequence,
            prev_payload_blake3_hex: prev_payload_hex,
            prev_content_blake3_hex: prev_content_hex,
        });
        self.push_history(tx.clone());
        self.record_diagnostic(
            ModQuarantineDeltaDiagnosticSeverity::Info,
            ModQuarantineDeltaRuntimeDiagnosticCode::HotSwapCommitted,
            patch_label.clone(),
            format!(
                "committed asset patch '{}' (persisted={persisted_to_store}, ops={})",
                patch_label, patch.stats.total_operations
            ),
        );
        self.record_event(
            ModQuarantineDeltaEventKind::HotSwappedFromAssetPatch,
            Some(patch_label),
            store_seq,
            Some(tx_id),
            format!(
                "hot-swapped mod quarantine state to rev={} (persisted={persisted_to_store})",
                self.active_asset.revision
            ),
        );
        self.recompute_state_digest();

        Ok(ModQuarantineDeltaHotSwapOutcome {
            tx,
            gate_decision: gate,
            asset_verification: Some(verification),
            rollback_plan_digest_hex: Some(rollback_digest),
            active_snapshot_digest_hex: post_digest,
        })
    }

    /// 自动从当前激活状态规划增量补丁并热切换至目标隔离区快照。
    ///
    /// # Errors
    ///
    /// 当目标快照非法、补丁规划失败或 `apply_asset_patch` 拒绝时返回错误（零副作用）。
    pub fn hot_swap_to_target_snapshot(
        &mut self,
        target: &ModQuarantineSnapshot,
        persist_req: Option<&ModQuarantineDeltaPersistRequest<'_>>,
        fault: ModQuarantineDeltaHotSwapFault,
    ) -> Result<ModQuarantineDeltaHotSwapOutcome, ModQuarantineDeltaBridgeError> {
        let patch = plan_mod_quarantine_delta(&self.active_asset, target)?;
        self.apply_asset_patch(&patch, persist_req, fault)
    }

    /// 事务化热应用持久化补丁快照，并可选同步落盘至 `persist_store`（所有拒绝/故障路径严格零副作用）。
    ///
    /// # Errors
    ///
    /// 当 PIE 禁写盘、双层摘要失配、审批门禁拦截、故障注入或写盘失败时返回错误（零副作用）。
    pub fn apply_store_snapshot(
        &mut self,
        store_snapshot: &ModQuarantineDeltaPatchSnapshot,
        persist_store: Option<&ModQuarantineDeltaPatchStore>,
        fault: ModQuarantineDeltaHotSwapFault,
    ) -> Result<ModQuarantineDeltaHotSwapOutcome, ModQuarantineDeltaBridgeError> {
        if persist_store.is_some()
            && self.is_in_pie_session()
            && self.policy.block_persistence_during_pie
        {
            return Err(ModQuarantineDeltaBridgeError::PiePersistenceBlocked);
        }

        let gate = self.evaluate_store_snapshot_gate(store_snapshot)?;
        ensure_gate_allowed(&gate)?;

        if matches!(fault, ModQuarantineDeltaHotSwapFault::BeforeApply) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "before_apply",
                message: String::from("injected BeforeApply fault before store snapshot apply"),
            });
        }

        let apply_opts = self.policy.to_store_approval_options();
        let next_store = store_snapshot
            .apply_to_baseline(&self.baseline_store, &apply_opts)
            .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                operation: "apply_to_baseline",
                message: err.to_string(),
            })?;
        let next_asset = store_baseline_to_asset_snapshot(&next_store)?;

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let post_digest = next_asset.snapshot_digest_hex();
        let synthetic_patch = plan_mod_quarantine_delta(&self.active_asset, &next_asset)?;
        let rollback_plan =
            unbound_engine_assets::mod_quarantine_delta_patch::build_mod_quarantine_rollback_plan(
                &self.active_asset,
                &next_asset,
            )?;

        if matches!(
            fault,
            ModQuarantineDeltaHotSwapFault::AfterApplyBeforePersist
        ) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "after_apply_before_persist",
                message: String::from(
                    "injected AfterApplyBeforePersist fault after staging store snapshot",
                ),
            });
        }

        if matches!(fault, ModQuarantineDeltaHotSwapFault::BeforeCommit) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "before_commit",
                message: String::from("injected BeforeCommit fault before memory/store commit"),
            });
        }

        let persisted_to_store = if let Some(store) = persist_store {
            let store_fault = match fault {
                ModQuarantineDeltaHotSwapFault::DuringStorePersist(f) => f,
                _ => ModQuarantineDeltaPatchFaultInjection::None,
            };
            store
                .save_snapshot_with_fault(store_snapshot, store_fault)
                .map_err(|err| {
                    if store_fault != ModQuarantineDeltaPatchFaultInjection::None {
                        ModQuarantineDeltaBridgeError::FaultInjected {
                            stage: "store_persist",
                            message: err.to_string(),
                        }
                    } else {
                        ModQuarantineDeltaBridgeError::StoreError {
                            operation: "save_snapshot_with_fault",
                            message: err.to_string(),
                        }
                    }
                })?;
            true
        } else {
            false
        };

        let patch_id = store_snapshot.patch_id.clone();
        let store_seq = Some(store_snapshot.sequence);
        let payload_hex = Some(store_snapshot.payload_blake3_hex.clone());
        let content_hex = Some(store_snapshot.content_blake3_hex.clone());
        let rollback_digest = rollback_plan.rollback_digest_hex();
        let total_ops = u32::try_from(store_snapshot.stats.total_changes).unwrap_or(u32::MAX);

        let prev_patch_id = self.active_patch_id.clone();
        let prev_store_sequence = self.active_store_sequence;
        let prev_payload_hex = self.active_payload_blake3_hex.clone();
        let prev_content_hex = self.active_content_blake3_hex.clone();

        let tx_status = if total_ops == 0 {
            ModQuarantineDeltaTxStatus::NoOp
        } else if persisted_to_store {
            ModQuarantineDeltaTxStatus::Committed
        } else {
            ModQuarantineDeltaTxStatus::CommittedInMemoryOnly
        };
        let tx = self.build_tx_record(
            patch_id.clone(),
            store_seq,
            tx_status,
            pre_digest,
            post_digest.clone(),
            Some(synthetic_patch.patch_digest_hex()),
            payload_hex.clone(),
            content_hex.clone(),
            persisted_to_store,
            total_ops,
            format!(
                "applied store snapshot '{}' seq={} (changes={total_ops})",
                patch_id, store_snapshot.sequence
            ),
        );
        let tx_id = tx.tx_id;

        self.active_asset = next_asset;
        self.active_store = next_store;
        self.active_patch_id = Some(patch_id.clone());
        self.active_store_sequence = store_seq;
        self.active_payload_blake3_hex = payload_hex;
        self.active_content_blake3_hex = content_hex;
        self.push_rollback_entry(LocalRollbackEntry {
            tx_id,
            patch_id: patch_id.clone(),
            rollback_plan,
            prev_patch_id,
            prev_store_sequence,
            prev_payload_blake3_hex: prev_payload_hex,
            prev_content_blake3_hex: prev_content_hex,
        });
        self.push_history(tx.clone());
        self.record_diagnostic(
            ModQuarantineDeltaDiagnosticSeverity::Info,
            ModQuarantineDeltaRuntimeDiagnosticCode::HotSwapCommitted,
            patch_id.clone(),
            format!(
                "committed store snapshot '{}' seq={} (persisted={persisted_to_store})",
                patch_id, store_snapshot.sequence
            ),
        );
        self.record_event(
            ModQuarantineDeltaEventKind::HotSwappedFromStoreSnapshot,
            Some(patch_id),
            store_seq,
            Some(tx_id),
            format!(
                "hot-swapped from store snapshot seq={} (persisted={persisted_to_store})",
                store_snapshot.sequence
            ),
        );
        self.recompute_state_digest();

        Ok(ModQuarantineDeltaHotSwapOutcome {
            tx,
            gate_decision: gate,
            asset_verification: None,
            rollback_plan_digest_hex: Some(rollback_digest),
            active_snapshot_digest_hex: post_digest,
        })
    }

    /// 弹出本地逆补丁栈顶并原子回滚上一次热切换事务（可选同步落盘，所有失败路径零副作用）。
    ///
    /// # Errors
    ///
    /// 当回滚栈为空、PIE 禁写盘、故障注入或持久化失败时返回错误（零副作用）。
    pub fn rollback_last_transaction(
        &mut self,
        persist_req: Option<&ModQuarantineDeltaPersistRequest<'_>>,
        fault: ModQuarantineDeltaHotSwapFault,
    ) -> Result<ModQuarantineDeltaRollbackOutcome, ModQuarantineDeltaBridgeError> {
        if persist_req.is_some()
            && self.is_in_pie_session()
            && self.policy.block_persistence_during_pie
        {
            return Err(ModQuarantineDeltaBridgeError::PiePersistenceBlocked);
        }

        let Some(entry) = self.rollback_stack.last().cloned() else {
            return Err(ModQuarantineDeltaBridgeError::EmptyRollbackStack);
        };

        if matches!(fault, ModQuarantineDeltaHotSwapFault::BeforeApply) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "before_apply",
                message: String::from("injected BeforeApply fault before local rollback"),
            });
        }

        let (restored_asset, _verification) =
            apply_mod_quarantine_delta_rollback_cloned(&self.active_asset, &entry.rollback_plan)?;
        let restored_store = asset_snapshot_to_store_baseline(&restored_asset)?;

        if matches!(
            fault,
            ModQuarantineDeltaHotSwapFault::AfterApplyBeforePersist
        ) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "after_apply_before_persist",
                message: String::from(
                    "injected AfterApplyBeforePersist fault after staging local rollback",
                ),
            });
        }

        if matches!(fault, ModQuarantineDeltaHotSwapFault::BeforeCommit) {
            return Err(ModQuarantineDeltaBridgeError::FaultInjected {
                stage: "before_commit",
                message: String::from("injected BeforeCommit fault before local rollback commit"),
            });
        }

        let (persisted_to_store, next_patch_id, next_seq, next_payload_hex, next_content_hex) =
            if let Some(req) = persist_req {
                let store_snap = ModQuarantineDeltaPatchSnapshot::from_baselines(
                    req.patch_id,
                    req.sequence,
                    req.author,
                    req.reason,
                    self.active_content_blake3_hex.clone(),
                    &self.baseline_store,
                    &restored_store,
                    req.approval_notes.clone(),
                )
                .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                    operation: "build_rollback_store_snapshot",
                    message: err.to_string(),
                })?;
                let store_fault = match fault {
                    ModQuarantineDeltaHotSwapFault::DuringStorePersist(f) => f,
                    _ => ModQuarantineDeltaPatchFaultInjection::None,
                };
                let save_report = req
                    .store
                    .save_snapshot_with_fault(&store_snap, store_fault)
                    .map_err(|err| {
                        if store_fault != ModQuarantineDeltaPatchFaultInjection::None {
                            ModQuarantineDeltaBridgeError::FaultInjected {
                                stage: "store_persist",
                                message: err.to_string(),
                            }
                        } else {
                            ModQuarantineDeltaBridgeError::StoreError {
                                operation: "save_snapshot_with_fault",
                                message: err.to_string(),
                            }
                        }
                    })?;
                (
                    true,
                    Some(req.patch_id.to_owned()),
                    Some(save_report.saved_sequence),
                    Some(save_report.payload_blake3_hex),
                    Some(save_report.content_blake3_hex),
                )
            } else {
                (
                    false,
                    entry.prev_patch_id.clone(),
                    entry.prev_store_sequence,
                    entry.prev_payload_blake3_hex.clone(),
                    entry.prev_content_blake3_hex.clone(),
                )
            };

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let post_digest = restored_asset.snapshot_digest_hex();
        let label = next_patch_id
            .clone()
            .unwrap_or_else(|| format!("rollback-tx-{}", entry.tx_id));

        self.rollback_stack.pop();
        self.active_asset = restored_asset;
        self.active_store = restored_store;
        self.active_patch_id = next_patch_id.clone();
        self.active_store_sequence = next_seq;
        self.active_payload_blake3_hex = next_payload_hex.clone();
        self.active_content_blake3_hex = next_content_hex.clone();

        let tx = self.build_tx_record(
            label.clone(),
            next_seq,
            ModQuarantineDeltaTxStatus::RolledBack,
            pre_digest,
            post_digest.clone(),
            Some(entry.rollback_plan.inverse_patch.patch_digest_hex()),
            next_payload_hex,
            next_content_hex,
            persisted_to_store,
            entry.rollback_plan.inverse_patch.stats.total_operations,
            format!(
                "rolled back local tx={} patch='{}' to rev={}",
                entry.tx_id, entry.patch_id, self.active_asset.revision
            ),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            ModQuarantineDeltaDiagnosticSeverity::Info,
            ModQuarantineDeltaRuntimeDiagnosticCode::RollbackCompleted,
            label.clone(),
            format!(
                "local rollback completed to rev={}",
                self.active_asset.revision
            ),
        );
        self.record_event(
            ModQuarantineDeltaEventKind::RolledBackLocal,
            next_patch_id.clone(),
            next_seq,
            Some(tx_id),
            format!(
                "rolled back local tx={} patch='{}'",
                entry.tx_id, entry.patch_id
            ),
        );
        self.recompute_state_digest();

        Ok(ModQuarantineDeltaRollbackOutcome {
            tx,
            target_store_sequence: next_seq,
            target_patch_id: next_patch_id,
            restored_snapshot_digest_hex: post_digest,
            store_rollback_report: None,
        })
    }

    /// 按持久化历史 `sequence` 确定性回滚并同步刷新运行态（PIE 期间禁写盘，失败路径零副作用）。
    ///
    /// # Errors
    ///
    /// 当 PIE 禁写盘、目标序号不存在、校验失败或写盘失败时返回错误（零副作用）。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &ModQuarantineDeltaPatchStore,
        target_sequence: u64,
        rollback_patch_id: &str,
        author: &str,
        reason: &str,
    ) -> Result<ModQuarantineDeltaRollbackOutcome, ModQuarantineDeltaBridgeError> {
        if self.is_in_pie_session() && self.policy.block_persistence_during_pie {
            return Err(ModQuarantineDeltaBridgeError::PiePersistenceBlocked);
        }

        let Some(historical) = store
            .load_history_sequence(target_sequence)
            .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                operation: "load_history_sequence",
                message: err.to_string(),
            })?
        else {
            return Err(ModQuarantineDeltaBridgeError::StoreError {
                operation: "load_history_sequence",
                message: format!("history sequence {target_sequence} not found"),
            });
        };

        let restored_store = historical
            .apply_to_baseline(
                &self.baseline_store,
                &ModQuarantineDeltaApprovalOptions::allow_all(),
            )
            .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                operation: "apply_historical_to_baseline",
                message: err.to_string(),
            })?;
        let restored_asset = store_baseline_to_asset_snapshot(&restored_store)?;

        let report = store
            .rollback_to_sequence(target_sequence, rollback_patch_id, author, reason)
            .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                operation: "rollback_to_sequence",
                message: err.to_string(),
            })?;

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let post_digest = restored_asset.snapshot_digest_hex();
        let new_seq = report.new_sequence;
        let new_patch_id = report.snapshot.patch_id.clone();
        let new_payload_hex = report.snapshot.payload_blake3_hex.clone();
        let new_content_hex = report.snapshot.content_blake3_hex.clone();
        let total_ops = u32::try_from(report.snapshot.stats.total_changes).unwrap_or(u32::MAX);

        self.active_asset = restored_asset;
        self.active_store = restored_store;
        self.active_patch_id = Some(new_patch_id.clone());
        self.active_store_sequence = Some(new_seq);
        self.active_payload_blake3_hex = Some(new_payload_hex.clone());
        self.active_content_blake3_hex = Some(new_content_hex.clone());
        self.rollback_stack.clear();

        let tx = self.build_tx_record(
            new_patch_id.clone(),
            Some(new_seq),
            ModQuarantineDeltaTxStatus::RolledBack,
            pre_digest,
            post_digest.clone(),
            None,
            Some(new_payload_hex),
            Some(new_content_hex),
            true,
            total_ops,
            format!(
                "rolled back store to sequence={target_sequence} as new_seq={new_seq} patch='{new_patch_id}'"
            ),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            ModQuarantineDeltaDiagnosticSeverity::Info,
            ModQuarantineDeltaRuntimeDiagnosticCode::RollbackCompleted,
            new_patch_id.clone(),
            format!("store rollback to sequence={target_sequence} committed at seq={new_seq}"),
        );
        self.record_event(
            ModQuarantineDeltaEventKind::RolledBackToStoreSequence,
            Some(new_patch_id.clone()),
            Some(new_seq),
            Some(tx_id),
            format!("rolled back store to sequence={target_sequence} -> new_seq={new_seq}"),
        );
        self.recompute_state_digest();

        Ok(ModQuarantineDeltaRollbackOutcome {
            tx,
            target_store_sequence: Some(target_sequence),
            target_patch_id: Some(report.restored_from_patch_id.clone()),
            restored_snapshot_digest_hex: post_digest,
            store_rollback_report: Some(report),
        })
    }

    /// 按持久化历史 `patch_id` 确定性回滚并同步刷新运行态（PIE 期间禁写盘，失败路径零副作用）。
    ///
    /// # Errors
    ///
    /// 当 PIE 禁写盘、目标 `patch_id` 不存在、校验失败或写盘失败时返回错误（零副作用）。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &ModQuarantineDeltaPatchStore,
        target_patch_id: &str,
        rollback_patch_id: &str,
        author: &str,
        reason: &str,
    ) -> Result<ModQuarantineDeltaRollbackOutcome, ModQuarantineDeltaBridgeError> {
        if self.is_in_pie_session() && self.policy.block_persistence_during_pie {
            return Err(ModQuarantineDeltaBridgeError::PiePersistenceBlocked);
        }

        let Some(historical) = store.load_by_patch_id(target_patch_id).map_err(|err| {
            ModQuarantineDeltaBridgeError::StoreError {
                operation: "load_by_patch_id",
                message: err.to_string(),
            }
        })?
        else {
            return Err(ModQuarantineDeltaBridgeError::StoreError {
                operation: "load_by_patch_id",
                message: format!("history patch_id '{target_patch_id}' not found"),
            });
        };

        let restored_store = historical
            .apply_to_baseline(
                &self.baseline_store,
                &ModQuarantineDeltaApprovalOptions::allow_all(),
            )
            .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                operation: "apply_historical_to_baseline",
                message: err.to_string(),
            })?;
        let restored_asset = store_baseline_to_asset_snapshot(&restored_store)?;

        let report = store
            .rollback_to_patch_id(target_patch_id, rollback_patch_id, author, reason)
            .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                operation: "rollback_to_patch_id",
                message: err.to_string(),
            })?;

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let post_digest = restored_asset.snapshot_digest_hex();
        let new_seq = report.new_sequence;
        let restored_from_seq = report.restored_from_sequence;
        let new_patch_id = report.snapshot.patch_id.clone();
        let new_payload_hex = report.snapshot.payload_blake3_hex.clone();
        let new_content_hex = report.snapshot.content_blake3_hex.clone();
        let total_ops = u32::try_from(report.snapshot.stats.total_changes).unwrap_or(u32::MAX);

        self.active_asset = restored_asset;
        self.active_store = restored_store;
        self.active_patch_id = Some(new_patch_id.clone());
        self.active_store_sequence = Some(new_seq);
        self.active_payload_blake3_hex = Some(new_payload_hex.clone());
        self.active_content_blake3_hex = Some(new_content_hex.clone());
        self.rollback_stack.clear();

        let tx = self.build_tx_record(
            new_patch_id.clone(),
            Some(new_seq),
            ModQuarantineDeltaTxStatus::RolledBack,
            pre_digest,
            post_digest.clone(),
            None,
            Some(new_payload_hex),
            Some(new_content_hex),
            true,
            total_ops,
            format!(
                "rolled back store to patch_id='{target_patch_id}' (seq={restored_from_seq}) as new_seq={new_seq}"
            ),
        );
        let tx_id = tx.tx_id;
        self.push_history(tx.clone());
        self.record_diagnostic(
            ModQuarantineDeltaDiagnosticSeverity::Info,
            ModQuarantineDeltaRuntimeDiagnosticCode::RollbackCompleted,
            new_patch_id.clone(),
            format!("store rollback to patch_id='{target_patch_id}' committed at seq={new_seq}"),
        );
        self.record_event(
            ModQuarantineDeltaEventKind::RolledBackToStorePatchId,
            Some(new_patch_id.clone()),
            Some(new_seq),
            Some(tx_id),
            format!("rolled back store to patch_id='{target_patch_id}' -> new_seq={new_seq}"),
        );
        self.recompute_state_digest();

        Ok(ModQuarantineDeltaRollbackOutcome {
            tx,
            target_store_sequence: Some(restored_from_seq),
            target_patch_id: Some(target_patch_id.to_owned()),
            restored_snapshot_digest_hex: post_digest,
            store_rollback_report: Some(report),
        })
    }

    /// 确定性重放持久化历史链（可选截止到 `up_to_sequence`）并同步刷新内存运行态。
    ///
    /// # Errors
    ///
    /// 当历史链损坏、审批选项拒绝或快照转换失败时返回错误（零副作用）。
    pub fn replay_store_history(
        &mut self,
        store: &ModQuarantineDeltaPatchStore,
        up_to_sequence: Option<u64>,
    ) -> Result<ModQuarantineDeltaReplayOutcome, ModQuarantineDeltaBridgeError> {
        let replay = store
            .replay_history_onto_baseline(
                &self.baseline_store,
                up_to_sequence,
                &self.policy.to_store_approval_options(),
            )
            .map_err(|err| ModQuarantineDeltaBridgeError::StoreError {
                operation: "replay_history_onto_baseline",
                message: err.to_string(),
            })?;
        let replayed_asset = store_baseline_to_asset_snapshot(&replay.resulting_snapshot)?;

        let pre_digest = self.active_asset.snapshot_digest_hex();
        let post_digest = replayed_asset.snapshot_digest_hex();
        let last_seq = replay.applied_sequences.last().copied();
        let last_patch_id = replay.applied_patch_ids.last().cloned();
        let replayed_count = replay.applied_sequences.len();
        let final_revision = replay.final_revision;

        self.active_asset = replayed_asset;
        self.active_store = replay.resulting_snapshot.clone();
        self.active_patch_id = last_patch_id.clone();
        self.active_store_sequence = last_seq;
        self.active_payload_blake3_hex = None;
        self.active_content_blake3_hex = Some(replay.resulting_digest_hex.clone());
        self.rollback_stack.clear();

        let label = last_patch_id
            .clone()
            .unwrap_or_else(|| String::from("replay-baseline"));
        let tx = self.build_tx_record(
            label.clone(),
            last_seq,
            ModQuarantineDeltaTxStatus::CommittedInMemoryOnly,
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
            ModQuarantineDeltaDiagnosticSeverity::Info,
            ModQuarantineDeltaRuntimeDiagnosticCode::HistoryReplayed,
            label,
            format!("replayed {replayed_count} patch(es) to revision {final_revision}"),
        );
        self.record_event(
            ModQuarantineDeltaEventKind::ReplayedStoreHistory,
            last_patch_id,
            last_seq,
            Some(tx_id),
            format!("replayed {replayed_count} store history patch(es)"),
        );
        self.recompute_state_digest();

        Ok(ModQuarantineDeltaReplayOutcome {
            tx,
            store_replay_report: replay,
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

    #[expect(clippy::too_many_arguments)]
    fn build_tx_record(
        &mut self,
        patch_id: String,
        store_sequence: Option<u64>,
        status: ModQuarantineDeltaTxStatus,
        pre_snapshot_digest_hex: String,
        post_snapshot_digest_hex: String,
        patch_digest_hex: Option<String>,
        payload_blake3_hex: Option<String>,
        content_blake3_hex: Option<String>,
        persisted_to_store: bool,
        total_operations: u32,
        summary: String,
    ) -> ModQuarantineDeltaTxRecord {
        let tx_id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        let mut rec = ModQuarantineDeltaTxRecord {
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
            total_operations,
            summary,
            tx_digest_hex: String::new(),
        };
        rec.tx_digest_hex = rec.compute_tx_digest_hex();
        rec
    }

    fn push_history(&mut self, record: ModQuarantineDeltaTxRecord) {
        self.history.push(record);
        trim_ring(&mut self.history, self.policy.max_history_len);
    }

    fn push_rollback_entry(&mut self, entry: LocalRollbackEntry) {
        self.rollback_stack.push(entry);
        trim_ring(&mut self.rollback_stack, self.policy.max_rollback_stack_len);
    }

    fn record_diagnostic(
        &mut self,
        severity: ModQuarantineDeltaDiagnosticSeverity,
        code: ModQuarantineDeltaRuntimeDiagnosticCode,
        target_id: String,
        message: String,
    ) {
        let seq = self.next_diag_seq;
        self.next_diag_seq = self.next_diag_seq.saturating_add(1);
        self.diagnostics.push(ModQuarantineDeltaRuntimeDiagnostic {
            seq,
            logical_tick: self.logical_tick,
            severity,
            code,
            target_id,
            message,
        });
        trim_ring(&mut self.diagnostics, self.policy.max_diagnostics_len);
    }

    fn record_event(
        &mut self,
        kind: ModQuarantineDeltaEventKind,
        patch_id: Option<String>,
        store_sequence: Option<u64>,
        tx_id: Option<u64>,
        details: String,
    ) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.events.push(ModQuarantineDeltaRuntimeEvent {
            seq,
            logical_tick: self.logical_tick,
            kind,
            patch_id,
            store_sequence,
            tx_id,
            details,
        });
        trim_ring(&mut self.events, self.policy.max_events_len);
    }

    fn recompute_state_digest(&mut self) {
        let mut h = Blake3Hasher::new();
        h.write_bytes(MOD_QUARANTINE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        h.write_bytes(&self.active_asset.snapshot_digest_blake3);
        hash_opt_str(&mut h, self.active_patch_id.as_deref());
        hash_opt_u64(&mut h, self.active_store_sequence);
        hash_opt_str(&mut h, self.active_payload_blake3_hex.as_deref());
        hash_opt_str(&mut h, self.active_content_blake3_hex.as_deref());
        hash_policy(&mut h, &self.policy);
        hash_u64(&mut h, self.logical_tick);
        hash_u64(&mut h, self.next_tx_id);
        hash_u64(&mut h, self.next_diag_seq);
        hash_u64(&mut h, self.next_event_seq);
        hash_bool(&mut h, self.pie_snapshot.is_some());
        hash_usize(&mut h, self.history.len());
        for rec in &self.history {
            hash_tx_record(&mut h, rec);
        }
        hash_usize(&mut h, self.diagnostics.len());
        for diag in &self.diagnostics {
            hash_diagnostic(&mut h, diag);
        }
        hash_usize(&mut h, self.events.len());
        for ev in &self.events {
            hash_event(&mut h, ev);
        }
        hash_usize(&mut h, self.rollback_stack.len());
        for entry in &self.rollback_stack {
            hash_u64(&mut h, entry.tx_id);
            hash_str(&mut h, &entry.patch_id);
            h.write_bytes(&entry.rollback_plan.rollback_digest_blake3);
        }
        self.state_digest_blake3 = h.finalize();
    }
}

impl PieParticipant for ModQuarantineDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        MOD_QUARANTINE_DELTA_BRIDGE_PARTICIPANT_NAME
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
                ModQuarantineDeltaEventKind::PieReset,
                self.active_patch_id.clone(),
                self.active_store_sequence,
                None,
                String::from("reset PIE sandbox mod quarantine state to captured host snapshot"),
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
// 内部门禁、转换与哈希辅助函数
// ============================================================================

fn ensure_gate_allowed(
    decision: &ModQuarantineDeltaGateDecision,
) -> Result<(), ModQuarantineDeltaBridgeError> {
    match decision.verdict {
        ModQuarantineDeltaGateVerdict::Allowed => Ok(()),
        ModQuarantineDeltaGateVerdict::ApprovalRequired => Err(
            ModQuarantineDeltaBridgeError::ApprovalRequired(Box::new(decision.clone())),
        ),
        ModQuarantineDeltaGateVerdict::Blocked => Err(ModQuarantineDeltaBridgeError::GateBlocked(
            Box::new(decision.clone()),
        )),
    }
}

const fn is_quarantine_entry_confining(status: ModQuarantineStatus) -> bool {
    !matches!(status, ModQuarantineStatus::Released)
}

const fn is_store_quarantine_confining(status: ModQuarantineDeltaStatus) -> bool {
    !matches!(status, ModQuarantineDeltaStatus::Released)
}

fn is_blocklist_rule_blocking_core_mod(
    scope: ModBlocklistScope,
    enforcement: ModBlocklistEnforcement,
    target_value: &str,
    core_mods: &BTreeSet<String>,
) -> bool {
    scope == ModBlocklistScope::ModId
        && matches!(
            enforcement,
            ModBlocklistEnforcement::BlockLoad | ModBlocklistEnforcement::HardRevoke
        )
        && core_mods.contains(target_value)
}

fn trim_ring<T>(buf: &mut Vec<T>, max_len: usize) {
    if buf.len() > max_len {
        let excess = buf.len() - max_len;
        buf.drain(0..excess);
    }
}

fn store_stats_to_asset_stats(
    stats: &unbound_engine_persist::mod_quarantine_delta_patch_store::ModQuarantineDeltaPatchStats,
) -> ModQuarantineDeltaStats {
    ModQuarantineDeltaStats {
        policy_epoch_changed: stats.policy_epoch_changed,
        quarantine_added: u32::try_from(stats.quarantine_added).unwrap_or(u32::MAX),
        quarantine_updated: u32::try_from(stats.quarantine_updated).unwrap_or(u32::MAX),
        quarantine_removed: u32::try_from(stats.quarantine_removed).unwrap_or(u32::MAX),
        blocklist_added: u32::try_from(stats.blocklist_added).unwrap_or(u32::MAX),
        blocklist_updated: u32::try_from(stats.blocklist_updated).unwrap_or(u32::MAX),
        blocklist_removed: u32::try_from(stats.blocklist_removed).unwrap_or(u32::MAX),
        protected_rules_added: u32::try_from(stats.protected_rules_added).unwrap_or(u32::MAX),
        protected_rules_removed: u32::try_from(stats.protected_rules_removed).unwrap_or(u32::MAX),
        total_operations: u32::try_from(stats.total_changes).unwrap_or(u32::MAX),
    }
}

fn asset_snapshot_to_store_baseline(
    snapshot: &ModQuarantineSnapshot,
) -> Result<ModQuarantineBaselineSnapshot, ModQuarantineDeltaBridgeError> {
    let mut quarantine_entries = BTreeMap::new();
    for (entry_id, entry) in &snapshot.quarantine_entries {
        quarantine_entries.insert(
            entry_id.clone(),
            ModQuarantineDeltaEntryRecord {
                entry_id: entry.entry_id.clone(),
                mod_id: entry.mod_id.as_str().to_owned(),
                affected_versions: entry.affected_versions.clone(),
                status: asset_status_to_store(entry.status),
                severity: asset_severity_to_store(entry.severity),
                reason_kind: asset_reason_to_store(entry.reason_kind),
                reason_detail: entry.reason_detail.clone(),
                reported_by: entry.reported_by.clone(),
                locked: entry.locked,
                tags: entry.tags.clone(),
                metadata: entry.metadata.clone(),
            },
        );
    }

    let mut blocklist_entries = BTreeMap::new();
    for (rule_id, rule) in &snapshot.blocklist_entries {
        blocklist_entries.insert(
            rule_id.clone(),
            ModQuarantineDeltaBlocklistRuleRecord {
                rule_id: rule.rule_id.clone(),
                scope: asset_scope_to_store(rule.scope),
                target_value: rule.target_value.clone(),
                enforcement: asset_enforcement_to_store(rule.enforcement),
                reason: rule.reason.clone(),
                issued_by: rule.issued_by.clone(),
                permanent: rule.permanent,
                tags: rule.tags.clone(),
                metadata: rule.metadata.clone(),
            },
        );
    }

    let baseline = ModQuarantineBaselineSnapshot {
        workspace_id: snapshot.workspace_id.clone(),
        revision: snapshot.revision,
        policy_epoch: snapshot.policy_epoch,
        quarantine_entries,
        blocklist_entries,
        protected_rule_ids: snapshot.protected_rule_ids.clone(),
    };
    baseline
        .validate()
        .map_err(|err| ModQuarantineDeltaBridgeError::BaselineMismatch(err.to_string()))?;
    Ok(baseline)
}

fn store_baseline_to_asset_snapshot(
    baseline: &ModQuarantineBaselineSnapshot,
) -> Result<ModQuarantineSnapshot, ModQuarantineDeltaBridgeError> {
    baseline
        .validate()
        .map_err(|err| ModQuarantineDeltaBridgeError::BaselineMismatch(err.to_string()))?;

    let mut builder =
        ModQuarantineSnapshot::builder(baseline.workspace_id.clone(), baseline.revision)
            .policy_epoch(baseline.policy_epoch);

    for entry in baseline.quarantine_entries.values() {
        let mod_id = ModId::parse(&entry.mod_id).map_err(|err| {
            ModQuarantineDeltaBridgeError::BaselineMismatch(format!(
                "invalid mod_id '{}' in entry '{}': {err}",
                entry.mod_id, entry.entry_id
            ))
        })?;
        let mut asset_entry = ModQuarantineEntry::new(
            entry.entry_id.clone(),
            mod_id,
            store_severity_to_asset(entry.severity),
            store_reason_to_asset(entry.reason_kind),
            entry.reason_detail.clone(),
            entry.reported_by.clone(),
        )
        .with_status(store_status_to_asset(entry.status))
        .with_locked(entry.locked);
        for v in &entry.affected_versions {
            asset_entry = asset_entry.with_affected_version(v.clone());
        }
        for t in &entry.tags {
            asset_entry = asset_entry.with_tag(t.clone());
        }
        for (k, v) in &entry.metadata {
            asset_entry = asset_entry.with_metadata(k.clone(), v.clone());
        }
        builder = builder.quarantine_entry(asset_entry);
    }

    for rule in baseline.blocklist_entries.values() {
        let mut asset_rule = ModBlocklistEntry::new(
            rule.rule_id.clone(),
            store_scope_to_asset(rule.scope),
            rule.target_value.clone(),
            store_enforcement_to_asset(rule.enforcement),
            rule.reason.clone(),
            rule.issued_by.clone(),
        )
        .with_permanent(rule.permanent);
        for t in &rule.tags {
            asset_rule = asset_rule.with_tag(t.clone());
        }
        for (k, v) in &rule.metadata {
            asset_rule = asset_rule.with_metadata(k.clone(), v.clone());
        }
        builder = builder.blocklist_entry(asset_rule);
    }

    for rule_id in &baseline.protected_rule_ids {
        builder = builder.protected_rule_id(rule_id.clone());
    }

    builder.build().map_err(ModQuarantineDeltaBridgeError::from)
}

const fn asset_status_to_store(status: ModQuarantineStatus) -> ModQuarantineDeltaStatus {
    match status {
        ModQuarantineStatus::Active => ModQuarantineDeltaStatus::Active,
        ModQuarantineStatus::UnderReview => ModQuarantineDeltaStatus::UnderReview,
        ModQuarantineStatus::Released => ModQuarantineDeltaStatus::Released,
        ModQuarantineStatus::EscalatedToBlocklist => ModQuarantineDeltaStatus::EscalatedToBlocklist,
    }
}

const fn store_status_to_asset(status: ModQuarantineDeltaStatus) -> ModQuarantineStatus {
    match status {
        ModQuarantineDeltaStatus::Active => ModQuarantineStatus::Active,
        ModQuarantineDeltaStatus::UnderReview => ModQuarantineStatus::UnderReview,
        ModQuarantineDeltaStatus::Released => ModQuarantineStatus::Released,
        ModQuarantineDeltaStatus::EscalatedToBlocklist => ModQuarantineStatus::EscalatedToBlocklist,
    }
}

const fn asset_severity_to_store(severity: ModQuarantineSeverity) -> ModQuarantineDeltaSeverity {
    match severity {
        ModQuarantineSeverity::Low => ModQuarantineDeltaSeverity::Low,
        ModQuarantineSeverity::Medium => ModQuarantineDeltaSeverity::Medium,
        ModQuarantineSeverity::High => ModQuarantineDeltaSeverity::High,
        ModQuarantineSeverity::Critical => ModQuarantineDeltaSeverity::Critical,
    }
}

const fn store_severity_to_asset(severity: ModQuarantineDeltaSeverity) -> ModQuarantineSeverity {
    match severity {
        ModQuarantineDeltaSeverity::Low => ModQuarantineSeverity::Low,
        ModQuarantineDeltaSeverity::Medium => ModQuarantineSeverity::Medium,
        ModQuarantineDeltaSeverity::High => ModQuarantineSeverity::High,
        ModQuarantineDeltaSeverity::Critical => ModQuarantineSeverity::Critical,
    }
}

const fn asset_reason_to_store(reason: ModQuarantineReasonKind) -> ModQuarantineDeltaReasonKind {
    match reason {
        ModQuarantineReasonKind::IntegrityMismatch => {
            ModQuarantineDeltaReasonKind::IntegrityMismatch
        }
        ModQuarantineReasonKind::SandboxViolation => ModQuarantineDeltaReasonKind::SandboxViolation,
        ModQuarantineReasonKind::CapabilityAbuse => ModQuarantineDeltaReasonKind::CapabilityAbuse,
        ModQuarantineReasonKind::DependencyConflict => {
            ModQuarantineDeltaReasonKind::DependencyConflict
        }
        ModQuarantineReasonKind::CrashLoop => ModQuarantineDeltaReasonKind::CrashLoop,
        ModQuarantineReasonKind::ManualHold => ModQuarantineDeltaReasonKind::ManualHold,
    }
}

const fn store_reason_to_asset(reason: ModQuarantineDeltaReasonKind) -> ModQuarantineReasonKind {
    match reason {
        ModQuarantineDeltaReasonKind::IntegrityMismatch => {
            ModQuarantineReasonKind::IntegrityMismatch
        }
        ModQuarantineDeltaReasonKind::SandboxViolation => ModQuarantineReasonKind::SandboxViolation,
        ModQuarantineDeltaReasonKind::CapabilityAbuse => ModQuarantineReasonKind::CapabilityAbuse,
        ModQuarantineDeltaReasonKind::DependencyConflict => {
            ModQuarantineReasonKind::DependencyConflict
        }
        ModQuarantineDeltaReasonKind::CrashLoop => ModQuarantineReasonKind::CrashLoop,
        ModQuarantineDeltaReasonKind::ManualHold => ModQuarantineReasonKind::ManualHold,
    }
}

const fn asset_scope_to_store(scope: ModBlocklistScope) -> ModQuarantineDeltaBlocklistScope {
    match scope {
        ModBlocklistScope::ModId => ModQuarantineDeltaBlocklistScope::ModId,
        ModBlocklistScope::ContentDigest => ModQuarantineDeltaBlocklistScope::ContentDigest,
        ModBlocklistScope::PublisherKey => ModQuarantineDeltaBlocklistScope::PublisherKey,
    }
}

const fn store_scope_to_asset(scope: ModQuarantineDeltaBlocklistScope) -> ModBlocklistScope {
    match scope {
        ModQuarantineDeltaBlocklistScope::ModId => ModBlocklistScope::ModId,
        ModQuarantineDeltaBlocklistScope::ContentDigest => ModBlocklistScope::ContentDigest,
        ModQuarantineDeltaBlocklistScope::PublisherKey => ModBlocklistScope::PublisherKey,
    }
}

const fn asset_enforcement_to_store(
    enforcement: ModBlocklistEnforcement,
) -> ModQuarantineDeltaBlocklistEnforcement {
    match enforcement {
        ModBlocklistEnforcement::WarnOnly => ModQuarantineDeltaBlocklistEnforcement::WarnOnly,
        ModBlocklistEnforcement::BlockLoad => ModQuarantineDeltaBlocklistEnforcement::BlockLoad,
        ModBlocklistEnforcement::HardRevoke => ModQuarantineDeltaBlocklistEnforcement::HardRevoke,
    }
}

const fn store_enforcement_to_asset(
    enforcement: ModQuarantineDeltaBlocklistEnforcement,
) -> ModBlocklistEnforcement {
    match enforcement {
        ModQuarantineDeltaBlocklistEnforcement::WarnOnly => ModBlocklistEnforcement::WarnOnly,
        ModQuarantineDeltaBlocklistEnforcement::BlockLoad => ModBlocklistEnforcement::BlockLoad,
        ModQuarantineDeltaBlocklistEnforcement::HardRevoke => ModBlocklistEnforcement::HardRevoke,
    }
}

fn hash_bool(h: &mut Blake3Hasher, v: bool) {
    h.write_bytes(&[u8::from(v)]);
}

fn hash_u32(h: &mut Blake3Hasher, v: u32) {
    h.write_bytes(&v.to_le_bytes());
}

fn hash_u64(h: &mut Blake3Hasher, v: u64) {
    h.write_bytes(&v.to_le_bytes());
}

fn hash_usize(h: &mut Blake3Hasher, v: usize) {
    let val = u64::try_from(v).unwrap_or(u64::MAX);
    h.write_bytes(&val.to_le_bytes());
}

fn hash_str(h: &mut Blake3Hasher, s: &str) {
    hash_usize(h, s.len());
    h.write_bytes(s.as_bytes());
}

fn hash_opt_str(h: &mut Blake3Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hash_bool(h, true);
            hash_str(h, v);
        }
        None => hash_bool(h, false),
    }
}

fn hash_opt_u64(h: &mut Blake3Hasher, v: Option<u64>) {
    match v {
        Some(n) => {
            hash_bool(h, true);
            hash_u64(h, n);
        }
        None => hash_bool(h, false),
    }
}

fn hash_string_set(h: &mut Blake3Hasher, set: &BTreeSet<String>) {
    hash_usize(h, set.len());
    for item in set {
        hash_str(h, item);
    }
}

fn hash_policy(h: &mut Blake3Hasher, p: &ModQuarantineDeltaRuntimePolicy) {
    hash_str(h, p.audit_gate_policy.as_str());
    hash_string_set(h, &p.protected_core_mod_ids);
    hash_string_set(h, &p.protected_quarantine_entry_ids);
    hash_string_set(h, &p.protected_blocklist_rule_ids);
    hash_string_set(h, &p.approved_locked_entry_ids);
    hash_string_set(h, &p.approved_permanent_rule_ids);
    hash_string_set(h, &p.approved_core_mod_ids);
    hash_bool(h, p.allow_locked_quarantine_mutation);
    hash_bool(h, p.allow_permanent_blocklist_relaxation);
    hash_bool(h, p.allow_protected_rule_policy_change);
    hash_bool(h, p.allow_core_mod_quarantine);
    hash_bool(h, p.allow_noop_patch);
    hash_bool(h, p.allow_revision_regression);
    hash_bool(h, p.allow_policy_epoch_regression);
    hash_bool(h, p.block_persistence_during_pie);
    hash_usize(h, p.max_history_len);
    hash_usize(h, p.max_diagnostics_len);
    hash_usize(h, p.max_events_len);
    hash_usize(h, p.max_rollback_stack_len);
}

fn hash_tx_record(h: &mut Blake3Hasher, rec: &ModQuarantineDeltaTxRecord) {
    hash_u64(h, rec.tx_id);
    hash_u64(h, rec.logical_tick);
    hash_str(h, &rec.patch_id);
    hash_opt_u64(h, rec.store_sequence);
    hash_str(h, rec.status.as_str());
    hash_str(h, &rec.pre_snapshot_digest_hex);
    hash_str(h, &rec.post_snapshot_digest_hex);
    hash_opt_str(h, rec.patch_digest_hex.as_deref());
    hash_opt_str(h, rec.payload_blake3_hex.as_deref());
    hash_opt_str(h, rec.content_blake3_hex.as_deref());
    hash_bool(h, rec.persisted_to_store);
    hash_u32(h, rec.total_operations);
    hash_str(h, &rec.summary);
    hash_str(h, &rec.tx_digest_hex);
}

fn hash_diagnostic(h: &mut Blake3Hasher, diag: &ModQuarantineDeltaRuntimeDiagnostic) {
    hash_u64(h, diag.seq);
    hash_u64(h, diag.logical_tick);
    hash_str(h, diag.severity.as_str());
    hash_str(h, diag.code.as_str());
    hash_str(h, &diag.target_id);
    hash_str(h, &diag.message);
}

fn hash_event(h: &mut Blake3Hasher, ev: &ModQuarantineDeltaRuntimeEvent) {
    hash_u64(h, ev.seq);
    hash_u64(h, ev.logical_tick);
    hash_str(h, ev.kind.as_str());
    hash_opt_str(h, ev.patch_id.as_deref());
    hash_opt_u64(h, ev.store_sequence);
    hash_opt_u64(h, ev.tx_id);
    hash_str(h, &ev.details);
}

// ============================================================================
// 规范 LF 换行 RON 序列化与严格反序列化器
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
        Some(v) => {
            out.push_str("Some(");
            write_escaped_str(out, v);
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

fn write_ron_string_set(out: &mut String, set: &BTreeSet<String>) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        write_escaped_str(out, item);
    }
    out.push(']');
}

fn write_snapshot_ron(snap: &ModQuarantineDeltaRuntimeSnapshot, out: &mut String) {
    out.push_str("ModQuarantineDeltaRuntimeSnapshot(\n");
    let _ = writeln!(out, "    schema_version: {},", snap.schema_version);
    out.push_str("    workspace_id: ");
    write_escaped_str(out, &snap.workspace_id);
    out.push_str(",\n");
    let _ = writeln!(out, "    revision: {},", snap.revision);
    let _ = writeln!(out, "    policy_epoch: {},", snap.policy_epoch);
    let _ = writeln!(
        out,
        "    total_quarantine_entries: {},",
        snap.total_quarantine_entries
    );
    let _ = writeln!(
        out,
        "    active_quarantine_entries: {},",
        snap.active_quarantine_entries
    );
    let _ = writeln!(
        out,
        "    locked_quarantine_entries: {},",
        snap.locked_quarantine_entries
    );
    let _ = writeln!(
        out,
        "    total_blocklist_rules: {},",
        snap.total_blocklist_rules
    );
    let _ = writeln!(
        out,
        "    permanent_blocklist_rules: {},",
        snap.permanent_blocklist_rules
    );
    let _ = writeln!(
        out,
        "    protected_rule_count: {},",
        snap.protected_rule_count
    );
    out.push_str("    active_snapshot_digest_hex: ");
    write_escaped_str(out, &snap.active_snapshot_digest_hex);
    out.push_str(",\n");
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
    let _ = writeln!(
        out,
        "    rollback_stack_depth: {},",
        snap.rollback_stack_depth
    );

    out.push_str("    policy: (\n");
    out.push_str("        audit_gate_policy: ");
    write_escaped_str(out, snap.policy.audit_gate_policy.as_str());
    out.push_str(",\n");
    out.push_str("        protected_core_mod_ids: ");
    write_ron_string_set(out, &snap.policy.protected_core_mod_ids);
    out.push_str(",\n");
    out.push_str("        protected_quarantine_entry_ids: ");
    write_ron_string_set(out, &snap.policy.protected_quarantine_entry_ids);
    out.push_str(",\n");
    out.push_str("        protected_blocklist_rule_ids: ");
    write_ron_string_set(out, &snap.policy.protected_blocklist_rule_ids);
    out.push_str(",\n");
    out.push_str("        approved_locked_entry_ids: ");
    write_ron_string_set(out, &snap.policy.approved_locked_entry_ids);
    out.push_str(",\n");
    out.push_str("        approved_permanent_rule_ids: ");
    write_ron_string_set(out, &snap.policy.approved_permanent_rule_ids);
    out.push_str(",\n");
    out.push_str("        approved_core_mod_ids: ");
    write_ron_string_set(out, &snap.policy.approved_core_mod_ids);
    out.push_str(",\n");
    let _ = writeln!(
        out,
        "        allow_locked_quarantine_mutation: {},",
        snap.policy.allow_locked_quarantine_mutation
    );
    let _ = writeln!(
        out,
        "        allow_permanent_blocklist_relaxation: {},",
        snap.policy.allow_permanent_blocklist_relaxation
    );
    let _ = writeln!(
        out,
        "        allow_protected_rule_policy_change: {},",
        snap.policy.allow_protected_rule_policy_change
    );
    let _ = writeln!(
        out,
        "        allow_core_mod_quarantine: {},",
        snap.policy.allow_core_mod_quarantine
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
        "        allow_policy_epoch_regression: {},",
        snap.policy.allow_policy_epoch_regression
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

    out.push_str("    history: [\n");
    for rec in &snap.history {
        out.push_str("        (\n");
        let _ = writeln!(out, "            tx_id: {},", rec.tx_id);
        let _ = writeln!(out, "            logical_tick: {},", rec.logical_tick);
        out.push_str("            patch_id: ");
        write_escaped_str(out, &rec.patch_id);
        out.push_str(",\n");
        out.push_str("            store_sequence: ");
        write_ron_opt_u64(out, rec.store_sequence);
        out.push_str(",\n");
        out.push_str("            status: ");
        write_escaped_str(out, rec.status.as_str());
        out.push_str(",\n");
        out.push_str("            pre_snapshot_digest_hex: ");
        write_escaped_str(out, &rec.pre_snapshot_digest_hex);
        out.push_str(",\n");
        out.push_str("            post_snapshot_digest_hex: ");
        write_escaped_str(out, &rec.post_snapshot_digest_hex);
        out.push_str(",\n");
        out.push_str("            patch_digest_hex: ");
        write_ron_opt_str(out, rec.patch_digest_hex.as_deref());
        out.push_str(",\n");
        out.push_str("            payload_blake3_hex: ");
        write_ron_opt_str(out, rec.payload_blake3_hex.as_deref());
        out.push_str(",\n");
        out.push_str("            content_blake3_hex: ");
        write_ron_opt_str(out, rec.content_blake3_hex.as_deref());
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "            persisted_to_store: {},",
            rec.persisted_to_store
        );
        let _ = writeln!(
            out,
            "            total_operations: {},",
            rec.total_operations
        );
        out.push_str("            summary: ");
        write_escaped_str(out, &rec.summary);
        out.push_str(",\n");
        out.push_str("            tx_digest_hex: ");
        write_escaped_str(out, &rec.tx_digest_hex);
        out.push_str(",\n");
        out.push_str("        ),\n");
    }
    out.push_str("    ],\n");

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

    out.push_str("    runtime_state_digest_hex: ");
    write_escaped_str(out, &snap.runtime_state_digest_hex);
    out.push_str(",\n");
    out.push_str("    snapshot_digest_hex: ");
    write_escaped_str(out, &snap.snapshot_digest_hex);
    out.push_str(",\n");
    out.push_str(")\n");
}

// ============================================================================
// 严格确定性 JSON 序列化器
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

    fn newline(&mut self) {
        if self.pretty {
            self.out.push('\n');
            for _ in 0..self.indent {
                self.out.push_str("  ");
            }
        }
    }

    fn key(&mut self, name: &str, first: bool) {
        if !first {
            self.out.push(',');
        }
        self.newline();
        write_escaped_str(self.out, name);
        self.out.push(':');
        if self.pretty {
            self.out.push(' ');
        }
    }

    fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(v) => write_escaped_str(self.out, v),
            None => self.out.push_str("null"),
        }
    }

    fn write_opt_u64(&mut self, opt: Option<u64>) {
        match opt {
            Some(v) => {
                let _ = write!(self.out, "{v}");
            }
            None => self.out.push_str("null"),
        }
    }

    fn write_string_set(&mut self, set: &BTreeSet<String>) {
        self.out.push('[');
        for (idx, item) in set.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
                if self.pretty {
                    self.out.push(' ');
                }
            }
            write_escaped_str(self.out, item);
        }
        self.out.push(']');
    }

    fn write_snapshot(&mut self, snap: &ModQuarantineDeltaRuntimeSnapshot) {
        self.out.push('{');
        self.indent += 1;

        self.key("schema_version", true);
        let _ = write!(self.out, "{}", snap.schema_version);
        self.key("workspace_id", false);
        write_escaped_str(self.out, &snap.workspace_id);
        self.key("revision", false);
        let _ = write!(self.out, "{}", snap.revision);
        self.key("policy_epoch", false);
        let _ = write!(self.out, "{}", snap.policy_epoch);
        self.key("total_quarantine_entries", false);
        let _ = write!(self.out, "{}", snap.total_quarantine_entries);
        self.key("active_quarantine_entries", false);
        let _ = write!(self.out, "{}", snap.active_quarantine_entries);
        self.key("locked_quarantine_entries", false);
        let _ = write!(self.out, "{}", snap.locked_quarantine_entries);
        self.key("total_blocklist_rules", false);
        let _ = write!(self.out, "{}", snap.total_blocklist_rules);
        self.key("permanent_blocklist_rules", false);
        let _ = write!(self.out, "{}", snap.permanent_blocklist_rules);
        self.key("protected_rule_count", false);
        let _ = write!(self.out, "{}", snap.protected_rule_count);
        self.key("active_snapshot_digest_hex", false);
        write_escaped_str(self.out, &snap.active_snapshot_digest_hex);
        self.key("active_patch_id", false);
        self.write_opt_str(snap.active_patch_id.as_deref());
        self.key("active_store_sequence", false);
        self.write_opt_u64(snap.active_store_sequence);
        self.key("active_payload_blake3_hex", false);
        self.write_opt_str(snap.active_payload_blake3_hex.as_deref());
        self.key("active_content_blake3_hex", false);
        self.write_opt_str(snap.active_content_blake3_hex.as_deref());
        self.key("in_pie_session", false);
        let _ = write!(self.out, "{}", snap.in_pie_session);
        self.key("logical_tick", false);
        let _ = write!(self.out, "{}", snap.logical_tick);
        self.key("rollback_stack_depth", false);
        let _ = write!(self.out, "{}", snap.rollback_stack_depth);

        self.key("policy", false);
        self.write_policy(&snap.policy);

        self.key("history", false);
        self.out.push('[');
        if !snap.history.is_empty() {
            self.indent += 1;
            for (idx, rec) in snap.history.iter().enumerate() {
                if idx > 0 {
                    self.out.push(',');
                }
                self.newline();
                self.write_tx_record(rec);
            }
            self.indent -= 1;
            self.newline();
        }
        self.out.push(']');

        self.key("diagnostics", false);
        self.out.push('[');
        if !snap.diagnostics.is_empty() {
            self.indent += 1;
            for (idx, diag) in snap.diagnostics.iter().enumerate() {
                if idx > 0 {
                    self.out.push(',');
                }
                self.newline();
                self.write_diagnostic(diag);
            }
            self.indent -= 1;
            self.newline();
        }
        self.out.push(']');

        self.key("events", false);
        self.out.push('[');
        if !snap.events.is_empty() {
            self.indent += 1;
            for (idx, ev) in snap.events.iter().enumerate() {
                if idx > 0 {
                    self.out.push(',');
                }
                self.newline();
                self.write_event(ev);
            }
            self.indent -= 1;
            self.newline();
        }
        self.out.push(']');

        self.key("runtime_state_digest_hex", false);
        write_escaped_str(self.out, &snap.runtime_state_digest_hex);
        self.key("snapshot_digest_hex", false);
        write_escaped_str(self.out, &snap.snapshot_digest_hex);

        self.indent -= 1;
        self.newline();
        self.out.push('}');
        if self.pretty {
            self.out.push('\n');
        }
    }

    fn write_policy(&mut self, p: &ModQuarantineDeltaRuntimePolicy) {
        self.out.push('{');
        self.indent += 1;
        self.key("audit_gate_policy", true);
        write_escaped_str(self.out, p.audit_gate_policy.as_str());
        self.key("protected_core_mod_ids", false);
        self.write_string_set(&p.protected_core_mod_ids);
        self.key("protected_quarantine_entry_ids", false);
        self.write_string_set(&p.protected_quarantine_entry_ids);
        self.key("protected_blocklist_rule_ids", false);
        self.write_string_set(&p.protected_blocklist_rule_ids);
        self.key("approved_locked_entry_ids", false);
        self.write_string_set(&p.approved_locked_entry_ids);
        self.key("approved_permanent_rule_ids", false);
        self.write_string_set(&p.approved_permanent_rule_ids);
        self.key("approved_core_mod_ids", false);
        self.write_string_set(&p.approved_core_mod_ids);
        self.key("allow_locked_quarantine_mutation", false);
        let _ = write!(self.out, "{}", p.allow_locked_quarantine_mutation);
        self.key("allow_permanent_blocklist_relaxation", false);
        let _ = write!(self.out, "{}", p.allow_permanent_blocklist_relaxation);
        self.key("allow_protected_rule_policy_change", false);
        let _ = write!(self.out, "{}", p.allow_protected_rule_policy_change);
        self.key("allow_core_mod_quarantine", false);
        let _ = write!(self.out, "{}", p.allow_core_mod_quarantine);
        self.key("allow_noop_patch", false);
        let _ = write!(self.out, "{}", p.allow_noop_patch);
        self.key("allow_revision_regression", false);
        let _ = write!(self.out, "{}", p.allow_revision_regression);
        self.key("allow_policy_epoch_regression", false);
        let _ = write!(self.out, "{}", p.allow_policy_epoch_regression);
        self.key("block_persistence_during_pie", false);
        let _ = write!(self.out, "{}", p.block_persistence_during_pie);
        self.key("max_history_len", false);
        let _ = write!(self.out, "{}", p.max_history_len);
        self.key("max_diagnostics_len", false);
        let _ = write!(self.out, "{}", p.max_diagnostics_len);
        self.key("max_events_len", false);
        let _ = write!(self.out, "{}", p.max_events_len);
        self.key("max_rollback_stack_len", false);
        let _ = write!(self.out, "{}", p.max_rollback_stack_len);
        self.indent -= 1;
        self.newline();
        self.out.push('}');
    }

    fn write_tx_record(&mut self, rec: &ModQuarantineDeltaTxRecord) {
        self.out.push('{');
        self.indent += 1;
        self.key("tx_id", true);
        let _ = write!(self.out, "{}", rec.tx_id);
        self.key("logical_tick", false);
        let _ = write!(self.out, "{}", rec.logical_tick);
        self.key("patch_id", false);
        write_escaped_str(self.out, &rec.patch_id);
        self.key("store_sequence", false);
        self.write_opt_u64(rec.store_sequence);
        self.key("status", false);
        write_escaped_str(self.out, rec.status.as_str());
        self.key("pre_snapshot_digest_hex", false);
        write_escaped_str(self.out, &rec.pre_snapshot_digest_hex);
        self.key("post_snapshot_digest_hex", false);
        write_escaped_str(self.out, &rec.post_snapshot_digest_hex);
        self.key("patch_digest_hex", false);
        self.write_opt_str(rec.patch_digest_hex.as_deref());
        self.key("payload_blake3_hex", false);
        self.write_opt_str(rec.payload_blake3_hex.as_deref());
        self.key("content_blake3_hex", false);
        self.write_opt_str(rec.content_blake3_hex.as_deref());
        self.key("persisted_to_store", false);
        let _ = write!(self.out, "{}", rec.persisted_to_store);
        self.key("total_operations", false);
        let _ = write!(self.out, "{}", rec.total_operations);
        self.key("summary", false);
        write_escaped_str(self.out, &rec.summary);
        self.key("tx_digest_hex", false);
        write_escaped_str(self.out, &rec.tx_digest_hex);
        self.indent -= 1;
        self.newline();
        self.out.push('}');
    }

    fn write_diagnostic(&mut self, diag: &ModQuarantineDeltaRuntimeDiagnostic) {
        self.out.push('{');
        self.indent += 1;
        self.key("seq", true);
        let _ = write!(self.out, "{}", diag.seq);
        self.key("logical_tick", false);
        let _ = write!(self.out, "{}", diag.logical_tick);
        self.key("severity", false);
        write_escaped_str(self.out, diag.severity.as_str());
        self.key("code", false);
        write_escaped_str(self.out, diag.code.as_str());
        self.key("target_id", false);
        write_escaped_str(self.out, &diag.target_id);
        self.key("message", false);
        write_escaped_str(self.out, &diag.message);
        self.indent -= 1;
        self.newline();
        self.out.push('}');
    }

    fn write_event(&mut self, ev: &ModQuarantineDeltaRuntimeEvent) {
        self.out.push('{');
        self.indent += 1;
        self.key("seq", true);
        let _ = write!(self.out, "{}", ev.seq);
        self.key("logical_tick", false);
        let _ = write!(self.out, "{}", ev.logical_tick);
        self.key("kind", false);
        write_escaped_str(self.out, ev.kind.as_str());
        self.key("patch_id", false);
        self.write_opt_str(ev.patch_id.as_deref());
        self.key("store_sequence", false);
        self.write_opt_u64(ev.store_sequence);
        self.key("tx_id", false);
        self.write_opt_u64(ev.tx_id);
        self.key("details", false);
        write_escaped_str(self.out, &ev.details);
        self.indent -= 1;
        self.newline();
        self.out.push('}');
    }
}

// ============================================================================
// 严格确定性 JSON 解析器（拒绝未知字段、重复键与浮点字面量）
// ============================================================================

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModQuarantineDeltaBridgeError {
        ModQuarantineDeltaBridgeError::ParseError {
            format: "JSON",
            message: message.into(),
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
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(self.err(format!(
                "expected '{}' at byte {}, got {:?}",
                expected as char, self.pos, other
            ))),
        }
    }

    fn enter_depth(&mut self) -> Result<(), ModQuarantineDeltaBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(self.err("maximum JSON nesting depth exceeded"));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_string(&mut self) -> Result<String, ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .peek()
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
                        b'f' => out.push('\u{000C}'),
                        b'u' => {
                            let hex = self
                                .src
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| self.err("truncated \\u escape"))?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| self.err("invalid hex in \\u escape"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar in \\u escape"))?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => {
                            return Err(
                                self.err(format!("invalid escape character '{}'", other as char))
                            );
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => {
                    self.pos -= 1;
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_bool(&mut self) -> Result<bool, ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        if self.src[self.pos..].starts_with("true") {
            self.pos += 4;
            Ok(true)
        } else if self.src[self.pos..].starts_with("false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(self.err(format!("expected bool at byte {}", self.pos)))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            return Err(self.err("negative integer not allowed for unsigned field"));
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(self.err("floating-point literals are forbidden"));
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err(format!("expected unsigned integer at byte {}", self.pos)));
        }
        self.src[start..self.pos]
            .parse::<u64>()
            .map_err(|err| self.err(format!("invalid u64: {err}")))
    }

    fn parse_u32(&mut self) -> Result<u32, ModQuarantineDeltaBridgeError> {
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| self.err(format!("u32 overflow: {v}")))
    }

    fn parse_usize(&mut self) -> Result<usize, ModQuarantineDeltaBridgeError> {
        let v = self.parse_u64()?;
        usize::try_from(v).map_err(|_| self.err(format!("usize overflow: {v}")))
    }

    fn parse_opt_str(&mut self) -> Result<Option<String>, ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        if self.src[self.pos..].starts_with("null") {
            self.pos += 4;
            Ok(None)
        } else {
            self.parse_string().map(Some)
        }
    }

    fn parse_opt_u64(&mut self) -> Result<Option<u64>, ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        if self.src[self.pos..].starts_with("null") {
            self.pos += 4;
            Ok(None)
        } else {
            self.parse_u64().map(Some)
        }
    }

    fn parse_string_set(&mut self) -> Result<BTreeSet<String>, ModQuarantineDeltaBridgeError> {
        self.enter_depth()?;
        self.expect_byte(b'[')?;
        let mut set = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.leave_depth();
            return Ok(set);
        }
        loop {
            let item = self.parse_string()?;
            set.insert(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected ',' or ']' at byte {}", self.pos))),
            }
        }
        self.leave_depth();
        Ok(set)
    }

    fn parse_object<F>(&mut self, mut on_field: F) -> Result<(), ModQuarantineDeltaBridgeError>
    where
        F: FnMut(&mut Self, &str) -> Result<(), ModQuarantineDeltaBridgeError>,
    {
        self.enter_depth()?;
        self.expect_byte(b'{')?;
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.leave_depth();
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(self.err(format!("duplicate JSON key '{key}'")));
            }
            self.expect_byte(b':')?;
            on_field(self, &key)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected ',' or '}}' at byte {}", self.pos))),
            }
        }
        self.leave_depth();
        Ok(())
    }

    fn parse_array<T, F>(&mut self, mut on_elem: F) -> Result<Vec<T>, ModQuarantineDeltaBridgeError>
    where
        F: FnMut(&mut Self) -> Result<T, ModQuarantineDeltaBridgeError>,
    {
        self.enter_depth()?;
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.leave_depth();
            return Ok(items);
        }
        loop {
            items.push(on_elem(self)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected ',' or ']' at byte {}", self.pos))),
            }
        }
        self.leave_depth();
        Ok(items)
    }

    fn parse_policy(
        &mut self,
    ) -> Result<ModQuarantineDeltaRuntimePolicy, ModQuarantineDeltaBridgeError> {
        let mut audit_gate_policy = None;
        let mut protected_core_mod_ids = None;
        let mut protected_quarantine_entry_ids = None;
        let mut protected_blocklist_rule_ids = None;
        let mut approved_locked_entry_ids = None;
        let mut approved_permanent_rule_ids = None;
        let mut approved_core_mod_ids = None;
        let mut allow_locked_quarantine_mutation = None;
        let mut allow_permanent_blocklist_relaxation = None;
        let mut allow_protected_rule_policy_change = None;
        let mut allow_core_mod_quarantine = None;
        let mut allow_noop_patch = None;
        let mut allow_revision_regression = None;
        let mut allow_policy_epoch_regression = None;
        let mut block_persistence_during_pie = None;
        let mut max_history_len = None;
        let mut max_diagnostics_len = None;
        let mut max_events_len = None;
        let mut max_rollback_stack_len = None;

        self.parse_object(|p, key| {
            match key {
                "audit_gate_policy" => {
                    let s = p.parse_string()?;
                    audit_gate_policy = Some(
                        ModQuarantineDeltaAuditGatePolicy::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown audit_gate_policy '{s}'")))?,
                    );
                }
                "protected_core_mod_ids" => protected_core_mod_ids = Some(p.parse_string_set()?),
                "protected_quarantine_entry_ids" => {
                    protected_quarantine_entry_ids = Some(p.parse_string_set()?);
                }
                "protected_blocklist_rule_ids" => {
                    protected_blocklist_rule_ids = Some(p.parse_string_set()?);
                }
                "approved_locked_entry_ids" => {
                    approved_locked_entry_ids = Some(p.parse_string_set()?);
                }
                "approved_permanent_rule_ids" => {
                    approved_permanent_rule_ids = Some(p.parse_string_set()?);
                }
                "approved_core_mod_ids" => approved_core_mod_ids = Some(p.parse_string_set()?),
                "allow_locked_quarantine_mutation" => {
                    allow_locked_quarantine_mutation = Some(p.parse_bool()?);
                }
                "allow_permanent_blocklist_relaxation" => {
                    allow_permanent_blocklist_relaxation = Some(p.parse_bool()?);
                }
                "allow_protected_rule_policy_change" => {
                    allow_protected_rule_policy_change = Some(p.parse_bool()?);
                }
                "allow_core_mod_quarantine" => allow_core_mod_quarantine = Some(p.parse_bool()?),
                "allow_noop_patch" => allow_noop_patch = Some(p.parse_bool()?),
                "allow_revision_regression" => allow_revision_regression = Some(p.parse_bool()?),
                "allow_policy_epoch_regression" => {
                    allow_policy_epoch_regression = Some(p.parse_bool()?);
                }
                "block_persistence_during_pie" => {
                    block_persistence_during_pie = Some(p.parse_bool()?);
                }
                "max_history_len" => max_history_len = Some(p.parse_usize()?),
                "max_diagnostics_len" => max_diagnostics_len = Some(p.parse_usize()?),
                "max_events_len" => max_events_len = Some(p.parse_usize()?),
                "max_rollback_stack_len" => max_rollback_stack_len = Some(p.parse_usize()?),
                other => return Err(p.err(format!("unknown policy field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaRuntimePolicy {
            audit_gate_policy: audit_gate_policy
                .ok_or_else(|| self.err("missing policy.audit_gate_policy"))?,
            protected_core_mod_ids: protected_core_mod_ids
                .ok_or_else(|| self.err("missing policy.protected_core_mod_ids"))?,
            protected_quarantine_entry_ids: protected_quarantine_entry_ids
                .ok_or_else(|| self.err("missing policy.protected_quarantine_entry_ids"))?,
            protected_blocklist_rule_ids: protected_blocklist_rule_ids
                .ok_or_else(|| self.err("missing policy.protected_blocklist_rule_ids"))?,
            approved_locked_entry_ids: approved_locked_entry_ids
                .ok_or_else(|| self.err("missing policy.approved_locked_entry_ids"))?,
            approved_permanent_rule_ids: approved_permanent_rule_ids
                .ok_or_else(|| self.err("missing policy.approved_permanent_rule_ids"))?,
            approved_core_mod_ids: approved_core_mod_ids
                .ok_or_else(|| self.err("missing policy.approved_core_mod_ids"))?,
            allow_locked_quarantine_mutation: allow_locked_quarantine_mutation
                .ok_or_else(|| self.err("missing policy.allow_locked_quarantine_mutation"))?,
            allow_permanent_blocklist_relaxation: allow_permanent_blocklist_relaxation
                .ok_or_else(|| self.err("missing policy.allow_permanent_blocklist_relaxation"))?,
            allow_protected_rule_policy_change: allow_protected_rule_policy_change
                .ok_or_else(|| self.err("missing policy.allow_protected_rule_policy_change"))?,
            allow_core_mod_quarantine: allow_core_mod_quarantine
                .ok_or_else(|| self.err("missing policy.allow_core_mod_quarantine"))?,
            allow_noop_patch: allow_noop_patch
                .ok_or_else(|| self.err("missing policy.allow_noop_patch"))?,
            allow_revision_regression: allow_revision_regression
                .ok_or_else(|| self.err("missing policy.allow_revision_regression"))?,
            allow_policy_epoch_regression: allow_policy_epoch_regression
                .ok_or_else(|| self.err("missing policy.allow_policy_epoch_regression"))?,
            block_persistence_during_pie: block_persistence_during_pie
                .ok_or_else(|| self.err("missing policy.block_persistence_during_pie"))?,
            max_history_len: max_history_len
                .ok_or_else(|| self.err("missing policy.max_history_len"))?,
            max_diagnostics_len: max_diagnostics_len
                .ok_or_else(|| self.err("missing policy.max_diagnostics_len"))?,
            max_events_len: max_events_len
                .ok_or_else(|| self.err("missing policy.max_events_len"))?,
            max_rollback_stack_len: max_rollback_stack_len
                .ok_or_else(|| self.err("missing policy.max_rollback_stack_len"))?,
        })
    }

    fn parse_tx_record(
        &mut self,
    ) -> Result<ModQuarantineDeltaTxRecord, ModQuarantineDeltaBridgeError> {
        let mut tx_id = None;
        let mut logical_tick = None;
        let mut patch_id = None;
        let mut store_sequence = None;
        let mut status = None;
        let mut pre_snapshot_digest_hex = None;
        let mut post_snapshot_digest_hex = None;
        let mut patch_digest_hex = None;
        let mut payload_blake3_hex = None;
        let mut content_blake3_hex = None;
        let mut persisted_to_store = None;
        let mut total_operations = None;
        let mut summary = None;
        let mut tx_digest_hex = None;

        self.parse_object(|p, key| {
            match key {
                "tx_id" => tx_id = Some(p.parse_u64()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "patch_id" => patch_id = Some(p.parse_string()?),
                "store_sequence" => store_sequence = Some(p.parse_opt_u64()?),
                "status" => {
                    let s = p.parse_string()?;
                    status = Some(
                        ModQuarantineDeltaTxStatus::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown tx status '{s}'")))?,
                    );
                }
                "pre_snapshot_digest_hex" => pre_snapshot_digest_hex = Some(p.parse_string()?),
                "post_snapshot_digest_hex" => post_snapshot_digest_hex = Some(p.parse_string()?),
                "patch_digest_hex" => patch_digest_hex = Some(p.parse_opt_str()?),
                "payload_blake3_hex" => payload_blake3_hex = Some(p.parse_opt_str()?),
                "content_blake3_hex" => content_blake3_hex = Some(p.parse_opt_str()?),
                "persisted_to_store" => persisted_to_store = Some(p.parse_bool()?),
                "total_operations" => total_operations = Some(p.parse_u32()?),
                "summary" => summary = Some(p.parse_string()?),
                "tx_digest_hex" => tx_digest_hex = Some(p.parse_string()?),
                other => return Err(p.err(format!("unknown tx record field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaTxRecord {
            tx_id: tx_id.ok_or_else(|| self.err("missing tx.tx_id"))?,
            logical_tick: logical_tick.ok_or_else(|| self.err("missing tx.logical_tick"))?,
            patch_id: patch_id.ok_or_else(|| self.err("missing tx.patch_id"))?,
            store_sequence: store_sequence.ok_or_else(|| self.err("missing tx.store_sequence"))?,
            status: status.ok_or_else(|| self.err("missing tx.status"))?,
            pre_snapshot_digest_hex: pre_snapshot_digest_hex
                .ok_or_else(|| self.err("missing tx.pre_snapshot_digest_hex"))?,
            post_snapshot_digest_hex: post_snapshot_digest_hex
                .ok_or_else(|| self.err("missing tx.post_snapshot_digest_hex"))?,
            patch_digest_hex: patch_digest_hex
                .ok_or_else(|| self.err("missing tx.patch_digest_hex"))?,
            payload_blake3_hex: payload_blake3_hex
                .ok_or_else(|| self.err("missing tx.payload_blake3_hex"))?,
            content_blake3_hex: content_blake3_hex
                .ok_or_else(|| self.err("missing tx.content_blake3_hex"))?,
            persisted_to_store: persisted_to_store
                .ok_or_else(|| self.err("missing tx.persisted_to_store"))?,
            total_operations: total_operations
                .ok_or_else(|| self.err("missing tx.total_operations"))?,
            summary: summary.ok_or_else(|| self.err("missing tx.summary"))?,
            tx_digest_hex: tx_digest_hex.ok_or_else(|| self.err("missing tx.tx_digest_hex"))?,
        })
    }

    fn parse_diagnostic(
        &mut self,
    ) -> Result<ModQuarantineDeltaRuntimeDiagnostic, ModQuarantineDeltaBridgeError> {
        let mut seq = None;
        let mut logical_tick = None;
        let mut severity = None;
        let mut code = None;
        let mut target_id = None;
        let mut message = None;

        self.parse_object(|p, key| {
            match key {
                "seq" => seq = Some(p.parse_u64()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "severity" => {
                    let s = p.parse_string()?;
                    severity = Some(
                        ModQuarantineDeltaDiagnosticSeverity::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown diagnostic severity '{s}'")))?,
                    );
                }
                "code" => {
                    let s = p.parse_string()?;
                    code = Some(
                        ModQuarantineDeltaRuntimeDiagnosticCode::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown diagnostic code '{s}'")))?,
                    );
                }
                "target_id" => target_id = Some(p.parse_string()?),
                "message" => message = Some(p.parse_string()?),
                other => return Err(p.err(format!("unknown diagnostic field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaRuntimeDiagnostic {
            seq: seq.ok_or_else(|| self.err("missing diagnostic.seq"))?,
            logical_tick: logical_tick
                .ok_or_else(|| self.err("missing diagnostic.logical_tick"))?,
            severity: severity.ok_or_else(|| self.err("missing diagnostic.severity"))?,
            code: code.ok_or_else(|| self.err("missing diagnostic.code"))?,
            target_id: target_id.ok_or_else(|| self.err("missing diagnostic.target_id"))?,
            message: message.ok_or_else(|| self.err("missing diagnostic.message"))?,
        })
    }

    fn parse_event(
        &mut self,
    ) -> Result<ModQuarantineDeltaRuntimeEvent, ModQuarantineDeltaBridgeError> {
        let mut seq = None;
        let mut logical_tick = None;
        let mut kind = None;
        let mut patch_id = None;
        let mut store_sequence = None;
        let mut tx_id = None;
        let mut details = None;

        self.parse_object(|p, key| {
            match key {
                "seq" => seq = Some(p.parse_u64()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "kind" => {
                    let s = p.parse_string()?;
                    kind = Some(
                        ModQuarantineDeltaEventKind::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown event kind '{s}'")))?,
                    );
                }
                "patch_id" => patch_id = Some(p.parse_opt_str()?),
                "store_sequence" => store_sequence = Some(p.parse_opt_u64()?),
                "tx_id" => tx_id = Some(p.parse_opt_u64()?),
                "details" => details = Some(p.parse_string()?),
                other => return Err(p.err(format!("unknown event field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaRuntimeEvent {
            seq: seq.ok_or_else(|| self.err("missing event.seq"))?,
            logical_tick: logical_tick.ok_or_else(|| self.err("missing event.logical_tick"))?,
            kind: kind.ok_or_else(|| self.err("missing event.kind"))?,
            patch_id: patch_id.ok_or_else(|| self.err("missing event.patch_id"))?,
            store_sequence: store_sequence
                .ok_or_else(|| self.err("missing event.store_sequence"))?,
            tx_id: tx_id.ok_or_else(|| self.err("missing event.tx_id"))?,
            details: details.ok_or_else(|| self.err("missing event.details"))?,
        })
    }

    fn parse_snapshot(
        &mut self,
    ) -> Result<ModQuarantineDeltaRuntimeSnapshot, ModQuarantineDeltaBridgeError> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut revision = None;
        let mut policy_epoch = None;
        let mut total_quarantine_entries = None;
        let mut active_quarantine_entries = None;
        let mut locked_quarantine_entries = None;
        let mut total_blocklist_rules = None;
        let mut permanent_blocklist_rules = None;
        let mut protected_rule_count = None;
        let mut active_snapshot_digest_hex = None;
        let mut active_patch_id = None;
        let mut active_store_sequence = None;
        let mut active_payload_blake3_hex = None;
        let mut active_content_blake3_hex = None;
        let mut in_pie_session = None;
        let mut logical_tick = None;
        let mut rollback_stack_depth = None;
        let mut policy = None;
        let mut history = None;
        let mut diagnostics = None;
        let mut events = None;
        let mut runtime_state_digest_hex = None;
        let mut snapshot_digest_hex = None;

        self.parse_object(|p, key| {
            match key {
                "schema_version" => schema_version = Some(p.parse_u32()?),
                "workspace_id" => workspace_id = Some(p.parse_string()?),
                "revision" => revision = Some(p.parse_u64()?),
                "policy_epoch" => policy_epoch = Some(p.parse_u64()?),
                "total_quarantine_entries" => total_quarantine_entries = Some(p.parse_u32()?),
                "active_quarantine_entries" => active_quarantine_entries = Some(p.parse_u32()?),
                "locked_quarantine_entries" => locked_quarantine_entries = Some(p.parse_u32()?),
                "total_blocklist_rules" => total_blocklist_rules = Some(p.parse_u32()?),
                "permanent_blocklist_rules" => permanent_blocklist_rules = Some(p.parse_u32()?),
                "protected_rule_count" => protected_rule_count = Some(p.parse_u32()?),
                "active_snapshot_digest_hex" => {
                    active_snapshot_digest_hex = Some(p.parse_string()?)
                }
                "active_patch_id" => active_patch_id = Some(p.parse_opt_str()?),
                "active_store_sequence" => active_store_sequence = Some(p.parse_opt_u64()?),
                "active_payload_blake3_hex" => active_payload_blake3_hex = Some(p.parse_opt_str()?),
                "active_content_blake3_hex" => active_content_blake3_hex = Some(p.parse_opt_str()?),
                "in_pie_session" => in_pie_session = Some(p.parse_bool()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "rollback_stack_depth" => rollback_stack_depth = Some(p.parse_u32()?),
                "policy" => policy = Some(p.parse_policy()?),
                "history" => history = Some(p.parse_array(Self::parse_tx_record)?),
                "diagnostics" => diagnostics = Some(p.parse_array(Self::parse_diagnostic)?),
                "events" => events = Some(p.parse_array(Self::parse_event)?),
                "runtime_state_digest_hex" => runtime_state_digest_hex = Some(p.parse_string()?),
                "snapshot_digest_hex" => snapshot_digest_hex = Some(p.parse_string()?),
                other => return Err(p.err(format!("unknown snapshot field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaRuntimeSnapshot {
            schema_version: schema_version.ok_or_else(|| self.err("missing schema_version"))?,
            workspace_id: workspace_id.ok_or_else(|| self.err("missing workspace_id"))?,
            revision: revision.ok_or_else(|| self.err("missing revision"))?,
            policy_epoch: policy_epoch.ok_or_else(|| self.err("missing policy_epoch"))?,
            total_quarantine_entries: total_quarantine_entries
                .ok_or_else(|| self.err("missing total_quarantine_entries"))?,
            active_quarantine_entries: active_quarantine_entries
                .ok_or_else(|| self.err("missing active_quarantine_entries"))?,
            locked_quarantine_entries: locked_quarantine_entries
                .ok_or_else(|| self.err("missing locked_quarantine_entries"))?,
            total_blocklist_rules: total_blocklist_rules
                .ok_or_else(|| self.err("missing total_blocklist_rules"))?,
            permanent_blocklist_rules: permanent_blocklist_rules
                .ok_or_else(|| self.err("missing permanent_blocklist_rules"))?,
            protected_rule_count: protected_rule_count
                .ok_or_else(|| self.err("missing protected_rule_count"))?,
            active_snapshot_digest_hex: active_snapshot_digest_hex
                .ok_or_else(|| self.err("missing active_snapshot_digest_hex"))?,
            active_patch_id: active_patch_id.ok_or_else(|| self.err("missing active_patch_id"))?,
            active_store_sequence: active_store_sequence
                .ok_or_else(|| self.err("missing active_store_sequence"))?,
            active_payload_blake3_hex: active_payload_blake3_hex
                .ok_or_else(|| self.err("missing active_payload_blake3_hex"))?,
            active_content_blake3_hex: active_content_blake3_hex
                .ok_or_else(|| self.err("missing active_content_blake3_hex"))?,
            in_pie_session: in_pie_session.ok_or_else(|| self.err("missing in_pie_session"))?,
            logical_tick: logical_tick.ok_or_else(|| self.err("missing logical_tick"))?,
            rollback_stack_depth: rollback_stack_depth
                .ok_or_else(|| self.err("missing rollback_stack_depth"))?,
            policy: policy.ok_or_else(|| self.err("missing policy"))?,
            history: history.ok_or_else(|| self.err("missing history"))?,
            diagnostics: diagnostics.ok_or_else(|| self.err("missing diagnostics"))?,
            events: events.ok_or_else(|| self.err("missing events"))?,
            runtime_state_digest_hex: runtime_state_digest_hex
                .ok_or_else(|| self.err("missing runtime_state_digest_hex"))?,
            snapshot_digest_hex: snapshot_digest_hex
                .ok_or_else(|| self.err("missing snapshot_digest_hex"))?,
        })
    }
}

// ============================================================================
// 严格 RON 解析器（拒绝未知字段、重复键与浮点字面量）
// ============================================================================

struct RonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModQuarantineDeltaBridgeError {
        ModQuarantineDeltaBridgeError::ParseError {
            format: "RON",
            message: message.into(),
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
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            other => Err(self.err(format!(
                "expected '{}' at byte {}, got {:?}",
                expected as char, self.pos, other
            ))),
        }
    }

    fn enter_depth(&mut self) -> Result<(), ModQuarantineDeltaBridgeError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(self.err("maximum RON nesting depth exceeded"));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_ident(&mut self) -> Result<&'a str, ModQuarantineDeltaBridgeError> {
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
            return Err(self.err(format!("expected identifier at byte {}", self.pos)));
        }
        Ok(&self.src[start..self.pos])
    }

    fn parse_string(&mut self) -> Result<String, ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .peek()
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .src
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| self.err("truncated \\u escape"))?;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| self.err("invalid hex in \\u escape"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => {
                            return Err(
                                self.err(format!("invalid escape character '{}'", other as char))
                            );
                        }
                    }
                }
                _ => {
                    self.pos -= 1;
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated RON string"))
    }

    fn parse_bool(&mut self) -> Result<bool, ModQuarantineDeltaBridgeError> {
        let ident = self.parse_ident()?;
        match ident {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(self.err(format!("expected bool, got '{other}'"))),
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModQuarantineDeltaBridgeError> {
        self.skip_ws();
        let start = self.pos;
        if self.peek() == Some(b'-') {
            return Err(self.err("negative integer not allowed for unsigned field"));
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(self.err("floating-point literals are forbidden"));
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err(format!("expected unsigned integer at byte {}", self.pos)));
        }
        self.src[start..self.pos]
            .parse::<u64>()
            .map_err(|err| self.err(format!("invalid u64: {err}")))
    }

    fn parse_u32(&mut self) -> Result<u32, ModQuarantineDeltaBridgeError> {
        let v = self.parse_u64()?;
        u32::try_from(v).map_err(|_| self.err(format!("u32 overflow: {v}")))
    }

    fn parse_usize(&mut self) -> Result<usize, ModQuarantineDeltaBridgeError> {
        let v = self.parse_u64()?;
        usize::try_from(v).map_err(|_| self.err(format!("usize overflow: {v}")))
    }

    fn parse_opt_str(&mut self) -> Result<Option<String>, ModQuarantineDeltaBridgeError> {
        let ident = self.parse_ident()?;
        match ident {
            "None" => Ok(None),
            "Some" => {
                self.expect_byte(b'(')?;
                let val = self.parse_string()?;
                self.expect_byte(b')')?;
                Ok(Some(val))
            }
            other => Err(self.err(format!("expected Option (Some/None), got '{other}'"))),
        }
    }

    fn parse_opt_u64(&mut self) -> Result<Option<u64>, ModQuarantineDeltaBridgeError> {
        let ident = self.parse_ident()?;
        match ident {
            "None" => Ok(None),
            "Some" => {
                self.expect_byte(b'(')?;
                let val = self.parse_u64()?;
                self.expect_byte(b')')?;
                Ok(Some(val))
            }
            other => Err(self.err(format!("expected Option (Some/None), got '{other}'"))),
        }
    }

    fn parse_string_set(&mut self) -> Result<BTreeSet<String>, ModQuarantineDeltaBridgeError> {
        self.enter_depth()?;
        self.expect_byte(b'[')?;
        let mut set = BTreeSet::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            set.insert(self.parse_string()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected ',' or ']' at byte {}", self.pos))),
            }
        }
        self.leave_depth();
        Ok(set)
    }

    fn parse_struct<F>(
        &mut self,
        expected_name: Option<&str>,
        mut on_field: F,
    ) -> Result<(), ModQuarantineDeltaBridgeError>
    where
        F: FnMut(&mut Self, &str) -> Result<(), ModQuarantineDeltaBridgeError>,
    {
        self.enter_depth()?;
        self.skip_ws();
        if let Some(name) = expected_name {
            let ident = self.parse_ident()?;
            if ident != name {
                return Err(self.err(format!("expected struct '{name}', got '{ident}'")));
            }
        }
        self.expect_byte(b'(')?;
        let mut seen = BTreeSet::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b')') {
                self.pos += 1;
                break;
            }
            let key = self.parse_ident()?.to_owned();
            if !seen.insert(key.clone()) {
                return Err(self.err(format!("duplicate RON field '{key}'")));
            }
            self.expect_byte(b':')?;
            on_field(self, &key)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected ',' or ')' at byte {}", self.pos))),
            }
        }
        self.leave_depth();
        Ok(())
    }

    fn parse_list<T, F>(&mut self, mut on_elem: F) -> Result<Vec<T>, ModQuarantineDeltaBridgeError>
    where
        F: FnMut(&mut Self) -> Result<T, ModQuarantineDeltaBridgeError>,
    {
        self.enter_depth()?;
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            items.push(on_elem(self)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err(format!("expected ',' or ']' at byte {}", self.pos))),
            }
        }
        self.leave_depth();
        Ok(items)
    }

    fn parse_policy(
        &mut self,
    ) -> Result<ModQuarantineDeltaRuntimePolicy, ModQuarantineDeltaBridgeError> {
        let mut audit_gate_policy = None;
        let mut protected_core_mod_ids = None;
        let mut protected_quarantine_entry_ids = None;
        let mut protected_blocklist_rule_ids = None;
        let mut approved_locked_entry_ids = None;
        let mut approved_permanent_rule_ids = None;
        let mut approved_core_mod_ids = None;
        let mut allow_locked_quarantine_mutation = None;
        let mut allow_permanent_blocklist_relaxation = None;
        let mut allow_protected_rule_policy_change = None;
        let mut allow_core_mod_quarantine = None;
        let mut allow_noop_patch = None;
        let mut allow_revision_regression = None;
        let mut allow_policy_epoch_regression = None;
        let mut block_persistence_during_pie = None;
        let mut max_history_len = None;
        let mut max_diagnostics_len = None;
        let mut max_events_len = None;
        let mut max_rollback_stack_len = None;

        self.parse_struct(None, |p, key| {
            match key {
                "audit_gate_policy" => {
                    let s = p.parse_string()?;
                    audit_gate_policy = Some(
                        ModQuarantineDeltaAuditGatePolicy::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown audit_gate_policy '{s}'")))?,
                    );
                }
                "protected_core_mod_ids" => protected_core_mod_ids = Some(p.parse_string_set()?),
                "protected_quarantine_entry_ids" => {
                    protected_quarantine_entry_ids = Some(p.parse_string_set()?);
                }
                "protected_blocklist_rule_ids" => {
                    protected_blocklist_rule_ids = Some(p.parse_string_set()?);
                }
                "approved_locked_entry_ids" => {
                    approved_locked_entry_ids = Some(p.parse_string_set()?);
                }
                "approved_permanent_rule_ids" => {
                    approved_permanent_rule_ids = Some(p.parse_string_set()?);
                }
                "approved_core_mod_ids" => approved_core_mod_ids = Some(p.parse_string_set()?),
                "allow_locked_quarantine_mutation" => {
                    allow_locked_quarantine_mutation = Some(p.parse_bool()?);
                }
                "allow_permanent_blocklist_relaxation" => {
                    allow_permanent_blocklist_relaxation = Some(p.parse_bool()?);
                }
                "allow_protected_rule_policy_change" => {
                    allow_protected_rule_policy_change = Some(p.parse_bool()?);
                }
                "allow_core_mod_quarantine" => allow_core_mod_quarantine = Some(p.parse_bool()?),
                "allow_noop_patch" => allow_noop_patch = Some(p.parse_bool()?),
                "allow_revision_regression" => allow_revision_regression = Some(p.parse_bool()?),
                "allow_policy_epoch_regression" => {
                    allow_policy_epoch_regression = Some(p.parse_bool()?);
                }
                "block_persistence_during_pie" => {
                    block_persistence_during_pie = Some(p.parse_bool()?);
                }
                "max_history_len" => max_history_len = Some(p.parse_usize()?),
                "max_diagnostics_len" => max_diagnostics_len = Some(p.parse_usize()?),
                "max_events_len" => max_events_len = Some(p.parse_usize()?),
                "max_rollback_stack_len" => max_rollback_stack_len = Some(p.parse_usize()?),
                other => return Err(p.err(format!("unknown policy field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaRuntimePolicy {
            audit_gate_policy: audit_gate_policy
                .ok_or_else(|| self.err("missing policy.audit_gate_policy"))?,
            protected_core_mod_ids: protected_core_mod_ids
                .ok_or_else(|| self.err("missing policy.protected_core_mod_ids"))?,
            protected_quarantine_entry_ids: protected_quarantine_entry_ids
                .ok_or_else(|| self.err("missing policy.protected_quarantine_entry_ids"))?,
            protected_blocklist_rule_ids: protected_blocklist_rule_ids
                .ok_or_else(|| self.err("missing policy.protected_blocklist_rule_ids"))?,
            approved_locked_entry_ids: approved_locked_entry_ids
                .ok_or_else(|| self.err("missing policy.approved_locked_entry_ids"))?,
            approved_permanent_rule_ids: approved_permanent_rule_ids
                .ok_or_else(|| self.err("missing policy.approved_permanent_rule_ids"))?,
            approved_core_mod_ids: approved_core_mod_ids
                .ok_or_else(|| self.err("missing policy.approved_core_mod_ids"))?,
            allow_locked_quarantine_mutation: allow_locked_quarantine_mutation
                .ok_or_else(|| self.err("missing policy.allow_locked_quarantine_mutation"))?,
            allow_permanent_blocklist_relaxation: allow_permanent_blocklist_relaxation
                .ok_or_else(|| self.err("missing policy.allow_permanent_blocklist_relaxation"))?,
            allow_protected_rule_policy_change: allow_protected_rule_policy_change
                .ok_or_else(|| self.err("missing policy.allow_protected_rule_policy_change"))?,
            allow_core_mod_quarantine: allow_core_mod_quarantine
                .ok_or_else(|| self.err("missing policy.allow_core_mod_quarantine"))?,
            allow_noop_patch: allow_noop_patch
                .ok_or_else(|| self.err("missing policy.allow_noop_patch"))?,
            allow_revision_regression: allow_revision_regression
                .ok_or_else(|| self.err("missing policy.allow_revision_regression"))?,
            allow_policy_epoch_regression: allow_policy_epoch_regression
                .ok_or_else(|| self.err("missing policy.allow_policy_epoch_regression"))?,
            block_persistence_during_pie: block_persistence_during_pie
                .ok_or_else(|| self.err("missing policy.block_persistence_during_pie"))?,
            max_history_len: max_history_len
                .ok_or_else(|| self.err("missing policy.max_history_len"))?,
            max_diagnostics_len: max_diagnostics_len
                .ok_or_else(|| self.err("missing policy.max_diagnostics_len"))?,
            max_events_len: max_events_len
                .ok_or_else(|| self.err("missing policy.max_events_len"))?,
            max_rollback_stack_len: max_rollback_stack_len
                .ok_or_else(|| self.err("missing policy.max_rollback_stack_len"))?,
        })
    }

    fn parse_tx_record(
        &mut self,
    ) -> Result<ModQuarantineDeltaTxRecord, ModQuarantineDeltaBridgeError> {
        let mut tx_id = None;
        let mut logical_tick = None;
        let mut patch_id = None;
        let mut store_sequence = None;
        let mut status = None;
        let mut pre_snapshot_digest_hex = None;
        let mut post_snapshot_digest_hex = None;
        let mut patch_digest_hex = None;
        let mut payload_blake3_hex = None;
        let mut content_blake3_hex = None;
        let mut persisted_to_store = None;
        let mut total_operations = None;
        let mut summary = None;
        let mut tx_digest_hex = None;

        self.parse_struct(None, |p, key| {
            match key {
                "tx_id" => tx_id = Some(p.parse_u64()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "patch_id" => patch_id = Some(p.parse_string()?),
                "store_sequence" => store_sequence = Some(p.parse_opt_u64()?),
                "status" => {
                    let s = p.parse_string()?;
                    status = Some(
                        ModQuarantineDeltaTxStatus::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown tx status '{s}'")))?,
                    );
                }
                "pre_snapshot_digest_hex" => pre_snapshot_digest_hex = Some(p.parse_string()?),
                "post_snapshot_digest_hex" => post_snapshot_digest_hex = Some(p.parse_string()?),
                "patch_digest_hex" => patch_digest_hex = Some(p.parse_opt_str()?),
                "payload_blake3_hex" => payload_blake3_hex = Some(p.parse_opt_str()?),
                "content_blake3_hex" => content_blake3_hex = Some(p.parse_opt_str()?),
                "persisted_to_store" => persisted_to_store = Some(p.parse_bool()?),
                "total_operations" => total_operations = Some(p.parse_u32()?),
                "summary" => summary = Some(p.parse_string()?),
                "tx_digest_hex" => tx_digest_hex = Some(p.parse_string()?),
                other => return Err(p.err(format!("unknown tx record field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaTxRecord {
            tx_id: tx_id.ok_or_else(|| self.err("missing tx.tx_id"))?,
            logical_tick: logical_tick.ok_or_else(|| self.err("missing tx.logical_tick"))?,
            patch_id: patch_id.ok_or_else(|| self.err("missing tx.patch_id"))?,
            store_sequence: store_sequence.ok_or_else(|| self.err("missing tx.store_sequence"))?,
            status: status.ok_or_else(|| self.err("missing tx.status"))?,
            pre_snapshot_digest_hex: pre_snapshot_digest_hex
                .ok_or_else(|| self.err("missing tx.pre_snapshot_digest_hex"))?,
            post_snapshot_digest_hex: post_snapshot_digest_hex
                .ok_or_else(|| self.err("missing tx.post_snapshot_digest_hex"))?,
            patch_digest_hex: patch_digest_hex
                .ok_or_else(|| self.err("missing tx.patch_digest_hex"))?,
            payload_blake3_hex: payload_blake3_hex
                .ok_or_else(|| self.err("missing tx.payload_blake3_hex"))?,
            content_blake3_hex: content_blake3_hex
                .ok_or_else(|| self.err("missing tx.content_blake3_hex"))?,
            persisted_to_store: persisted_to_store
                .ok_or_else(|| self.err("missing tx.persisted_to_store"))?,
            total_operations: total_operations
                .ok_or_else(|| self.err("missing tx.total_operations"))?,
            summary: summary.ok_or_else(|| self.err("missing tx.summary"))?,
            tx_digest_hex: tx_digest_hex.ok_or_else(|| self.err("missing tx.tx_digest_hex"))?,
        })
    }

    fn parse_diagnostic(
        &mut self,
    ) -> Result<ModQuarantineDeltaRuntimeDiagnostic, ModQuarantineDeltaBridgeError> {
        let mut seq = None;
        let mut logical_tick = None;
        let mut severity = None;
        let mut code = None;
        let mut target_id = None;
        let mut message = None;

        self.parse_struct(None, |p, key| {
            match key {
                "seq" => seq = Some(p.parse_u64()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "severity" => {
                    let s = p.parse_string()?;
                    severity = Some(
                        ModQuarantineDeltaDiagnosticSeverity::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown diagnostic severity '{s}'")))?,
                    );
                }
                "code" => {
                    let s = p.parse_string()?;
                    code = Some(
                        ModQuarantineDeltaRuntimeDiagnosticCode::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown diagnostic code '{s}'")))?,
                    );
                }
                "target_id" => target_id = Some(p.parse_string()?),
                "message" => message = Some(p.parse_string()?),
                other => return Err(p.err(format!("unknown diagnostic field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaRuntimeDiagnostic {
            seq: seq.ok_or_else(|| self.err("missing diagnostic.seq"))?,
            logical_tick: logical_tick
                .ok_or_else(|| self.err("missing diagnostic.logical_tick"))?,
            severity: severity.ok_or_else(|| self.err("missing diagnostic.severity"))?,
            code: code.ok_or_else(|| self.err("missing diagnostic.code"))?,
            target_id: target_id.ok_or_else(|| self.err("missing diagnostic.target_id"))?,
            message: message.ok_or_else(|| self.err("missing diagnostic.message"))?,
        })
    }

    fn parse_event(
        &mut self,
    ) -> Result<ModQuarantineDeltaRuntimeEvent, ModQuarantineDeltaBridgeError> {
        let mut seq = None;
        let mut logical_tick = None;
        let mut kind = None;
        let mut patch_id = None;
        let mut store_sequence = None;
        let mut tx_id = None;
        let mut details = None;

        self.parse_struct(None, |p, key| {
            match key {
                "seq" => seq = Some(p.parse_u64()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "kind" => {
                    let s = p.parse_string()?;
                    kind = Some(
                        ModQuarantineDeltaEventKind::parse_str(&s)
                            .ok_or_else(|| p.err(format!("unknown event kind '{s}'")))?,
                    );
                }
                "patch_id" => patch_id = Some(p.parse_opt_str()?),
                "store_sequence" => store_sequence = Some(p.parse_opt_u64()?),
                "tx_id" => tx_id = Some(p.parse_opt_u64()?),
                "details" => details = Some(p.parse_string()?),
                other => return Err(p.err(format!("unknown event field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaRuntimeEvent {
            seq: seq.ok_or_else(|| self.err("missing event.seq"))?,
            logical_tick: logical_tick.ok_or_else(|| self.err("missing event.logical_tick"))?,
            kind: kind.ok_or_else(|| self.err("missing event.kind"))?,
            patch_id: patch_id.ok_or_else(|| self.err("missing event.patch_id"))?,
            store_sequence: store_sequence
                .ok_or_else(|| self.err("missing event.store_sequence"))?,
            tx_id: tx_id.ok_or_else(|| self.err("missing event.tx_id"))?,
            details: details.ok_or_else(|| self.err("missing event.details"))?,
        })
    }

    fn parse_snapshot(
        &mut self,
    ) -> Result<ModQuarantineDeltaRuntimeSnapshot, ModQuarantineDeltaBridgeError> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut revision = None;
        let mut policy_epoch = None;
        let mut total_quarantine_entries = None;
        let mut active_quarantine_entries = None;
        let mut locked_quarantine_entries = None;
        let mut total_blocklist_rules = None;
        let mut permanent_blocklist_rules = None;
        let mut protected_rule_count = None;
        let mut active_snapshot_digest_hex = None;
        let mut active_patch_id = None;
        let mut active_store_sequence = None;
        let mut active_payload_blake3_hex = None;
        let mut active_content_blake3_hex = None;
        let mut in_pie_session = None;
        let mut logical_tick = None;
        let mut rollback_stack_depth = None;
        let mut policy = None;
        let mut history = None;
        let mut diagnostics = None;
        let mut events = None;
        let mut runtime_state_digest_hex = None;
        let mut snapshot_digest_hex = None;

        self.parse_struct(Some("ModQuarantineDeltaRuntimeSnapshot"), |p, key| {
            match key {
                "schema_version" => schema_version = Some(p.parse_u32()?),
                "workspace_id" => workspace_id = Some(p.parse_string()?),
                "revision" => revision = Some(p.parse_u64()?),
                "policy_epoch" => policy_epoch = Some(p.parse_u64()?),
                "total_quarantine_entries" => total_quarantine_entries = Some(p.parse_u32()?),
                "active_quarantine_entries" => active_quarantine_entries = Some(p.parse_u32()?),
                "locked_quarantine_entries" => locked_quarantine_entries = Some(p.parse_u32()?),
                "total_blocklist_rules" => total_blocklist_rules = Some(p.parse_u32()?),
                "permanent_blocklist_rules" => permanent_blocklist_rules = Some(p.parse_u32()?),
                "protected_rule_count" => protected_rule_count = Some(p.parse_u32()?),
                "active_snapshot_digest_hex" => {
                    active_snapshot_digest_hex = Some(p.parse_string()?)
                }
                "active_patch_id" => active_patch_id = Some(p.parse_opt_str()?),
                "active_store_sequence" => active_store_sequence = Some(p.parse_opt_u64()?),
                "active_payload_blake3_hex" => active_payload_blake3_hex = Some(p.parse_opt_str()?),
                "active_content_blake3_hex" => active_content_blake3_hex = Some(p.parse_opt_str()?),
                "in_pie_session" => in_pie_session = Some(p.parse_bool()?),
                "logical_tick" => logical_tick = Some(p.parse_u64()?),
                "rollback_stack_depth" => rollback_stack_depth = Some(p.parse_u32()?),
                "policy" => policy = Some(p.parse_policy()?),
                "history" => history = Some(p.parse_list(Self::parse_tx_record)?),
                "diagnostics" => diagnostics = Some(p.parse_list(Self::parse_diagnostic)?),
                "events" => events = Some(p.parse_list(Self::parse_event)?),
                "runtime_state_digest_hex" => runtime_state_digest_hex = Some(p.parse_string()?),
                "snapshot_digest_hex" => snapshot_digest_hex = Some(p.parse_string()?),
                other => return Err(p.err(format!("unknown snapshot field '{other}'"))),
            }
            Ok(())
        })?;

        Ok(ModQuarantineDeltaRuntimeSnapshot {
            schema_version: schema_version.ok_or_else(|| self.err("missing schema_version"))?,
            workspace_id: workspace_id.ok_or_else(|| self.err("missing workspace_id"))?,
            revision: revision.ok_or_else(|| self.err("missing revision"))?,
            policy_epoch: policy_epoch.ok_or_else(|| self.err("missing policy_epoch"))?,
            total_quarantine_entries: total_quarantine_entries
                .ok_or_else(|| self.err("missing total_quarantine_entries"))?,
            active_quarantine_entries: active_quarantine_entries
                .ok_or_else(|| self.err("missing active_quarantine_entries"))?,
            locked_quarantine_entries: locked_quarantine_entries
                .ok_or_else(|| self.err("missing locked_quarantine_entries"))?,
            total_blocklist_rules: total_blocklist_rules
                .ok_or_else(|| self.err("missing total_blocklist_rules"))?,
            permanent_blocklist_rules: permanent_blocklist_rules
                .ok_or_else(|| self.err("missing permanent_blocklist_rules"))?,
            protected_rule_count: protected_rule_count
                .ok_or_else(|| self.err("missing protected_rule_count"))?,
            active_snapshot_digest_hex: active_snapshot_digest_hex
                .ok_or_else(|| self.err("missing active_snapshot_digest_hex"))?,
            active_patch_id: active_patch_id.ok_or_else(|| self.err("missing active_patch_id"))?,
            active_store_sequence: active_store_sequence
                .ok_or_else(|| self.err("missing active_store_sequence"))?,
            active_payload_blake3_hex: active_payload_blake3_hex
                .ok_or_else(|| self.err("missing active_payload_blake3_hex"))?,
            active_content_blake3_hex: active_content_blake3_hex
                .ok_or_else(|| self.err("missing active_content_blake3_hex"))?,
            in_pie_session: in_pie_session.ok_or_else(|| self.err("missing in_pie_session"))?,
            logical_tick: logical_tick.ok_or_else(|| self.err("missing logical_tick"))?,
            rollback_stack_depth: rollback_stack_depth
                .ok_or_else(|| self.err("missing rollback_stack_depth"))?,
            policy: policy.ok_or_else(|| self.err("missing policy"))?,
            history: history.ok_or_else(|| self.err("missing history"))?,
            diagnostics: diagnostics.ok_or_else(|| self.err("missing diagnostics"))?,
            events: events.ok_or_else(|| self.err("missing events"))?,
            runtime_state_digest_hex: runtime_state_digest_hex
                .ok_or_else(|| self.err("missing runtime_state_digest_hex"))?,
            snapshot_digest_hex: snapshot_digest_hex
                .ok_or_else(|| self.err("missing snapshot_digest_hex"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_store_dir(tag: &str) -> PathBuf {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ue_mod_quarantine_bridge_unit_{}_{}_{}",
            std::process::id(),
            id,
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp store dir");
        dir
    }

    fn mod_id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn sample_baseline() -> ModQuarantineSnapshot {
        let locked_entry = ModQuarantineEntry::new(
            "q-locked-exploit",
            mod_id("rogue.exploit"),
            ModQuarantineSeverity::Critical,
            ModQuarantineReasonKind::SandboxViolation,
            "attempted host fs escape",
            "security-team",
        )
        .with_status(ModQuarantineStatus::Active)
        .with_locked(true)
        .with_affected_version("1.0.0")
        .with_tag("critical");

        let permanent_rule = ModBlocklistEntry::new(
            "blk-perm-malware",
            ModBlocklistScope::ModId,
            "rogue.malware",
            ModBlocklistEnforcement::HardRevoke,
            "known malicious payload",
            "security-team",
        )
        .with_permanent(true)
        .with_tag("malware");

        ModQuarantineSnapshot::builder("ws-quarantine-unit", 1)
            .policy_epoch(1)
            .quarantine_entry(locked_entry)
            .blocklist_entry(permanent_rule)
            .protected_rule_id("blk-perm-malware")
            .build()
            .expect("valid baseline snapshot")
    }

    fn sample_regular_target(rev: u64, entry_id: &str, target_mod: &str) -> ModQuarantineSnapshot {
        let mut builder = ModQuarantineSnapshot::builder("ws-quarantine-unit", rev)
            .policy_epoch(1)
            .quarantine_entry(
                ModQuarantineEntry::new(
                    "q-locked-exploit",
                    mod_id("rogue.exploit"),
                    ModQuarantineSeverity::Critical,
                    ModQuarantineReasonKind::SandboxViolation,
                    "attempted host fs escape",
                    "security-team",
                )
                .with_status(ModQuarantineStatus::Active)
                .with_locked(true)
                .with_affected_version("1.0.0")
                .with_tag("critical"),
            )
            .blocklist_entry(
                ModBlocklistEntry::new(
                    "blk-perm-malware",
                    ModBlocklistScope::ModId,
                    "rogue.malware",
                    ModBlocklistEnforcement::HardRevoke,
                    "known malicious payload",
                    "security-team",
                )
                .with_permanent(true)
                .with_tag("malware"),
            )
            .protected_rule_id("blk-perm-malware");

        builder = builder.quarantine_entry(
            ModQuarantineEntry::new(
                entry_id,
                mod_id(target_mod),
                ModQuarantineSeverity::Medium,
                ModQuarantineReasonKind::CrashLoop,
                "repeated startup crash",
                "triage-bot",
            )
            .with_status(ModQuarantineStatus::Active),
        );
        builder.build().expect("valid target snapshot")
    }

    #[test]
    fn unit_dual_preview_hot_swap_persist_and_local_rollback() {
        let dir = temp_store_dir("hotswap_rollback");
        let store = ModQuarantineDeltaPatchStore::open(&dir).expect("open store");
        let base = sample_baseline();
        let mut bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
            base.clone(),
            ModQuarantineDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        bridge.advance_logical_tick(10);

        let target = sample_regular_target(2, "q-crash-mod", "community.crashy");
        let preview = bridge
            .preview_target_snapshot(&target)
            .expect("preview target");
        assert!(preview.gate_decision.is_allowed());
        assert!(!preview.would_be_no_op);
        assert_eq!(preview.projected_active_quarantine_count, Some(2));
        assert_eq!(bridge.active_asset_snapshot().revision, 1);

        let req = ModQuarantineDeltaPersistRequest::new(
            &store,
            "patch-q-001",
            1,
            "qa-bot",
            "quarantine crashy mod",
        );
        let outcome = bridge
            .hot_swap_to_target_snapshot(&target, Some(&req), ModQuarantineDeltaHotSwapFault::None)
            .expect("hot swap");
        assert_eq!(outcome.tx.status, ModQuarantineDeltaTxStatus::Committed);
        assert!(bridge.is_mod_quarantined(&mod_id("community.crashy")));
        assert_eq!(bridge.rollback_depth(), 1);

        let rb_req = ModQuarantineDeltaPersistRequest::new(
            &store,
            "patch-q-002-rb",
            2,
            "qa-bot",
            "rollback crashy mod",
        );
        let rb = bridge
            .rollback_last_transaction(Some(&rb_req), ModQuarantineDeltaHotSwapFault::None)
            .expect("local rollback");
        assert_eq!(rb.tx.status, ModQuarantineDeltaTxStatus::RolledBack);
        assert_eq!(
            bridge.active_asset_snapshot().snapshot_digest_blake3,
            base.snapshot_digest_blake3
        );
        assert!(!bridge.is_mod_quarantined(&mod_id("community.crashy")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit_approval_gates_reject_with_zero_side_effects_until_tokenized() {
        let base = sample_baseline();
        let mut policy = ModQuarantineDeltaRuntimePolicy::default();
        policy
            .protected_core_mod_ids
            .insert(String::from("core.engine"));
        let mut bridge =
            ModQuarantineDeltaPatchRuntimeBridge::new(base.clone(), policy.clone()).expect("init");
        let pre_digest = bridge.runtime_state_digest_blake3();

        // 1. 尝试解除锁定隔离条目 -> ApprovalRequired 且零副作用
        let unlock_target_builder = ModQuarantineSnapshot::builder("ws-quarantine-unit", 2)
            .policy_epoch(1)
            .quarantine_entry(
                ModQuarantineEntry::new(
                    "q-locked-exploit",
                    mod_id("rogue.exploit"),
                    ModQuarantineSeverity::Critical,
                    ModQuarantineReasonKind::SandboxViolation,
                    "attempted host fs escape",
                    "security-team",
                )
                .with_status(ModQuarantineStatus::Released)
                .with_locked(false)
                .with_affected_version("1.0.0")
                .with_tag("critical"),
            )
            .blocklist_entry(
                ModBlocklistEntry::new(
                    "blk-perm-malware",
                    ModBlocklistScope::ModId,
                    "rogue.malware",
                    ModBlocklistEnforcement::HardRevoke,
                    "known malicious payload",
                    "security-team",
                )
                .with_permanent(true)
                .with_tag("malware"),
            )
            .protected_rule_id("blk-perm-malware");
        let unlock_target = unlock_target_builder.build().expect("unlock target");
        let err = bridge
            .hot_swap_to_target_snapshot(&unlock_target, None, ModQuarantineDeltaHotSwapFault::None)
            .expect_err("locked entry must require approval");
        match err {
            ModQuarantineDeltaBridgeError::ApprovalRequired(dec) => {
                assert!(dec.locked_entries_touched.contains("q-locked-exploit"));
            }
            other => panic!("unexpected err: {other:?}"),
        }
        assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);
        assert!(bridge.history().is_empty());
        assert!(bridge.diagnostics().is_empty());

        // 2. 尝试误隔离核心 Mod -> ApprovalRequired 且零副作用
        let core_target = sample_regular_target(2, "q-core-oops", "core.engine");
        let err2 = bridge
            .hot_swap_to_target_snapshot(&core_target, None, ModQuarantineDeltaHotSwapFault::None)
            .expect_err("core mod quarantine must require approval");
        match err2 {
            ModQuarantineDeltaBridgeError::ApprovalRequired(dec) => {
                assert!(dec.core_mods_quarantined.contains("core.engine"));
            }
            other => panic!("unexpected err: {other:?}"),
        }
        assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);

        // 3. 授予精确审批令牌后放行
        policy
            .approved_locked_entry_ids
            .insert(String::from("q-locked-exploit"));
        bridge.set_policy(policy).expect("set policy");
        let ok = bridge
            .hot_swap_to_target_snapshot(&unlock_target, None, ModQuarantineDeltaHotSwapFault::None)
            .expect("approved locked entry mutation succeeds");
        assert_eq!(
            ok.tx.status,
            ModQuarantineDeltaTxStatus::CommittedInMemoryOnly
        );
        assert!(!bridge.is_mod_quarantined(&mod_id("rogue.exploit")));
    }

    #[test]
    fn unit_fault_injection_all_four_stages_zero_pollution() {
        let dir = temp_store_dir("fault_injection");
        let store = ModQuarantineDeltaPatchStore::open(&dir).expect("open store");
        let base = sample_baseline();
        let mut bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
            base.clone(),
            ModQuarantineDeltaRuntimePolicy::default(),
        )
        .expect("init");
        let target = sample_regular_target(2, "q-fault-mod", "community.faulty");
        let req = ModQuarantineDeltaPersistRequest::new(&store, "patch-fault", 1, "qa", "test");
        let pre_digest = bridge.runtime_state_digest_blake3();

        for fault in [
            ModQuarantineDeltaHotSwapFault::BeforeApply,
            ModQuarantineDeltaHotSwapFault::AfterApplyBeforePersist,
            ModQuarantineDeltaHotSwapFault::BeforeCommit,
            ModQuarantineDeltaHotSwapFault::DuringStorePersist(
                ModQuarantineDeltaPatchFaultInjection::FailBeforeReplace,
            ),
            ModQuarantineDeltaHotSwapFault::DuringStorePersist(
                ModQuarantineDeltaPatchFaultInjection::FailDuringReplaceRollback,
            ),
        ] {
            let err = bridge
                .hot_swap_to_target_snapshot(&target, Some(&req), fault)
                .expect_err("fault must abort");
            assert!(matches!(
                err,
                ModQuarantineDeltaBridgeError::FaultInjected { .. }
            ));
            assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);
            assert_eq!(bridge.active_asset_snapshot().revision, 1);
            assert!(store.load_active().expect("load active").is_none());
        }

        // SimulateHalfWriteCrash 模拟落盘中途断电：运行时零污染回滚，磁盘半写可被检测并由 SafeRecover 降级恢复。
        let half_write_err = bridge
            .hot_swap_to_target_snapshot(
                &target,
                Some(&req),
                ModQuarantineDeltaHotSwapFault::DuringStorePersist(
                    ModQuarantineDeltaPatchFaultInjection::SimulateHalfWriteCrash,
                ),
            )
            .expect_err("half-write crash must abort");
        assert!(matches!(
            half_write_err,
            ModQuarantineDeltaBridgeError::FaultInjected { .. }
        ));
        assert_eq!(bridge.runtime_state_digest_blake3(), pre_digest);
        assert_eq!(bridge.active_asset_snapshot().revision, 1);
        assert!(store.load_active().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit_pie_isolation_and_exact_host_restore() {
        let dir = temp_store_dir("pie_iso");
        let store = ModQuarantineDeltaPatchStore::open(&dir).expect("open store");
        let base = sample_baseline();
        let mut bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
            base,
            ModQuarantineDeltaRuntimePolicy::default(),
        )
        .expect("init");
        let pre_hash = bridge.enter_pie_session().expect("enter PIE");
        assert!(bridge.is_in_pie_session());

        let target = sample_regular_target(2, "q-pie-trial", "community.trial");
        let req = ModQuarantineDeltaPersistRequest::new(&store, "patch-pie", 1, "qa", "pie");
        let blocked = bridge
            .hot_swap_to_target_snapshot(&target, Some(&req), ModQuarantineDeltaHotSwapFault::None)
            .expect_err("store write blocked during PIE");
        assert_eq!(
            blocked,
            ModQuarantineDeltaBridgeError::PiePersistenceBlocked
        );

        // 内存沙箱试运行允许
        bridge
            .hot_swap_to_target_snapshot(&target, None, ModQuarantineDeltaHotSwapFault::None)
            .expect("in-memory PIE trial succeeds");
        assert!(bridge.is_mod_quarantined(&mod_id("community.trial")));

        // 重置 PIE 状态回到捕获快照
        bridge.reset_pie_state();
        assert!(!bridge.is_mod_quarantined(&mod_id("community.trial")));

        // 退出 PIE 逐比特恢复宿主摘要
        let post_hash = bridge.exit_pie_session().expect("exit PIE");
        assert_eq!(post_hash, pre_hash);
        assert!(!bridge.is_in_pie_session());
        assert!(bridge.events().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit_canonical_ron_and_json_roundtrip_and_tamper_rejection() {
        let base = sample_baseline();
        let mut bridge = ModQuarantineDeltaPatchRuntimeBridge::new(
            base,
            ModQuarantineDeltaRuntimePolicy::default(),
        )
        .expect("init");
        bridge.advance_logical_tick(42);
        let target = sample_regular_target(2, "q-ser", "community.ser");
        bridge
            .hot_swap_to_target_snapshot(&target, None, ModQuarantineDeltaHotSwapFault::None)
            .expect("apply");

        let snap = bridge.capture_runtime_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron_buf = String::from("stale");
        snap.to_canonical_ron_into(&mut ron_buf);
        assert!(!ron_buf.contains("\r\n"));
        assert_eq!(ron_buf, snap.to_canonical_ron());
        let from_ron =
            ModQuarantineDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("parse ron");
        assert_eq!(from_ron, snap);

        let mut json_buf = String::from("stale");
        snap.to_deterministic_json_into(&mut json_buf, true);
        assert_eq!(json_buf, snap.to_deterministic_json(true));
        let from_json =
            ModQuarantineDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("parse json");
        assert_eq!(from_json, snap);

        // 拒绝未知字段
        let unknown_json = json_buf.replacen('{', "{\"extra_unknown\": 1,", 1);
        assert!(matches!(
            ModQuarantineDeltaRuntimeSnapshot::from_json_str(&unknown_json),
            Err(ModQuarantineDeltaBridgeError::ParseError { format: "JSON", .. })
        ));
        let unknown_ron =
            ron_buf.replacen("schema_version:", "extra_unknown: 1, schema_version:", 1);
        assert!(matches!(
            ModQuarantineDeltaRuntimeSnapshot::from_ron_str(&unknown_ron),
            Err(ModQuarantineDeltaBridgeError::ParseError { format: "RON", .. })
        ));

        // 拒绝重复键
        let dup_json = json_buf.replacen(
            "\"schema_version\": 1,",
            "\"schema_version\": 1, \"schema_version\": 1,",
            1,
        );
        assert!(matches!(
            ModQuarantineDeltaRuntimeSnapshot::from_json_str(&dup_json),
            Err(ModQuarantineDeltaBridgeError::ParseError { format: "JSON", .. })
        ));

        // 拒绝浮点字面量
        let float_json = json_buf.replacen("\"revision\": 2,", "\"revision\": 2.5,", 1);
        assert!(matches!(
            ModQuarantineDeltaRuntimeSnapshot::from_json_str(&float_json),
            Err(ModQuarantineDeltaBridgeError::ParseError { format: "JSON", .. })
        ));
        let float_ron = ron_buf.replacen("revision: 2,", "revision: 2.5,", 1);
        assert!(matches!(
            ModQuarantineDeltaRuntimeSnapshot::from_ron_str(&float_ron),
            Err(ModQuarantineDeltaBridgeError::ParseError { format: "RON", .. })
        ));

        // 拒绝自摘要篡改
        let tampered = json_buf.replacen("\"logical_tick\": 42,", "\"logical_tick\": 99,", 1);
        assert!(matches!(
            ModQuarantineDeltaRuntimeSnapshot::from_json_str(&tampered),
            Err(ModQuarantineDeltaBridgeError::TamperedSnapshot { .. })
        ));
    }
}
