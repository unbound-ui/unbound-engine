//! 多语言字体回退链增量补丁运行时热切换与 PIE 隔离桥接器（Engine 轨道 Spec #297）。
//!
//! 职责边界：
//! - 对接 `unbound_engine_persist::i18n_font_fallback_delta_patch_store` 原子持久化存储，
//!   提供 `Strict` / `SafeRecover` 双模式加载、双层 BLAKE3 摘要与两阶段审批令牌核验、
//!   运行时策略门禁、事务化原子热切换（含可注入故障零污染保证）、本地与存储双路径确定性回滚、
//!   多语言字体回退链确定性解析、规范 RON / JSON 快照序列化以及 `PieParticipant` 零泄漏隔离。
//! - 全程零浮点、零墙钟、全有序集合（`BTreeMap` / `BTreeSet`），零渲染侧依赖与零新增外部依赖。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine_persist::i18n_font_fallback_delta_patch_store::{
    I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE, I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
    I18nFontEntryDelta, I18nFontFallbackApprovalChallenge, I18nFontFallbackApprovalToken,
    I18nFontFallbackBaseline, I18nFontFallbackDeltaFontEntry, I18nFontFallbackDeltaOpKind,
    I18nFontFallbackDeltaPatchBuildParams, I18nFontFallbackDeltaPatchCommitReport,
    I18nFontFallbackDeltaPatchFaultHook, I18nFontFallbackDeltaPatchRecord,
    I18nFontFallbackDeltaPatchRecoverySource, I18nFontFallbackDeltaPatchRollbackReport,
    I18nFontFallbackDeltaPatchStore, I18nFontFallbackDeltaPatchStoreError,
    I18nFontFallbackDeltaRole, I18nFontFallbackDeltaScript, I18nFontFallbackLoadPolicy,
    I18nFontFallbackStructuredDiff, I18nLocaleChainDelta, I18nLocaleFallbackChainDelta,
    I18nScriptChainDelta, apply_i18n_font_fallback_delta_patch_to_baseline,
    diff_i18n_font_fallback_baselines,
};

/// 桥接器运行态快照 Schema 版本号。
pub const I18N_FONT_FALLBACK_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;

/// `PieParticipant` 注册名称。
pub const I18N_FONT_FALLBACK_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "i18n_font_fallback_delta_patch_runtime_bridge";

/// 运行时状态摘要 BLAKE3 域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.i18n_font_fallback_delta_bridge.state.v1";

/// 运行时快照摘要 BLAKE3 域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.i18n_font_fallback_delta_bridge.snapshot.v1";

/// 事务记录摘要 BLAKE3 域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.i18n_font_fallback_delta_bridge.tx.v1";

/// 默认保留的最大事务历史条数。
pub const DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_HISTORY_LEN: usize = 64;

/// 默认保留的最大运行时诊断条数。
pub const DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_DIAGNOSTICS_LEN: usize = 128;

/// 默认保留的最大运行时审计事件条数。
pub const DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_EVENTS_LEN: usize = 128;

/// 默认保留的最大本地回滚栈深度。
pub const DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_ROLLBACK_STACK_LEN: usize = 32;

const MIN_SIZE_ADJUST_BPS: u32 = 5_000;
const MAX_SIZE_ADJUST_BPS: u32 = 20_000;

/// 持久化存储加载模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nFontFallbackDeltaStoreLoadMode {
    /// 严格模式：活跃主文件缺失、损坏、校验失败或门禁拒绝时直接返回显式错误。
    Strict,
    /// 安全自愈模式：主文件损坏时自动隔离并尝试 `.bak`/历史环恢复，失败或空库时安全降级至基线并记录诊断。
    #[default]
    SafeRecover,
}

impl I18nFontFallbackDeltaStoreLoadMode {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "strict" => Some(Self::Strict),
            "safe_recover" => Some(Self::SafeRecover),
            _ => None,
        }
    }

    /// 转换为底层存储加载策略。
    #[must_use]
    pub const fn to_store_policy(self) -> I18nFontFallbackLoadPolicy {
        match self {
            Self::Strict => I18nFontFallbackLoadPolicy::Strict,
            Self::SafeRecover => I18nFontFallbackLoadPolicy::SafeRecover,
        }
    }
}

/// 策略门禁判定结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nFontFallbackDeltaGateVerdict {
    /// 允许执行热切换。
    Allowed,
    /// 需要额外显式审批白名单放行。
    ApprovalRequired,
    /// 硬性策略阻断。
    Blocked,
}

impl I18nFontFallbackDeltaGateVerdict {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::ApprovalRequired => "approval_required",
            Self::Blocked => "blocked",
        }
    }
}

/// 热切换与落盘事务可注入故障类型（供原子性零污染测试使用）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaHotSwapFault {
    /// 不注入故障。
    #[default]
    None,
    /// 在内存状态提交前中断，验证运行时内存零污染。
    FailBeforeCommit,
    /// 在持久化存储原子落盘阶段注入底层故障钩子，验证磁盘与内存双向零污染。
    FailDuringStorePersist(I18nFontFallbackDeltaPatchFaultHook),
}

/// 事务类型分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nFontFallbackDeltaTxKind {
    /// 从持久化存储加载并应用。
    LoadFromStore,
    /// 仅在内存中应用增量补丁记录。
    ApplyPatchRecord,
    /// 原子落盘并应用增量补丁记录。
    PersistAndApplyPatchRecord,
    /// 基于目标基线自动规划差异并热切换。
    HotSwapTargetBaseline,
    /// 本地回滚栈单步回滚。
    RollbackLocal,
    /// 按存储逻辑序号执行可审计回滚并同步运行态。
    RollbackToStoreSeq,
    /// 按存储补丁 ID 执行可审计回滚并同步运行态。
    RollbackToStorePatchId,
    /// 运行时策略热更新。
    PolicyUpdate,
}

impl I18nFontFallbackDeltaTxKind {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoadFromStore => "load_from_store",
            Self::ApplyPatchRecord => "apply_patch_record",
            Self::PersistAndApplyPatchRecord => "persist_and_apply_patch_record",
            Self::HotSwapTargetBaseline => "hot_swap_target_baseline",
            Self::RollbackLocal => "rollback_local",
            Self::RollbackToStoreSeq => "rollback_to_store_seq",
            Self::RollbackToStorePatchId => "rollback_to_store_patch_id",
            Self::PolicyUpdate => "policy_update",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "load_from_store" => Some(Self::LoadFromStore),
            "apply_patch_record" => Some(Self::ApplyPatchRecord),
            "persist_and_apply_patch_record" => Some(Self::PersistAndApplyPatchRecord),
            "hot_swap_target_baseline" => Some(Self::HotSwapTargetBaseline),
            "rollback_local" => Some(Self::RollbackLocal),
            "rollback_to_store_seq" => Some(Self::RollbackToStoreSeq),
            "rollback_to_store_patch_id" => Some(Self::RollbackToStorePatchId),
            "policy_update" => Some(Self::PolicyUpdate),
            _ => None,
        }
    }
}

/// 事务执行结果状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nFontFallbackDeltaTxStatus {
    /// 已原子提交。
    Committed,
    /// 无结构差异（幂等空操作）。
    NoOp,
    /// 触发 `SafeRecover` 降级至初始基线。
    DegradedToBaseline,
    /// 被门禁或校验拒绝。
    Rejected,
    /// 已执行确定性回滚。
    RolledBack,
}

impl I18nFontFallbackDeltaTxStatus {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::NoOp => "no_op",
            Self::DegradedToBaseline => "degraded_to_baseline",
            Self::Rejected => "rejected",
            Self::RolledBack => "rolled_back",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "committed" => Some(Self::Committed),
            "no_op" => Some(Self::NoOp),
            "degraded_to_baseline" => Some(Self::DegradedToBaseline),
            "rejected" => Some(Self::Rejected),
            "rolled_back" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// 运行时审计事件类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nFontFallbackDeltaEventKind {
    /// 存储活跃记录加载完成。
    StoreLoaded,
    /// 存储自愈恢复（来自 `.bak` 或历史环）。
    StoreRecovered,
    /// 存储空库或恢复失败后安全降级至初始基线。
    StoreDegradedToBaseline,
    /// 内存增量补丁应用成功。
    PatchApplied,
    /// 增量补丁落盘并应用成功。
    PatchPersistedAndApplied,
    /// 目标基线热切换提交成功。
    HotSwapCommitted,
    /// 本地回滚栈回滚完成。
    LocalRolledBack,
    /// 存储级可审计回滚并同步完成。
    StoreRolledBack,
    /// 门禁硬性阻断。
    GateBlocked,
    /// 门禁要求显式审批放行。
    GateApprovalRequired,
    /// 运行时策略更新完成。
    PolicyUpdated,
    /// 进入 PIE 会话。
    PieEntered,
    /// PIE 会话内状态重置。
    PieReset,
    /// 退出 PIE 会话并无损恢复宿主状态。
    PieExited,
    /// PIE 会话期间阻断存储写操作。
    PiePersistenceBlocked,
}

impl I18nFontFallbackDeltaEventKind {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoaded => "store_loaded",
            Self::StoreRecovered => "store_recovered",
            Self::StoreDegradedToBaseline => "store_degraded_to_baseline",
            Self::PatchApplied => "patch_applied",
            Self::PatchPersistedAndApplied => "patch_persisted_and_applied",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::LocalRolledBack => "local_rolled_back",
            Self::StoreRolledBack => "store_rolled_back",
            Self::GateBlocked => "gate_blocked",
            Self::GateApprovalRequired => "gate_approval_required",
            Self::PolicyUpdated => "policy_updated",
            Self::PieEntered => "pie_entered",
            Self::PieReset => "pie_reset",
            Self::PieExited => "pie_exited",
            Self::PiePersistenceBlocked => "pie_persistence_blocked",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "store_loaded" => Some(Self::StoreLoaded),
            "store_recovered" => Some(Self::StoreRecovered),
            "store_degraded_to_baseline" => Some(Self::StoreDegradedToBaseline),
            "patch_applied" => Some(Self::PatchApplied),
            "patch_persisted_and_applied" => Some(Self::PatchPersistedAndApplied),
            "hot_swap_committed" => Some(Self::HotSwapCommitted),
            "local_rolled_back" => Some(Self::LocalRolledBack),
            "store_rolled_back" => Some(Self::StoreRolledBack),
            "gate_blocked" => Some(Self::GateBlocked),
            "gate_approval_required" => Some(Self::GateApprovalRequired),
            "policy_updated" => Some(Self::PolicyUpdated),
            "pie_entered" => Some(Self::PieEntered),
            "pie_reset" => Some(Self::PieReset),
            "pie_exited" => Some(Self::PieExited),
            "pie_persistence_blocked" => Some(Self::PiePersistenceBlocked),
            _ => None,
        }
    }
}

/// 运行时诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nFontFallbackDeltaDiagnosticSeverity {
    /// 提示信息。
    Info,
    /// 警告（如自愈恢复或降级）。
    Warning,
    /// 错误（如门禁阻断或校验失败）。
    Error,
}

impl I18nFontFallbackDeltaDiagnosticSeverity {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// 运行时结构化诊断码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nFontFallbackDeltaDiagnosticCode {
    /// 存储加载失败。
    StoreLoadFailed,
    /// 从 `.bak` 备份文件恢复。
    StoreRecoveredFromBackup,
    /// 从有界历史环恢复。
    StoreRecoveredFromHistory,
    /// 空存储降级至基线。
    StoreEmptyDegraded,
    /// 损坏文件已隔离。
    StoreQuarantinedCorruptFile,
    /// 补丁基线摘要与当前运行态基线不匹配。
    StoreBaseBaselineMismatch,
    /// 审批令牌缺失或摘要绑定校验失败。
    ApprovalMissingOrInvalid,
    /// 受保护区域语言回退链发生未经放行的变更。
    ProtectedLocaleMutation,
    /// 受保护脚本回退链发生未经放行的变更。
    ProtectedScriptMutation,
    /// 受保护字体条目发生未经放行的变更。
    ProtectedFontMutation,
    /// 默认区域语言变更被策略禁止。
    DefaultLocaleMutationBlocked,
    /// 默认兜底字体变更被策略禁止。
    DefaultFallbackFontMutationBlocked,
    /// 字体最低覆盖率低于策略下限。
    FontCoverageBelowFloor,
    /// 字体字号缩放基点超出策略允许区间。
    FontSizeAdjustOutOfBounds,
    /// 高风险字体移除操作被策略禁止。
    HighRiskFontRemovalBlocked,
    /// 高风险回退链移除操作被策略禁止。
    HighRiskChainRemovalBlocked,
    /// 空补丁提交被策略拒绝。
    NoOpPatchRejected,
    /// 事务注入故障触发原子中止。
    HotSwapFaultInjected,
    /// 回滚已应用。
    RollbackApplied,
    /// PIE 会话期间禁止持久化写入。
    PiePersistenceBlocked,
}

impl I18nFontFallbackDeltaDiagnosticCode {
    /// 返回稳定字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoadFailed => "store_load_failed",
            Self::StoreRecoveredFromBackup => "store_recovered_from_backup",
            Self::StoreRecoveredFromHistory => "store_recovered_from_history",
            Self::StoreEmptyDegraded => "store_empty_degraded",
            Self::StoreQuarantinedCorruptFile => "store_quarantined_corrupt_file",
            Self::StoreBaseBaselineMismatch => "store_base_baseline_mismatch",
            Self::ApprovalMissingOrInvalid => "approval_missing_or_invalid",
            Self::ProtectedLocaleMutation => "protected_locale_mutation",
            Self::ProtectedScriptMutation => "protected_script_mutation",
            Self::ProtectedFontMutation => "protected_font_mutation",
            Self::DefaultLocaleMutationBlocked => "default_locale_mutation_blocked",
            Self::DefaultFallbackFontMutationBlocked => "default_fallback_font_mutation_blocked",
            Self::FontCoverageBelowFloor => "font_coverage_below_floor",
            Self::FontSizeAdjustOutOfBounds => "font_size_adjust_out_of_bounds",
            Self::HighRiskFontRemovalBlocked => "high_risk_font_removal_blocked",
            Self::HighRiskChainRemovalBlocked => "high_risk_chain_removal_blocked",
            Self::NoOpPatchRejected => "no_op_patch_rejected",
            Self::HotSwapFaultInjected => "hot_swap_fault_injected",
            Self::RollbackApplied => "rollback_applied",
            Self::PiePersistenceBlocked => "pie_persistence_blocked",
        }
    }

    fn from_str_strict(raw: &str) -> Option<Self> {
        match raw {
            "store_load_failed" => Some(Self::StoreLoadFailed),
            "store_recovered_from_backup" => Some(Self::StoreRecoveredFromBackup),
            "store_recovered_from_history" => Some(Self::StoreRecoveredFromHistory),
            "store_empty_degraded" => Some(Self::StoreEmptyDegraded),
            "store_quarantined_corrupt_file" => Some(Self::StoreQuarantinedCorruptFile),
            "store_base_baseline_mismatch" => Some(Self::StoreBaseBaselineMismatch),
            "approval_missing_or_invalid" => Some(Self::ApprovalMissingOrInvalid),
            "protected_locale_mutation" => Some(Self::ProtectedLocaleMutation),
            "protected_script_mutation" => Some(Self::ProtectedScriptMutation),
            "protected_font_mutation" => Some(Self::ProtectedFontMutation),
            "default_locale_mutation_blocked" => Some(Self::DefaultLocaleMutationBlocked),
            "default_fallback_font_mutation_blocked" => {
                Some(Self::DefaultFallbackFontMutationBlocked)
            }
            "font_coverage_below_floor" => Some(Self::FontCoverageBelowFloor),
            "font_size_adjust_out_of_bounds" => Some(Self::FontSizeAdjustOutOfBounds),
            "high_risk_font_removal_blocked" => Some(Self::HighRiskFontRemovalBlocked),
            "high_risk_chain_removal_blocked" => Some(Self::HighRiskChainRemovalBlocked),
            "no_op_patch_rejected" => Some(Self::NoOpPatchRejected),
            "hot_swap_fault_injected" => Some(Self::HotSwapFaultInjected),
            "rollback_applied" => Some(Self::RollbackApplied),
            "pie_persistence_blocked" => Some(Self::PiePersistenceBlocked),
            _ => None,
        }
    }
}

/// 多语言字体回退链增量补丁运行时治理策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaRuntimePolicy {
    /// 持久化存储加载模式。
    pub store_load_mode: I18nFontFallbackDeltaStoreLoadMode,
    /// 是否强制要求每条增量补丁记录携带并通过两阶段审批令牌核验。
    pub require_approval_token: bool,
    /// 是否强制要求补丁记录的 `base_baseline_blake3_hex` 与当前活跃基线一致。
    pub require_base_baseline_match: bool,
    /// 是否拒绝无结构差异的空补丁提交。
    pub reject_noop_commits: bool,
    /// 是否允许变更默认区域语言（`default_locale`）。
    pub allow_default_locale_mutation: bool,
    /// 是否允许变更默认兜底字体（`default_fallback_font_id`）。
    pub allow_default_fallback_font_mutation: bool,
    /// 是否允许移除已注册字体条目。
    pub allow_high_risk_font_removal: bool,
    /// 是否允许移除已配置区域/脚本/语言回退链。
    pub allow_high_risk_chain_removal: bool,
    /// 策略强制的字体最低字形覆盖率基点下限（`0..=10_000`）。
    pub min_font_coverage_bps: u32,
    /// 策略允许的字体字号缩放基点下限（`5_000..=20_000`）。
    pub min_size_adjust_bps: u32,
    /// 策略允许的字体字号缩放基点上限（`5_000..=20_000`）。
    pub max_size_adjust_bps: u32,
    /// 受保护区域语言集合（变更需出现在 `approved_protected_locales` 中）。
    pub protected_locales: BTreeSet<String>,
    /// 已获审批放行的受保护区域语言集合。
    pub approved_protected_locales: BTreeSet<String>,
    /// 受保护脚本集合（变更需出现在 `approved_protected_scripts` 中）。
    pub protected_scripts: BTreeSet<I18nFontFallbackDeltaScript>,
    /// 已获审批放行的受保护脚本集合。
    pub approved_protected_scripts: BTreeSet<I18nFontFallbackDeltaScript>,
    /// 受保护字体 ID 集合（变更需出现在 `approved_protected_font_ids` 中）。
    pub protected_font_ids: BTreeSet<String>,
    /// 已获审批放行的受保护字体 ID 集合。
    pub approved_protected_font_ids: BTreeSet<String>,
    /// PIE 会话期间是否阻断一切持久化存储写操作。
    pub reject_store_writes_during_pie: bool,
    /// 有界事务历史最大保留条数。
    pub max_history_len: usize,
    /// 有界诊断列表最大保留条数。
    pub max_diagnostics_len: usize,
    /// 有界事件列表最大保留条数。
    pub max_events_len: usize,
    /// 本地回滚栈最大深度。
    pub max_rollback_stack_len: usize,
}

impl Default for I18nFontFallbackDeltaRuntimePolicy {
    fn default() -> Self {
        Self {
            store_load_mode: I18nFontFallbackDeltaStoreLoadMode::SafeRecover,
            require_approval_token: true,
            require_base_baseline_match: true,
            reject_noop_commits: false,
            allow_default_locale_mutation: false,
            allow_default_fallback_font_mutation: false,
            allow_high_risk_font_removal: false,
            allow_high_risk_chain_removal: false,
            min_font_coverage_bps: 0,
            min_size_adjust_bps: MIN_SIZE_ADJUST_BPS,
            max_size_adjust_bps: MAX_SIZE_ADJUST_BPS,
            protected_locales: BTreeSet::new(),
            approved_protected_locales: BTreeSet::new(),
            protected_scripts: BTreeSet::new(),
            approved_protected_scripts: BTreeSet::new(),
            protected_font_ids: BTreeSet::new(),
            approved_protected_font_ids: BTreeSet::new(),
            reject_store_writes_during_pie: true,
            max_history_len: DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_I18N_FONT_FALLBACK_DELTA_ROLLBACK_STACK_LEN,
        }
    }
}

impl I18nFontFallbackDeltaRuntimePolicy {
    /// 设置存储加载模式。
    #[must_use]
    pub const fn with_store_load_mode(mut self, mode: I18nFontFallbackDeltaStoreLoadMode) -> Self {
        self.store_load_mode = mode;
        self
    }

    /// 设置是否强制要求审批令牌。
    #[must_use]
    pub const fn with_require_approval_token(mut self, require: bool) -> Self {
        self.require_approval_token = require;
        self
    }

    /// 设置是否强制校验基线摘要匹配。
    #[must_use]
    pub const fn with_require_base_baseline_match(mut self, require: bool) -> Self {
        self.require_base_baseline_match = require;
        self
    }

    /// 设置是否拒绝空补丁提交。
    #[must_use]
    pub const fn with_reject_noop_commits(mut self, reject: bool) -> Self {
        self.reject_noop_commits = reject;
        self
    }

    /// 设置高风险变更放行开关。
    #[must_use]
    pub const fn with_mutation_flags(
        mut self,
        allow_default_locale_mutation: bool,
        allow_default_fallback_font_mutation: bool,
        allow_high_risk_font_removal: bool,
        allow_high_risk_chain_removal: bool,
    ) -> Self {
        self.allow_default_locale_mutation = allow_default_locale_mutation;
        self.allow_default_fallback_font_mutation = allow_default_fallback_font_mutation;
        self.allow_high_risk_font_removal = allow_high_risk_font_removal;
        self.allow_high_risk_chain_removal = allow_high_risk_chain_removal;
        self
    }

    /// 设置字体覆盖率与字号缩放策略边界。
    #[must_use]
    pub const fn with_font_metric_bounds(
        mut self,
        min_font_coverage_bps: u32,
        min_size_adjust_bps: u32,
        max_size_adjust_bps: u32,
    ) -> Self {
        self.min_font_coverage_bps = min_font_coverage_bps;
        self.min_size_adjust_bps = min_size_adjust_bps;
        self.max_size_adjust_bps = max_size_adjust_bps;
        self
    }

    /// 设置受保护区域语言集合。
    #[must_use]
    pub fn with_protected_locales(
        mut self,
        locales: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.protected_locales = locales.into_iter().map(Into::into).collect();
        self
    }

    /// 设置已审批放行的受保护区域语言集合。
    #[must_use]
    pub fn with_approved_protected_locales(
        mut self,
        locales: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.approved_protected_locales = locales.into_iter().map(Into::into).collect();
        self
    }

    /// 设置受保护脚本集合。
    #[must_use]
    pub fn with_protected_scripts(
        mut self,
        scripts: impl IntoIterator<Item = I18nFontFallbackDeltaScript>,
    ) -> Self {
        self.protected_scripts = scripts.into_iter().collect();
        self
    }

    /// 设置已审批放行的受保护脚本集合。
    #[must_use]
    pub fn with_approved_protected_scripts(
        mut self,
        scripts: impl IntoIterator<Item = I18nFontFallbackDeltaScript>,
    ) -> Self {
        self.approved_protected_scripts = scripts.into_iter().collect();
        self
    }

    /// 设置受保护字体 ID 集合。
    #[must_use]
    pub fn with_protected_font_ids(
        mut self,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.protected_font_ids = font_ids.into_iter().map(Into::into).collect();
        self
    }

    /// 设置已审批放行的受保护字体 ID 集合。
    #[must_use]
    pub fn with_approved_protected_font_ids(
        mut self,
        font_ids: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.approved_protected_font_ids = font_ids.into_iter().map(Into::into).collect();
        self
    }

    /// 设置 PIE 期间是否阻断持久化存储写入。
    #[must_use]
    pub const fn with_reject_store_writes_during_pie(mut self, reject: bool) -> Self {
        self.reject_store_writes_during_pie = reject;
        self
    }

    /// 校验策略合法性。
    pub fn validate(&self) -> Result<(), I18nFontFallbackDeltaBridgeError> {
        if self.min_font_coverage_bps > I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE {
            return Err(I18nFontFallbackDeltaBridgeError::InvalidPolicy {
                reason: format!(
                    "min_font_coverage_bps ({}) exceeds {}",
                    self.min_font_coverage_bps, I18N_FONT_FALLBACK_DELTA_PATCH_BPS_SCALE
                ),
            });
        }
        if self.min_size_adjust_bps < MIN_SIZE_ADJUST_BPS
            || self.max_size_adjust_bps > MAX_SIZE_ADJUST_BPS
            || self.min_size_adjust_bps > self.max_size_adjust_bps
        {
            return Err(I18nFontFallbackDeltaBridgeError::InvalidPolicy {
                reason: format!(
                    "size_adjust_bps bounds [{}..={}] must lie within [{}..={}] with min <= max",
                    self.min_size_adjust_bps,
                    self.max_size_adjust_bps,
                    MIN_SIZE_ADJUST_BPS,
                    MAX_SIZE_ADJUST_BPS
                ),
            });
        }
        if self.max_history_len == 0
            || self.max_diagnostics_len == 0
            || self.max_events_len == 0
            || self.max_rollback_stack_len == 0
        {
            return Err(I18nFontFallbackDeltaBridgeError::InvalidPolicy {
                reason: "bounded buffer capacities must all be >= 1".to_owned(),
            });
        }
        Ok(())
    }
}

/// 运行时结构化诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaRuntimeDiagnostic {
    /// 单调递增诊断序号。
    pub sequence: u64,
    /// 产生时的确定性逻辑刻度。
    pub logical_tick: u64,
    /// 严重级别。
    pub severity: I18nFontFallbackDeltaDiagnosticSeverity,
    /// 稳定诊断码。
    pub code: I18nFontFallbackDeltaDiagnosticCode,
    /// 关联目标标识（如补丁 ID、字体 ID、语言标签或路径）。
    pub target: String,
    /// 详细诊断描述。
    pub detail: String,
}

/// 运行时结构化审计事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaRuntimeEvent {
    /// 单调递增事件序号。
    pub sequence: u64,
    /// 产生时的确定性逻辑刻度。
    pub logical_tick: u64,
    /// 事件类别。
    pub kind: I18nFontFallbackDeltaEventKind,
    /// 关联补丁 ID（若适用）。
    pub patch_id: Option<String>,
    /// 关联存储序号（若适用）。
    pub store_seq: Option<u64>,
    /// 事件详情。
    pub detail: String,
}

/// 策略门禁预检结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaGateDecision {
    /// 最终门禁裁决。
    pub verdict: I18nFontFallbackDeltaGateVerdict,
    /// 门禁触发原因列表（按触发顺序确定性排列）。
    pub reasons: Vec<String>,
    /// 受影响字体 ID 集合。
    pub affected_fonts: BTreeSet<String>,
    /// 受影响区域语言集合。
    pub affected_locales: BTreeSet<String>,
    /// 受影响脚本集合。
    pub affected_scripts: BTreeSet<I18nFontFallbackDeltaScript>,
    /// 是否存在需审批放行的变更。
    pub requires_approval: bool,
}

impl I18nFontFallbackDeltaGateDecision {
    /// 判断是否允许执行。
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self.verdict, I18nFontFallbackDeltaGateVerdict::Allowed)
    }
}

/// 事务历史记录（带域分离 BLAKE3 自校验摘要）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaTxRecord {
    /// 桥接器单调递增事务序号。
    pub tx_sequence: u64,
    /// 事务完成后的运行时世代号。
    pub runtime_generation: u64,
    /// 确定性逻辑刻度。
    pub logical_tick: u64,
    /// 事务类型。
    pub kind: I18nFontFallbackDeltaTxKind,
    /// 事务状态。
    pub status: I18nFontFallbackDeltaTxStatus,
    /// 关联补丁 ID。
    pub patch_id: Option<String>,
    /// 关联存储逻辑序号。
    pub store_seq: Option<u64>,
    /// 事务前基线 BLAKE3 摘要。
    pub before_baseline_blake3_hex: String,
    /// 事务后基线 BLAKE3 摘要。
    pub after_baseline_blake3_hex: String,
    /// 关联补丁内层内容摘要。
    pub content_blake3_hex: Option<String>,
    /// 关联补丁外层状态链摘要。
    pub state_chain_blake3_hex: Option<String>,
    /// 变更条目总数。
    pub total_deltas: u32,
    /// 人类可读审计摘要。
    pub summary: String,
    /// 事务记录自身 BLAKE3 摘要（64 位小写十六进制）。
    pub tx_digest_hex: String,
}

impl I18nFontFallbackDeltaTxRecord {
    /// 计算域分离 BLAKE3 事务摘要。
    #[must_use]
    pub fn compute_tx_digest_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.logical_tick);
        hasher.write_str(self.kind.as_str());
        hasher.write_str(self.status.as_str());
        hash_opt_str(&mut hasher, self.patch_id.as_deref());
        hash_opt_u64(&mut hasher, self.store_seq);
        hasher.write_str(&self.before_baseline_blake3_hex);
        hasher.write_str(&self.after_baseline_blake3_hex);
        hash_opt_str(&mut hasher, self.content_blake3_hex.as_deref());
        hash_opt_str(&mut hasher, self.state_chain_blake3_hex.as_deref());
        hasher.write_u32(self.total_deltas);
        hasher.write_str(&self.summary);
        hash_to_hex(&hasher.finalize())
    }

    /// 校验事务记录自身摘要是否完好。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.tx_digest_hex == self.compute_tx_digest_hex()
    }
}

/// 存储加载结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaStoreLoadOutcome {
    /// 事务状态。
    pub status: I18nFontFallbackDeltaTxStatus,
    /// 存储恢复来源层级。
    pub recovery_source: I18nFontFallbackDeltaPatchRecoverySource,
    /// 成功加载的补丁 ID（空库或降级时为 `None`）。
    pub loaded_patch_id: Option<String>,
    /// 成功加载的存储序号（空库或降级时为 `None`）。
    pub loaded_store_seq: Option<u64>,
    /// 清理的残留临时文件数量。
    pub cleaned_temp_files: usize,
    /// 隔离的损坏文件数量。
    pub quarantined_file_count: usize,
    /// 本次加载写入的诊断条数。
    pub diagnostic_count: usize,
    /// 加载后活跃基线 BLAKE3 摘要。
    pub active_baseline_blake3_hex: String,
    /// 加载后运行态 BLAKE3 摘要。
    pub state_digest_hex: String,
}

/// 热切换提交结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaHotSwapOutcome {
    /// 事务审计记录。
    pub tx_record: I18nFontFallbackDeltaTxRecord,
    /// 结构化差异报告（无变更或降级时可能为空差异）。
    pub structured_diff: Option<I18nFontFallbackStructuredDiff>,
    /// 若涉及持久化落盘，携带底层存储原子提交报告。
    pub commit_report: Option<I18nFontFallbackDeltaPatchCommitReport>,
    /// 提交后的运行态 BLAKE3 摘要。
    pub state_digest_hex: String,
}

/// 回滚结果报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaRollbackOutcome {
    /// 事务审计记录。
    pub tx_record: I18nFontFallbackDeltaTxRecord,
    /// 若涉及存储级回滚，携带底层存储可审计回滚报告。
    pub store_rollback_report: Option<I18nFontFallbackDeltaPatchRollbackReport>,
    /// 回滚后恢复的活跃基线 BLAKE3 摘要。
    pub restored_baseline_blake3_hex: String,
    /// 回滚后运行态 BLAKE3 摘要。
    pub state_digest_hex: String,
}

/// 确定性字体回退链运行时解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaResolvedChain {
    /// 请求的区域语言标签。
    pub requested_locale: String,
    /// 请求的脚本类别。
    pub script: I18nFontFallbackDeltaScript,
    /// 确定性遍历过的区域语言回退序列（无环）。
    pub visited_locales: Vec<String>,
    /// 最终去重后的字体回退链（按优先级顺序）。
    pub resolved_font_ids: Vec<String>,
    /// 是否命中默认兜底字体。
    pub used_default_fallback: bool,
    /// 解析所依据的活跃基线 BLAKE3 摘要。
    pub baseline_blake3_hex: String,
}

/// 运行时只读统计摘要。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaRuntimeStats {
    /// 当前运行时世代号。
    pub runtime_generation: u64,
    /// 已执行事务总数。
    pub tx_sequence: u64,
    /// 当前确定性逻辑刻度。
    pub logical_tick: u64,
    /// 活跃字体条目数。
    pub active_font_count: usize,
    /// 活跃区域语言字体链数。
    pub active_locale_chain_count: usize,
    /// 活跃脚本字体链数。
    pub active_script_chain_count: usize,
    /// 活跃区域语言间回退链数。
    pub active_locale_fallback_chain_count: usize,
    /// 全局兜底字体链长度。
    pub global_fallback_count: usize,
    /// 当前事务历史长度。
    pub history_len: usize,
    /// 当前诊断记录长度。
    pub diagnostics_len: usize,
    /// 当前事件记录长度。
    pub events_len: usize,
    /// 本地回滚栈深度。
    pub rollback_depth: usize,
    /// 是否处于 PIE 会话中。
    pub pie_session_active: bool,
}

/// 运行时桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nFontFallbackDeltaBridgeError {
    /// 运行时策略配置非法。
    InvalidPolicy {
        /// 错误原因。
        reason: String,
    },
    /// 底层持久化存储错误。
    StoreError {
        /// 错误详情。
        detail: String,
    },
    /// 基线校验失败。
    BaselineValidationFailed {
        /// 错误原因。
        reason: String,
    },
    /// 补丁基线摘要与当前活跃基线不匹配。
    BaseBaselineMismatch {
        /// 期望基线摘要。
        expected_blake3_hex: String,
        /// 实际当前基线摘要。
        actual_blake3_hex: String,
    },
    /// 两阶段审批令牌缺失或校验失败。
    ApprovalVerificationFailed {
        /// 错误原因。
        reason: String,
    },
    /// 策略门禁拒绝热切换。
    GateRejected {
        /// 门禁裁决。
        verdict: I18nFontFallbackDeltaGateVerdict,
        /// 拒绝原因列表。
        reasons: Vec<String>,
    },
    /// 策略禁止提交无差异空补丁。
    NoOpPatchRejected {
        /// 补丁 ID。
        patch_id: String,
    },
    /// 注入故障触发事务原子中止。
    FaultInjected {
        /// 故障阶段说明。
        stage: String,
    },
    /// 本地回滚栈为空。
    RollbackStackEmpty,
    /// PIE 会话期间禁止持久化存储写操作。
    PiePersistenceBlocked {
        /// 被阻断操作名。
        operation: String,
    },
    /// 当前未处于 PIE 会话中。
    PieSessionNotActive,
    /// 运行时快照完整性校验失败。
    SnapshotIntegrityFailed {
        /// 错误原因。
        reason: String,
    },
    /// 规范 RON / JSON 序列化或反序列化错误。
    SerializationError {
        /// 格式名称（`ron` / `json`）。
        format: &'static str,
        /// 错误详情。
        detail: String,
    },
}

impl I18nFontFallbackDeltaBridgeError {
    /// 返回稳定机器可读错误码。
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "E_FONT_FALLBACK_DELTA_INVALID_POLICY",
            Self::StoreError { .. } => "E_FONT_FALLBACK_DELTA_STORE_ERROR",
            Self::BaselineValidationFailed { .. } => "E_FONT_FALLBACK_DELTA_INVALID_BASELINE",
            Self::BaseBaselineMismatch { .. } => "E_FONT_FALLBACK_DELTA_BASELINE_MISMATCH",
            Self::ApprovalVerificationFailed { .. } => "E_FONT_FALLBACK_DELTA_APPROVAL_FAILED",
            Self::GateRejected { .. } => "E_FONT_FALLBACK_DELTA_GATE_REJECTED",
            Self::NoOpPatchRejected { .. } => "E_FONT_FALLBACK_DELTA_NOOP_REJECTED",
            Self::FaultInjected { .. } => "E_FONT_FALLBACK_DELTA_FAULT_INJECTED",
            Self::RollbackStackEmpty => "E_FONT_FALLBACK_DELTA_ROLLBACK_STACK_EMPTY",
            Self::PiePersistenceBlocked { .. } => "E_FONT_FALLBACK_DELTA_PIE_PERSIST_BLOCKED",
            Self::PieSessionNotActive => "E_FONT_FALLBACK_DELTA_PIE_NOT_ACTIVE",
            Self::SnapshotIntegrityFailed { .. } => "E_FONT_FALLBACK_DELTA_SNAPSHOT_INTEGRITY",
            Self::SerializationError { .. } => "E_FONT_FALLBACK_DELTA_SERIALIZATION",
        }
    }
}

impl fmt::Display for I18nFontFallbackDeltaBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => write!(f, "invalid runtime policy: {reason}"),
            Self::StoreError { detail } => write!(f, "delta patch store error: {detail}"),
            Self::BaselineValidationFailed { reason } => {
                write!(f, "baseline validation failed: {reason}")
            }
            Self::BaseBaselineMismatch {
                expected_blake3_hex,
                actual_blake3_hex,
            } => write!(
                f,
                "base baseline mismatch: patch expects {expected_blake3_hex}, active is {actual_blake3_hex}"
            ),
            Self::ApprovalVerificationFailed { reason } => {
                write!(f, "approval verification failed: {reason}")
            }
            Self::GateRejected { verdict, reasons } => write!(
                f,
                "policy gate rejected ({}): {}",
                verdict.as_str(),
                reasons.join("; ")
            ),
            Self::NoOpPatchRejected { patch_id } => {
                write!(f, "no-op patch '{patch_id}' rejected by runtime policy")
            }
            Self::FaultInjected { stage } => {
                write!(f, "injected hot-swap fault at stage: {stage}")
            }
            Self::RollbackStackEmpty => write!(f, "local rollback stack is empty"),
            Self::PiePersistenceBlocked { operation } => {
                write!(f, "store write '{operation}' is blocked during PIE session")
            }
            Self::PieSessionNotActive => write!(f, "PIE session is not active"),
            Self::SnapshotIntegrityFailed { reason } => {
                write!(f, "snapshot integrity verification failed: {reason}")
            }
            Self::SerializationError { format, detail } => {
                write!(f, "{format} serialization/deserialization failed: {detail}")
            }
        }
    }
}

impl std::error::Error for I18nFontFallbackDeltaBridgeError {}

impl From<I18nFontFallbackDeltaPatchStoreError> for I18nFontFallbackDeltaBridgeError {
    fn from(value: I18nFontFallbackDeltaPatchStoreError) -> Self {
        Self::StoreError {
            detail: value.to_string(),
        }
    }
}

/// 可持久化、可自校验的桥接器运行时快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaRuntimeSnapshot {
    /// 快照 Schema 版本号。
    pub schema_version: u32,
    /// 当前运行时世代号。
    pub runtime_generation: u64,
    /// 当前事务序号。
    pub tx_sequence: u64,
    /// 当前确定性逻辑刻度。
    pub logical_tick: u64,
    /// 是否处于 PIE 会话中。
    pub pie_session_active: bool,
    /// 当前运行时策略。
    pub policy: I18nFontFallbackDeltaRuntimePolicy,
    /// 初始基线快照。
    pub initial_baseline: I18nFontFallbackBaseline,
    /// 当前活跃基线快照。
    pub active_baseline: I18nFontFallbackBaseline,
    /// 当前活跃补丁 ID。
    pub active_patch_id: Option<String>,
    /// 当前活跃存储序号。
    pub active_store_seq: Option<u64>,
    /// 当前活跃补丁内层内容摘要。
    pub active_content_blake3_hex: Option<String>,
    /// 当前活跃补丁外层状态链摘要。
    pub active_state_chain_blake3_hex: Option<String>,
    /// 事务历史记录。
    pub history: Vec<I18nFontFallbackDeltaTxRecord>,
    /// 运行时诊断记录。
    pub diagnostics: Vec<I18nFontFallbackDeltaRuntimeDiagnostic>,
    /// 运行时审计事件。
    pub events: Vec<I18nFontFallbackDeltaRuntimeEvent>,
    /// 运行时状态域分离 BLAKE3 摘要。
    pub state_digest_hex: String,
    /// 快照自身域分离 BLAKE3 摘要。
    pub snapshot_digest_hex: String,
}

impl I18nFontFallbackDeltaRuntimeSnapshot {
    /// 计算快照自身域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_self_digest_hex(&self) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.write_u32(self.schema_version);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.logical_tick);
        hasher.write_bool(self.pie_session_active);
        hash_policy(&mut hasher, &self.policy);
        hasher.write_str(&self.initial_baseline.baseline_blake3_hex);
        hasher.write_str(&self.active_baseline.baseline_blake3_hex);
        hash_opt_str(&mut hasher, self.active_patch_id.as_deref());
        hash_opt_u64(&mut hasher, self.active_store_seq);
        hash_opt_str(&mut hasher, self.active_content_blake3_hex.as_deref());
        hash_opt_str(&mut hasher, self.active_state_chain_blake3_hex.as_deref());
        hasher.write_u64(self.history.len() as u64);
        for tx in &self.history {
            hasher.write_str(&tx.tx_digest_hex);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hasher.write_u64(diag.sequence);
            hasher.write_u64(diag.logical_tick);
            hasher.write_str(diag.severity.as_str());
            hasher.write_str(diag.code.as_str());
            hasher.write_str(&diag.target);
            hasher.write_str(&diag.detail);
        }
        hasher.write_u64(self.events.len() as u64);
        for evt in &self.events {
            hasher.write_u64(evt.sequence);
            hasher.write_u64(evt.logical_tick);
            hasher.write_str(evt.kind.as_str());
            hash_opt_str(&mut hasher, evt.patch_id.as_deref());
            hash_opt_u64(&mut hasher, evt.store_seq);
            hasher.write_str(&evt.detail);
        }
        hasher.write_str(&self.state_digest_hex);
        hash_to_hex(&hasher.finalize())
    }

    /// 校验快照自身摘要是否匹配。
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        self.snapshot_digest_hex == self.compute_self_digest_hex()
    }

    /// 完整校验快照结构、基线、事务与自身摘要完整性。
    pub fn validate_integrity(&self) -> Result<(), I18nFontFallbackDeltaBridgeError> {
        if self.schema_version != I18N_FONT_FALLBACK_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(I18nFontFallbackDeltaBridgeError::SnapshotIntegrityFailed {
                reason: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, I18N_FONT_FALLBACK_DELTA_BRIDGE_SCHEMA_VERSION
                ),
            });
        }
        self.policy.validate()?;
        self.initial_baseline.validate().map_err(|err| {
            I18nFontFallbackDeltaBridgeError::SnapshotIntegrityFailed {
                reason: format!("initial_baseline invalid: {err}"),
            }
        })?;
        self.active_baseline.validate().map_err(|err| {
            I18nFontFallbackDeltaBridgeError::SnapshotIntegrityFailed {
                reason: format!("active_baseline invalid: {err}"),
            }
        })?;
        for tx in &self.history {
            if !tx.verify_self_digest() {
                return Err(I18nFontFallbackDeltaBridgeError::SnapshotIntegrityFailed {
                    reason: format!("history tx {} failed self-digest check", tx.tx_sequence),
                });
            }
        }
        if !self.verify_self_digest() {
            return Err(I18nFontFallbackDeltaBridgeError::SnapshotIntegrityFailed {
                reason: "snapshot_digest_hex mismatch".to_owned(),
            });
        }
        Ok(())
    }

    /// 序列化为规范 LF RON 并写入复用缓冲区。
    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), I18nFontFallbackDeltaBridgeError> {
        out.clear();
        let val = snapshot_to_codec_value(self);
        write_codec_ron(&val, out, 0);
        out.push('\n');
        Ok(())
    }

    /// 序列化为规范 LF RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, I18nFontFallbackDeltaBridgeError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从规范 RON 字符串反序列化并严格校验（拒绝未知字段、重复键、浮点、篡改摘要）。
    pub fn from_ron_str(raw: &str) -> Result<Self, I18nFontFallbackDeltaBridgeError> {
        let val = parse_strict_ron(raw)?;
        let snapshot = snapshot_from_codec_value(&val, "ron")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    /// 序列化为确定性 JSON 并写入复用缓冲区。
    pub fn to_deterministic_json_into(
        &self,
        out: &mut String,
        pretty: bool,
    ) -> Result<(), I18nFontFallbackDeltaBridgeError> {
        out.clear();
        let val = snapshot_to_codec_value(self);
        write_codec_json(&val, out, pretty, 0);
        if pretty {
            out.push('\n');
        }
        Ok(())
    }

    /// 序列化为确定性 JSON 字符串。
    pub fn to_deterministic_json(
        &self,
        pretty: bool,
    ) -> Result<String, I18nFontFallbackDeltaBridgeError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out, pretty)?;
        Ok(out)
    }

    /// 从确定性 JSON 字符串反序列化并严格校验（拒绝未知字段、重复键、浮点、篡改摘要）。
    pub fn from_json_str(raw: &str) -> Result<Self, I18nFontFallbackDeltaBridgeError> {
        let val = parse_strict_json(raw)?;
        let snapshot = snapshot_from_codec_value(&val, "json")?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LocalRollbackFrame {
    baseline: I18nFontFallbackBaseline,
    active_patch_id: Option<String>,
    active_store_seq: Option<u64>,
    active_content_blake3_hex: Option<String>,
    active_state_chain_blake3_hex: Option<String>,
    tx_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PieSavedState {
    runtime_generation: u64,
    tx_sequence: u64,
    logical_tick: u64,
    next_diagnostic_seq: u64,
    next_event_seq: u64,
    policy: I18nFontFallbackDeltaRuntimePolicy,
    active_baseline: I18nFontFallbackBaseline,
    active_patch_id: Option<String>,
    active_store_seq: Option<u64>,
    active_content_blake3_hex: Option<String>,
    active_state_chain_blake3_hex: Option<String>,
    history: Vec<I18nFontFallbackDeltaTxRecord>,
    diagnostics: Vec<I18nFontFallbackDeltaRuntimeDiagnostic>,
    events: Vec<I18nFontFallbackDeltaRuntimeEvent>,
    rollback_stack: Vec<LocalRollbackFrame>,
    state_digest: [u8; 32],
}

/// 多语言字体回退链增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct I18nFontFallbackDeltaPatchRuntimeBridge {
    runtime_generation: u64,
    tx_sequence: u64,
    logical_tick: u64,
    next_diagnostic_seq: u64,
    next_event_seq: u64,
    policy: I18nFontFallbackDeltaRuntimePolicy,
    initial_baseline: I18nFontFallbackBaseline,
    active_baseline: I18nFontFallbackBaseline,
    active_patch_id: Option<String>,
    active_store_seq: Option<u64>,
    active_content_blake3_hex: Option<String>,
    active_state_chain_blake3_hex: Option<String>,
    history: Vec<I18nFontFallbackDeltaTxRecord>,
    diagnostics: Vec<I18nFontFallbackDeltaRuntimeDiagnostic>,
    events: Vec<I18nFontFallbackDeltaRuntimeEvent>,
    rollback_stack: Vec<LocalRollbackFrame>,
    pie_snapshot: Option<PieSavedState>,
    state_digest: [u8; 32],
}

impl I18nFontFallbackDeltaPatchRuntimeBridge {
    /// 基于给定初始基线与运行时策略创建桥接器。
    pub fn new(
        initial_baseline: I18nFontFallbackBaseline,
        policy: I18nFontFallbackDeltaRuntimePolicy,
    ) -> Result<Self, I18nFontFallbackDeltaBridgeError> {
        policy.validate()?;
        initial_baseline.validate().map_err(|err| {
            I18nFontFallbackDeltaBridgeError::BaselineValidationFailed {
                reason: err.to_string(),
            }
        })?;
        let mut bridge = Self {
            runtime_generation: 0,
            tx_sequence: 0,
            logical_tick: 0,
            next_diagnostic_seq: 0,
            next_event_seq: 0,
            policy,
            active_baseline: initial_baseline.clone(),
            initial_baseline,
            active_patch_id: None,
            active_store_seq: None,
            active_content_blake3_hex: None,
            active_state_chain_blake3_hex: None,
            history: Vec::new(),
            diagnostics: Vec::new(),
            events: Vec::new(),
            rollback_stack: Vec::new(),
            pie_snapshot: None,
            state_digest: [0u8; 32],
        };
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    /// 创建桥接器并立即从持久化存储执行一次启动加载。
    pub fn from_store(
        store: &I18nFontFallbackDeltaPatchStore,
        initial_baseline: I18nFontFallbackBaseline,
        policy: I18nFontFallbackDeltaRuntimePolicy,
    ) -> Result<(Self, I18nFontFallbackDeltaStoreLoadOutcome), I18nFontFallbackDeltaBridgeError>
    {
        let mut bridge = Self::new(initial_baseline, policy)?;
        let outcome = bridge.load_from_store(store)?;
        Ok((bridge, outcome))
    }

    /// 推进确定性逻辑刻度。
    pub fn advance_logical_tick(&mut self, delta: u64) {
        self.logical_tick = self.logical_tick.saturating_add(delta);
        self.recompute_state_digest();
    }

    /// 返回当前逻辑刻度。
    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    /// 返回当前运行时世代号。
    #[must_use]
    pub const fn runtime_generation(&self) -> u64 {
        self.runtime_generation
    }

    /// 返回当前事务序号。
    #[must_use]
    pub const fn tx_sequence(&self) -> u64 {
        self.tx_sequence
    }

    /// 返回当前运行时治理策略。
    #[must_use]
    pub const fn policy(&self) -> &I18nFontFallbackDeltaRuntimePolicy {
        &self.policy
    }

    /// 返回初始基线。
    #[must_use]
    pub const fn initial_baseline(&self) -> &I18nFontFallbackBaseline {
        &self.initial_baseline
    }

    /// 返回当前活跃基线。
    #[must_use]
    pub const fn active_baseline(&self) -> &I18nFontFallbackBaseline {
        &self.active_baseline
    }

    /// 返回当前活跃补丁 ID。
    #[must_use]
    pub fn active_patch_id(&self) -> Option<&str> {
        self.active_patch_id.as_deref()
    }

    /// 返回当前活跃存储序号。
    #[must_use]
    pub const fn active_store_seq(&self) -> Option<u64> {
        self.active_store_seq
    }

    /// 返回当前活跃补丁内层内容摘要。
    #[must_use]
    pub fn active_content_blake3_hex(&self) -> Option<&str> {
        self.active_content_blake3_hex.as_deref()
    }

    /// 返回当前活跃补丁外层状态链摘要。
    #[must_use]
    pub fn active_state_chain_blake3_hex(&self) -> Option<&str> {
        self.active_state_chain_blake3_hex.as_deref()
    }

    /// 返回有界事务历史切片。
    #[must_use]
    pub fn history(&self) -> &[I18nFontFallbackDeltaTxRecord] {
        &self.history
    }

    /// 返回有界诊断记录切片。
    #[must_use]
    pub fn diagnostics(&self) -> &[I18nFontFallbackDeltaRuntimeDiagnostic] {
        &self.diagnostics
    }

    /// 返回有界审计事件切片。
    #[must_use]
    pub fn events(&self) -> &[I18nFontFallbackDeltaRuntimeEvent] {
        &self.events
    }

    /// 返回本地回滚栈深度。
    #[must_use]
    pub fn rollback_depth(&self) -> usize {
        self.rollback_stack.len()
    }

    /// 判断当前是否处于 PIE 会话中。
    #[must_use]
    pub const fn is_pie_session_active(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    /// 返回当前运行时状态 32 字节 BLAKE3 摘要。
    #[must_use]
    pub const fn runtime_state_digest_blake3(&self) -> [u8; 32] {
        self.state_digest
    }

    /// 返回当前运行时状态 64 位小写十六进制 BLAKE3 摘要。
    #[must_use]
    pub fn runtime_state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest)
    }

    /// 返回当前运行时统计摘要。
    #[must_use]
    pub fn stats(&self) -> I18nFontFallbackDeltaRuntimeStats {
        I18nFontFallbackDeltaRuntimeStats {
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            logical_tick: self.logical_tick,
            active_font_count: self.active_baseline.fonts.len(),
            active_locale_chain_count: self.active_baseline.locale_chains.len(),
            active_script_chain_count: self.active_baseline.script_chains.len(),
            active_locale_fallback_chain_count: self.active_baseline.locale_fallback_chains.len(),
            global_fallback_count: self.active_baseline.global_fallbacks.len(),
            history_len: self.history.len(),
            diagnostics_len: self.diagnostics.len(),
            events_len: self.events.len(),
            rollback_depth: self.rollback_stack.len(),
            pie_session_active: self.is_pie_session_active(),
        }
    }

    /// 捕获完整可自校验运行时快照。
    #[must_use]
    pub fn capture_snapshot(&self) -> I18nFontFallbackDeltaRuntimeSnapshot {
        let mut snapshot = I18nFontFallbackDeltaRuntimeSnapshot {
            schema_version: I18N_FONT_FALLBACK_DELTA_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            logical_tick: self.logical_tick,
            pie_session_active: self.is_pie_session_active(),
            policy: self.policy.clone(),
            initial_baseline: self.initial_baseline.clone(),
            active_baseline: self.active_baseline.clone(),
            active_patch_id: self.active_patch_id.clone(),
            active_store_seq: self.active_store_seq,
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            active_state_chain_blake3_hex: self.active_state_chain_blake3_hex.clone(),
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            events: self.events.clone(),
            state_digest_hex: self.runtime_state_digest_hex(),
            snapshot_digest_hex: String::new(),
        };
        snapshot.snapshot_digest_hex = snapshot.compute_self_digest_hex();
        snapshot
    }

    /// 热更新运行时治理策略（先校验合法性，失败零污染）。
    pub fn update_policy(
        &mut self,
        new_policy: I18nFontFallbackDeltaRuntimePolicy,
    ) -> Result<I18nFontFallbackDeltaTxRecord, I18nFontFallbackDeltaBridgeError> {
        new_policy.validate()?;
        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        self.policy = new_policy;
        self.trim_bounded_buffers();
        let tx = self.record_transaction(
            I18nFontFallbackDeltaTxKind::PolicyUpdate,
            I18nFontFallbackDeltaTxStatus::Committed,
            self.active_patch_id.clone(),
            self.active_store_seq,
            before_hex.clone(),
            before_hex,
            self.active_content_blake3_hex.clone(),
            self.active_state_chain_blake3_hex.clone(),
            0,
            format!(
                "updated runtime policy (mode={}, require_approval={})",
                self.policy.store_load_mode.as_str(),
                self.policy.require_approval_token
            ),
        );
        self.push_event(
            I18nFontFallbackDeltaEventKind::PolicyUpdated,
            self.active_patch_id.clone(),
            self.active_store_seq,
            tx.summary.clone(),
        );
        self.recompute_state_digest();
        Ok(tx)
    }

    /// 确定性解析指定区域语言与脚本的字体回退链（无环遍历 + 保序去重）。
    #[must_use]
    pub fn resolve_font_chain(
        &self,
        locale: &str,
        script: I18nFontFallbackDeltaScript,
    ) -> I18nFontFallbackDeltaResolvedChain {
        let mut visited_locales = Vec::new();
        let mut seen_locales = BTreeSet::new();
        let mut queue = VecDeque::new();

        let requested_norm = normalize_locale_query(locale);
        if !requested_norm.is_empty() {
            queue.push_back(requested_norm.clone());
        }
        while let Some(current) = queue.pop_front() {
            if !seen_locales.insert(current.clone()) {
                continue;
            }
            visited_locales.push(current.clone());
            if let Some(fallbacks) = self.active_baseline.locale_fallback_chains.get(&current) {
                for next_loc in fallbacks {
                    if !seen_locales.contains(next_loc) {
                        queue.push_back(next_loc.clone());
                    }
                }
            }
        }
        if seen_locales.insert(self.active_baseline.default_locale.clone()) {
            visited_locales.push(self.active_baseline.default_locale.clone());
        }

        let mut resolved_font_ids = Vec::new();
        let mut seen_fonts = BTreeSet::new();
        let mut push_font = |font_id: &str| {
            if self.active_baseline.fonts.contains_key(font_id)
                && seen_fonts.insert(font_id.to_owned())
            {
                resolved_font_ids.push(font_id.to_owned());
            }
        };

        for loc in &visited_locales {
            if let Some(chain) = self.active_baseline.locale_chains.get(loc) {
                for font_id in chain {
                    push_font(font_id);
                }
            }
        }
        if let Some(script_chain) = self.active_baseline.script_chains.get(&script) {
            for font_id in script_chain {
                push_font(font_id);
            }
        }
        for font_id in &self.active_baseline.global_fallbacks {
            push_font(font_id);
        }

        let mut used_default_fallback = false;
        if let Some(default_font) = &self.active_baseline.default_fallback_font_id {
            if self.active_baseline.fonts.contains_key(default_font)
                && seen_fonts.insert(default_font.clone())
            {
                resolved_font_ids.push(default_font.clone());
                used_default_fallback = true;
            } else if resolved_font_ids.iter().any(|f| f == default_font) {
                used_default_fallback = true;
            }
        }

        I18nFontFallbackDeltaResolvedChain {
            requested_locale: requested_norm,
            script,
            visited_locales,
            resolved_font_ids,
            used_default_fallback,
            baseline_blake3_hex: self.active_baseline.baseline_blake3_hex.clone(),
        }
    }

    /// 对单条增量补丁记录执行纯只读策略门禁预检（零副作用）。
    pub fn evaluate_patch_record_gate(
        &self,
        record: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<I18nFontFallbackDeltaGateDecision, I18nFontFallbackDeltaBridgeError> {
        self.evaluate_patch_record_gate_against(&self.active_baseline, record)
    }

    fn evaluate_patch_record_gate_against(
        &self,
        base_baseline: &I18nFontFallbackBaseline,
        record: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<I18nFontFallbackDeltaGateDecision, I18nFontFallbackDeltaBridgeError> {
        if self.policy.require_approval_token {
            record.validate_approved().map_err(|err| {
                I18nFontFallbackDeltaBridgeError::ApprovalVerificationFailed {
                    reason: err.to_string(),
                }
            })?;
        } else {
            record.validate_without_approval().map_err(|err| {
                I18nFontFallbackDeltaBridgeError::StoreError {
                    detail: err.to_string(),
                }
            })?;
        }

        if self.policy.require_base_baseline_match
            && record.base_baseline_blake3_hex != base_baseline.baseline_blake3_hex
        {
            return Err(I18nFontFallbackDeltaBridgeError::BaseBaselineMismatch {
                expected_blake3_hex: record.base_baseline_blake3_hex.clone(),
                actual_blake3_hex: base_baseline.baseline_blake3_hex.clone(),
            });
        }

        let mut reasons = Vec::new();
        let mut blocked = false;
        let mut approval_required = false;
        let mut affected_fonts = BTreeSet::new();
        let mut affected_locales = BTreeSet::new();
        let mut affected_scripts = BTreeSet::new();

        if record.target_default_locale != base_baseline.default_locale
            && !self.policy.allow_default_locale_mutation
        {
            blocked = true;
            reasons.push(format!(
                "default_locale mutation '{}' -> '{}' is blocked by policy",
                base_baseline.default_locale, record.target_default_locale
            ));
        }

        if record.target_default_fallback_font_id != base_baseline.default_fallback_font_id
            && !self.policy.allow_default_fallback_font_mutation
        {
            blocked = true;
            reasons.push(format!(
                "default_fallback_font_id mutation '{:?}' -> '{:?}' is blocked by policy",
                base_baseline.default_fallback_font_id, record.target_default_fallback_font_id
            ));
        }

        for (font_id, delta) in &record.font_deltas {
            affected_fonts.insert(font_id.clone());
            if delta.op == I18nFontFallbackDeltaOpKind::Remove
                && !self.policy.allow_high_risk_font_removal
            {
                blocked = true;
                reasons.push(format!(
                    "high-risk removal of font '{font_id}' is blocked by policy"
                ));
            }
            if self.policy.protected_font_ids.contains(font_id)
                && !self.policy.approved_protected_font_ids.contains(font_id)
            {
                approval_required = true;
                reasons.push(format!(
                    "mutation of protected font '{font_id}' requires explicit approval"
                ));
            }
            if let Some(after) = &delta.after {
                if after.min_coverage_bps < self.policy.min_font_coverage_bps {
                    blocked = true;
                    reasons.push(format!(
                        "font '{font_id}' min_coverage_bps {} is below policy floor {}",
                        after.min_coverage_bps, self.policy.min_font_coverage_bps
                    ));
                }
                if after.size_adjust_bps < self.policy.min_size_adjust_bps
                    || after.size_adjust_bps > self.policy.max_size_adjust_bps
                {
                    blocked = true;
                    reasons.push(format!(
                        "font '{font_id}' size_adjust_bps {} is outside policy bounds [{}..={}]",
                        after.size_adjust_bps,
                        self.policy.min_size_adjust_bps,
                        self.policy.max_size_adjust_bps
                    ));
                }
            }
        }

        for (locale, delta) in &record.locale_chain_deltas {
            affected_locales.insert(locale.clone());
            if delta.op == I18nFontFallbackDeltaOpKind::Remove
                && !self.policy.allow_high_risk_chain_removal
            {
                blocked = true;
                reasons.push(format!(
                    "high-risk removal of locale_chain '{locale}' is blocked by policy"
                ));
            }
            if self.policy.protected_locales.contains(locale)
                && !self.policy.approved_protected_locales.contains(locale)
            {
                approval_required = true;
                reasons.push(format!(
                    "mutation of protected locale '{locale}' requires explicit approval"
                ));
            }
        }

        for (locale, delta) in &record.locale_fallback_chain_deltas {
            affected_locales.insert(locale.clone());
            if delta.op == I18nFontFallbackDeltaOpKind::Remove
                && !self.policy.allow_high_risk_chain_removal
            {
                blocked = true;
                reasons.push(format!(
                    "high-risk removal of locale_fallback_chain '{locale}' is blocked by policy"
                ));
            }
            if self.policy.protected_locales.contains(locale)
                && !self.policy.approved_protected_locales.contains(locale)
            {
                approval_required = true;
                reasons.push(format!(
                    "mutation of protected locale fallback '{locale}' requires explicit approval"
                ));
            }
        }

        for (script, delta) in &record.script_chain_deltas {
            affected_scripts.insert(*script);
            if delta.op == I18nFontFallbackDeltaOpKind::Remove
                && !self.policy.allow_high_risk_chain_removal
            {
                blocked = true;
                reasons.push(format!(
                    "high-risk removal of script_chain '{}' is blocked by policy",
                    script.as_str()
                ));
            }
            if self.policy.protected_scripts.contains(script)
                && !self.policy.approved_protected_scripts.contains(script)
            {
                approval_required = true;
                reasons.push(format!(
                    "mutation of protected script '{}' requires explicit approval",
                    script.as_str()
                ));
            }
        }

        let verdict = if blocked {
            I18nFontFallbackDeltaGateVerdict::Blocked
        } else if approval_required {
            I18nFontFallbackDeltaGateVerdict::ApprovalRequired
        } else {
            I18nFontFallbackDeltaGateVerdict::Allowed
        };

        Ok(I18nFontFallbackDeltaGateDecision {
            verdict,
            reasons,
            affected_fonts,
            affected_locales,
            affected_scripts,
            requires_approval: approval_required,
        })
    }

    /// 从持久化存储执行启动/重载同步（支持 `Strict` 与 `SafeRecover` 双模式）。
    pub fn load_from_store(
        &mut self,
        store: &I18nFontFallbackDeltaPatchStore,
    ) -> Result<I18nFontFallbackDeltaStoreLoadOutcome, I18nFontFallbackDeltaBridgeError> {
        let before_diag_len = self.next_diagnostic_seq;
        let load_res = store.load_active_with_policy(self.policy.store_load_mode.to_store_policy());
        let load_outcome = match load_res {
            Ok(outcome) => outcome,
            Err(err) => {
                self.push_diagnostic(
                    I18nFontFallbackDeltaDiagnosticSeverity::Error,
                    I18nFontFallbackDeltaDiagnosticCode::StoreLoadFailed,
                    store.active_path().display().to_string(),
                    err.to_string(),
                );
                self.recompute_state_digest();
                return Err(err.into());
            }
        };

        for q in &load_outcome.quarantined_files {
            self.push_diagnostic(
                I18nFontFallbackDeltaDiagnosticSeverity::Warning,
                I18nFontFallbackDeltaDiagnosticCode::StoreQuarantinedCorruptFile,
                q.original_path.display().to_string(),
                format!(
                    "quarantined to {}: {}",
                    q.quarantined_path.display(),
                    q.reason
                ),
            );
        }

        match load_outcome.source {
            I18nFontFallbackDeltaPatchRecoverySource::BackupFile => {
                self.push_diagnostic(
                    I18nFontFallbackDeltaDiagnosticSeverity::Warning,
                    I18nFontFallbackDeltaDiagnosticCode::StoreRecoveredFromBackup,
                    store.active_backup_path().display().to_string(),
                    "recovered active delta patch record from .bak backup".to_owned(),
                );
            }
            I18nFontFallbackDeltaPatchRecoverySource::LatestValidHistory => {
                self.push_diagnostic(
                    I18nFontFallbackDeltaDiagnosticSeverity::Warning,
                    I18nFontFallbackDeltaDiagnosticCode::StoreRecoveredFromHistory,
                    store.history_dir().display().to_string(),
                    "recovered active delta patch record from latest valid history ring".to_owned(),
                );
            }
            I18nFontFallbackDeltaPatchRecoverySource::Empty
            | I18nFontFallbackDeltaPatchRecoverySource::ActiveIntact => {}
        }

        let Some(record) = load_outcome.record else {
            let before_hex = self.active_baseline.baseline_blake3_hex.clone();
            self.active_baseline = self.initial_baseline.clone();
            self.active_patch_id = None;
            self.active_store_seq = None;
            self.active_content_blake3_hex = None;
            self.active_state_chain_blake3_hex = None;
            self.push_diagnostic(
                I18nFontFallbackDeltaDiagnosticSeverity::Info,
                I18nFontFallbackDeltaDiagnosticCode::StoreEmptyDegraded,
                store.active_path().display().to_string(),
                "store is empty; running on initial baseline".to_owned(),
            );
            let _ = self.record_transaction(
                I18nFontFallbackDeltaTxKind::LoadFromStore,
                I18nFontFallbackDeltaTxStatus::DegradedToBaseline,
                None,
                None,
                before_hex,
                self.active_baseline.baseline_blake3_hex.clone(),
                None,
                None,
                0,
                "store empty; degraded cleanly to initial baseline".to_owned(),
            );
            self.push_event(
                I18nFontFallbackDeltaEventKind::StoreDegradedToBaseline,
                None,
                None,
                "store empty; degraded to initial baseline".to_owned(),
            );
            self.recompute_state_digest();
            return Ok(I18nFontFallbackDeltaStoreLoadOutcome {
                status: I18nFontFallbackDeltaTxStatus::DegradedToBaseline,
                recovery_source: load_outcome.source,
                loaded_patch_id: None,
                loaded_store_seq: None,
                cleaned_temp_files: load_outcome.cleaned_temp_files,
                quarantined_file_count: load_outcome.quarantined_files.len(),
                diagnostic_count: (self.next_diagnostic_seq - before_diag_len) as usize,
                active_baseline_blake3_hex: self.active_baseline.baseline_blake3_hex.clone(),
                state_digest_hex: self.runtime_state_digest_hex(),
            });
        };

        let target_baseline = match self.reconstruct_baseline_for_record(store, &record) {
            Ok((base_for_record, next_baseline)) => {
                match self.evaluate_patch_record_gate_against(&base_for_record, &record) {
                    Ok(decision) if decision.is_allowed() => next_baseline,
                    Ok(decision) => {
                        return self.handle_store_load_rejection(
                            &record,
                            load_outcome.source,
                            load_outcome.cleaned_temp_files,
                            load_outcome.quarantined_files.len(),
                            before_diag_len,
                            I18nFontFallbackDeltaBridgeError::GateRejected {
                                verdict: decision.verdict,
                                reasons: decision.reasons,
                            },
                        );
                    }
                    Err(err) => {
                        return self.handle_store_load_rejection(
                            &record,
                            load_outcome.source,
                            load_outcome.cleaned_temp_files,
                            load_outcome.quarantined_files.len(),
                            before_diag_len,
                            err,
                        );
                    }
                }
            }
            Err(err) => {
                return self.handle_store_load_rejection(
                    &record,
                    load_outcome.source,
                    load_outcome.cleaned_temp_files,
                    load_outcome.quarantined_files.len(),
                    before_diag_len,
                    err,
                );
            }
        };

        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        self.push_rollback_frame();
        self.active_baseline = target_baseline;
        self.active_patch_id = Some(record.patch_id.clone());
        self.active_store_seq = Some(record.seq);
        self.active_content_blake3_hex = Some(record.content_blake3_hex.clone());
        self.active_state_chain_blake3_hex = Some(record.state_chain_blake3_hex.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let _ = self.record_transaction(
            I18nFontFallbackDeltaTxKind::LoadFromStore,
            I18nFontFallbackDeltaTxStatus::Committed,
            Some(record.patch_id.clone()),
            Some(record.seq),
            before_hex,
            self.active_baseline.baseline_blake3_hex.clone(),
            Some(record.content_blake3_hex.clone()),
            Some(record.state_chain_blake3_hex.clone()),
            record.stats.total_deltas,
            format!(
                "loaded patch '{}' (seq={}) from store ({:?})",
                record.patch_id, record.seq, load_outcome.source
            ),
        );
        let evt_kind = match load_outcome.source {
            I18nFontFallbackDeltaPatchRecoverySource::ActiveIntact => {
                I18nFontFallbackDeltaEventKind::StoreLoaded
            }
            I18nFontFallbackDeltaPatchRecoverySource::BackupFile
            | I18nFontFallbackDeltaPatchRecoverySource::LatestValidHistory => {
                I18nFontFallbackDeltaEventKind::StoreRecovered
            }
            I18nFontFallbackDeltaPatchRecoverySource::Empty => {
                I18nFontFallbackDeltaEventKind::StoreDegradedToBaseline
            }
        };
        self.push_event(
            evt_kind,
            Some(record.patch_id.clone()),
            Some(record.seq),
            format!("loaded active store patch '{}'", record.patch_id),
        );
        self.recompute_state_digest();

        Ok(I18nFontFallbackDeltaStoreLoadOutcome {
            status: I18nFontFallbackDeltaTxStatus::Committed,
            recovery_source: load_outcome.source,
            loaded_patch_id: Some(record.patch_id),
            loaded_store_seq: Some(record.seq),
            cleaned_temp_files: load_outcome.cleaned_temp_files,
            quarantined_file_count: load_outcome.quarantined_files.len(),
            diagnostic_count: (self.next_diagnostic_seq - before_diag_len) as usize,
            active_baseline_blake3_hex: self.active_baseline.baseline_blake3_hex.clone(),
            state_digest_hex: self.runtime_state_digest_hex(),
        })
    }

    fn handle_store_load_rejection(
        &mut self,
        record: &I18nFontFallbackDeltaPatchRecord,
        recovery_source: I18nFontFallbackDeltaPatchRecoverySource,
        cleaned_temp_files: usize,
        quarantined_file_count: usize,
        before_diag_len: u64,
        err: I18nFontFallbackDeltaBridgeError,
    ) -> Result<I18nFontFallbackDeltaStoreLoadOutcome, I18nFontFallbackDeltaBridgeError> {
        let diag_code = match &err {
            I18nFontFallbackDeltaBridgeError::BaseBaselineMismatch { .. } => {
                I18nFontFallbackDeltaDiagnosticCode::StoreBaseBaselineMismatch
            }
            I18nFontFallbackDeltaBridgeError::ApprovalVerificationFailed { .. } => {
                I18nFontFallbackDeltaDiagnosticCode::ApprovalMissingOrInvalid
            }
            _ => I18nFontFallbackDeltaDiagnosticCode::StoreLoadFailed,
        };
        self.push_diagnostic(
            I18nFontFallbackDeltaDiagnosticSeverity::Error,
            diag_code,
            record.patch_id.clone(),
            err.to_string(),
        );
        if self.policy.store_load_mode == I18nFontFallbackDeltaStoreLoadMode::Strict {
            self.recompute_state_digest();
            return Err(err);
        }

        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        self.active_baseline = self.initial_baseline.clone();
        self.active_patch_id = None;
        self.active_store_seq = None;
        self.active_content_blake3_hex = None;
        self.active_state_chain_blake3_hex = None;
        let _ = self.record_transaction(
            I18nFontFallbackDeltaTxKind::LoadFromStore,
            I18nFontFallbackDeltaTxStatus::DegradedToBaseline,
            Some(record.patch_id.clone()),
            Some(record.seq),
            before_hex,
            self.active_baseline.baseline_blake3_hex.clone(),
            Some(record.content_blake3_hex.clone()),
            Some(record.state_chain_blake3_hex.clone()),
            0,
            format!(
                "SafeRecover degraded to initial baseline after rejecting store patch '{}': {}",
                record.patch_id, err
            ),
        );
        self.push_event(
            I18nFontFallbackDeltaEventKind::StoreDegradedToBaseline,
            Some(record.patch_id.clone()),
            Some(record.seq),
            err.to_string(),
        );
        self.recompute_state_digest();

        Ok(I18nFontFallbackDeltaStoreLoadOutcome {
            status: I18nFontFallbackDeltaTxStatus::DegradedToBaseline,
            recovery_source,
            loaded_patch_id: None,
            loaded_store_seq: None,
            cleaned_temp_files,
            quarantined_file_count,
            diagnostic_count: (self.next_diagnostic_seq - before_diag_len) as usize,
            active_baseline_blake3_hex: self.active_baseline.baseline_blake3_hex.clone(),
            state_digest_hex: self.runtime_state_digest_hex(),
        })
    }

    /// 仅在运行时内存中原子应用一条增量补丁记录（不写盘，PIE 会话中允许试用）。
    pub fn apply_patch_record(
        &mut self,
        record: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<I18nFontFallbackDeltaHotSwapOutcome, I18nFontFallbackDeltaBridgeError> {
        self.apply_patch_record_with_fault(record, I18nFontFallbackDeltaHotSwapFault::None)
    }

    /// 带故障注入的运行时内存增量补丁应用（失败时保证内存零污染）。
    pub fn apply_patch_record_with_fault(
        &mut self,
        record: &I18nFontFallbackDeltaPatchRecord,
        fault: I18nFontFallbackDeltaHotSwapFault,
    ) -> Result<I18nFontFallbackDeltaHotSwapOutcome, I18nFontFallbackDeltaBridgeError> {
        let decision = self.evaluate_patch_record_gate(record)?;
        if !decision.is_allowed() {
            return Err(self.record_gate_rejection(record, decision));
        }

        let (next_baseline, diff) =
            apply_i18n_font_fallback_delta_patch_to_baseline(&self.active_baseline, record)?;

        if diff.is_empty() && self.policy.reject_noop_commits {
            self.push_diagnostic(
                I18nFontFallbackDeltaDiagnosticSeverity::Error,
                I18nFontFallbackDeltaDiagnosticCode::NoOpPatchRejected,
                record.patch_id.clone(),
                "no-op delta patch rejected by runtime policy".to_owned(),
            );
            self.recompute_state_digest();
            return Err(I18nFontFallbackDeltaBridgeError::NoOpPatchRejected {
                patch_id: record.patch_id.clone(),
            });
        }

        if let I18nFontFallbackDeltaHotSwapFault::FailBeforeCommit = fault {
            return Err(I18nFontFallbackDeltaBridgeError::FaultInjected {
                stage: "before_memory_commit".to_owned(),
            });
        }

        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        let status = if diff.is_empty() {
            I18nFontFallbackDeltaTxStatus::NoOp
        } else {
            I18nFontFallbackDeltaTxStatus::Committed
        };

        self.push_rollback_frame();
        self.active_baseline = next_baseline;
        self.active_patch_id = Some(record.patch_id.clone());
        self.active_store_seq = Some(record.seq);
        self.active_content_blake3_hex = Some(record.content_blake3_hex.clone());
        self.active_state_chain_blake3_hex = Some(record.state_chain_blake3_hex.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let tx_record = self.record_transaction(
            I18nFontFallbackDeltaTxKind::ApplyPatchRecord,
            status,
            Some(record.patch_id.clone()),
            Some(record.seq),
            before_hex,
            self.active_baseline.baseline_blake3_hex.clone(),
            Some(record.content_blake3_hex.clone()),
            Some(record.state_chain_blake3_hex.clone()),
            record.stats.total_deltas,
            format!(
                "applied delta patch '{}' (seq={}, deltas={})",
                record.patch_id, record.seq, record.stats.total_deltas
            ),
        );
        self.push_event(
            I18nFontFallbackDeltaEventKind::PatchApplied,
            Some(record.patch_id.clone()),
            Some(record.seq),
            tx_record.summary.clone(),
        );
        self.recompute_state_digest();

        Ok(I18nFontFallbackDeltaHotSwapOutcome {
            tx_record,
            structured_diff: Some(diff),
            commit_report: None,
            state_digest_hex: self.runtime_state_digest_hex(),
        })
    }

    /// 两阶段审批落盘并原子热切换运行态（PIE 会话默认阻断写盘）。
    pub fn persist_and_apply_patch_record(
        &mut self,
        store: &I18nFontFallbackDeltaPatchStore,
        record: &I18nFontFallbackDeltaPatchRecord,
        approval_token: &I18nFontFallbackApprovalToken,
    ) -> Result<I18nFontFallbackDeltaHotSwapOutcome, I18nFontFallbackDeltaBridgeError> {
        self.persist_and_apply_patch_record_with_fault(
            store,
            record,
            approval_token,
            I18nFontFallbackDeltaHotSwapFault::None,
        )
    }

    /// 带故障注入的两阶段审批落盘与原子热切换（失败时保证内存与磁盘双向零污染）。
    pub fn persist_and_apply_patch_record_with_fault(
        &mut self,
        store: &I18nFontFallbackDeltaPatchStore,
        record: &I18nFontFallbackDeltaPatchRecord,
        approval_token: &I18nFontFallbackApprovalToken,
        fault: I18nFontFallbackDeltaHotSwapFault,
    ) -> Result<I18nFontFallbackDeltaHotSwapOutcome, I18nFontFallbackDeltaBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            self.push_diagnostic(
                I18nFontFallbackDeltaDiagnosticSeverity::Error,
                I18nFontFallbackDeltaDiagnosticCode::PiePersistenceBlocked,
                record.patch_id.clone(),
                "persist_and_apply_patch_record blocked during PIE session".to_owned(),
            );
            self.push_event(
                I18nFontFallbackDeltaEventKind::PiePersistenceBlocked,
                Some(record.patch_id.clone()),
                Some(record.seq),
                "blocked store write during PIE session".to_owned(),
            );
            self.recompute_state_digest();
            return Err(I18nFontFallbackDeltaBridgeError::PiePersistenceBlocked {
                operation: "persist_and_apply_patch_record".to_owned(),
            });
        }

        let approved_record = record
            .with_approval(approval_token.clone())
            .map_err(
                |err| I18nFontFallbackDeltaBridgeError::ApprovalVerificationFailed {
                    reason: err.to_string(),
                },
            )?;

        let decision = self.evaluate_patch_record_gate(&approved_record)?;
        if !decision.is_allowed() {
            return Err(self.record_gate_rejection(&approved_record, decision));
        }

        let (next_baseline, diff) = apply_i18n_font_fallback_delta_patch_to_baseline(
            &self.active_baseline,
            &approved_record,
        )?;

        if diff.is_empty() && self.policy.reject_noop_commits {
            self.push_diagnostic(
                I18nFontFallbackDeltaDiagnosticSeverity::Error,
                I18nFontFallbackDeltaDiagnosticCode::NoOpPatchRejected,
                approved_record.patch_id.clone(),
                "no-op delta patch rejected by runtime policy".to_owned(),
            );
            self.recompute_state_digest();
            return Err(I18nFontFallbackDeltaBridgeError::NoOpPatchRejected {
                patch_id: approved_record.patch_id.clone(),
            });
        }

        if let I18nFontFallbackDeltaHotSwapFault::FailBeforeCommit = fault {
            return Err(I18nFontFallbackDeltaBridgeError::FaultInjected {
                stage: "before_store_persist".to_owned(),
            });
        }

        let store_fault = match fault {
            I18nFontFallbackDeltaHotSwapFault::FailDuringStorePersist(hook) => hook,
            I18nFontFallbackDeltaHotSwapFault::None
            | I18nFontFallbackDeltaHotSwapFault::FailBeforeCommit => {
                I18nFontFallbackDeltaPatchFaultHook::None
            }
        };

        let commit_report =
            store.commit_approved_patch_with_fault(record, approval_token, store_fault)?;

        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        let status = if diff.is_empty() {
            I18nFontFallbackDeltaTxStatus::NoOp
        } else {
            I18nFontFallbackDeltaTxStatus::Committed
        };

        self.push_rollback_frame();
        self.active_baseline = next_baseline;
        self.active_patch_id = Some(approved_record.patch_id.clone());
        self.active_store_seq = Some(approved_record.seq);
        self.active_content_blake3_hex = Some(approved_record.content_blake3_hex.clone());
        self.active_state_chain_blake3_hex = Some(approved_record.state_chain_blake3_hex.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let tx_record = self.record_transaction(
            I18nFontFallbackDeltaTxKind::PersistAndApplyPatchRecord,
            status,
            Some(approved_record.patch_id.clone()),
            Some(approved_record.seq),
            before_hex,
            self.active_baseline.baseline_blake3_hex.clone(),
            Some(approved_record.content_blake3_hex.clone()),
            Some(approved_record.state_chain_blake3_hex.clone()),
            approved_record.stats.total_deltas,
            format!(
                "persisted & applied delta patch '{}' (seq={}, bytes={})",
                approved_record.patch_id, approved_record.seq, commit_report.bytes_written
            ),
        );
        self.push_event(
            I18nFontFallbackDeltaEventKind::PatchPersistedAndApplied,
            Some(approved_record.patch_id.clone()),
            Some(approved_record.seq),
            tx_record.summary.clone(),
        );
        self.recompute_state_digest();

        Ok(I18nFontFallbackDeltaHotSwapOutcome {
            tx_record,
            structured_diff: Some(diff),
            commit_report: Some(commit_report),
            state_digest_hex: self.runtime_state_digest_hex(),
        })
    }

    /// 给定目标基线，自动规划增量补丁并执行内存原子热切换（常用于实时调试与 PIE 试用）。
    pub fn hot_swap_to_target_baseline(
        &mut self,
        target: &I18nFontFallbackBaseline,
        patch_id: impl Into<String>,
        approver_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nFontFallbackDeltaHotSwapOutcome, I18nFontFallbackDeltaBridgeError> {
        self.hot_swap_to_target_baseline_with_fault(
            target,
            patch_id,
            approver_id,
            reason,
            I18nFontFallbackDeltaHotSwapFault::None,
        )
    }

    /// 带故障注入的目标基线自动规划热切换。
    pub fn hot_swap_to_target_baseline_with_fault(
        &mut self,
        target: &I18nFontFallbackBaseline,
        patch_id: impl Into<String>,
        approver_id: impl Into<String>,
        reason: impl Into<String>,
        fault: I18nFontFallbackDeltaHotSwapFault,
    ) -> Result<I18nFontFallbackDeltaHotSwapOutcome, I18nFontFallbackDeltaBridgeError> {
        target.validate().map_err(|err| {
            I18nFontFallbackDeltaBridgeError::BaselineValidationFailed {
                reason: err.to_string(),
            }
        })?;

        let reason_str = reason.into();
        let next_seq = self.active_store_seq.unwrap_or(0).saturating_add(1);
        let parent_chain = self
            .active_state_chain_blake3_hex
            .clone()
            .unwrap_or_else(|| I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX.to_owned());
        let record = build_record_from_baseline_diff(
            &self.active_baseline,
            target,
            patch_id.into(),
            next_seq,
            self.logical_tick,
            parent_chain,
            approver_id.into(),
            reason_str,
        )?;

        let decision = self.evaluate_patch_record_gate(&record)?;
        if !decision.is_allowed() {
            return Err(self.record_gate_rejection(&record, decision));
        }

        let diff = diff_i18n_font_fallback_baselines(&self.active_baseline, target)?;
        if diff.is_empty() && self.policy.reject_noop_commits {
            self.push_diagnostic(
                I18nFontFallbackDeltaDiagnosticSeverity::Error,
                I18nFontFallbackDeltaDiagnosticCode::NoOpPatchRejected,
                record.patch_id.clone(),
                "no-op target baseline hot-swap rejected by runtime policy".to_owned(),
            );
            self.recompute_state_digest();
            return Err(I18nFontFallbackDeltaBridgeError::NoOpPatchRejected {
                patch_id: record.patch_id.clone(),
            });
        }

        if let I18nFontFallbackDeltaHotSwapFault::FailBeforeCommit = fault {
            return Err(I18nFontFallbackDeltaBridgeError::FaultInjected {
                stage: "before_target_baseline_commit".to_owned(),
            });
        }

        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        let status = if diff.is_empty() {
            I18nFontFallbackDeltaTxStatus::NoOp
        } else {
            I18nFontFallbackDeltaTxStatus::Committed
        };

        self.push_rollback_frame();
        self.active_baseline = target.clone();
        self.active_patch_id = Some(record.patch_id.clone());
        self.active_store_seq = Some(record.seq);
        self.active_content_blake3_hex = Some(record.content_blake3_hex.clone());
        self.active_state_chain_blake3_hex = Some(record.state_chain_blake3_hex.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let tx_record = self.record_transaction(
            I18nFontFallbackDeltaTxKind::HotSwapTargetBaseline,
            status,
            Some(record.patch_id.clone()),
            Some(record.seq),
            before_hex,
            self.active_baseline.baseline_blake3_hex.clone(),
            Some(record.content_blake3_hex.clone()),
            Some(record.state_chain_blake3_hex.clone()),
            record.stats.total_deltas,
            format!(
                "hot-swapped to target baseline '{}' (patch='{}', deltas={})",
                target.baseline_id, record.patch_id, record.stats.total_deltas
            ),
        );
        self.push_event(
            I18nFontFallbackDeltaEventKind::HotSwapCommitted,
            Some(record.patch_id.clone()),
            Some(record.seq),
            tx_record.summary.clone(),
        );
        self.recompute_state_digest();

        Ok(I18nFontFallbackDeltaHotSwapOutcome {
            tx_record,
            structured_diff: Some(diff),
            commit_report: None,
            state_digest_hex: self.runtime_state_digest_hex(),
        })
    }

    /// 从本地有界回滚栈弹出最近一帧并原子恢复运行态。
    pub fn rollback_last_transaction(
        &mut self,
        reason: impl Into<String>,
    ) -> Result<I18nFontFallbackDeltaRollbackOutcome, I18nFontFallbackDeltaBridgeError> {
        let frame = self
            .rollback_stack
            .pop()
            .ok_or(I18nFontFallbackDeltaBridgeError::RollbackStackEmpty)?;
        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        let reason_str = reason.into();

        self.active_baseline = frame.baseline;
        self.active_patch_id = frame.active_patch_id;
        self.active_store_seq = frame.active_store_seq;
        self.active_content_blake3_hex = frame.active_content_blake3_hex;
        self.active_state_chain_blake3_hex = frame.active_state_chain_blake3_hex;
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let tx_record = self.record_transaction(
            I18nFontFallbackDeltaTxKind::RollbackLocal,
            I18nFontFallbackDeltaTxStatus::RolledBack,
            self.active_patch_id.clone(),
            self.active_store_seq,
            before_hex,
            self.active_baseline.baseline_blake3_hex.clone(),
            self.active_content_blake3_hex.clone(),
            self.active_state_chain_blake3_hex.clone(),
            0,
            format!(
                "rolled back local transaction to tx_seq={} ({reason_str})",
                frame.tx_sequence
            ),
        );
        self.push_diagnostic(
            I18nFontFallbackDeltaDiagnosticSeverity::Info,
            I18nFontFallbackDeltaDiagnosticCode::RollbackApplied,
            self.active_patch_id
                .clone()
                .unwrap_or_else(|| "initial_baseline".to_owned()),
            tx_record.summary.clone(),
        );
        self.push_event(
            I18nFontFallbackDeltaEventKind::LocalRolledBack,
            self.active_patch_id.clone(),
            self.active_store_seq,
            tx_record.summary.clone(),
        );
        self.recompute_state_digest();

        Ok(I18nFontFallbackDeltaRollbackOutcome {
            tx_record,
            store_rollback_report: None,
            restored_baseline_blake3_hex: self.active_baseline.baseline_blake3_hex.clone(),
            state_digest_hex: self.runtime_state_digest_hex(),
        })
    }

    /// 按存储逻辑序号执行可审计回滚并原子同步运行态（PIE 会话默认阻断写盘）。
    pub fn rollback_to_store_seq(
        &mut self,
        store: &I18nFontFallbackDeltaPatchStore,
        target_seq: u64,
        new_seq: u64,
        new_patch_id: impl Into<String>,
        approver_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nFontFallbackDeltaRollbackOutcome, I18nFontFallbackDeltaBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            self.push_diagnostic(
                I18nFontFallbackDeltaDiagnosticSeverity::Error,
                I18nFontFallbackDeltaDiagnosticCode::PiePersistenceBlocked,
                format!("seq:{target_seq}"),
                "rollback_to_store_seq blocked during PIE session".to_owned(),
            );
            self.push_event(
                I18nFontFallbackDeltaEventKind::PiePersistenceBlocked,
                None,
                Some(target_seq),
                "blocked store rollback during PIE session".to_owned(),
            );
            self.recompute_state_digest();
            return Err(I18nFontFallbackDeltaBridgeError::PiePersistenceBlocked {
                operation: "rollback_to_store_seq".to_owned(),
            });
        }

        let target_record = store.load_history_by_seq(target_seq)?;
        let (_, restored_baseline) = self.reconstruct_baseline_for_record(store, &target_record)?;

        let new_patch_id_str = new_patch_id.into();
        let reason_str = reason.into();
        let report = store.rollback_to_seq(
            target_seq,
            new_seq,
            new_patch_id_str,
            self.logical_tick,
            approver_id.into(),
            reason_str.clone(),
        )?;

        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        self.push_rollback_frame();
        self.active_baseline = restored_baseline;
        self.active_patch_id = Some(report.new_patch_id.clone());
        self.active_store_seq = Some(report.new_seq);
        self.active_content_blake3_hex = Some(report.content_blake3_hex.clone());
        self.active_state_chain_blake3_hex = Some(report.state_chain_blake3_hex.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let tx_record = self.record_transaction(
            I18nFontFallbackDeltaTxKind::RollbackToStoreSeq,
            I18nFontFallbackDeltaTxStatus::RolledBack,
            Some(report.new_patch_id.clone()),
            Some(report.new_seq),
            before_hex,
            self.active_baseline.baseline_blake3_hex.clone(),
            Some(report.content_blake3_hex.clone()),
            Some(report.state_chain_blake3_hex.clone()),
            target_record.stats.total_deltas,
            format!(
                "store rollback to seq={} emitted '{}' (new_seq={}): {}",
                target_seq, report.new_patch_id, report.new_seq, reason_str
            ),
        );
        self.push_diagnostic(
            I18nFontFallbackDeltaDiagnosticSeverity::Info,
            I18nFontFallbackDeltaDiagnosticCode::RollbackApplied,
            report.new_patch_id.clone(),
            tx_record.summary.clone(),
        );
        self.push_event(
            I18nFontFallbackDeltaEventKind::StoreRolledBack,
            Some(report.new_patch_id.clone()),
            Some(report.new_seq),
            tx_record.summary.clone(),
        );
        self.recompute_state_digest();

        Ok(I18nFontFallbackDeltaRollbackOutcome {
            tx_record,
            store_rollback_report: Some(report),
            restored_baseline_blake3_hex: self.active_baseline.baseline_blake3_hex.clone(),
            state_digest_hex: self.runtime_state_digest_hex(),
        })
    }

    /// 按存储补丁 ID 执行可审计回滚并原子同步运行态（PIE 会话默认阻断写盘）。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &I18nFontFallbackDeltaPatchStore,
        target_patch_id: &str,
        new_seq: u64,
        new_patch_id: impl Into<String>,
        approver_id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<I18nFontFallbackDeltaRollbackOutcome, I18nFontFallbackDeltaBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            self.push_diagnostic(
                I18nFontFallbackDeltaDiagnosticSeverity::Error,
                I18nFontFallbackDeltaDiagnosticCode::PiePersistenceBlocked,
                target_patch_id.to_owned(),
                "rollback_to_store_patch_id blocked during PIE session".to_owned(),
            );
            self.push_event(
                I18nFontFallbackDeltaEventKind::PiePersistenceBlocked,
                Some(target_patch_id.to_owned()),
                None,
                "blocked store rollback during PIE session".to_owned(),
            );
            self.recompute_state_digest();
            return Err(I18nFontFallbackDeltaBridgeError::PiePersistenceBlocked {
                operation: "rollback_to_store_patch_id".to_owned(),
            });
        }

        let target_record = store.load_history_by_patch_id(target_patch_id)?;
        let (_, restored_baseline) = self.reconstruct_baseline_for_record(store, &target_record)?;

        let new_patch_id_str = new_patch_id.into();
        let reason_str = reason.into();
        let report = store.rollback_to_patch_id(
            target_patch_id,
            new_seq,
            new_patch_id_str,
            self.logical_tick,
            approver_id.into(),
            reason_str.clone(),
        )?;

        let before_hex = self.active_baseline.baseline_blake3_hex.clone();
        self.push_rollback_frame();
        self.active_baseline = restored_baseline;
        self.active_patch_id = Some(report.new_patch_id.clone());
        self.active_store_seq = Some(report.new_seq);
        self.active_content_blake3_hex = Some(report.content_blake3_hex.clone());
        self.active_state_chain_blake3_hex = Some(report.state_chain_blake3_hex.clone());
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let tx_record = self.record_transaction(
            I18nFontFallbackDeltaTxKind::RollbackToStorePatchId,
            I18nFontFallbackDeltaTxStatus::RolledBack,
            Some(report.new_patch_id.clone()),
            Some(report.new_seq),
            before_hex,
            self.active_baseline.baseline_blake3_hex.clone(),
            Some(report.content_blake3_hex.clone()),
            Some(report.state_chain_blake3_hex.clone()),
            target_record.stats.total_deltas,
            format!(
                "store rollback to patch_id='{}' emitted '{}' (new_seq={}): {}",
                target_patch_id, report.new_patch_id, report.new_seq, reason_str
            ),
        );
        self.push_diagnostic(
            I18nFontFallbackDeltaDiagnosticSeverity::Info,
            I18nFontFallbackDeltaDiagnosticCode::RollbackApplied,
            report.new_patch_id.clone(),
            tx_record.summary.clone(),
        );
        self.push_event(
            I18nFontFallbackDeltaEventKind::StoreRolledBack,
            Some(report.new_patch_id.clone()),
            Some(report.new_seq),
            tx_record.summary.clone(),
        );
        self.recompute_state_digest();

        Ok(I18nFontFallbackDeltaRollbackOutcome {
            tx_record,
            store_rollback_report: Some(report),
            restored_baseline_blake3_hex: self.active_baseline.baseline_blake3_hex.clone(),
            state_digest_hex: self.runtime_state_digest_hex(),
        })
    }

    /// 显式进入 PIE 隔离会话（捕获当前完整宿主状态快照）。
    pub fn enter_pie_session(&mut self) {
        self.capture_pie_snapshot();
    }

    /// 显式退出 PIE 隔离会话并按位精确恢复进入前的宿主状态（零事件/诊断/事务泄漏）。
    pub fn exit_pie_session(&mut self) -> Result<(), I18nFontFallbackDeltaBridgeError> {
        if self.pie_snapshot.is_none() {
            return Err(I18nFontFallbackDeltaBridgeError::PieSessionNotActive);
        }
        self.restore_pie_snapshot();
        Ok(())
    }

    fn reconstruct_baseline_for_record(
        &self,
        store: &I18nFontFallbackDeltaPatchStore,
        target: &I18nFontFallbackDeltaPatchRecord,
    ) -> Result<
        (I18nFontFallbackBaseline, I18nFontFallbackBaseline),
        I18nFontFallbackDeltaBridgeError,
    > {
        if target.base_baseline_blake3_hex == self.initial_baseline.baseline_blake3_hex {
            let (applied, _) =
                apply_i18n_font_fallback_delta_patch_to_baseline(&self.initial_baseline, target)?;
            return Ok((self.initial_baseline.clone(), applied));
        }

        let mut known_baselines = BTreeMap::new();
        known_baselines.insert(
            self.initial_baseline.baseline_blake3_hex.clone(),
            self.initial_baseline.clone(),
        );
        known_baselines.insert(
            self.active_baseline.baseline_blake3_hex.clone(),
            self.active_baseline.clone(),
        );
        for frame in &self.rollback_stack {
            known_baselines.insert(
                frame.baseline.baseline_blake3_hex.clone(),
                frame.baseline.clone(),
            );
        }

        if let Some(base) = known_baselines.get(&target.base_baseline_blake3_hex) {
            let (applied, _) = apply_i18n_font_fallback_delta_patch_to_baseline(base, target)?;
            return Ok((base.clone(), applied));
        }

        let summaries = store.list_history()?;
        let mut records_asc = Vec::with_capacity(summaries.len());
        for summary in summaries {
            if summary.seq <= target.seq
                && let Ok(rec) = store.load_history_by_seq(summary.seq)
            {
                records_asc.push(rec);
            }
        }
        records_asc.sort_by_key(|rec| rec.seq);

        for rec in &records_asc {
            if let Some(base) = known_baselines.get(&rec.base_baseline_blake3_hex).cloned()
                && let Ok((applied, _)) =
                    apply_i18n_font_fallback_delta_patch_to_baseline(&base, rec)
            {
                known_baselines.insert(applied.baseline_blake3_hex.clone(), applied);
            }
        }

        if let Some(base) = known_baselines.get(&target.base_baseline_blake3_hex) {
            let (applied, _) = apply_i18n_font_fallback_delta_patch_to_baseline(base, target)?;
            return Ok((base.clone(), applied));
        }

        Err(I18nFontFallbackDeltaBridgeError::BaseBaselineMismatch {
            expected_blake3_hex: target.base_baseline_blake3_hex.clone(),
            actual_blake3_hex: self.active_baseline.baseline_blake3_hex.clone(),
        })
    }

    fn record_gate_rejection(
        &mut self,
        record: &I18nFontFallbackDeltaPatchRecord,
        decision: I18nFontFallbackDeltaGateDecision,
    ) -> I18nFontFallbackDeltaBridgeError {
        let (diag_code, evt_kind) = match decision.verdict {
            I18nFontFallbackDeltaGateVerdict::ApprovalRequired => (
                I18nFontFallbackDeltaDiagnosticCode::ProtectedLocaleMutation,
                I18nFontFallbackDeltaEventKind::GateApprovalRequired,
            ),
            I18nFontFallbackDeltaGateVerdict::Blocked
            | I18nFontFallbackDeltaGateVerdict::Allowed => (
                I18nFontFallbackDeltaDiagnosticCode::HighRiskFontRemovalBlocked,
                I18nFontFallbackDeltaEventKind::GateBlocked,
            ),
        };
        let detail = decision.reasons.join("; ");
        self.push_diagnostic(
            I18nFontFallbackDeltaDiagnosticSeverity::Error,
            diag_code,
            record.patch_id.clone(),
            detail.clone(),
        );
        self.push_event(
            evt_kind,
            Some(record.patch_id.clone()),
            Some(record.seq),
            detail,
        );
        self.recompute_state_digest();
        I18nFontFallbackDeltaBridgeError::GateRejected {
            verdict: decision.verdict,
            reasons: decision.reasons,
        }
    }

    fn push_rollback_frame(&mut self) {
        self.rollback_stack.push(LocalRollbackFrame {
            baseline: self.active_baseline.clone(),
            active_patch_id: self.active_patch_id.clone(),
            active_store_seq: self.active_store_seq,
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            active_state_chain_blake3_hex: self.active_state_chain_blake3_hex.clone(),
            tx_sequence: self.tx_sequence,
        });
        while self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            self.rollback_stack.remove(0);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_transaction(
        &mut self,
        kind: I18nFontFallbackDeltaTxKind,
        status: I18nFontFallbackDeltaTxStatus,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        before_baseline_blake3_hex: String,
        after_baseline_blake3_hex: String,
        content_blake3_hex: Option<String>,
        state_chain_blake3_hex: Option<String>,
        total_deltas: u32,
        summary: String,
    ) -> I18nFontFallbackDeltaTxRecord {
        self.tx_sequence = self.tx_sequence.saturating_add(1);
        let mut record = I18nFontFallbackDeltaTxRecord {
            tx_sequence: self.tx_sequence,
            runtime_generation: self.runtime_generation,
            logical_tick: self.logical_tick,
            kind,
            status,
            patch_id,
            store_seq,
            before_baseline_blake3_hex,
            after_baseline_blake3_hex,
            content_blake3_hex,
            state_chain_blake3_hex,
            total_deltas,
            summary,
            tx_digest_hex: String::new(),
        };
        record.tx_digest_hex = record.compute_tx_digest_hex();
        self.history.push(record.clone());
        while self.history.len() > self.policy.max_history_len {
            self.history.remove(0);
        }
        record
    }

    fn push_diagnostic(
        &mut self,
        severity: I18nFontFallbackDeltaDiagnosticSeverity,
        code: I18nFontFallbackDeltaDiagnosticCode,
        target: String,
        detail: String,
    ) {
        self.next_diagnostic_seq = self.next_diagnostic_seq.saturating_add(1);
        self.diagnostics
            .push(I18nFontFallbackDeltaRuntimeDiagnostic {
                sequence: self.next_diagnostic_seq,
                logical_tick: self.logical_tick,
                severity,
                code,
                target,
                detail,
            });
        while self.diagnostics.len() > self.policy.max_diagnostics_len {
            self.diagnostics.remove(0);
        }
    }

    fn push_event(
        &mut self,
        kind: I18nFontFallbackDeltaEventKind,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        detail: String,
    ) {
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        self.events.push(I18nFontFallbackDeltaRuntimeEvent {
            sequence: self.next_event_seq,
            logical_tick: self.logical_tick,
            kind,
            patch_id,
            store_seq,
            detail,
        });
        while self.events.len() > self.policy.max_events_len {
            self.events.remove(0);
        }
    }

    fn trim_bounded_buffers(&mut self) {
        while self.history.len() > self.policy.max_history_len {
            self.history.remove(0);
        }
        while self.diagnostics.len() > self.policy.max_diagnostics_len {
            self.diagnostics.remove(0);
        }
        while self.events.len() > self.policy.max_events_len {
            self.events.remove(0);
        }
        while self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            self.rollback_stack.remove(0);
        }
    }

    fn recompute_state_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_FONT_FALLBACK_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        hasher.write_u32(I18N_FONT_FALLBACK_DELTA_BRIDGE_SCHEMA_VERSION);
        hasher.write_u64(self.runtime_generation);
        hasher.write_u64(self.tx_sequence);
        hasher.write_u64(self.logical_tick);
        hasher.write_u64(self.next_diagnostic_seq);
        hasher.write_u64(self.next_event_seq);
        hasher.write_bool(self.is_pie_session_active());
        hash_policy(&mut hasher, &self.policy);
        hasher.write_str(&self.initial_baseline.baseline_blake3_hex);
        hasher.write_str(&self.active_baseline.baseline_blake3_hex);
        hash_opt_str(&mut hasher, self.active_patch_id.as_deref());
        hash_opt_u64(&mut hasher, self.active_store_seq);
        hash_opt_str(&mut hasher, self.active_content_blake3_hex.as_deref());
        hash_opt_str(&mut hasher, self.active_state_chain_blake3_hex.as_deref());
        hasher.write_u64(self.history.len() as u64);
        for tx in &self.history {
            hasher.write_str(&tx.tx_digest_hex);
        }
        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hasher.write_u64(diag.sequence);
            hasher.write_str(diag.code.as_str());
            hasher.write_str(&diag.target);
        }
        hasher.write_u64(self.events.len() as u64);
        for evt in &self.events {
            hasher.write_u64(evt.sequence);
            hasher.write_str(evt.kind.as_str());
        }
        hasher.write_u64(self.rollback_stack.len() as u64);
        for frame in &self.rollback_stack {
            hasher.write_str(&frame.baseline.baseline_blake3_hex);
            hasher.write_u64(frame.tx_sequence);
        }
        self.state_digest = hasher.finalize();
    }
}

impl PieParticipant for I18nFontFallbackDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        I18N_FONT_FALLBACK_DELTA_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        if self.pie_snapshot.is_some() {
            return;
        }
        let saved = PieSavedState {
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            logical_tick: self.logical_tick,
            next_diagnostic_seq: self.next_diagnostic_seq,
            next_event_seq: self.next_event_seq,
            policy: self.policy.clone(),
            active_baseline: self.active_baseline.clone(),
            active_patch_id: self.active_patch_id.clone(),
            active_store_seq: self.active_store_seq,
            active_content_blake3_hex: self.active_content_blake3_hex.clone(),
            active_state_chain_blake3_hex: self.active_state_chain_blake3_hex.clone(),
            history: self.history.clone(),
            diagnostics: self.diagnostics.clone(),
            events: self.events.clone(),
            rollback_stack: self.rollback_stack.clone(),
            state_digest: self.state_digest,
        };
        self.pie_snapshot = Some(saved);
        self.push_event(
            I18nFontFallbackDeltaEventKind::PieEntered,
            self.active_patch_id.clone(),
            self.active_store_seq,
            "entered PIE isolated session".to_owned(),
        );
        self.recompute_state_digest();
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_snapshot.clone() {
            self.runtime_generation = saved.runtime_generation;
            self.tx_sequence = saved.tx_sequence;
            self.logical_tick = saved.logical_tick;
            self.next_diagnostic_seq = saved.next_diagnostic_seq;
            self.next_event_seq = saved.next_event_seq;
            self.policy = saved.policy;
            self.active_baseline = saved.active_baseline;
            self.active_patch_id = saved.active_patch_id;
            self.active_store_seq = saved.active_store_seq;
            self.active_content_blake3_hex = saved.active_content_blake3_hex;
            self.active_state_chain_blake3_hex = saved.active_state_chain_blake3_hex;
            self.history = saved.history;
            self.diagnostics = saved.diagnostics;
            self.events = saved.events;
            self.rollback_stack = saved.rollback_stack;
            self.push_event(
                I18nFontFallbackDeltaEventKind::PieReset,
                self.active_patch_id.clone(),
                self.active_store_seq,
                "reset PIE session state to host checkpoint".to_owned(),
            );
            self.recompute_state_digest();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.runtime_generation = saved.runtime_generation;
            self.tx_sequence = saved.tx_sequence;
            self.logical_tick = saved.logical_tick;
            self.next_diagnostic_seq = saved.next_diagnostic_seq;
            self.next_event_seq = saved.next_event_seq;
            self.policy = saved.policy;
            self.active_baseline = saved.active_baseline;
            self.active_patch_id = saved.active_patch_id;
            self.active_store_seq = saved.active_store_seq;
            self.active_content_blake3_hex = saved.active_content_blake3_hex;
            self.active_state_chain_blake3_hex = saved.active_state_chain_blake3_hex;
            self.history = saved.history;
            self.diagnostics = saved.diagnostics;
            self.events = saved.events;
            self.rollback_stack = saved.rollback_stack;
            self.state_digest = saved.state_digest;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest
    }
}

#[allow(clippy::too_many_arguments)]
fn build_record_from_baseline_diff(
    before: &I18nFontFallbackBaseline,
    after: &I18nFontFallbackBaseline,
    patch_id: String,
    seq: u64,
    logical_tick: u64,
    parent_state_chain_blake3_hex: String,
    approver_id: String,
    reason: String,
) -> Result<I18nFontFallbackDeltaPatchRecord, I18nFontFallbackDeltaBridgeError> {
    let mut font_deltas = BTreeMap::new();
    for (font_id, after_entry) in &after.fonts {
        match before.fonts.get(font_id) {
            None => {
                font_deltas.insert(
                    font_id.clone(),
                    I18nFontEntryDelta {
                        font_id: font_id.clone(),
                        op: I18nFontFallbackDeltaOpKind::Add,
                        before: None,
                        after: Some(after_entry.clone()),
                        reason: reason.clone(),
                    },
                );
            }
            Some(before_entry) if before_entry != after_entry => {
                font_deltas.insert(
                    font_id.clone(),
                    I18nFontEntryDelta {
                        font_id: font_id.clone(),
                        op: I18nFontFallbackDeltaOpKind::Modify,
                        before: Some(before_entry.clone()),
                        after: Some(after_entry.clone()),
                        reason: reason.clone(),
                    },
                );
            }
            Some(_) => {}
        }
    }
    for (font_id, before_entry) in &before.fonts {
        if !after.fonts.contains_key(font_id) {
            font_deltas.insert(
                font_id.clone(),
                I18nFontEntryDelta {
                    font_id: font_id.clone(),
                    op: I18nFontFallbackDeltaOpKind::Remove,
                    before: Some(before_entry.clone()),
                    after: None,
                    reason: reason.clone(),
                },
            );
        }
    }

    let mut locale_chain_deltas = BTreeMap::new();
    for (loc, after_chain) in &after.locale_chains {
        match before.locale_chains.get(loc) {
            None => {
                locale_chain_deltas.insert(
                    loc.clone(),
                    I18nLocaleChainDelta {
                        locale_tag: loc.clone(),
                        op: I18nFontFallbackDeltaOpKind::Add,
                        before_chain: None,
                        after_chain: Some(after_chain.clone()),
                        reason: reason.clone(),
                    },
                );
            }
            Some(before_chain) if before_chain != after_chain => {
                locale_chain_deltas.insert(
                    loc.clone(),
                    I18nLocaleChainDelta {
                        locale_tag: loc.clone(),
                        op: I18nFontFallbackDeltaOpKind::Modify,
                        before_chain: Some(before_chain.clone()),
                        after_chain: Some(after_chain.clone()),
                        reason: reason.clone(),
                    },
                );
            }
            Some(_) => {}
        }
    }
    for (loc, before_chain) in &before.locale_chains {
        if !after.locale_chains.contains_key(loc) {
            locale_chain_deltas.insert(
                loc.clone(),
                I18nLocaleChainDelta {
                    locale_tag: loc.clone(),
                    op: I18nFontFallbackDeltaOpKind::Remove,
                    before_chain: Some(before_chain.clone()),
                    after_chain: None,
                    reason: reason.clone(),
                },
            );
        }
    }

    let mut script_chain_deltas = BTreeMap::new();
    for (script, after_chain) in &after.script_chains {
        match before.script_chains.get(script) {
            None => {
                script_chain_deltas.insert(
                    *script,
                    I18nScriptChainDelta {
                        script: *script,
                        op: I18nFontFallbackDeltaOpKind::Add,
                        before_chain: None,
                        after_chain: Some(after_chain.clone()),
                        reason: reason.clone(),
                    },
                );
            }
            Some(before_chain) if before_chain != after_chain => {
                script_chain_deltas.insert(
                    *script,
                    I18nScriptChainDelta {
                        script: *script,
                        op: I18nFontFallbackDeltaOpKind::Modify,
                        before_chain: Some(before_chain.clone()),
                        after_chain: Some(after_chain.clone()),
                        reason: reason.clone(),
                    },
                );
            }
            Some(_) => {}
        }
    }
    for (script, before_chain) in &before.script_chains {
        if !after.script_chains.contains_key(script) {
            script_chain_deltas.insert(
                *script,
                I18nScriptChainDelta {
                    script: *script,
                    op: I18nFontFallbackDeltaOpKind::Remove,
                    before_chain: Some(before_chain.clone()),
                    after_chain: None,
                    reason: reason.clone(),
                },
            );
        }
    }

    let mut locale_fallback_chain_deltas = BTreeMap::new();
    for (loc, after_chain) in &after.locale_fallback_chains {
        match before.locale_fallback_chains.get(loc) {
            None => {
                locale_fallback_chain_deltas.insert(
                    loc.clone(),
                    I18nLocaleFallbackChainDelta {
                        locale_tag: loc.clone(),
                        op: I18nFontFallbackDeltaOpKind::Add,
                        before_locales: None,
                        after_locales: Some(after_chain.clone()),
                        reason: reason.clone(),
                    },
                );
            }
            Some(before_chain) if before_chain != after_chain => {
                locale_fallback_chain_deltas.insert(
                    loc.clone(),
                    I18nLocaleFallbackChainDelta {
                        locale_tag: loc.clone(),
                        op: I18nFontFallbackDeltaOpKind::Modify,
                        before_locales: Some(before_chain.clone()),
                        after_locales: Some(after_chain.clone()),
                        reason: reason.clone(),
                    },
                );
            }
            Some(_) => {}
        }
    }
    for (loc, before_chain) in &before.locale_fallback_chains {
        if !after.locale_fallback_chains.contains_key(loc) {
            locale_fallback_chain_deltas.insert(
                loc.clone(),
                I18nLocaleFallbackChainDelta {
                    locale_tag: loc.clone(),
                    op: I18nFontFallbackDeltaOpKind::Remove,
                    before_locales: Some(before_chain.clone()),
                    after_locales: None,
                    reason: reason.clone(),
                },
            );
        }
    }

    let target_global_fallbacks = if before.global_fallbacks != after.global_fallbacks {
        Some(after.global_fallbacks.clone())
    } else {
        None
    };

    let unapproved = I18nFontFallbackDeltaPatchRecord::build_unapproved(
        I18nFontFallbackDeltaPatchBuildParams {
            patch_id,
            seq,
            logical_tick,
            parent_state_chain_blake3_hex,
            rollback_of_seq: None,
            rollback_of_patch_id: None,
            base_baseline_id: before.baseline_id.clone(),
            base_baseline_sequence: before.sequence,
            base_baseline_blake3_hex: before.baseline_blake3_hex.clone(),
            target_baseline_sequence: after.sequence,
            target_default_locale: after.default_locale.clone(),
            target_default_fallback_font_id: after.default_fallback_font_id.clone(),
            target_global_fallbacks,
            font_deltas,
            locale_chain_deltas,
            script_chain_deltas,
            locale_fallback_chain_deltas,
            tags: BTreeSet::new(),
            notes: reason.clone(),
        },
    )?;
    let challenge = I18nFontFallbackApprovalChallenge::from_record(&unapproved)?;
    let token =
        I18nFontFallbackApprovalToken::issue(&challenge, approver_id, logical_tick, reason)?;
    Ok(unapproved.with_approval(token)?)
}

fn normalize_locale_query(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = trimmed
        .split(['-', '_'])
        .filter(|seg| !seg.is_empty())
        .collect();
    let mut normalized = Vec::with_capacity(parts.len());
    for (idx, part) in parts.iter().enumerate() {
        if idx == 0 {
            normalized.push(part.to_ascii_lowercase());
        } else if part.len() == 4 && part.bytes().all(|b| b.is_ascii_alphabetic()) {
            let mut chars = part.chars();
            let mut s = String::with_capacity(4);
            if let Some(first) = chars.next() {
                s.push(first.to_ascii_uppercase());
            }
            for ch in chars {
                s.push(ch.to_ascii_lowercase());
            }
            normalized.push(s);
        } else if part.len() == 2 && part.bytes().all(|b| b.is_ascii_alphabetic()) {
            normalized.push(part.to_ascii_uppercase());
        } else {
            normalized.push(part.to_ascii_lowercase());
        }
    }
    normalized.join("-")
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.write_bool(true);
            hasher.write_str(s);
        }
        None => hasher.write_bool(false),
    }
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

fn hash_policy(hasher: &mut Blake3Hasher, policy: &I18nFontFallbackDeltaRuntimePolicy) {
    hasher.write_str(policy.store_load_mode.as_str());
    hasher.write_bool(policy.require_approval_token);
    hasher.write_bool(policy.require_base_baseline_match);
    hasher.write_bool(policy.reject_noop_commits);
    hasher.write_bool(policy.allow_default_locale_mutation);
    hasher.write_bool(policy.allow_default_fallback_font_mutation);
    hasher.write_bool(policy.allow_high_risk_font_removal);
    hasher.write_bool(policy.allow_high_risk_chain_removal);
    hasher.write_bool(policy.reject_store_writes_during_pie);
    hasher.write_u32(policy.min_font_coverage_bps);
    hasher.write_u32(policy.min_size_adjust_bps);
    hasher.write_u32(policy.max_size_adjust_bps);
    hasher.write_u64(policy.protected_locales.len() as u64);
    for loc in &policy.protected_locales {
        hasher.write_str(loc);
    }
    hasher.write_u64(policy.approved_protected_locales.len() as u64);
    for loc in &policy.approved_protected_locales {
        hasher.write_str(loc);
    }
    hasher.write_u64(policy.protected_scripts.len() as u64);
    for script in &policy.protected_scripts {
        hasher.write_str(script.as_str());
    }
    hasher.write_u64(policy.approved_protected_scripts.len() as u64);
    for script in &policy.approved_protected_scripts {
        hasher.write_str(script.as_str());
    }
    hasher.write_u64(policy.protected_font_ids.len() as u64);
    for id in &policy.protected_font_ids {
        hasher.write_str(id);
    }
    hasher.write_u64(policy.approved_protected_font_ids.len() as u64);
    for id in &policy.approved_protected_font_ids {
        hasher.write_str(id);
    }
    hasher.write_u64(policy.max_history_len as u64);
    hasher.write_u64(policy.max_diagnostics_len as u64);
    hasher.write_u64(policy.max_events_len as u64);
    hasher.write_u64(policy.max_rollback_stack_len as u64);
}

// ============================================================================
// 零外部依赖手写规范 RON / 确定性 JSON 编解码器（严格拒绝未知字段、重复键与浮点）
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum CodecValue {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Seq(Vec<CodecValue>),
    Map(BTreeMap<String, CodecValue>),
}

fn script_from_str_strict(raw: &str) -> Option<I18nFontFallbackDeltaScript> {
    match raw {
        "Latin" => Some(I18nFontFallbackDeltaScript::Latin),
        "HanSimplified" => Some(I18nFontFallbackDeltaScript::HanSimplified),
        "HanTraditional" => Some(I18nFontFallbackDeltaScript::HanTraditional),
        "Japanese" => Some(I18nFontFallbackDeltaScript::Japanese),
        "Korean" => Some(I18nFontFallbackDeltaScript::Korean),
        "Arabic" => Some(I18nFontFallbackDeltaScript::Arabic),
        "Hebrew" => Some(I18nFontFallbackDeltaScript::Hebrew),
        "Cyrillic" => Some(I18nFontFallbackDeltaScript::Cyrillic),
        "Greek" => Some(I18nFontFallbackDeltaScript::Greek),
        "Devanagari" => Some(I18nFontFallbackDeltaScript::Devanagari),
        "Thai" => Some(I18nFontFallbackDeltaScript::Thai),
        "Emoji" => Some(I18nFontFallbackDeltaScript::Emoji),
        "Symbols" => Some(I18nFontFallbackDeltaScript::Symbols),
        "Common" => Some(I18nFontFallbackDeltaScript::Common),
        _ => None,
    }
}

fn role_from_str_strict(raw: &str) -> Option<I18nFontFallbackDeltaRole> {
    match raw {
        "Primary" => Some(I18nFontFallbackDeltaRole::Primary),
        "ScriptFallback" => Some(I18nFontFallbackDeltaRole::ScriptFallback),
        "SymbolFallback" => Some(I18nFontFallbackDeltaRole::SymbolFallback),
        "LastResort" => Some(I18nFontFallbackDeltaRole::LastResort),
        _ => None,
    }
}

fn snapshot_to_codec_value(s: &I18nFontFallbackDeltaRuntimeSnapshot) -> CodecValue {
    let mut map = BTreeMap::new();
    map.insert(
        "schema_version".to_owned(),
        CodecValue::U64(u64::from(s.schema_version)),
    );
    map.insert(
        "runtime_generation".to_owned(),
        CodecValue::U64(s.runtime_generation),
    );
    map.insert("tx_sequence".to_owned(), CodecValue::U64(s.tx_sequence));
    map.insert("logical_tick".to_owned(), CodecValue::U64(s.logical_tick));
    map.insert(
        "pie_session_active".to_owned(),
        CodecValue::Bool(s.pie_session_active),
    );
    map.insert("policy".to_owned(), policy_to_codec(&s.policy));
    map.insert(
        "initial_baseline".to_owned(),
        baseline_to_codec(&s.initial_baseline),
    );
    map.insert(
        "active_baseline".to_owned(),
        baseline_to_codec(&s.active_baseline),
    );
    map.insert(
        "active_patch_id".to_owned(),
        opt_str_to_codec(s.active_patch_id.as_deref()),
    );
    map.insert(
        "active_store_seq".to_owned(),
        opt_u64_to_codec(s.active_store_seq),
    );
    map.insert(
        "active_content_blake3_hex".to_owned(),
        opt_str_to_codec(s.active_content_blake3_hex.as_deref()),
    );
    map.insert(
        "active_state_chain_blake3_hex".to_owned(),
        opt_str_to_codec(s.active_state_chain_blake3_hex.as_deref()),
    );
    map.insert(
        "history".to_owned(),
        CodecValue::Seq(s.history.iter().map(tx_to_codec).collect()),
    );
    map.insert(
        "diagnostics".to_owned(),
        CodecValue::Seq(s.diagnostics.iter().map(diag_to_codec).collect()),
    );
    map.insert(
        "events".to_owned(),
        CodecValue::Seq(s.events.iter().map(event_to_codec).collect()),
    );
    map.insert(
        "state_digest_hex".to_owned(),
        CodecValue::Str(s.state_digest_hex.clone()),
    );
    map.insert(
        "snapshot_digest_hex".to_owned(),
        CodecValue::Str(s.snapshot_digest_hex.clone()),
    );
    CodecValue::Map(map)
}

fn policy_to_codec(p: &I18nFontFallbackDeltaRuntimePolicy) -> CodecValue {
    let mut m = BTreeMap::new();
    m.insert(
        "store_load_mode".to_owned(),
        CodecValue::Str(p.store_load_mode.as_str().to_owned()),
    );
    m.insert(
        "require_approval_token".to_owned(),
        CodecValue::Bool(p.require_approval_token),
    );
    m.insert(
        "require_base_baseline_match".to_owned(),
        CodecValue::Bool(p.require_base_baseline_match),
    );
    m.insert(
        "reject_noop_commits".to_owned(),
        CodecValue::Bool(p.reject_noop_commits),
    );
    m.insert(
        "allow_default_locale_mutation".to_owned(),
        CodecValue::Bool(p.allow_default_locale_mutation),
    );
    m.insert(
        "allow_default_fallback_font_mutation".to_owned(),
        CodecValue::Bool(p.allow_default_fallback_font_mutation),
    );
    m.insert(
        "allow_high_risk_font_removal".to_owned(),
        CodecValue::Bool(p.allow_high_risk_font_removal),
    );
    m.insert(
        "allow_high_risk_chain_removal".to_owned(),
        CodecValue::Bool(p.allow_high_risk_chain_removal),
    );
    m.insert(
        "min_font_coverage_bps".to_owned(),
        CodecValue::U64(u64::from(p.min_font_coverage_bps)),
    );
    m.insert(
        "min_size_adjust_bps".to_owned(),
        CodecValue::U64(u64::from(p.min_size_adjust_bps)),
    );
    m.insert(
        "max_size_adjust_bps".to_owned(),
        CodecValue::U64(u64::from(p.max_size_adjust_bps)),
    );
    m.insert(
        "protected_locales".to_owned(),
        str_set_to_codec(&p.protected_locales),
    );
    m.insert(
        "approved_protected_locales".to_owned(),
        str_set_to_codec(&p.approved_protected_locales),
    );
    m.insert(
        "protected_scripts".to_owned(),
        CodecValue::Seq(
            p.protected_scripts
                .iter()
                .map(|s| CodecValue::Str(s.as_str().to_owned()))
                .collect(),
        ),
    );
    m.insert(
        "approved_protected_scripts".to_owned(),
        CodecValue::Seq(
            p.approved_protected_scripts
                .iter()
                .map(|s| CodecValue::Str(s.as_str().to_owned()))
                .collect(),
        ),
    );
    m.insert(
        "protected_font_ids".to_owned(),
        str_set_to_codec(&p.protected_font_ids),
    );
    m.insert(
        "approved_protected_font_ids".to_owned(),
        str_set_to_codec(&p.approved_protected_font_ids),
    );
    m.insert(
        "reject_store_writes_during_pie".to_owned(),
        CodecValue::Bool(p.reject_store_writes_during_pie),
    );
    m.insert(
        "max_history_len".to_owned(),
        CodecValue::U64(p.max_history_len as u64),
    );
    m.insert(
        "max_diagnostics_len".to_owned(),
        CodecValue::U64(p.max_diagnostics_len as u64),
    );
    m.insert(
        "max_events_len".to_owned(),
        CodecValue::U64(p.max_events_len as u64),
    );
    m.insert(
        "max_rollback_stack_len".to_owned(),
        CodecValue::U64(p.max_rollback_stack_len as u64),
    );
    CodecValue::Map(m)
}

fn font_entry_to_codec(e: &I18nFontFallbackDeltaFontEntry) -> CodecValue {
    let mut m = BTreeMap::new();
    m.insert("font_id".to_owned(), CodecValue::Str(e.font_id.clone()));
    m.insert(
        "family_name".to_owned(),
        CodecValue::Str(e.family_name.clone()),
    );
    m.insert(
        "asset_virtual_path".to_owned(),
        CodecValue::Str(e.asset_virtual_path.clone()),
    );
    m.insert(
        "role".to_owned(),
        CodecValue::Str(e.role.as_str().to_owned()),
    );
    m.insert(
        "weight_class".to_owned(),
        CodecValue::U64(u64::from(e.weight_class)),
    );
    m.insert("italic".to_owned(), CodecValue::Bool(e.italic));
    m.insert(
        "size_adjust_bps".to_owned(),
        CodecValue::U64(u64::from(e.size_adjust_bps)),
    );
    m.insert(
        "scripts".to_owned(),
        CodecValue::Seq(
            e.scripts
                .iter()
                .map(|s| CodecValue::Str(s.as_str().to_owned()))
                .collect(),
        ),
    );
    m.insert("locales".to_owned(), str_set_to_codec(&e.locales));
    m.insert(
        "min_coverage_bps".to_owned(),
        CodecValue::U64(u64::from(e.min_coverage_bps)),
    );
    m.insert(
        "font_blake3_hex".to_owned(),
        CodecValue::Str(e.font_blake3_hex.clone()),
    );
    CodecValue::Map(m)
}

fn baseline_to_codec(b: &I18nFontFallbackBaseline) -> CodecValue {
    let mut m = BTreeMap::new();
    m.insert(
        "baseline_id".to_owned(),
        CodecValue::Str(b.baseline_id.clone()),
    );
    m.insert("sequence".to_owned(), CodecValue::U64(b.sequence));
    m.insert(
        "default_locale".to_owned(),
        CodecValue::Str(b.default_locale.clone()),
    );
    m.insert(
        "default_fallback_font_id".to_owned(),
        opt_str_to_codec(b.default_fallback_font_id.as_deref()),
    );
    let mut fonts_map = BTreeMap::new();
    for (k, v) in &b.fonts {
        fonts_map.insert(k.clone(), font_entry_to_codec(v));
    }
    m.insert("fonts".to_owned(), CodecValue::Map(fonts_map));
    m.insert(
        "locale_chains".to_owned(),
        str_vec_map_to_codec(&b.locale_chains),
    );
    let mut sc_map = BTreeMap::new();
    for (k, v) in &b.script_chains {
        sc_map.insert(
            k.as_str().to_owned(),
            CodecValue::Seq(v.iter().cloned().map(CodecValue::Str).collect()),
        );
    }
    m.insert("script_chains".to_owned(), CodecValue::Map(sc_map));
    m.insert(
        "locale_fallback_chains".to_owned(),
        str_vec_map_to_codec(&b.locale_fallback_chains),
    );
    m.insert(
        "global_fallbacks".to_owned(),
        CodecValue::Seq(
            b.global_fallbacks
                .iter()
                .cloned()
                .map(CodecValue::Str)
                .collect(),
        ),
    );
    m.insert(
        "baseline_blake3_hex".to_owned(),
        CodecValue::Str(b.baseline_blake3_hex.clone()),
    );
    CodecValue::Map(m)
}

fn tx_to_codec(t: &I18nFontFallbackDeltaTxRecord) -> CodecValue {
    let mut m = BTreeMap::new();
    m.insert("tx_sequence".to_owned(), CodecValue::U64(t.tx_sequence));
    m.insert(
        "runtime_generation".to_owned(),
        CodecValue::U64(t.runtime_generation),
    );
    m.insert("logical_tick".to_owned(), CodecValue::U64(t.logical_tick));
    m.insert(
        "kind".to_owned(),
        CodecValue::Str(t.kind.as_str().to_owned()),
    );
    m.insert(
        "status".to_owned(),
        CodecValue::Str(t.status.as_str().to_owned()),
    );
    m.insert(
        "patch_id".to_owned(),
        opt_str_to_codec(t.patch_id.as_deref()),
    );
    m.insert("store_seq".to_owned(), opt_u64_to_codec(t.store_seq));
    m.insert(
        "before_baseline_blake3_hex".to_owned(),
        CodecValue::Str(t.before_baseline_blake3_hex.clone()),
    );
    m.insert(
        "after_baseline_blake3_hex".to_owned(),
        CodecValue::Str(t.after_baseline_blake3_hex.clone()),
    );
    m.insert(
        "content_blake3_hex".to_owned(),
        opt_str_to_codec(t.content_blake3_hex.as_deref()),
    );
    m.insert(
        "state_chain_blake3_hex".to_owned(),
        opt_str_to_codec(t.state_chain_blake3_hex.as_deref()),
    );
    m.insert(
        "total_deltas".to_owned(),
        CodecValue::U64(u64::from(t.total_deltas)),
    );
    m.insert("summary".to_owned(), CodecValue::Str(t.summary.clone()));
    m.insert(
        "tx_digest_hex".to_owned(),
        CodecValue::Str(t.tx_digest_hex.clone()),
    );
    CodecValue::Map(m)
}

fn diag_to_codec(d: &I18nFontFallbackDeltaRuntimeDiagnostic) -> CodecValue {
    let mut m = BTreeMap::new();
    m.insert("sequence".to_owned(), CodecValue::U64(d.sequence));
    m.insert("logical_tick".to_owned(), CodecValue::U64(d.logical_tick));
    m.insert(
        "severity".to_owned(),
        CodecValue::Str(d.severity.as_str().to_owned()),
    );
    m.insert(
        "code".to_owned(),
        CodecValue::Str(d.code.as_str().to_owned()),
    );
    m.insert("target".to_owned(), CodecValue::Str(d.target.clone()));
    m.insert("detail".to_owned(), CodecValue::Str(d.detail.clone()));
    CodecValue::Map(m)
}

fn event_to_codec(e: &I18nFontFallbackDeltaRuntimeEvent) -> CodecValue {
    let mut m = BTreeMap::new();
    m.insert("sequence".to_owned(), CodecValue::U64(e.sequence));
    m.insert("logical_tick".to_owned(), CodecValue::U64(e.logical_tick));
    m.insert(
        "kind".to_owned(),
        CodecValue::Str(e.kind.as_str().to_owned()),
    );
    m.insert(
        "patch_id".to_owned(),
        opt_str_to_codec(e.patch_id.as_deref()),
    );
    m.insert("store_seq".to_owned(), opt_u64_to_codec(e.store_seq));
    m.insert("detail".to_owned(), CodecValue::Str(e.detail.clone()));
    CodecValue::Map(m)
}

fn opt_str_to_codec(v: Option<&str>) -> CodecValue {
    match v {
        Some(s) => CodecValue::Str(s.to_owned()),
        None => CodecValue::Null,
    }
}

fn opt_u64_to_codec(v: Option<u64>) -> CodecValue {
    match v {
        Some(n) => CodecValue::U64(n),
        None => CodecValue::Null,
    }
}

fn str_set_to_codec(set: &BTreeSet<String>) -> CodecValue {
    CodecValue::Seq(set.iter().cloned().map(CodecValue::Str).collect())
}

fn str_vec_map_to_codec(map: &BTreeMap<String, Vec<String>>) -> CodecValue {
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(
            k.clone(),
            CodecValue::Seq(v.iter().cloned().map(CodecValue::Str).collect()),
        );
    }
    CodecValue::Map(out)
}

fn codec_err(format: &'static str, detail: impl Into<String>) -> I18nFontFallbackDeltaBridgeError {
    I18nFontFallbackDeltaBridgeError::SerializationError {
        format,
        detail: detail.into(),
    }
}

fn expect_map<'a>(
    val: &'a CodecValue,
    expected_keys: &[&str],
    format: &'static str,
) -> Result<&'a BTreeMap<String, CodecValue>, I18nFontFallbackDeltaBridgeError> {
    let CodecValue::Map(map) = val else {
        return Err(codec_err(format, "expected object/map"));
    };
    let allowed: BTreeSet<&str> = expected_keys.iter().copied().collect();
    for k in map.keys() {
        if !allowed.contains(k.as_str()) {
            return Err(codec_err(format, format!("unknown field '{k}'")));
        }
    }
    for req in expected_keys {
        if !map.contains_key(*req) {
            return Err(codec_err(format, format!("missing field '{req}'")));
        }
    }
    Ok(map)
}

fn get_u64(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<u64, I18nFontFallbackDeltaBridgeError> {
    match map.get(key) {
        Some(CodecValue::U64(v)) => Ok(*v),
        _ => Err(codec_err(format, format!("field '{key}' must be u64"))),
    }
}

fn get_u32(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<u32, I18nFontFallbackDeltaBridgeError> {
    let v = get_u64(map, key, format)?;
    u32::try_from(v).map_err(|_| codec_err(format, format!("field '{key}' out of u32 range")))
}

fn get_u16(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<u16, I18nFontFallbackDeltaBridgeError> {
    let v = get_u64(map, key, format)?;
    u16::try_from(v).map_err(|_| codec_err(format, format!("field '{key}' out of u16 range")))
}

fn get_usize(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<usize, I18nFontFallbackDeltaBridgeError> {
    let v = get_u64(map, key, format)?;
    usize::try_from(v).map_err(|_| codec_err(format, format!("field '{key}' out of usize range")))
}

fn get_bool(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<bool, I18nFontFallbackDeltaBridgeError> {
    match map.get(key) {
        Some(CodecValue::Bool(v)) => Ok(*v),
        _ => Err(codec_err(format, format!("field '{key}' must be bool"))),
    }
}

fn get_str<'a>(
    map: &'a BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<&'a str, I18nFontFallbackDeltaBridgeError> {
    match map.get(key) {
        Some(CodecValue::Str(v)) => Ok(v.as_str()),
        _ => Err(codec_err(format, format!("field '{key}' must be string"))),
    }
}

fn get_opt_str(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<Option<String>, I18nFontFallbackDeltaBridgeError> {
    match map.get(key) {
        Some(CodecValue::Null) => Ok(None),
        Some(CodecValue::Str(v)) => Ok(Some(v.clone())),
        _ => Err(codec_err(
            format,
            format!("field '{key}' must be string or null"),
        )),
    }
}

fn get_opt_u64(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<Option<u64>, I18nFontFallbackDeltaBridgeError> {
    match map.get(key) {
        Some(CodecValue::Null) => Ok(None),
        Some(CodecValue::U64(v)) => Ok(Some(*v)),
        _ => Err(codec_err(
            format,
            format!("field '{key}' must be u64 or null"),
        )),
    }
}

fn get_str_vec(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<Vec<String>, I18nFontFallbackDeltaBridgeError> {
    let Some(CodecValue::Seq(items)) = map.get(key) else {
        return Err(codec_err(format, format!("field '{key}' must be array")));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let CodecValue::Str(s) = item else {
            return Err(codec_err(
                format,
                format!("field '{key}' elements must be strings"),
            ));
        };
        out.push(s.clone());
    }
    Ok(out)
}

fn get_str_set(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeSet<String>, I18nFontFallbackDeltaBridgeError> {
    Ok(get_str_vec(map, key, format)?.into_iter().collect())
}

fn get_script_set(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeSet<I18nFontFallbackDeltaScript>, I18nFontFallbackDeltaBridgeError> {
    let raw = get_str_vec(map, key, format)?;
    let mut out = BTreeSet::new();
    for s in raw {
        let script = script_from_str_strict(&s)
            .ok_or_else(|| codec_err(format, format!("invalid script '{s}' in '{key}'")))?;
        out.insert(script);
    }
    Ok(out)
}

fn get_str_vec_map(
    map: &BTreeMap<String, CodecValue>,
    key: &str,
    format: &'static str,
) -> Result<BTreeMap<String, Vec<String>>, I18nFontFallbackDeltaBridgeError> {
    let Some(CodecValue::Map(inner)) = map.get(key) else {
        return Err(codec_err(format, format!("field '{key}' must be map")));
    };
    let mut out = BTreeMap::new();
    for (k, v) in inner {
        let CodecValue::Seq(items) = v else {
            return Err(codec_err(
                format,
                format!("field '{key}[{k}]' must be array"),
            ));
        };
        let mut vec = Vec::with_capacity(items.len());
        for item in items {
            let CodecValue::Str(s) = item else {
                return Err(codec_err(
                    format,
                    format!("field '{key}[{k}]' elements must be strings"),
                ));
            };
            vec.push(s.clone());
        }
        out.insert(k.clone(), vec);
    }
    Ok(out)
}

fn policy_from_codec(
    val: &CodecValue,
    format: &'static str,
) -> Result<I18nFontFallbackDeltaRuntimePolicy, I18nFontFallbackDeltaBridgeError> {
    let m = expect_map(
        val,
        &[
            "store_load_mode",
            "require_approval_token",
            "require_base_baseline_match",
            "reject_noop_commits",
            "allow_default_locale_mutation",
            "allow_default_fallback_font_mutation",
            "allow_high_risk_font_removal",
            "allow_high_risk_chain_removal",
            "min_font_coverage_bps",
            "min_size_adjust_bps",
            "max_size_adjust_bps",
            "protected_locales",
            "approved_protected_locales",
            "protected_scripts",
            "approved_protected_scripts",
            "protected_font_ids",
            "approved_protected_font_ids",
            "reject_store_writes_during_pie",
            "max_history_len",
            "max_diagnostics_len",
            "max_events_len",
            "max_rollback_stack_len",
        ],
        format,
    )?;
    let mode_raw = get_str(m, "store_load_mode", format)?;
    let store_load_mode = I18nFontFallbackDeltaStoreLoadMode::from_str_strict(mode_raw)
        .ok_or_else(|| codec_err(format, format!("invalid store_load_mode '{mode_raw}'")))?;
    Ok(I18nFontFallbackDeltaRuntimePolicy {
        store_load_mode,
        require_approval_token: get_bool(m, "require_approval_token", format)?,
        require_base_baseline_match: get_bool(m, "require_base_baseline_match", format)?,
        reject_noop_commits: get_bool(m, "reject_noop_commits", format)?,
        allow_default_locale_mutation: get_bool(m, "allow_default_locale_mutation", format)?,
        allow_default_fallback_font_mutation: get_bool(
            m,
            "allow_default_fallback_font_mutation",
            format,
        )?,
        allow_high_risk_font_removal: get_bool(m, "allow_high_risk_font_removal", format)?,
        allow_high_risk_chain_removal: get_bool(m, "allow_high_risk_chain_removal", format)?,
        min_font_coverage_bps: get_u32(m, "min_font_coverage_bps", format)?,
        min_size_adjust_bps: get_u32(m, "min_size_adjust_bps", format)?,
        max_size_adjust_bps: get_u32(m, "max_size_adjust_bps", format)?,
        protected_locales: get_str_set(m, "protected_locales", format)?,
        approved_protected_locales: get_str_set(m, "approved_protected_locales", format)?,
        protected_scripts: get_script_set(m, "protected_scripts", format)?,
        approved_protected_scripts: get_script_set(m, "approved_protected_scripts", format)?,
        protected_font_ids: get_str_set(m, "protected_font_ids", format)?,
        approved_protected_font_ids: get_str_set(m, "approved_protected_font_ids", format)?,
        reject_store_writes_during_pie: get_bool(m, "reject_store_writes_during_pie", format)?,
        max_history_len: get_usize(m, "max_history_len", format)?,
        max_diagnostics_len: get_usize(m, "max_diagnostics_len", format)?,
        max_events_len: get_usize(m, "max_events_len", format)?,
        max_rollback_stack_len: get_usize(m, "max_rollback_stack_len", format)?,
    })
}

fn font_entry_from_codec(
    val: &CodecValue,
    format: &'static str,
) -> Result<I18nFontFallbackDeltaFontEntry, I18nFontFallbackDeltaBridgeError> {
    let m = expect_map(
        val,
        &[
            "font_id",
            "family_name",
            "asset_virtual_path",
            "role",
            "weight_class",
            "italic",
            "size_adjust_bps",
            "scripts",
            "locales",
            "min_coverage_bps",
            "font_blake3_hex",
        ],
        format,
    )?;
    let role_raw = get_str(m, "role", format)?;
    let role = role_from_str_strict(role_raw)
        .ok_or_else(|| codec_err(format, format!("invalid role '{role_raw}'")))?;
    Ok(I18nFontFallbackDeltaFontEntry {
        font_id: get_str(m, "font_id", format)?.to_owned(),
        family_name: get_str(m, "family_name", format)?.to_owned(),
        asset_virtual_path: get_str(m, "asset_virtual_path", format)?.to_owned(),
        role,
        weight_class: get_u16(m, "weight_class", format)?,
        italic: get_bool(m, "italic", format)?,
        size_adjust_bps: get_u32(m, "size_adjust_bps", format)?,
        scripts: get_script_set(m, "scripts", format)?,
        locales: get_str_set(m, "locales", format)?,
        min_coverage_bps: get_u32(m, "min_coverage_bps", format)?,
        font_blake3_hex: get_str(m, "font_blake3_hex", format)?.to_owned(),
    })
}

fn baseline_from_codec(
    val: &CodecValue,
    format: &'static str,
) -> Result<I18nFontFallbackBaseline, I18nFontFallbackDeltaBridgeError> {
    let m = expect_map(
        val,
        &[
            "baseline_id",
            "sequence",
            "default_locale",
            "default_fallback_font_id",
            "fonts",
            "locale_chains",
            "script_chains",
            "locale_fallback_chains",
            "global_fallbacks",
            "baseline_blake3_hex",
        ],
        format,
    )?;
    let Some(CodecValue::Map(fonts_raw)) = m.get("fonts") else {
        return Err(codec_err(format, "field 'fonts' must be map"));
    };
    let mut fonts = BTreeMap::new();
    for (k, v) in fonts_raw {
        fonts.insert(k.clone(), font_entry_from_codec(v, format)?);
    }
    let Some(CodecValue::Map(sc_raw)) = m.get("script_chains") else {
        return Err(codec_err(format, "field 'script_chains' must be map"));
    };
    let mut script_chains = BTreeMap::new();
    for (k, v) in sc_raw {
        let script = script_from_str_strict(k)
            .ok_or_else(|| codec_err(format, format!("invalid script key '{k}'")))?;
        let CodecValue::Seq(items) = v else {
            return Err(codec_err(format, "script_chains value must be array"));
        };
        let mut chain = Vec::with_capacity(items.len());
        for item in items {
            let CodecValue::Str(s) = item else {
                return Err(codec_err(format, "script_chains element must be string"));
            };
            chain.push(s.clone());
        }
        script_chains.insert(script, chain);
    }
    Ok(I18nFontFallbackBaseline {
        baseline_id: get_str(m, "baseline_id", format)?.to_owned(),
        sequence: get_u64(m, "sequence", format)?,
        default_locale: get_str(m, "default_locale", format)?.to_owned(),
        default_fallback_font_id: get_opt_str(m, "default_fallback_font_id", format)?,
        fonts,
        locale_chains: get_str_vec_map(m, "locale_chains", format)?,
        script_chains,
        locale_fallback_chains: get_str_vec_map(m, "locale_fallback_chains", format)?,
        global_fallbacks: get_str_vec(m, "global_fallbacks", format)?,
        baseline_blake3_hex: get_str(m, "baseline_blake3_hex", format)?.to_owned(),
    })
}

fn tx_from_codec(
    val: &CodecValue,
    format: &'static str,
) -> Result<I18nFontFallbackDeltaTxRecord, I18nFontFallbackDeltaBridgeError> {
    let m = expect_map(
        val,
        &[
            "tx_sequence",
            "runtime_generation",
            "logical_tick",
            "kind",
            "status",
            "patch_id",
            "store_seq",
            "before_baseline_blake3_hex",
            "after_baseline_blake3_hex",
            "content_blake3_hex",
            "state_chain_blake3_hex",
            "total_deltas",
            "summary",
            "tx_digest_hex",
        ],
        format,
    )?;
    let kind_raw = get_str(m, "kind", format)?;
    let kind = I18nFontFallbackDeltaTxKind::from_str_strict(kind_raw)
        .ok_or_else(|| codec_err(format, format!("invalid tx kind '{kind_raw}'")))?;
    let status_raw = get_str(m, "status", format)?;
    let status = I18nFontFallbackDeltaTxStatus::from_str_strict(status_raw)
        .ok_or_else(|| codec_err(format, format!("invalid tx status '{status_raw}'")))?;
    Ok(I18nFontFallbackDeltaTxRecord {
        tx_sequence: get_u64(m, "tx_sequence", format)?,
        runtime_generation: get_u64(m, "runtime_generation", format)?,
        logical_tick: get_u64(m, "logical_tick", format)?,
        kind,
        status,
        patch_id: get_opt_str(m, "patch_id", format)?,
        store_seq: get_opt_u64(m, "store_seq", format)?,
        before_baseline_blake3_hex: get_str(m, "before_baseline_blake3_hex", format)?.to_owned(),
        after_baseline_blake3_hex: get_str(m, "after_baseline_blake3_hex", format)?.to_owned(),
        content_blake3_hex: get_opt_str(m, "content_blake3_hex", format)?,
        state_chain_blake3_hex: get_opt_str(m, "state_chain_blake3_hex", format)?,
        total_deltas: get_u32(m, "total_deltas", format)?,
        summary: get_str(m, "summary", format)?.to_owned(),
        tx_digest_hex: get_str(m, "tx_digest_hex", format)?.to_owned(),
    })
}

fn diag_from_codec(
    val: &CodecValue,
    format: &'static str,
) -> Result<I18nFontFallbackDeltaRuntimeDiagnostic, I18nFontFallbackDeltaBridgeError> {
    let m = expect_map(
        val,
        &[
            "sequence",
            "logical_tick",
            "severity",
            "code",
            "target",
            "detail",
        ],
        format,
    )?;
    let sev_raw = get_str(m, "severity", format)?;
    let severity = I18nFontFallbackDeltaDiagnosticSeverity::from_str_strict(sev_raw)
        .ok_or_else(|| codec_err(format, format!("invalid severity '{sev_raw}'")))?;
    let code_raw = get_str(m, "code", format)?;
    let code = I18nFontFallbackDeltaDiagnosticCode::from_str_strict(code_raw)
        .ok_or_else(|| codec_err(format, format!("invalid diagnostic code '{code_raw}'")))?;
    Ok(I18nFontFallbackDeltaRuntimeDiagnostic {
        sequence: get_u64(m, "sequence", format)?,
        logical_tick: get_u64(m, "logical_tick", format)?,
        severity,
        code,
        target: get_str(m, "target", format)?.to_owned(),
        detail: get_str(m, "detail", format)?.to_owned(),
    })
}

fn event_from_codec(
    val: &CodecValue,
    format: &'static str,
) -> Result<I18nFontFallbackDeltaRuntimeEvent, I18nFontFallbackDeltaBridgeError> {
    let m = expect_map(
        val,
        &[
            "sequence",
            "logical_tick",
            "kind",
            "patch_id",
            "store_seq",
            "detail",
        ],
        format,
    )?;
    let kind_raw = get_str(m, "kind", format)?;
    let kind = I18nFontFallbackDeltaEventKind::from_str_strict(kind_raw)
        .ok_or_else(|| codec_err(format, format!("invalid event kind '{kind_raw}'")))?;
    Ok(I18nFontFallbackDeltaRuntimeEvent {
        sequence: get_u64(m, "sequence", format)?,
        logical_tick: get_u64(m, "logical_tick", format)?,
        kind,
        patch_id: get_opt_str(m, "patch_id", format)?,
        store_seq: get_opt_u64(m, "store_seq", format)?,
        detail: get_str(m, "detail", format)?.to_owned(),
    })
}

fn snapshot_from_codec_value(
    val: &CodecValue,
    format: &'static str,
) -> Result<I18nFontFallbackDeltaRuntimeSnapshot, I18nFontFallbackDeltaBridgeError> {
    let m = expect_map(
        val,
        &[
            "schema_version",
            "runtime_generation",
            "tx_sequence",
            "logical_tick",
            "pie_session_active",
            "policy",
            "initial_baseline",
            "active_baseline",
            "active_patch_id",
            "active_store_seq",
            "active_content_blake3_hex",
            "active_state_chain_blake3_hex",
            "history",
            "diagnostics",
            "events",
            "state_digest_hex",
            "snapshot_digest_hex",
        ],
        format,
    )?;
    let Some(CodecValue::Seq(hist_raw)) = m.get("history") else {
        return Err(codec_err(format, "field 'history' must be array"));
    };
    let mut history = Vec::with_capacity(hist_raw.len());
    for item in hist_raw {
        history.push(tx_from_codec(item, format)?);
    }
    let Some(CodecValue::Seq(diag_raw)) = m.get("diagnostics") else {
        return Err(codec_err(format, "field 'diagnostics' must be array"));
    };
    let mut diagnostics = Vec::with_capacity(diag_raw.len());
    for item in diag_raw {
        diagnostics.push(diag_from_codec(item, format)?);
    }
    let Some(CodecValue::Seq(evt_raw)) = m.get("events") else {
        return Err(codec_err(format, "field 'events' must be array"));
    };
    let mut events = Vec::with_capacity(evt_raw.len());
    for item in evt_raw {
        events.push(event_from_codec(item, format)?);
    }
    let policy_val = m
        .get("policy")
        .ok_or_else(|| codec_err(format, "missing 'policy'"))?;
    let init_val = m
        .get("initial_baseline")
        .ok_or_else(|| codec_err(format, "missing 'initial_baseline'"))?;
    let active_val = m
        .get("active_baseline")
        .ok_or_else(|| codec_err(format, "missing 'active_baseline'"))?;
    Ok(I18nFontFallbackDeltaRuntimeSnapshot {
        schema_version: get_u32(m, "schema_version", format)?,
        runtime_generation: get_u64(m, "runtime_generation", format)?,
        tx_sequence: get_u64(m, "tx_sequence", format)?,
        logical_tick: get_u64(m, "logical_tick", format)?,
        pie_session_active: get_bool(m, "pie_session_active", format)?,
        policy: policy_from_codec(policy_val, format)?,
        initial_baseline: baseline_from_codec(init_val, format)?,
        active_baseline: baseline_from_codec(active_val, format)?,
        active_patch_id: get_opt_str(m, "active_patch_id", format)?,
        active_store_seq: get_opt_u64(m, "active_store_seq", format)?,
        active_content_blake3_hex: get_opt_str(m, "active_content_blake3_hex", format)?,
        active_state_chain_blake3_hex: get_opt_str(m, "active_state_chain_blake3_hex", format)?,
        history,
        diagnostics,
        events,
        state_digest_hex: get_str(m, "state_digest_hex", format)?.to_owned(),
        snapshot_digest_hex: get_str(m, "snapshot_digest_hex", format)?.to_owned(),
    })
}

fn push_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_codec_json(val: &CodecValue, out: &mut String, pretty: bool, depth: usize) {
    match val {
        CodecValue::Null => out.push_str("null"),
        CodecValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        CodecValue::U64(n) => {
            use std::fmt::Write;
            let _ = write!(out, "{n}");
        }
        CodecValue::Str(s) => push_escaped_string(s, out),
        CodecValue::Seq(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            if pretty {
                out.push('\n');
            }
            for (idx, item) in items.iter().enumerate() {
                if pretty {
                    push_indent(out, depth + 1);
                }
                write_codec_json(item, out, pretty, depth + 1);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                }
            }
            if pretty {
                push_indent(out, depth);
            }
            out.push(']');
        }
        CodecValue::Map(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            if pretty {
                out.push('\n');
            }
            for (idx, (k, v)) in map.iter().enumerate() {
                if pretty {
                    push_indent(out, depth + 1);
                }
                push_escaped_string(k, out);
                out.push_str(if pretty { ": " } else { ":" });
                write_codec_json(v, out, pretty, depth + 1);
                if idx + 1 < map.len() {
                    out.push(',');
                }
                if pretty {
                    out.push('\n');
                }
            }
            if pretty {
                push_indent(out, depth);
            }
            out.push('}');
        }
    }
}

fn write_codec_ron(val: &CodecValue, out: &mut String, depth: usize) {
    match val {
        CodecValue::Null => out.push_str("None"),
        CodecValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        CodecValue::U64(n) => {
            use std::fmt::Write;
            let _ = write!(out, "{n}");
        }
        CodecValue::Str(s) => push_escaped_string(s, out),
        CodecValue::Seq(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for item in items {
                push_indent(out, depth + 1);
                write_codec_ron(item, out, depth + 1);
                out.push_str(",\n");
            }
            push_indent(out, depth);
            out.push(']');
        }
        CodecValue::Map(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            for (k, v) in map {
                push_indent(out, depth + 1);
                push_escaped_string(k, out);
                out.push_str(": ");
                write_codec_ron(v, out, depth + 1);
                out.push_str(",\n");
            }
            push_indent(out, depth);
            out.push('}');
        }
    }
}

struct StrictParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    format: &'static str,
    allow_ron_features: bool,
}

impl<'a> StrictParser<'a> {
    fn new(raw: &'a str, format: &'static str, allow_ron_features: bool) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            format,
            allow_ron_features,
        }
    }

    fn err(&self, msg: impl Into<String>) -> I18nFontFallbackDeltaBridgeError {
        codec_err(self.format, msg)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, lit: &str) -> bool {
        self.bytes[self.pos..].starts_with(lit.as_bytes())
    }

    fn parse_string(&mut self) -> Result<String, I18nFontFallbackDeltaBridgeError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err(self.err("unterminated escape sequence"));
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
                            return Err(self.err("incomplete \\u escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| self.err("invalid utf8 in \\u escape"))?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| self.err("invalid hex in \\u escape"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| self.err("invalid unicode scalar"))?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => return Err(self.err("unsupported escape sequence")),
                }
            } else {
                // Handle UTF-8 multibyte sequences safely by slicing from original input.
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.bytes[start..])
                    .map_err(|_| self.err("invalid utf-8 in string"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| self.err("unexpected eof in string"))?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err(self.err("unterminated string literal"))
    }

    fn parse_u64(&mut self) -> Result<u64, I18nFontFallbackDeltaBridgeError> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err("expected unsigned integer"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point literal is forbidden in deterministic snapshot"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid integer bytes"))?;
        s.parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 literal '{s}'")))
    }

    fn parse_value(&mut self) -> Result<CodecValue, I18nFontFallbackDeltaBridgeError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected end of input"));
        };
        match b {
            b'"' => Ok(CodecValue::Str(self.parse_string()?)),
            b'{' => self.parse_map(b'}'),
            b'[' => self.parse_seq(),
            b'0'..=b'9' => Ok(CodecValue::U64(self.parse_u64()?)),
            b'-' => Err(self.err("negative numbers are not allowed in unsigned snapshot fields")),
            _ => {
                if self.starts_with("true") {
                    self.pos += 4;
                    Ok(CodecValue::Bool(true))
                } else if self.starts_with("false") {
                    self.pos += 5;
                    Ok(CodecValue::Bool(false))
                } else if (!self.allow_ron_features && self.starts_with("null"))
                    || (self.allow_ron_features && self.starts_with("None"))
                {
                    self.pos += 4;
                    Ok(CodecValue::Null)
                } else if self.allow_ron_features && self.starts_with("Some(") {
                    self.pos += 5;
                    let inner = self.parse_value()?;
                    self.skip_ws();
                    if self.peek() != Some(b')') {
                        return Err(self.err("expected ')' after Some(...)"));
                    }
                    self.pos += 1;
                    Ok(inner)
                } else {
                    Err(self.err("unexpected token"))
                }
            }
        }
    }

    fn parse_seq(&mut self) -> Result<CodecValue, I18nFontFallbackDeltaBridgeError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(CodecValue::Seq(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.allow_ron_features {
                        self.skip_ws();
                        if self.peek() == Some(b']') {
                            self.pos += 1;
                            return Ok(CodecValue::Seq(items));
                        }
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(CodecValue::Seq(items));
                }
                _ => return Err(self.err("expected ',' or ']' in sequence")),
            }
        }
    }

    fn parse_map(&mut self, close: u8) -> Result<CodecValue, I18nFontFallbackDeltaBridgeError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(close) {
                self.pos += 1;
                return Ok(CodecValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after map key"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate key '{key}'")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.allow_ron_features {
                        self.skip_ws();
                        if self.peek() == Some(close) {
                            self.pos += 1;
                            return Ok(CodecValue::Map(map));
                        }
                    }
                }
                Some(c) if c == close => {
                    self.pos += 1;
                    return Ok(CodecValue::Map(map));
                }
                _ => return Err(self.err("expected ',' or closing brace in map")),
            }
        }
    }
}

fn parse_strict_json(raw: &str) -> Result<CodecValue, I18nFontFallbackDeltaBridgeError> {
    let mut parser = StrictParser::new(raw, "json", false);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("trailing characters after JSON value"));
    }
    Ok(val)
}

fn parse_strict_ron(raw: &str) -> Result<CodecValue, I18nFontFallbackDeltaBridgeError> {
    let mut parser = StrictParser::new(raw, "ron", true);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("trailing characters after RON value"));
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn sample_font(
        id: &str,
        family: &str,
        path: &str,
        role: I18nFontFallbackDeltaRole,
        scripts: &[I18nFontFallbackDeltaScript],
        locales: &[&str],
        coverage_bps: u32,
        size_adjust_bps: u32,
    ) -> I18nFontFallbackDeltaFontEntry {
        I18nFontFallbackDeltaFontEntry::new(
            id,
            family,
            path,
            role,
            400,
            false,
            size_adjust_bps,
            scripts.iter().copied().collect(),
            locales.iter().map(|s| (*s).to_owned()).collect(),
            coverage_bps,
            hex64('a'),
        )
        .expect("valid sample font")
    }

    fn sample_baseline() -> I18nFontFallbackBaseline {
        let mut fonts = BTreeMap::new();
        fonts.insert(
            "noto-latin".to_owned(),
            sample_font(
                "noto-latin",
                "Noto Sans",
                "fonts/latin/NotoSans-Regular.ttf",
                I18nFontFallbackDeltaRole::Primary,
                &[I18nFontFallbackDeltaScript::Latin],
                &["en-US"],
                9_900,
                10_000,
            ),
        );
        fonts.insert(
            "noto-cjk-sc".to_owned(),
            sample_font(
                "noto-cjk-sc",
                "Noto Sans CJK SC",
                "fonts/cjk/NotoSansCJKsc-Regular.otf",
                I18nFontFallbackDeltaRole::ScriptFallback,
                &[I18nFontFallbackDeltaScript::HanSimplified],
                &["zh-CN"],
                9_800,
                10_000,
            ),
        );
        fonts.insert(
            "noto-fallback".to_owned(),
            sample_font(
                "noto-fallback",
                "Noto Last Resort",
                "fonts/fallback/LastResort.ttf",
                I18nFontFallbackDeltaRole::LastResort,
                &[I18nFontFallbackDeltaScript::Common],
                &["en-US"],
                10_000,
                10_000,
            ),
        );

        let mut locale_chains = BTreeMap::new();
        locale_chains.insert(
            "en-US".to_owned(),
            vec!["noto-latin".to_owned(), "noto-fallback".to_owned()],
        );
        locale_chains.insert(
            "zh-CN".to_owned(),
            vec!["noto-cjk-sc".to_owned(), "noto-latin".to_owned()],
        );

        let mut script_chains = BTreeMap::new();
        script_chains.insert(
            I18nFontFallbackDeltaScript::HanSimplified,
            vec!["noto-cjk-sc".to_owned()],
        );

        let mut locale_fallback_chains = BTreeMap::new();
        locale_fallback_chains.insert("zh-TW".to_owned(), vec!["zh-CN".to_owned()]);

        I18nFontFallbackBaseline::new(
            "baseline-font-v1",
            1,
            "en-US",
            Some("noto-fallback".to_owned()),
            fonts,
            locale_chains,
            script_chains,
            locale_fallback_chains,
            vec!["noto-fallback".to_owned()],
        )
        .expect("valid sample baseline")
    }

    fn build_add_jp_patch(
        base: &I18nFontFallbackBaseline,
        patch_id: &str,
        seq: u64,
        parent_chain: &str,
    ) -> (
        I18nFontFallbackDeltaPatchRecord,
        I18nFontFallbackApprovalToken,
    ) {
        let jp_font = sample_font(
            "noto-cjk-jp",
            "Noto Sans CJK JP",
            "fonts/cjk/NotoSansCJKjp-Regular.otf",
            I18nFontFallbackDeltaRole::ScriptFallback,
            &[I18nFontFallbackDeltaScript::Japanese],
            &["ja-JP"],
            9_750,
            10_200,
        );
        let mut font_deltas = BTreeMap::new();
        font_deltas.insert(
            "noto-cjk-jp".to_owned(),
            I18nFontEntryDelta {
                font_id: "noto-cjk-jp".to_owned(),
                op: I18nFontFallbackDeltaOpKind::Add,
                before: None,
                after: Some(jp_font),
                reason: "add Japanese font".to_owned(),
            },
        );
        let mut locale_chain_deltas = BTreeMap::new();
        locale_chain_deltas.insert(
            "ja-JP".to_owned(),
            I18nLocaleChainDelta {
                locale_tag: "ja-JP".to_owned(),
                op: I18nFontFallbackDeltaOpKind::Add,
                before_chain: None,
                after_chain: Some(vec!["noto-cjk-jp".to_owned(), "noto-latin".to_owned()]),
                reason: "add ja-JP chain".to_owned(),
            },
        );
        let mut script_chain_deltas = BTreeMap::new();
        script_chain_deltas.insert(
            I18nFontFallbackDeltaScript::Japanese,
            I18nScriptChainDelta {
                script: I18nFontFallbackDeltaScript::Japanese,
                op: I18nFontFallbackDeltaOpKind::Add,
                before_chain: None,
                after_chain: Some(vec!["noto-cjk-jp".to_owned()]),
                reason: "add Japanese script chain".to_owned(),
            },
        );

        let unapproved = I18nFontFallbackDeltaPatchRecord::build_unapproved(
            I18nFontFallbackDeltaPatchBuildParams {
                patch_id: patch_id.to_owned(),
                seq,
                logical_tick: 100 + seq,
                parent_state_chain_blake3_hex: parent_chain.to_owned(),
                rollback_of_seq: None,
                rollback_of_patch_id: None,
                base_baseline_id: base.baseline_id.clone(),
                base_baseline_sequence: base.sequence,
                base_baseline_blake3_hex: base.baseline_blake3_hex.clone(),
                target_baseline_sequence: base.sequence + 1,
                target_default_locale: base.default_locale.clone(),
                target_default_fallback_font_id: base.default_fallback_font_id.clone(),
                target_global_fallbacks: None,
                font_deltas,
                locale_chain_deltas,
                script_chain_deltas,
                locale_fallback_chain_deltas: BTreeMap::new(),
                tags: BTreeSet::new(),
                notes: "unit test jp patch".to_owned(),
            },
        )
        .expect("build unapproved record");
        let challenge = unapproved.approval_challenge().expect("challenge");
        let token = I18nFontFallbackApprovalToken::issue(
            &challenge,
            "qa-approver",
            100 + seq,
            "approved for unit test",
        )
        .expect("issue approval token");
        (unapproved, token)
    }

    #[test]
    fn unit_resolve_font_chain_and_hot_swap_rollback() {
        let base = sample_baseline();
        let mut bridge = I18nFontFallbackDeltaPatchRuntimeBridge::new(
            base.clone(),
            I18nFontFallbackDeltaRuntimePolicy::default(),
        )
        .expect("create bridge");

        let resolved_tw =
            bridge.resolve_font_chain("zh_tw", I18nFontFallbackDeltaScript::HanSimplified);
        assert_eq!(resolved_tw.requested_locale, "zh-TW");
        assert_eq!(resolved_tw.visited_locales, vec!["zh-TW", "zh-CN", "en-US"]);
        assert_eq!(
            resolved_tw.resolved_font_ids,
            vec!["noto-cjk-sc", "noto-latin", "noto-fallback"]
        );

        let (unapproved, token) = build_add_jp_patch(
            &base,
            "patch-jp-001",
            1,
            I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        );
        let approved = unapproved.with_approval(token).expect("attach token");

        let before_digest = bridge.runtime_state_digest_blake3();
        let fault_err = bridge
            .apply_patch_record_with_fault(
                &approved,
                I18nFontFallbackDeltaHotSwapFault::FailBeforeCommit,
            )
            .expect_err("fault injection must abort");
        assert_eq!(
            fault_err.error_code(),
            "E_FONT_FALLBACK_DELTA_FAULT_INJECTED"
        );
        assert_eq!(bridge.runtime_state_digest_blake3(), before_digest);
        assert_eq!(bridge.runtime_generation(), 0);

        let outcome = bridge.apply_patch_record(&approved).expect("apply patch");
        assert_eq!(
            outcome.tx_record.status,
            I18nFontFallbackDeltaTxStatus::Committed
        );
        assert!(outcome.tx_record.verify_self_digest());
        assert_eq!(bridge.runtime_generation(), 1);
        assert_eq!(bridge.rollback_depth(), 1);

        let resolved_jp = bridge.resolve_font_chain("ja-JP", I18nFontFallbackDeltaScript::Japanese);
        assert_eq!(
            resolved_jp.resolved_font_ids,
            vec!["noto-cjk-jp", "noto-latin", "noto-fallback"]
        );

        let rb = bridge
            .rollback_last_transaction("undo jp test")
            .expect("local rollback");
        assert_eq!(rb.restored_baseline_blake3_hex, base.baseline_blake3_hex);
        assert_eq!(bridge.active_baseline().fonts.len(), base.fonts.len());
    }

    #[test]
    fn unit_policy_gates_block_and_require_approval() {
        let base = sample_baseline();
        let policy = I18nFontFallbackDeltaRuntimePolicy::default()
            .with_protected_locales(["ja-JP"])
            .with_font_metric_bounds(9_800, 9_500, 10_500);
        let bridge =
            I18nFontFallbackDeltaPatchRuntimeBridge::new(base.clone(), policy).expect("bridge");

        let (unapproved, token) = build_add_jp_patch(
            &base,
            "patch-jp-gated",
            1,
            I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        );
        let approved = unapproved.with_approval(token).expect("attach token");

        let decision = bridge
            .evaluate_patch_record_gate(&approved)
            .expect("evaluate gate");
        assert_eq!(decision.verdict, I18nFontFallbackDeltaGateVerdict::Blocked);
        assert!(decision.requires_approval);
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| r.contains("min_coverage_bps"))
        );
        assert!(
            decision
                .reasons
                .iter()
                .any(|r| r.contains("protected locale 'ja-JP'"))
        );
    }

    struct TestTempDir {
        path: std::path::PathBuf,
    }

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let pid = std::process::id();
            let path = std::env::temp_dir()
                .join(format!("unbound-font-delta-bridge-unit-{tag}-{pid}-{seq}"));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create unit tempdir");
            Self { path }
        }

        fn path(&self) -> &std::path::Path {
            &self.path
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn unit_pie_isolation_blocks_store_write_and_restores_bit_exact() {
        let dir = TestTempDir::new("pie");
        let store = I18nFontFallbackDeltaPatchStore::open(dir.path()).expect("open store");
        let base = sample_baseline();
        let mut bridge = I18nFontFallbackDeltaPatchRuntimeBridge::new(
            base.clone(),
            I18nFontFallbackDeltaRuntimePolicy::default(),
        )
        .expect("bridge");

        let pre_pie_hash = bridge.state_hash();
        let pre_pie_snap = bridge.capture_snapshot();

        bridge.enter_pie_session();
        assert!(bridge.is_pie_session_active());
        assert_ne!(bridge.state_hash(), pre_pie_hash);

        let (unapproved, token) = build_add_jp_patch(
            &base,
            "patch-pie-trial",
            1,
            I18N_FONT_FALLBACK_DELTA_PATCH_GENESIS_CHAIN_HEX,
        );
        let persist_err = bridge
            .persist_and_apply_patch_record(&store, &unapproved, &token)
            .expect_err("store write must be blocked during PIE");
        assert_eq!(
            persist_err.error_code(),
            "E_FONT_FALLBACK_DELTA_PIE_PERSIST_BLOCKED"
        );

        let approved = unapproved.with_approval(token).expect("attach token");
        let _ = bridge
            .apply_patch_record(&approved)
            .expect("in-memory trial apply allowed during PIE");
        assert!(bridge.active_baseline().fonts.contains_key("noto-cjk-jp"));

        bridge.reset_pie_state();
        assert!(!bridge.active_baseline().fonts.contains_key("noto-cjk-jp"));

        bridge.exit_pie_session().expect("exit PIE");
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.state_hash(), pre_pie_hash);
        assert_eq!(bridge.capture_snapshot(), pre_pie_snap);
    }

    #[test]
    fn unit_snapshot_ron_json_roundtrip_and_tamper_rejection() {
        let base = sample_baseline();
        let bridge = I18nFontFallbackDeltaPatchRuntimeBridge::new(
            base,
            I18nFontFallbackDeltaRuntimePolicy::default(),
        )
        .expect("bridge");
        let snap = bridge.capture_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron_buf = String::new();
        snap.to_canonical_ron_into(&mut ron_buf)
            .expect("ron serialize");
        let from_ron =
            I18nFontFallbackDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("ron parse");
        assert_eq!(from_ron, snap);

        let mut json_buf = String::new();
        snap.to_deterministic_json_into(&mut json_buf, true)
            .expect("json serialize");
        let from_json =
            I18nFontFallbackDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("json parse");
        assert_eq!(from_json, snap);

        let tampered = json_buf.replace(&snap.snapshot_digest_hex, &hex64('f'));
        assert!(I18nFontFallbackDeltaRuntimeSnapshot::from_json_str(&tampered).is_err());

        let dup_json = r#"{"schema_version":1,"schema_version":1}"#;
        assert!(I18nFontFallbackDeltaRuntimeSnapshot::from_json_str(dup_json).is_err());

        let float_json = r#"{"schema_version":1.5}"#;
        assert!(I18nFontFallbackDeltaRuntimeSnapshot::from_json_str(float_json).is_err());
    }
}
