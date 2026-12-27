//! 叙事多语言媒体增量补丁运行时热切换与 PIE 隔离桥接器（Spec #297）。
//!
//! 职责边界：
//! - 对接 `unbound_engine_assets::narrative_media_bundle` / `narrative_media_delta_patch` 与
//!   `unbound_engine_persist::narrative_media_delta_patch_store`，提供确定性运行时热切换桥接；
//! - 支持 `Strict` / `SafeRecover` 双加载策略、双层 BLAKE3 摘要校验（`payload_blake3_hex` /
//!   `content_blake3_hex`）与预检审计/阻断门禁；
//! - 支持多阶段热切换事务与故障注入测试钩子（`FailBeforeCommit` / `FailDuringStorePersist`），
//!   失败时位级原子回滚至切换前状态，并支持按最近事务、存储序号或 `patch_id` 定向回滚；
//! - 实现 `PieParticipant` 会话隔离：进入 PIE 时捕获宿主快照，PIE 内独立试运行热切换与回滚
//!   并默认阻止落盘污染，退出 PIE 时严格位级还原至宿主编辑器状态；
//! - 提供规范 LF RON 与确定性 JSON 双向序列化及 `*_into` 零冗余分配缓冲复用接口。

use std::collections::BTreeSet;
use std::fmt;

use unbound_engine_assets::narrative_media_bundle::{
    NarrativeMediaBundleManifest, NarrativeMediaError,
};
use unbound_engine_assets::narrative_media_delta_patch::{
    NarrativeMediaDeltaDiagnosticReport, NarrativeMediaDeltaError, NarrativeMediaDeltaPatch,
    NarrativeMediaDeltaRollbackPlan, NarrativeMediaDeltaVerificationReport,
    apply_narrative_media_delta_cloned, diagnose_narrative_media_delta, plan_narrative_media_delta,
    verify_narrative_media_delta,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};
use unbound_engine_persist::narrative_media_delta_patch_store::{
    NarrativeMediaDeltaAuditStatus, NarrativeMediaDeltaPatchFaultInjection,
    NarrativeMediaDeltaPatchRecoverySource, NarrativeMediaDeltaPatchSnapshot,
    NarrativeMediaDeltaPatchStore, NarrativeMediaDeltaPatchStoreError,
};

/// 叙事媒体增量补丁运行时桥接快照 Schema 版本。
pub const NARRATIVE_MEDIA_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者稳定名称。
pub const NARRATIVE_MEDIA_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "narrative_media_delta_patch_runtime_bridge";
/// 运行时状态 BLAKE3 摘要域分隔前缀。
pub const NARRATIVE_MEDIA_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine.narrative_media_delta_patch_runtime_bridge.state.v1\0";
/// 运行时快照 BLAKE3 摘要域分隔前缀。
pub const NARRATIVE_MEDIA_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine.narrative_media_delta_patch_runtime_bridge.snapshot.v1\0";
/// 单笔热切换事务 BLAKE3 摘要域分隔前缀。
pub const NARRATIVE_MEDIA_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine.narrative_media_delta_patch_runtime_bridge.tx.v1\0";

/// 默认事务历史环形保留上限。
pub const DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_HISTORY_LEN: usize = 64;
/// 默认诊断日志环形保留上限。
pub const DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_DIAGNOSTICS_LEN: usize = 128;
/// 默认事件日志环形保留上限。
pub const DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_EVENTS_LEN: usize = 128;
/// 默认本地回滚栈深度上限。
pub const DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_ROLLBACK_STACK_LEN: usize = 32;

/// 预检审计与风险审批门禁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeMediaDeltaAuditGatePolicy {
    /// 仅放行 `Passed` 且无阻断项的补丁快照（默认严格生产策略）。
    #[default]
    RequirePassed,
    /// 放行 `Passed` 与 `Warning`（仍受阻断项检查约束）。
    AllowWarning,
    /// 放行 `Passed`、`Warning` 与 `Pending`（仍受阻断项检查约束）。
    AllowPendingAndWarning,
    /// 仅记录审计诊断而不阻断热切换（仍强制校验双层 BLAKE3 摘要完整性）。
    AuditOnly,
}

impl NarrativeMediaDeltaAuditGatePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequirePassed => "require_passed",
            Self::AllowWarning => "allow_warning",
            Self::AllowPendingAndWarning => "allow_pending_and_warning",
            Self::AuditOnly => "audit_only",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        match raw.trim() {
            "require_passed" => Ok(Self::RequirePassed),
            "allow_warning" => Ok(Self::AllowWarning),
            "allow_pending_and_warning" => Ok(Self::AllowPendingAndWarning),
            "audit_only" => Ok(Self::AuditOnly),
            other => Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("enum"),
                detail: format!("unknown NarrativeMediaDeltaAuditGatePolicy: `{other}`"),
            }),
        }
    }

    #[must_use]
    pub const fn allows_status(self, status: NarrativeMediaDeltaAuditStatus) -> bool {
        match self {
            Self::RequirePassed => matches!(status, NarrativeMediaDeltaAuditStatus::Passed),
            Self::AllowWarning => matches!(
                status,
                NarrativeMediaDeltaAuditStatus::Passed | NarrativeMediaDeltaAuditStatus::Warning
            ),
            Self::AllowPendingAndWarning => matches!(
                status,
                NarrativeMediaDeltaAuditStatus::Passed
                    | NarrativeMediaDeltaAuditStatus::Warning
                    | NarrativeMediaDeltaAuditStatus::Pending
            ),
            Self::AuditOnly => true,
        }
    }

    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::RequirePassed => 1,
            Self::AllowWarning => 2,
            Self::AllowPendingAndWarning => 3,
            Self::AuditOnly => 4,
        }
    }
}

/// 持久化存储加载策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum NarrativeMediaDeltaStoreLoadMode {
    /// 严格模式：直接调用 `load_active`，任何文件损坏或校验失败立即报错。
    Strict,
    /// 安全恢复模式：调用 `load_active_safe`，允许回退至 `.bak`、历史版本或安全降级为空。
    #[default]
    SafeRecover,
}

impl NarrativeMediaDeltaStoreLoadMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::SafeRecover => "safe_recover",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        match raw.trim() {
            "strict" => Ok(Self::Strict),
            "safe_recover" => Ok(Self::SafeRecover),
            other => Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("enum"),
                detail: format!("unknown NarrativeMediaDeltaStoreLoadMode: `{other}`"),
            }),
        }
    }

    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::Strict => 1,
            Self::SafeRecover => 2,
        }
    }
}

/// 叙事媒体增量补丁运行时桥接器策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaRuntimePolicy {
    /// 从持久化存储加载时的容错策略。
    pub store_load_mode: NarrativeMediaDeltaStoreLoadMode,
    /// 预检审计状态门禁策略。
    pub audit_gate_policy: NarrativeMediaDeltaAuditGatePolicy,
    /// 当非 `AuditOnly` 时，是否强制要求 `blocking_issue_count == 0` 且 `blocking_issues.is_empty()`。
    pub enforce_zero_blocking_issues: bool,
    /// 应用资产层 `NarrativeMediaDeltaPatch` 前是否要求诊断报告无 `Error` 级问题。
    pub enforce_patch_diagnostic_clean: bool,
    /// 应用存储层快照时，是否强制要求其 `base_manifest_blake3_hex` 与当前激活清单指纹一致。
    pub require_store_base_manifest_match: bool,
    /// 是否允许无实际变更的空操作补丁作为 `NoOp` 成功返回。
    pub allow_noop_commits: bool,
    /// PIE 会话激活期间是否禁止写入持久化存储（防止试运行污染宿主磁盘）。
    pub reject_store_writes_during_pie: bool,
    /// 事务历史最大保留条数。
    pub max_history_len: usize,
    /// 诊断日志最大保留条数。
    pub max_diagnostics_len: usize,
    /// 事件日志最大保留条数。
    pub max_events_len: usize,
    /// 本地回滚栈最大深度。
    pub max_rollback_stack_len: usize,
}

impl Default for NarrativeMediaDeltaRuntimePolicy {
    fn default() -> Self {
        Self {
            store_load_mode: NarrativeMediaDeltaStoreLoadMode::SafeRecover,
            audit_gate_policy: NarrativeMediaDeltaAuditGatePolicy::RequirePassed,
            enforce_zero_blocking_issues: true,
            enforce_patch_diagnostic_clean: true,
            require_store_base_manifest_match: false,
            allow_noop_commits: true,
            reject_store_writes_during_pie: true,
            max_history_len: DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_NARRATIVE_MEDIA_DELTA_ROLLBACK_STACK_LEN,
        }
    }
}

impl NarrativeMediaDeltaRuntimePolicy {
    #[must_use]
    pub const fn with_store_load_mode(mut self, mode: NarrativeMediaDeltaStoreLoadMode) -> Self {
        self.store_load_mode = mode;
        self
    }

    #[must_use]
    pub const fn with_audit_gate_policy(
        mut self,
        policy: NarrativeMediaDeltaAuditGatePolicy,
    ) -> Self {
        self.audit_gate_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_enforce_zero_blocking_issues(mut self, enforce: bool) -> Self {
        self.enforce_zero_blocking_issues = enforce;
        self
    }

    #[must_use]
    pub const fn with_enforce_patch_diagnostic_clean(mut self, enforce: bool) -> Self {
        self.enforce_patch_diagnostic_clean = enforce;
        self
    }

    #[must_use]
    pub const fn with_require_store_base_manifest_match(mut self, require: bool) -> Self {
        self.require_store_base_manifest_match = require;
        self
    }

    #[must_use]
    pub const fn with_allow_noop_commits(mut self, allow: bool) -> Self {
        self.allow_noop_commits = allow;
        self
    }

    #[must_use]
    pub const fn with_reject_store_writes_during_pie(mut self, reject: bool) -> Self {
        self.reject_store_writes_during_pie = reject;
        self
    }

    #[must_use]
    pub const fn with_max_history_len(mut self, max_len: usize) -> Self {
        self.max_history_len = max_len;
        self
    }

    #[must_use]
    pub const fn with_max_diagnostics_len(mut self, max_len: usize) -> Self {
        self.max_diagnostics_len = max_len;
        self
    }

    #[must_use]
    pub const fn with_max_events_len(mut self, max_len: usize) -> Self {
        self.max_events_len = max_len;
        self
    }

    #[must_use]
    pub const fn with_max_rollback_stack_len(mut self, max_len: usize) -> Self {
        self.max_rollback_stack_len = max_len;
        self
    }

    pub fn validate(&self) -> Result<(), NarrativeMediaDeltaRuntimeBridgeError> {
        if self.max_history_len == 0 {
            return Err(NarrativeMediaDeltaRuntimeBridgeError::InvalidPolicy {
                field: String::from("max_history_len"),
                reason: String::from("must be >= 1"),
            });
        }
        if self.max_diagnostics_len == 0 {
            return Err(NarrativeMediaDeltaRuntimeBridgeError::InvalidPolicy {
                field: String::from("max_diagnostics_len"),
                reason: String::from("must be >= 1"),
            });
        }
        if self.max_events_len == 0 {
            return Err(NarrativeMediaDeltaRuntimeBridgeError::InvalidPolicy {
                field: String::from("max_events_len"),
                reason: String::from("must be >= 1"),
            });
        }
        if self.max_rollback_stack_len == 0 {
            return Err(NarrativeMediaDeltaRuntimeBridgeError::InvalidPolicy {
                field: String::from("max_rollback_stack_len"),
                reason: String::from("must be >= 1"),
            });
        }
        Ok(())
    }
}

/// 热切换事务故障注入测试钩子。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NarrativeMediaDeltaHotSwapFault {
    /// 无故障注入。
    #[default]
    None,
    /// 在完成预检与暂存校验后、提交切换前注入故障，验证运行时位级原子回滚。
    FailBeforeCommit,
    /// 在持久化存储写入或回滚阶段透传存储层故障注入。
    FailDuringStorePersist(NarrativeMediaDeltaPatchFaultInjection),
}

/// 事务类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaTxKind {
    BootstrapFromStore,
    LoadFromStore,
    ApplyDeltaPatch,
    ApplyTargetManifest,
    ApplyStoreSnapshot,
    PersistAndApplyStoreSnapshot,
    RollbackLastTransaction,
    RollbackToStoreSequence,
    RollbackToStorePatchId,
    UpdatePolicy,
    EnterPieSession,
    ExitPieSession,
}

impl NarrativeMediaDeltaTxKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BootstrapFromStore => "bootstrap_from_store",
            Self::LoadFromStore => "load_from_store",
            Self::ApplyDeltaPatch => "apply_delta_patch",
            Self::ApplyTargetManifest => "apply_target_manifest",
            Self::ApplyStoreSnapshot => "apply_store_snapshot",
            Self::PersistAndApplyStoreSnapshot => "persist_and_apply_store_snapshot",
            Self::RollbackLastTransaction => "rollback_last_transaction",
            Self::RollbackToStoreSequence => "rollback_to_store_sequence",
            Self::RollbackToStorePatchId => "rollback_to_store_patch_id",
            Self::UpdatePolicy => "update_policy",
            Self::EnterPieSession => "enter_pie_session",
            Self::ExitPieSession => "exit_pie_session",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        match raw.trim() {
            "bootstrap_from_store" => Ok(Self::BootstrapFromStore),
            "load_from_store" => Ok(Self::LoadFromStore),
            "apply_delta_patch" => Ok(Self::ApplyDeltaPatch),
            "apply_target_manifest" => Ok(Self::ApplyTargetManifest),
            "apply_store_snapshot" => Ok(Self::ApplyStoreSnapshot),
            "persist_and_apply_store_snapshot" => Ok(Self::PersistAndApplyStoreSnapshot),
            "rollback_last_transaction" => Ok(Self::RollbackLastTransaction),
            "rollback_to_store_sequence" => Ok(Self::RollbackToStoreSequence),
            "rollback_to_store_patch_id" => Ok(Self::RollbackToStorePatchId),
            "update_policy" => Ok(Self::UpdatePolicy),
            "enter_pie_session" => Ok(Self::EnterPieSession),
            "exit_pie_session" => Ok(Self::ExitPieSession),
            other => Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("enum"),
                detail: format!("unknown NarrativeMediaDeltaTxKind: `{other}`"),
            }),
        }
    }

    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::BootstrapFromStore => 1,
            Self::LoadFromStore => 2,
            Self::ApplyDeltaPatch => 3,
            Self::ApplyTargetManifest => 4,
            Self::ApplyStoreSnapshot => 5,
            Self::PersistAndApplyStoreSnapshot => 6,
            Self::RollbackLastTransaction => 7,
            Self::RollbackToStoreSequence => 8,
            Self::RollbackToStorePatchId => 9,
            Self::UpdatePolicy => 10,
            Self::EnterPieSession => 11,
            Self::ExitPieSession => 12,
        }
    }
}

/// 事务执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaTxStatus {
    Committed,
    NoOp,
    Rejected,
    RolledBack,
}

impl NarrativeMediaDeltaTxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::NoOp => "no_op",
            Self::Rejected => "rejected",
            Self::RolledBack => "rolled_back",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        match raw.trim() {
            "committed" => Ok(Self::Committed),
            "no_op" => Ok(Self::NoOp),
            "rejected" => Ok(Self::Rejected),
            "rolled_back" => Ok(Self::RolledBack),
            other => Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("enum"),
                detail: format!("unknown NarrativeMediaDeltaTxStatus: `{other}`"),
            }),
        }
    }

    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::Committed => 1,
            Self::NoOp => 2,
            Self::Rejected => 3,
            Self::RolledBack => 4,
        }
    }
}

/// 运行时事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaEventKind {
    StoreLoaded,
    StoreRecovered,
    DeltaPatchApplied,
    TargetManifestApplied,
    StoreSnapshotApplied,
    StoreSnapshotPersisted,
    TransactionRolledBack,
    StoreRollbackApplied,
    PolicyUpdated,
    PieSessionEntered,
    PieSessionExited,
    AuditGateBlocked,
    FaultInjected,
}

impl NarrativeMediaDeltaEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoaded => "store_loaded",
            Self::StoreRecovered => "store_recovered",
            Self::DeltaPatchApplied => "delta_patch_applied",
            Self::TargetManifestApplied => "target_manifest_applied",
            Self::StoreSnapshotApplied => "store_snapshot_applied",
            Self::StoreSnapshotPersisted => "store_snapshot_persisted",
            Self::TransactionRolledBack => "transaction_rolled_back",
            Self::StoreRollbackApplied => "store_rollback_applied",
            Self::PolicyUpdated => "policy_updated",
            Self::PieSessionEntered => "pie_session_entered",
            Self::PieSessionExited => "pie_session_exited",
            Self::AuditGateBlocked => "audit_gate_blocked",
            Self::FaultInjected => "fault_injected",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        match raw.trim() {
            "store_loaded" => Ok(Self::StoreLoaded),
            "store_recovered" => Ok(Self::StoreRecovered),
            "delta_patch_applied" => Ok(Self::DeltaPatchApplied),
            "target_manifest_applied" => Ok(Self::TargetManifestApplied),
            "store_snapshot_applied" => Ok(Self::StoreSnapshotApplied),
            "store_snapshot_persisted" => Ok(Self::StoreSnapshotPersisted),
            "transaction_rolled_back" => Ok(Self::TransactionRolledBack),
            "store_rollback_applied" => Ok(Self::StoreRollbackApplied),
            "policy_updated" => Ok(Self::PolicyUpdated),
            "pie_session_entered" => Ok(Self::PieSessionEntered),
            "pie_session_exited" => Ok(Self::PieSessionExited),
            "audit_gate_blocked" => Ok(Self::AuditGateBlocked),
            "fault_injected" => Ok(Self::FaultInjected),
            other => Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("enum"),
                detail: format!("unknown NarrativeMediaDeltaEventKind: `{other}`"),
            }),
        }
    }

    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::StoreLoaded => 1,
            Self::StoreRecovered => 2,
            Self::DeltaPatchApplied => 3,
            Self::TargetManifestApplied => 4,
            Self::StoreSnapshotApplied => 5,
            Self::StoreSnapshotPersisted => 6,
            Self::TransactionRolledBack => 7,
            Self::StoreRollbackApplied => 8,
            Self::PolicyUpdated => 9,
            Self::PieSessionEntered => 10,
            Self::PieSessionExited => 11,
            Self::AuditGateBlocked => 12,
            Self::FaultInjected => 13,
        }
    }
}

/// 诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl NarrativeMediaDeltaDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        match raw.trim() {
            "info" => Ok(Self::Info),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            other => Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("enum"),
                detail: format!("unknown NarrativeMediaDeltaDiagnosticSeverity: `{other}`"),
            }),
        }
    }

    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

/// 诊断代码枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NarrativeMediaDeltaDiagnosticCode {
    StoreLoadRecovered,
    StoreLoadDegradedEmpty,
    DualLayerDigestMismatch,
    ManifestDigestMismatch,
    AuditStatusBlocked,
    BlockingIssuesPresent,
    PatchDiagnosticError,
    FaultInjectionRollback,
    PieStoreWriteBlocked,
    RollbackStackEmpty,
    PolicyUpdated,
    NoOpCommit,
}

impl NarrativeMediaDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoadRecovered => "store_load_recovered",
            Self::StoreLoadDegradedEmpty => "store_load_degraded_empty",
            Self::DualLayerDigestMismatch => "dual_layer_digest_mismatch",
            Self::ManifestDigestMismatch => "manifest_digest_mismatch",
            Self::AuditStatusBlocked => "audit_status_blocked",
            Self::BlockingIssuesPresent => "blocking_issues_present",
            Self::PatchDiagnosticError => "patch_diagnostic_error",
            Self::FaultInjectionRollback => "fault_injection_rollback",
            Self::PieStoreWriteBlocked => "pie_store_write_blocked",
            Self::RollbackStackEmpty => "rollback_stack_empty",
            Self::PolicyUpdated => "policy_updated",
            Self::NoOpCommit => "no_op_commit",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        match raw.trim() {
            "store_load_recovered" => Ok(Self::StoreLoadRecovered),
            "store_load_degraded_empty" => Ok(Self::StoreLoadDegradedEmpty),
            "dual_layer_digest_mismatch" => Ok(Self::DualLayerDigestMismatch),
            "manifest_digest_mismatch" => Ok(Self::ManifestDigestMismatch),
            "audit_status_blocked" => Ok(Self::AuditStatusBlocked),
            "blocking_issues_present" => Ok(Self::BlockingIssuesPresent),
            "patch_diagnostic_error" => Ok(Self::PatchDiagnosticError),
            "fault_injection_rollback" => Ok(Self::FaultInjectionRollback),
            "pie_store_write_blocked" => Ok(Self::PieStoreWriteBlocked),
            "rollback_stack_empty" => Ok(Self::RollbackStackEmpty),
            "policy_updated" => Ok(Self::PolicyUpdated),
            "no_op_commit" => Ok(Self::NoOpCommit),
            other => Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("enum"),
                detail: format!("unknown NarrativeMediaDeltaDiagnosticCode: `{other}`"),
            }),
        }
    }

    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::StoreLoadRecovered => 1,
            Self::StoreLoadDegradedEmpty => 2,
            Self::DualLayerDigestMismatch => 3,
            Self::ManifestDigestMismatch => 4,
            Self::AuditStatusBlocked => 5,
            Self::BlockingIssuesPresent => 6,
            Self::PatchDiagnosticError => 7,
            Self::FaultInjectionRollback => 8,
            Self::PieStoreWriteBlocked => 9,
            Self::RollbackStackEmpty => 10,
            Self::PolicyUpdated => 11,
            Self::NoOpCommit => 12,
        }
    }
}

/// 运行时结构化事件条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaRuntimeEvent {
    pub event_seq: u64,
    pub logical_revision: u64,
    pub kind: NarrativeMediaDeltaEventKind,
    pub patch_id: Option<String>,
    pub store_seq: Option<u64>,
    pub detail: String,
}

/// 运行时结构化诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaRuntimeDiagnostic {
    pub diagnostic_seq: u64,
    pub logical_revision: u64,
    pub severity: NarrativeMediaDeltaDiagnosticSeverity,
    pub code: NarrativeMediaDeltaDiagnosticCode,
    pub patch_id: Option<String>,
    pub message: String,
}

/// 单笔事务历史记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaTxHistoryEntry {
    pub tx_seq: u64,
    pub logical_revision: u64,
    pub kind: NarrativeMediaDeltaTxKind,
    pub status: NarrativeMediaDeltaTxStatus,
    pub patch_id: Option<String>,
    pub store_seq: Option<u64>,
    pub pre_state_digest_blake3: [u8; 32],
    pub post_state_digest_blake3: [u8; 32],
    pub tx_digest_blake3: [u8; 32],
    pub summary: String,
}

impl NarrativeMediaDeltaTxHistoryEntry {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }

    #[must_use]
    pub fn pre_state_digest_hex(&self) -> String {
        hash_to_hex(&self.pre_state_digest_blake3)
    }

    #[must_use]
    pub fn post_state_digest_hex(&self) -> String {
        hash_to_hex(&self.post_state_digest_blake3)
    }
}

/// 单笔热切换/回滚事务执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaTxOutcome {
    pub tx_seq: u64,
    pub logical_revision: u64,
    pub kind: NarrativeMediaDeltaTxKind,
    pub status: NarrativeMediaDeltaTxStatus,
    pub patch_id: Option<String>,
    pub store_seq: Option<u64>,
    pub pre_state_digest_blake3: [u8; 32],
    pub post_state_digest_blake3: [u8; 32],
    pub tx_digest_blake3: [u8; 32],
    pub recovery_applied: bool,
    pub summary: String,
}

impl NarrativeMediaDeltaTxOutcome {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }

    #[must_use]
    pub fn post_state_digest_hex(&self) -> String {
        hash_to_hex(&self.post_state_digest_blake3)
    }
}

/// 运行时统计计数器。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NarrativeMediaDeltaRuntimeStats {
    pub total_transactions: u64,
    pub committed_transactions: u64,
    pub noop_transactions: u64,
    pub rejected_transactions: u64,
    pub rolled_back_transactions: u64,
    pub store_loads: u64,
    pub store_recoveries: u64,
    pub store_persists: u64,
    pub audit_gate_blocks: u64,
    pub fault_injections: u64,
    pub pie_sessions_entered: u64,
    pub pie_sessions_exited: u64,
}

/// 当前激活态摘要视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaActiveSummary {
    pub default_locale: String,
    pub line_count: usize,
    pub known_audio_asset_count: usize,
    pub binding_slot_count: usize,
    pub active_locale_tags: BTreeSet<String>,
    pub active_manifest_digest_hex: String,
    pub active_store_seq: Option<u64>,
    pub active_store_logical_patch_version: Option<u64>,
    pub active_store_patch_id: Option<String>,
    pub active_store_payload_blake3_hex: Option<String>,
    pub active_store_content_blake3_hex: Option<String>,
    pub active_store_audit_status: Option<String>,
}

/// 运行时桥接器确定性快照（支持自校验摘要、LF RON 与确定性 JSON 双向往返）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeMediaDeltaRuntimeSnapshot {
    pub schema_version: u32,
    pub logical_revision: u64,
    pub pie_active: bool,
    pub state_digest_blake3: [u8; 32],
    pub active_manifest_digest_blake3: [u8; 32],
    pub active_default_locale: String,
    pub active_line_count: usize,
    pub active_audio_asset_count: usize,
    pub active_locale_tags: BTreeSet<String>,
    pub active_store_seq: Option<u64>,
    pub active_store_logical_patch_version: Option<u64>,
    pub active_store_patch_id: Option<String>,
    pub active_store_payload_blake3_hex: Option<String>,
    pub active_store_content_blake3_hex: Option<String>,
    pub active_store_audit_status: Option<String>,
    pub policy: NarrativeMediaDeltaRuntimePolicy,
    pub stats: NarrativeMediaDeltaRuntimeStats,
    pub history: Vec<NarrativeMediaDeltaTxHistoryEntry>,
    pub events: Vec<NarrativeMediaDeltaRuntimeEvent>,
    pub diagnostics: Vec<NarrativeMediaDeltaRuntimeDiagnostic>,
    pub snapshot_digest_blake3: [u8; 32],
}

impl NarrativeMediaDeltaRuntimeSnapshot {
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_into(&mut scratch) == self.snapshot_digest_blake3
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        hash_to_hex(&self.snapshot_digest_blake3)
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    #[must_use]
    pub fn active_manifest_digest_hex(&self) -> String {
        hash_to_hex(&self.active_manifest_digest_blake3)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let mut w = RonWriter::new(out);
        w.write_snapshot(self);
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out);
        out
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        let mut cursor = StrCursor::new(raw, "ron");
        let snapshot = cursor.parse_ron_snapshot()?;
        cursor.skip_ws();
        if !cursor.is_eof() {
            return Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("ron"),
                detail: String::from("unexpected trailing tokens after snapshot"),
            });
        }
        snapshot.validate_deserialized()?;
        Ok(snapshot)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut w = JsonWriter::new(out, pretty);
        w.write_snapshot(self);
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        let mut cursor = StrCursor::new(raw, "json");
        let snapshot = cursor.parse_json_snapshot()?;
        cursor.skip_ws();
        if !cursor.is_eof() {
            return Err(NarrativeMediaDeltaRuntimeBridgeError::ParseError {
                format: String::from("json"),
                detail: String::from("unexpected trailing tokens after snapshot"),
            });
        }
        snapshot.validate_deserialized()?;
        Ok(snapshot)
    }

    fn validate_deserialized(&self) -> Result<(), NarrativeMediaDeltaRuntimeBridgeError> {
        if self.schema_version != NARRATIVE_MEDIA_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(
                NarrativeMediaDeltaRuntimeBridgeError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: NARRATIVE_MEDIA_DELTA_BRIDGE_SCHEMA_VERSION,
                },
            );
        }
        self.policy.validate()?;
        let mut scratch = Vec::with_capacity(512);
        let actual = self.compute_digest_into(&mut scratch);
        if actual != self.snapshot_digest_blake3 {
            return Err(
                NarrativeMediaDeltaRuntimeBridgeError::SnapshotDigestMismatch {
                    expected: hash_to_hex(&self.snapshot_digest_blake3),
                    actual: hash_to_hex(&actual),
                },
            );
        }
        Ok(())
    }

    fn compute_digest_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(NARRATIVE_MEDIA_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        push_u32(scratch, self.schema_version);
        push_u64(scratch, self.logical_revision);
        push_bool(scratch, self.pie_active);
        scratch.extend_from_slice(&self.state_digest_blake3);
        scratch.extend_from_slice(&self.active_manifest_digest_blake3);
        push_str(scratch, &self.active_default_locale);
        push_u64(scratch, self.active_line_count as u64);
        push_u64(scratch, self.active_audio_asset_count as u64);
        push_u64(scratch, self.active_locale_tags.len() as u64);
        for locale in &self.active_locale_tags {
            push_str(scratch, locale);
        }
        push_opt_u64(scratch, self.active_store_seq);
        push_opt_u64(scratch, self.active_store_logical_patch_version);
        push_opt_str(scratch, self.active_store_patch_id.as_deref());
        push_opt_str(scratch, self.active_store_payload_blake3_hex.as_deref());
        push_opt_str(scratch, self.active_store_content_blake3_hex.as_deref());
        push_opt_str(scratch, self.active_store_audit_status.as_deref());
        encode_policy_bytes(scratch, &self.policy);
        encode_stats_bytes(scratch, &self.stats);
        push_u64(scratch, self.history.len() as u64);
        for item in &self.history {
            encode_history_entry_bytes(scratch, item);
        }
        push_u64(scratch, self.events.len() as u64);
        for item in &self.events {
            encode_event_bytes(scratch, item);
        }
        push_u64(scratch, self.diagnostics.len() as u64);
        for item in &self.diagnostics {
            encode_diagnostic_bytes(scratch, item);
        }

        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(scratch);
        hasher.finalize()
    }
}

/// 叙事媒体增量补丁运行时桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NarrativeMediaDeltaRuntimeBridgeError {
    InvalidPolicy {
        field: String,
        reason: String,
    },
    MediaBundle {
        message: String,
    },
    DeltaPatch {
        message: String,
    },
    Store {
        message: String,
    },
    DualLayerDigestMismatch {
        layer: String,
        expected: String,
        actual: String,
    },
    ManifestDigestMismatch {
        expected: String,
        actual: String,
    },
    AuditGateBlocked {
        patch_id: String,
        audit_status: String,
        gate_policy: String,
        blocking_issue_count: u32,
    },
    PatchDiagnosticBlocked {
        error_count: usize,
        report_digest_hex: String,
    },
    FaultInjected {
        stage: String,
    },
    RollbackStackEmpty,
    StoreWriteBlockedDuringPie {
        operation: String,
    },
    PieSessionAlreadyActive,
    PieSessionNotActive,
    PieSnapshotError {
        reason: String,
    },
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    SnapshotDigestMismatch {
        expected: String,
        actual: String,
    },
    ParseError {
        format: String,
        detail: String,
    },
}

impl NarrativeMediaDeltaRuntimeBridgeError {
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "NMD_BRIDGE_INVALID_POLICY",
            Self::MediaBundle { .. } => "NMD_BRIDGE_MEDIA_BUNDLE",
            Self::DeltaPatch { .. } => "NMD_BRIDGE_DELTA_PATCH",
            Self::Store { .. } => "NMD_BRIDGE_STORE",
            Self::DualLayerDigestMismatch { .. } => "NMD_BRIDGE_DUAL_LAYER_DIGEST_MISMATCH",
            Self::ManifestDigestMismatch { .. } => "NMD_BRIDGE_MANIFEST_DIGEST_MISMATCH",
            Self::AuditGateBlocked { .. } => "NMD_BRIDGE_AUDIT_GATE_BLOCKED",
            Self::PatchDiagnosticBlocked { .. } => "NMD_BRIDGE_PATCH_DIAGNOSTIC_BLOCKED",
            Self::FaultInjected { .. } => "NMD_BRIDGE_FAULT_INJECTED",
            Self::RollbackStackEmpty => "NMD_BRIDGE_ROLLBACK_STACK_EMPTY",
            Self::StoreWriteBlockedDuringPie { .. } => "NMD_BRIDGE_STORE_WRITE_BLOCKED_DURING_PIE",
            Self::PieSessionAlreadyActive => "NMD_BRIDGE_PIE_ALREADY_ACTIVE",
            Self::PieSessionNotActive => "NMD_BRIDGE_PIE_NOT_ACTIVE",
            Self::PieSnapshotError { .. } => "NMD_BRIDGE_PIE_SNAPSHOT_ERROR",
            Self::UnsupportedSchemaVersion { .. } => "NMD_BRIDGE_UNSUPPORTED_SCHEMA",
            Self::SnapshotDigestMismatch { .. } => "NMD_BRIDGE_SNAPSHOT_DIGEST_MISMATCH",
            Self::ParseError { .. } => "NMD_BRIDGE_PARSE_ERROR",
        }
    }
}

impl fmt::Display for NarrativeMediaDeltaRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { field, reason } => {
                write!(f, "invalid runtime policy field `{field}`: {reason}")
            }
            Self::MediaBundle { message } => write!(f, "narrative media bundle error: {message}"),
            Self::DeltaPatch { message } => {
                write!(f, "narrative media delta patch error: {message}")
            }
            Self::Store { message } => {
                write!(f, "narrative media delta patch store error: {message}")
            }
            Self::DualLayerDigestMismatch {
                layer,
                expected,
                actual,
            } => write!(
                f,
                "dual-layer BLAKE3 digest mismatch on `{layer}`: expected `{expected}`, actual `{actual}`"
            ),
            Self::ManifestDigestMismatch { expected, actual } => write!(
                f,
                "manifest BLAKE3 digest mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::AuditGateBlocked {
                patch_id,
                audit_status,
                gate_policy,
                blocking_issue_count,
            } => write!(
                f,
                "audit gate `{gate_policy}` blocked patch `{patch_id}` (status={audit_status}, blocking_issues={blocking_issue_count})"
            ),
            Self::PatchDiagnosticBlocked {
                error_count,
                report_digest_hex,
            } => write!(
                f,
                "delta patch preflight diagnostics blocked hot-swap (errors={error_count}, report={report_digest_hex})"
            ),
            Self::FaultInjected { stage } => {
                write!(f, "injected hot-swap fault at stage `{stage}`")
            }
            Self::RollbackStackEmpty => write!(f, "rollback stack is empty"),
            Self::StoreWriteBlockedDuringPie { operation } => write!(
                f,
                "store write operation `{operation}` is blocked while PIE session is active"
            ),
            Self::PieSessionAlreadyActive => write!(f, "PIE session is already active"),
            Self::PieSessionNotActive => write!(f, "PIE session is not active"),
            Self::PieSnapshotError { reason } => write!(f, "PIE snapshot error: {reason}"),
            Self::UnsupportedSchemaVersion { found, expected } => write!(
                f,
                "unsupported snapshot schema_version {found} (expected {expected})"
            ),
            Self::SnapshotDigestMismatch { expected, actual } => write!(
                f,
                "snapshot digest mismatch: expected `{expected}`, actual `{actual}`"
            ),
            Self::ParseError { format, detail } => {
                write!(f, "failed to parse {format} snapshot: {detail}")
            }
        }
    }
}

impl std::error::Error for NarrativeMediaDeltaRuntimeBridgeError {}

impl From<NarrativeMediaError> for NarrativeMediaDeltaRuntimeBridgeError {
    fn from(value: NarrativeMediaError) -> Self {
        Self::MediaBundle {
            message: value.to_string(),
        }
    }
}

impl From<NarrativeMediaDeltaError> for NarrativeMediaDeltaRuntimeBridgeError {
    fn from(value: NarrativeMediaDeltaError) -> Self {
        Self::DeltaPatch {
            message: value.to_string(),
        }
    }
}

impl From<NarrativeMediaDeltaPatchStoreError> for NarrativeMediaDeltaRuntimeBridgeError {
    fn from(value: NarrativeMediaDeltaPatchStoreError) -> Self {
        Self::Store {
            message: value.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RollbackFrame {
    previous_manifest: NarrativeMediaBundleManifest,
    previous_store_snapshot: Option<NarrativeMediaDeltaPatchSnapshot>,
    rollback_plan: Option<NarrativeMediaDeltaRollbackPlan>,
    tx_seq: u64,
    tx_kind: NarrativeMediaDeltaTxKind,
    patch_id: Option<String>,
    pre_state_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BridgeCoreState {
    active_manifest: NarrativeMediaBundleManifest,
    active_store_snapshot: Option<NarrativeMediaDeltaPatchSnapshot>,
    policy: NarrativeMediaDeltaRuntimePolicy,
    logical_revision: u64,
    next_tx_seq: u64,
    next_event_seq: u64,
    next_diagnostic_seq: u64,
    stats: NarrativeMediaDeltaRuntimeStats,
    history: Vec<NarrativeMediaDeltaTxHistoryEntry>,
    events: Vec<NarrativeMediaDeltaRuntimeEvent>,
    diagnostics: Vec<NarrativeMediaDeltaRuntimeDiagnostic>,
    rollback_stack: Vec<RollbackFrame>,
}

/// 叙事多语言媒体增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct NarrativeMediaDeltaPatchRuntimeBridge {
    core: BridgeCoreState,
    pie_host_backup: Option<BridgeCoreState>,
    digest_scratch: Vec<u8>,
}

impl NarrativeMediaDeltaPatchRuntimeBridge {
    /// 使用指定初始叙事媒体清单与策略创建运行时桥接器。
    pub fn new(
        initial_manifest: NarrativeMediaBundleManifest,
        policy: NarrativeMediaDeltaRuntimePolicy,
    ) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        policy.validate()?;
        if !initial_manifest.verify_self_digest() {
            return Err(
                NarrativeMediaDeltaRuntimeBridgeError::ManifestDigestMismatch {
                    expected: initial_manifest.manifest_digest_hex(),
                    actual: String::from("invalid_manifest_self_digest"),
                },
            );
        }
        Ok(Self {
            core: BridgeCoreState {
                active_manifest: initial_manifest,
                active_store_snapshot: None,
                policy,
                logical_revision: 0,
                next_tx_seq: 1,
                next_event_seq: 1,
                next_diagnostic_seq: 1,
                stats: NarrativeMediaDeltaRuntimeStats::default(),
                history: Vec::new(),
                events: Vec::new(),
                diagnostics: Vec::new(),
                rollback_stack: Vec::new(),
            },
            pie_host_backup: None,
            digest_scratch: Vec::with_capacity(512),
        })
    }

    /// 创建空清单默认运行时桥接器。
    pub fn empty(
        policy: NarrativeMediaDeltaRuntimePolicy,
    ) -> Result<Self, NarrativeMediaDeltaRuntimeBridgeError> {
        let manifest = NarrativeMediaBundleManifest::builder().build()?;
        Self::new(manifest, policy)
    }

    /// 从持久化存储引导构建运行时桥接器（遵循策略中的 `Strict` / `SafeRecover` 与审计门禁）。
    pub fn from_store(
        store: &NarrativeMediaDeltaPatchStore,
        initial_manifest: NarrativeMediaBundleManifest,
        policy: NarrativeMediaDeltaRuntimePolicy,
    ) -> Result<(Self, NarrativeMediaDeltaTxOutcome), NarrativeMediaDeltaRuntimeBridgeError> {
        let mut bridge = Self::new(initial_manifest, policy)?;
        let outcome = bridge
            .load_from_store_internal(store, NarrativeMediaDeltaTxKind::BootstrapFromStore)?;
        Ok((bridge, outcome))
    }

    #[must_use]
    pub const fn active_manifest(&self) -> &NarrativeMediaBundleManifest {
        &self.core.active_manifest
    }

    #[must_use]
    pub const fn active_store_snapshot(&self) -> Option<&NarrativeMediaDeltaPatchSnapshot> {
        self.core.active_store_snapshot.as_ref()
    }

    #[must_use]
    pub const fn policy(&self) -> &NarrativeMediaDeltaRuntimePolicy {
        &self.core.policy
    }

    #[must_use]
    pub const fn logical_revision(&self) -> u64 {
        self.core.logical_revision
    }

    #[must_use]
    pub const fn is_pie_active(&self) -> bool {
        self.pie_host_backup.is_some()
    }

    #[must_use]
    pub const fn stats(&self) -> &NarrativeMediaDeltaRuntimeStats {
        &self.core.stats
    }

    #[must_use]
    pub fn rollback_stack_len(&self) -> usize {
        self.core.rollback_stack.len()
    }

    #[must_use]
    pub fn history(&self) -> &[NarrativeMediaDeltaTxHistoryEntry] {
        &self.core.history
    }

    #[must_use]
    pub fn events(&self) -> &[NarrativeMediaDeltaRuntimeEvent] {
        &self.core.events
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[NarrativeMediaDeltaRuntimeDiagnostic] {
        &self.core.diagnostics
    }

    /// 计算当前激活态的摘要视图。
    #[must_use]
    pub fn active_summary(&self) -> NarrativeMediaDeltaActiveSummary {
        let mut binding_slot_count = 0usize;
        let mut active_locale_tags = BTreeSet::new();
        active_locale_tags.insert(self.core.active_manifest.default_locale.clone());
        for per_locale in self.core.active_manifest.bindings.values() {
            binding_slot_count += per_locale.len();
            for locale in per_locale.keys() {
                active_locale_tags.insert(locale.clone());
            }
        }
        if let Some(snap) = &self.core.active_store_snapshot {
            for locale in snap.locale_coverage.keys() {
                active_locale_tags.insert(locale.clone());
            }
        }
        NarrativeMediaDeltaActiveSummary {
            default_locale: self.core.active_manifest.default_locale.clone(),
            line_count: self.core.active_manifest.lines.len(),
            known_audio_asset_count: self.core.active_manifest.known_audio_assets.len(),
            binding_slot_count,
            active_locale_tags,
            active_manifest_digest_hex: self.core.active_manifest.manifest_digest_hex(),
            active_store_seq: self
                .core
                .active_store_snapshot
                .as_ref()
                .map(|s| s.snapshot_seq),
            active_store_logical_patch_version: self
                .core
                .active_store_snapshot
                .as_ref()
                .map(|s| s.logical_patch_version),
            active_store_patch_id: self
                .core
                .active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            active_store_payload_blake3_hex: self
                .core
                .active_store_snapshot
                .as_ref()
                .map(|s| s.payload_blake3_hex.clone()),
            active_store_content_blake3_hex: self
                .core
                .active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.clone()),
            active_store_audit_status: self
                .core
                .active_store_snapshot
                .as_ref()
                .map(|s| audit_status_as_str(s.preflight_audit.audit_status).to_owned()),
        }
    }

    /// 计算当前桥接器完整状态的确定性 BLAKE3 摘要。
    #[must_use]
    pub fn state_digest_blake3(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        compute_core_state_digest_into(&self.core, self.is_pie_active(), &mut scratch)
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3())
    }

    /// 对资产层 `NarrativeMediaDeltaPatch` 执行只读预检诊断。
    #[must_use]
    pub fn diagnose_delta_patch(
        &self,
        patch: &NarrativeMediaDeltaPatch,
    ) -> NarrativeMediaDeltaDiagnosticReport {
        diagnose_narrative_media_delta(&self.core.active_manifest, patch)
    }

    /// 对资产层 `NarrativeMediaDeltaPatch` 执行只读前置条件校验。
    pub fn verify_delta_patch(
        &self,
        patch: &NarrativeMediaDeltaPatch,
    ) -> Result<NarrativeMediaDeltaVerificationReport, NarrativeMediaDeltaRuntimeBridgeError> {
        Ok(verify_narrative_media_delta(
            &self.core.active_manifest,
            patch,
        )?)
    }

    /// 只读校验持久化存储快照的双层 BLAKE3 摘要与预检审计门禁。
    pub fn preflight_store_snapshot(
        &self,
        snapshot: &NarrativeMediaDeltaPatchSnapshot,
    ) -> Result<(), NarrativeMediaDeltaRuntimeBridgeError> {
        verify_store_snapshot_dual_layer_digests(snapshot)?;
        if self.core.policy.require_store_base_manifest_match {
            let current_hex = self.core.active_manifest.manifest_digest_hex();
            if snapshot.base_manifest_blake3_hex != current_hex {
                return Err(
                    NarrativeMediaDeltaRuntimeBridgeError::ManifestDigestMismatch {
                        expected: current_hex,
                        actual: snapshot.base_manifest_blake3_hex.clone(),
                    },
                );
            }
        }
        check_store_snapshot_audit_gate(snapshot, &self.core.policy)?;
        Ok(())
    }

    /// 动态更新运行时桥接策略。
    pub fn update_policy(
        &mut self,
        new_policy: NarrativeMediaDeltaRuntimePolicy,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        new_policy.validate()?;
        let pre_digest = self.compute_state_digest_reusing_scratch();
        if self.core.policy == new_policy {
            let outcome = self.record_tx(
                NarrativeMediaDeltaTxKind::UpdatePolicy,
                NarrativeMediaDeltaTxStatus::NoOp,
                None,
                None,
                pre_digest,
                false,
                String::from("policy unchanged"),
            );
            return Ok(outcome);
        }

        self.core.policy = new_policy;
        self.core.logical_revision += 1;
        self.trim_ring_buffers();
        self.push_event(
            NarrativeMediaDeltaEventKind::PolicyUpdated,
            None,
            None,
            format!(
                "load_mode={}, audit_gate={}",
                self.core.policy.store_load_mode.as_str(),
                self.core.policy.audit_gate_policy.as_str()
            ),
        );
        self.push_diagnostic(
            NarrativeMediaDeltaDiagnosticSeverity::Info,
            NarrativeMediaDeltaDiagnosticCode::PolicyUpdated,
            None,
            String::from("runtime policy updated"),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::UpdatePolicy,
            NarrativeMediaDeltaTxStatus::Committed,
            None,
            None,
            pre_digest,
            false,
            String::from("runtime policy updated"),
        );
        Ok(outcome)
    }

    /// 从持久化存储加载当前激活的补丁快照（支持 `Strict` 与 `SafeRecover` 两种模式）。
    pub fn load_from_store(
        &mut self,
        store: &NarrativeMediaDeltaPatchStore,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        self.load_from_store_internal(store, NarrativeMediaDeltaTxKind::LoadFromStore)
    }

    fn load_from_store_internal(
        &mut self,
        store: &NarrativeMediaDeltaPatchStore,
        tx_kind: NarrativeMediaDeltaTxKind,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        let pre_digest = self.compute_state_digest_reusing_scratch();
        let (loaded_snapshot, recovery_source) = match self.core.policy.store_load_mode {
            NarrativeMediaDeltaStoreLoadMode::Strict => match store.load_active() {
                Ok(opt) => (opt, None),
                Err(err) => {
                    self.core.stats.rejected_transactions += 1;
                    self.core.stats.total_transactions += 1;
                    return Err(NarrativeMediaDeltaRuntimeBridgeError::from(err));
                }
            },
            NarrativeMediaDeltaStoreLoadMode::SafeRecover => match store.load_active_safe() {
                Ok(safe_outcome) => {
                    let source = safe_outcome
                        .recovery_report
                        .as_ref()
                        .map(|report| report.active_recovery_source);
                    (safe_outcome.snapshot, source)
                }
                Err(err) => {
                    self.core.stats.rejected_transactions += 1;
                    self.core.stats.total_transactions += 1;
                    return Err(NarrativeMediaDeltaRuntimeBridgeError::from(err));
                }
            },
        };

        let recovery_applied = matches!(
            recovery_source,
            Some(
                NarrativeMediaDeltaPatchRecoverySource::BackupFile
                    | NarrativeMediaDeltaPatchRecoverySource::LatestValidHistory
                    | NarrativeMediaDeltaPatchRecoverySource::DegradedToEmpty
            )
        );

        if let Some(ref snapshot) = loaded_snapshot
            && let Err(err) = self.preflight_store_snapshot(snapshot)
        {
            self.record_gate_or_digest_rejection(snapshot, &err);
            return Err(err);
        }

        self.core.stats.store_loads += 1;
        if recovery_applied {
            self.core.stats.store_recoveries += 1;
        }

        let is_unchanged = self.core.active_store_snapshot == loaded_snapshot && !recovery_applied;
        if is_unchanged && self.core.policy.allow_noop_commits {
            let patch_id = loaded_snapshot.as_ref().map(|s| s.patch_id.clone());
            let store_seq = loaded_snapshot.as_ref().map(|s| s.snapshot_seq);
            let outcome = self.record_tx(
                tx_kind,
                NarrativeMediaDeltaTxStatus::NoOp,
                patch_id,
                store_seq,
                pre_digest,
                false,
                String::from("store snapshot unchanged"),
            );
            return Ok(outcome);
        }

        let patch_id = loaded_snapshot.as_ref().map(|s| s.patch_id.clone());
        let store_seq = loaded_snapshot.as_ref().map(|s| s.snapshot_seq);
        let prev_manifest = self.core.active_manifest.clone();
        let prev_store_snapshot = self.core.active_store_snapshot.clone();

        self.core.active_store_snapshot = loaded_snapshot;
        self.core.logical_revision += 1;
        self.push_rollback_frame(RollbackFrame {
            previous_manifest: prev_manifest,
            previous_store_snapshot: prev_store_snapshot,
            rollback_plan: None,
            tx_seq: self.core.next_tx_seq,
            tx_kind,
            patch_id: patch_id.clone(),
            pre_state_digest_blake3: pre_digest,
        });

        if let Some(source) = recovery_source {
            match source {
                NarrativeMediaDeltaPatchRecoverySource::BackupFile
                | NarrativeMediaDeltaPatchRecoverySource::LatestValidHistory => {
                    self.push_event(
                        NarrativeMediaDeltaEventKind::StoreRecovered,
                        patch_id.clone(),
                        store_seq,
                        format!("recovered store snapshot from {source:?}"),
                    );
                    self.push_diagnostic(
                        NarrativeMediaDeltaDiagnosticSeverity::Warning,
                        NarrativeMediaDeltaDiagnosticCode::StoreLoadRecovered,
                        patch_id.clone(),
                        format!("active store recovered from {source:?}"),
                    );
                }
                NarrativeMediaDeltaPatchRecoverySource::DegradedToEmpty => {
                    self.push_event(
                        NarrativeMediaDeltaEventKind::StoreRecovered,
                        None,
                        None,
                        String::from("store degraded safely to empty snapshot"),
                    );
                    self.push_diagnostic(
                        NarrativeMediaDeltaDiagnosticSeverity::Warning,
                        NarrativeMediaDeltaDiagnosticCode::StoreLoadDegradedEmpty,
                        None,
                        String::from("corrupt store safely degraded to empty state"),
                    );
                }
                NarrativeMediaDeltaPatchRecoverySource::Empty
                | NarrativeMediaDeltaPatchRecoverySource::PrimaryIntact => {}
            }
        }

        self.push_event(
            NarrativeMediaDeltaEventKind::StoreLoaded,
            patch_id.clone(),
            store_seq,
            match store_seq {
                Some(seq) => format!("loaded active store snapshot seq={seq}"),
                None => String::from("loaded empty store state"),
            },
        );

        let summary = match (&patch_id, store_seq) {
            (Some(pid), Some(seq)) => format!("loaded store snapshot `{pid}` (seq={seq})"),
            _ => String::from("loaded empty store snapshot"),
        };
        let outcome = self.record_tx(
            tx_kind,
            NarrativeMediaDeltaTxStatus::Committed,
            patch_id,
            store_seq,
            pre_digest,
            recovery_applied,
            summary,
        );
        Ok(outcome)
    }

    /// 热切换应用资产层 `NarrativeMediaDeltaPatch`。
    pub fn apply_delta_patch(
        &mut self,
        patch: &NarrativeMediaDeltaPatch,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        self.apply_delta_patch_with_fault(patch, NarrativeMediaDeltaHotSwapFault::None)
    }

    /// 热切换应用资产层 `NarrativeMediaDeltaPatch`（带故障注入测试钩子，失败时位级原子回滚）。
    pub fn apply_delta_patch_with_fault(
        &mut self,
        patch: &NarrativeMediaDeltaPatch,
        fault: NarrativeMediaDeltaHotSwapFault,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        let pre_digest = self.compute_state_digest_reusing_scratch();
        let pre_snapshot_core = self.core.clone();
        let patch_digest_hex = patch.patch_digest_hex();

        if self.core.policy.enforce_patch_diagnostic_clean {
            let diag = diagnose_narrative_media_delta(&self.core.active_manifest, patch);
            if diag.has_errors() {
                let error_count = diag.summary.error_count;
                let report_digest_hex = diag.report_digest_hex();
                self.core.stats.rejected_transactions += 1;
                self.core.stats.total_transactions += 1;
                self.push_diagnostic(
                    NarrativeMediaDeltaDiagnosticSeverity::Error,
                    NarrativeMediaDeltaDiagnosticCode::PatchDiagnosticError,
                    Some(patch_digest_hex),
                    format!("patch diagnostics reported {error_count} error(s)"),
                );
                return Err(
                    NarrativeMediaDeltaRuntimeBridgeError::PatchDiagnosticBlocked {
                        error_count,
                        report_digest_hex,
                    },
                );
            }
        }

        if patch.is_no_op() && self.core.policy.allow_noop_commits {
            verify_narrative_media_delta(&self.core.active_manifest, patch)?;
            self.push_diagnostic(
                NarrativeMediaDeltaDiagnosticSeverity::Info,
                NarrativeMediaDeltaDiagnosticCode::NoOpCommit,
                Some(patch_digest_hex.clone()),
                String::from("delta patch is no-op"),
            );
            let outcome = self.record_tx(
                NarrativeMediaDeltaTxKind::ApplyDeltaPatch,
                NarrativeMediaDeltaTxStatus::NoOp,
                Some(patch_digest_hex),
                None,
                pre_digest,
                false,
                String::from("delta patch no-op"),
            );
            return Ok(outcome);
        }

        let (next_manifest, apply_outcome) =
            apply_narrative_media_delta_cloned(&self.core.active_manifest, patch)?;

        if matches!(fault, NarrativeMediaDeltaHotSwapFault::FailBeforeCommit) {
            self.core = pre_snapshot_core;
            return Err(NarrativeMediaDeltaRuntimeBridgeError::FaultInjected {
                stage: String::from("apply_delta_patch.fail_before_commit"),
            });
        }

        let prev_manifest = self.core.active_manifest.clone();
        let prev_store_snapshot = self.core.active_store_snapshot.clone();
        self.core.active_manifest = next_manifest;
        self.core.logical_revision += 1;
        self.push_rollback_frame(RollbackFrame {
            previous_manifest: prev_manifest,
            previous_store_snapshot: prev_store_snapshot,
            rollback_plan: Some(apply_outcome.rollback),
            tx_seq: self.core.next_tx_seq,
            tx_kind: NarrativeMediaDeltaTxKind::ApplyDeltaPatch,
            patch_id: Some(patch_digest_hex.clone()),
            pre_state_digest_blake3: pre_digest,
        });
        self.push_event(
            NarrativeMediaDeltaEventKind::DeltaPatchApplied,
            Some(patch_digest_hex.clone()),
            None,
            format!(
                "applied delta patch -> target_manifest={}",
                self.core.active_manifest.manifest_digest_hex()
            ),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::ApplyDeltaPatch,
            NarrativeMediaDeltaTxStatus::Committed,
            Some(patch_digest_hex),
            None,
            pre_digest,
            false,
            format!(
                "applied narrative media delta patch (lines={})",
                self.core.active_manifest.lines.len()
            ),
        );
        Ok(outcome)
    }

    /// 规划并热切换至目标 `NarrativeMediaBundleManifest`。
    pub fn apply_target_manifest(
        &mut self,
        target: &NarrativeMediaBundleManifest,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        self.apply_target_manifest_with_fault(target, NarrativeMediaDeltaHotSwapFault::None)
    }

    /// 规划并热切换至目标 `NarrativeMediaBundleManifest`（带故障注入测试钩子）。
    pub fn apply_target_manifest_with_fault(
        &mut self,
        target: &NarrativeMediaBundleManifest,
        fault: NarrativeMediaDeltaHotSwapFault,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        let pre_digest = self.compute_state_digest_reusing_scratch();
        let pre_snapshot_core = self.core.clone();
        let patch = plan_narrative_media_delta(&self.core.active_manifest, target)?;
        let patch_digest_hex = patch.patch_digest_hex();

        if patch.is_no_op() && self.core.policy.allow_noop_commits {
            let outcome = self.record_tx(
                NarrativeMediaDeltaTxKind::ApplyTargetManifest,
                NarrativeMediaDeltaTxStatus::NoOp,
                Some(patch_digest_hex),
                None,
                pre_digest,
                false,
                String::from("target manifest identical to active manifest"),
            );
            return Ok(outcome);
        }

        let (next_manifest, apply_outcome) =
            apply_narrative_media_delta_cloned(&self.core.active_manifest, &patch)?;

        if matches!(fault, NarrativeMediaDeltaHotSwapFault::FailBeforeCommit) {
            self.core = pre_snapshot_core;
            return Err(NarrativeMediaDeltaRuntimeBridgeError::FaultInjected {
                stage: String::from("apply_target_manifest.fail_before_commit"),
            });
        }

        let prev_manifest = self.core.active_manifest.clone();
        let prev_store_snapshot = self.core.active_store_snapshot.clone();
        self.core.active_manifest = next_manifest;
        self.core.logical_revision += 1;
        self.push_rollback_frame(RollbackFrame {
            previous_manifest: prev_manifest,
            previous_store_snapshot: prev_store_snapshot,
            rollback_plan: Some(apply_outcome.rollback),
            tx_seq: self.core.next_tx_seq,
            tx_kind: NarrativeMediaDeltaTxKind::ApplyTargetManifest,
            patch_id: Some(patch_digest_hex.clone()),
            pre_state_digest_blake3: pre_digest,
        });
        self.push_event(
            NarrativeMediaDeltaEventKind::TargetManifestApplied,
            Some(patch_digest_hex.clone()),
            None,
            format!(
                "applied target manifest {}",
                self.core.active_manifest.manifest_digest_hex()
            ),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::ApplyTargetManifest,
            NarrativeMediaDeltaTxStatus::Committed,
            Some(patch_digest_hex),
            None,
            pre_digest,
            false,
            format!(
                "applied target manifest (lines={})",
                self.core.active_manifest.lines.len()
            ),
        );
        Ok(outcome)
    }

    /// 仅在内存中热切换应用一条经过双层 BLAKE3 与预检审计门禁校验的存储快照。
    pub fn apply_store_snapshot(
        &mut self,
        snapshot: NarrativeMediaDeltaPatchSnapshot,
        fault: NarrativeMediaDeltaHotSwapFault,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        let pre_digest = self.compute_state_digest_reusing_scratch();
        let pre_snapshot_core = self.core.clone();

        if let Err(err) = self.preflight_store_snapshot(&snapshot) {
            self.record_gate_or_digest_rejection(&snapshot, &err);
            return Err(err);
        }

        if self.core.active_store_snapshot.as_ref() == Some(&snapshot)
            && self.core.policy.allow_noop_commits
        {
            let outcome = self.record_tx(
                NarrativeMediaDeltaTxKind::ApplyStoreSnapshot,
                NarrativeMediaDeltaTxStatus::NoOp,
                Some(snapshot.patch_id),
                Some(snapshot.snapshot_seq),
                pre_digest,
                false,
                String::from("store snapshot already active"),
            );
            return Ok(outcome);
        }

        if matches!(fault, NarrativeMediaDeltaHotSwapFault::FailBeforeCommit) {
            self.core = pre_snapshot_core;
            return Err(NarrativeMediaDeltaRuntimeBridgeError::FaultInjected {
                stage: String::from("apply_store_snapshot.fail_before_commit"),
            });
        }

        let patch_id = snapshot.patch_id.clone();
        let store_seq = snapshot.snapshot_seq;
        let prev_manifest = self.core.active_manifest.clone();
        let prev_store_snapshot = self.core.active_store_snapshot.clone();
        self.core.active_store_snapshot = Some(snapshot);
        self.core.logical_revision += 1;
        self.push_rollback_frame(RollbackFrame {
            previous_manifest: prev_manifest,
            previous_store_snapshot: prev_store_snapshot,
            rollback_plan: None,
            tx_seq: self.core.next_tx_seq,
            tx_kind: NarrativeMediaDeltaTxKind::ApplyStoreSnapshot,
            patch_id: Some(patch_id.clone()),
            pre_state_digest_blake3: pre_digest,
        });
        self.push_event(
            NarrativeMediaDeltaEventKind::StoreSnapshotApplied,
            Some(patch_id.clone()),
            Some(store_seq),
            format!("applied store snapshot `{patch_id}` seq={store_seq}"),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::ApplyStoreSnapshot,
            NarrativeMediaDeltaTxStatus::Committed,
            Some(patch_id.clone()),
            Some(store_seq),
            pre_digest,
            false,
            format!("applied store snapshot `{patch_id}` (seq={store_seq})"),
        );
        Ok(outcome)
    }

    /// 原子落盘并热切换应用存储快照（支持同步应用可选的资产层 `NarrativeMediaDeltaPatch` 与故障注入）。
    ///
    /// 若校验、落盘或提交前钩子失败，运行时状态严格位级回滚至调用前状态。
    pub fn persist_and_apply_store_snapshot(
        &mut self,
        store: &NarrativeMediaDeltaPatchStore,
        snapshot: NarrativeMediaDeltaPatchSnapshot,
        paired_patch: Option<&NarrativeMediaDeltaPatch>,
        fault: NarrativeMediaDeltaHotSwapFault,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.is_pie_active() && self.core.policy.reject_store_writes_during_pie {
            self.push_diagnostic(
                NarrativeMediaDeltaDiagnosticSeverity::Error,
                NarrativeMediaDeltaDiagnosticCode::PieStoreWriteBlocked,
                Some(snapshot.patch_id.clone()),
                String::from("blocked persist_and_apply_store_snapshot during PIE"),
            );
            return Err(
                NarrativeMediaDeltaRuntimeBridgeError::StoreWriteBlockedDuringPie {
                    operation: String::from("persist_and_apply_store_snapshot"),
                },
            );
        }

        let pre_digest = self.compute_state_digest_reusing_scratch();
        let pre_snapshot_core = self.core.clone();

        if let Err(err) = self.preflight_store_snapshot(&snapshot) {
            self.record_gate_or_digest_rejection(&snapshot, &err);
            return Err(err);
        }

        let staged_manifest_and_rollback = if let Some(patch) = paired_patch {
            if self.core.policy.enforce_patch_diagnostic_clean {
                let diag = diagnose_narrative_media_delta(&self.core.active_manifest, patch);
                if diag.has_errors() {
                    let error_count = diag.summary.error_count;
                    let report_digest_hex = diag.report_digest_hex();
                    self.core.stats.rejected_transactions += 1;
                    self.core.stats.total_transactions += 1;
                    return Err(
                        NarrativeMediaDeltaRuntimeBridgeError::PatchDiagnosticBlocked {
                            error_count,
                            report_digest_hex,
                        },
                    );
                }
            }
            if snapshot.base_manifest_blake3_hex != patch.base_manifest_digest_hex() {
                return Err(
                    NarrativeMediaDeltaRuntimeBridgeError::ManifestDigestMismatch {
                        expected: patch.base_manifest_digest_hex(),
                        actual: snapshot.base_manifest_blake3_hex.clone(),
                    },
                );
            }
            if snapshot.target_manifest_blake3_hex != patch.target_manifest_digest_hex() {
                return Err(
                    NarrativeMediaDeltaRuntimeBridgeError::ManifestDigestMismatch {
                        expected: patch.target_manifest_digest_hex(),
                        actual: snapshot.target_manifest_blake3_hex.clone(),
                    },
                );
            }
            let (next_manifest, apply_outcome) =
                apply_narrative_media_delta_cloned(&self.core.active_manifest, patch)?;
            Some((next_manifest, apply_outcome.rollback))
        } else {
            None
        };

        let store_fault = match fault {
            NarrativeMediaDeltaHotSwapFault::FailDuringStorePersist(f) => f,
            NarrativeMediaDeltaHotSwapFault::None
            | NarrativeMediaDeltaHotSwapFault::FailBeforeCommit => {
                NarrativeMediaDeltaPatchFaultInjection::None
            }
        };

        if let Err(err) = store.save_snapshot_with_fault(&snapshot, store_fault) {
            self.core = pre_snapshot_core;
            return Err(NarrativeMediaDeltaRuntimeBridgeError::from(err));
        }

        if matches!(fault, NarrativeMediaDeltaHotSwapFault::FailBeforeCommit) {
            self.core = pre_snapshot_core;
            return Err(NarrativeMediaDeltaRuntimeBridgeError::FaultInjected {
                stage: String::from("persist_and_apply_store_snapshot.fail_before_commit"),
            });
        }

        let patch_id = snapshot.patch_id.clone();
        let store_seq = snapshot.snapshot_seq;
        let prev_manifest = self.core.active_manifest.clone();
        let prev_store_snapshot = self.core.active_store_snapshot.clone();
        let rollback_plan = if let Some((next_manifest, plan)) = staged_manifest_and_rollback {
            self.core.active_manifest = next_manifest;
            Some(plan)
        } else {
            None
        };
        self.core.active_store_snapshot = Some(snapshot);
        self.core.logical_revision += 1;
        self.core.stats.store_persists += 1;
        self.push_rollback_frame(RollbackFrame {
            previous_manifest: prev_manifest,
            previous_store_snapshot: prev_store_snapshot,
            rollback_plan,
            tx_seq: self.core.next_tx_seq,
            tx_kind: NarrativeMediaDeltaTxKind::PersistAndApplyStoreSnapshot,
            patch_id: Some(patch_id.clone()),
            pre_state_digest_blake3: pre_digest,
        });
        self.push_event(
            NarrativeMediaDeltaEventKind::StoreSnapshotPersisted,
            Some(patch_id.clone()),
            Some(store_seq),
            format!("persisted and applied store snapshot `{patch_id}` seq={store_seq}"),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::PersistAndApplyStoreSnapshot,
            NarrativeMediaDeltaTxStatus::Committed,
            Some(patch_id.clone()),
            Some(store_seq),
            pre_digest,
            false,
            format!("persisted & applied `{patch_id}` (seq={store_seq})"),
        );
        Ok(outcome)
    }

    /// 回滚最近一次已提交的热切换事务（优先使用逆补丁校验并还原至切换前清单与存储快照）。
    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        let pre_digest = self.compute_state_digest_reusing_scratch();
        let Some(frame) = self.core.rollback_stack.pop() else {
            self.push_diagnostic(
                NarrativeMediaDeltaDiagnosticSeverity::Warning,
                NarrativeMediaDeltaDiagnosticCode::RollbackStackEmpty,
                None,
                String::from("cannot rollback: rollback stack is empty"),
            );
            return Err(NarrativeMediaDeltaRuntimeBridgeError::RollbackStackEmpty);
        };

        let restored_manifest = if let Some(ref plan) = frame.rollback_plan {
            let (reverted, _) = apply_narrative_media_delta_cloned(
                &self.core.active_manifest,
                &plan.inverse_patch,
            )?;
            if reverted.manifest_digest_blake3 != frame.previous_manifest.manifest_digest_blake3 {
                return Err(
                    NarrativeMediaDeltaRuntimeBridgeError::ManifestDigestMismatch {
                        expected: frame.previous_manifest.manifest_digest_hex(),
                        actual: reverted.manifest_digest_hex(),
                    },
                );
            }
            reverted
        } else {
            frame.previous_manifest
        };

        self.core.active_manifest = restored_manifest;
        self.core.active_store_snapshot = frame.previous_store_snapshot;
        self.core.logical_revision += 1;
        let restored_seq = self
            .core
            .active_store_snapshot
            .as_ref()
            .map(|s| s.snapshot_seq);
        let restored_patch_id = self
            .core
            .active_store_snapshot
            .as_ref()
            .map(|s| s.patch_id.clone())
            .or(frame.patch_id);

        self.push_event(
            NarrativeMediaDeltaEventKind::TransactionRolledBack,
            restored_patch_id.clone(),
            restored_seq,
            format!(
                "rolled back tx_seq={} ({})",
                frame.tx_seq,
                frame.tx_kind.as_str()
            ),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::RollbackLastTransaction,
            NarrativeMediaDeltaTxStatus::RolledBack,
            restored_patch_id,
            restored_seq,
            pre_digest,
            false,
            format!("rolled back tx_seq={}", frame.tx_seq),
        );
        Ok(outcome)
    }

    /// 按存储序号定向回滚持久化存储与运行时激活快照（支持故障注入）。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &NarrativeMediaDeltaPatchStore,
        target_seq: u64,
        fault: NarrativeMediaDeltaHotSwapFault,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.is_pie_active() && self.core.policy.reject_store_writes_during_pie {
            self.push_diagnostic(
                NarrativeMediaDeltaDiagnosticSeverity::Error,
                NarrativeMediaDeltaDiagnosticCode::PieStoreWriteBlocked,
                None,
                format!("blocked rollback_to_store_sequence({target_seq}) during PIE"),
            );
            return Err(
                NarrativeMediaDeltaRuntimeBridgeError::StoreWriteBlockedDuringPie {
                    operation: String::from("rollback_to_store_sequence"),
                },
            );
        }

        let pre_digest = self.compute_state_digest_reusing_scratch();
        let pre_snapshot_core = self.core.clone();
        let target_snapshot = store.load_history_sequence(target_seq)?;
        if let Err(err) = self.preflight_store_snapshot(&target_snapshot) {
            self.record_gate_or_digest_rejection(&target_snapshot, &err);
            return Err(err);
        }

        let store_fault = match fault {
            NarrativeMediaDeltaHotSwapFault::FailDuringStorePersist(f) => f,
            NarrativeMediaDeltaHotSwapFault::None
            | NarrativeMediaDeltaHotSwapFault::FailBeforeCommit => {
                NarrativeMediaDeltaPatchFaultInjection::None
            }
        };

        let report = match store.rollback_to_sequence_with_fault(target_seq, store_fault) {
            Ok(report) => report,
            Err(err) => {
                self.core = pre_snapshot_core;
                return Err(NarrativeMediaDeltaRuntimeBridgeError::from(err));
            }
        };

        if matches!(fault, NarrativeMediaDeltaHotSwapFault::FailBeforeCommit) {
            self.core = pre_snapshot_core;
            return Err(NarrativeMediaDeltaRuntimeBridgeError::FaultInjected {
                stage: String::from("rollback_to_store_sequence.fail_before_commit"),
            });
        }

        let prev_manifest = self.core.active_manifest.clone();
        let prev_store_snapshot = self.core.active_store_snapshot.clone();
        self.core.active_store_snapshot = Some(target_snapshot);
        self.core.logical_revision += 1;
        self.push_rollback_frame(RollbackFrame {
            previous_manifest: prev_manifest,
            previous_store_snapshot: prev_store_snapshot,
            rollback_plan: None,
            tx_seq: self.core.next_tx_seq,
            tx_kind: NarrativeMediaDeltaTxKind::RollbackToStoreSequence,
            patch_id: Some(report.restored_patch_id.clone()),
            pre_state_digest_blake3: pre_digest,
        });
        self.push_event(
            NarrativeMediaDeltaEventKind::StoreRollbackApplied,
            Some(report.restored_patch_id.clone()),
            Some(report.restored_seq),
            format!(
                "rolled back store to seq={} patch_id={}",
                report.restored_seq, report.restored_patch_id
            ),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::RollbackToStoreSequence,
            NarrativeMediaDeltaTxStatus::RolledBack,
            Some(report.restored_patch_id.clone()),
            Some(report.restored_seq),
            pre_digest,
            false,
            format!(
                "store rolled back to seq={} (`{}`)",
                report.restored_seq, report.restored_patch_id
            ),
        );
        Ok(outcome)
    }

    /// 按 `patch_id` 定向回滚持久化存储与运行时激活快照（支持故障注入）。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &NarrativeMediaDeltaPatchStore,
        target_patch_id: &str,
        fault: NarrativeMediaDeltaHotSwapFault,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.is_pie_active() && self.core.policy.reject_store_writes_during_pie {
            self.push_diagnostic(
                NarrativeMediaDeltaDiagnosticSeverity::Error,
                NarrativeMediaDeltaDiagnosticCode::PieStoreWriteBlocked,
                Some(target_patch_id.to_owned()),
                format!("blocked rollback_to_store_patch_id(`{target_patch_id}`) during PIE"),
            );
            return Err(
                NarrativeMediaDeltaRuntimeBridgeError::StoreWriteBlockedDuringPie {
                    operation: String::from("rollback_to_store_patch_id"),
                },
            );
        }

        let pre_digest = self.compute_state_digest_reusing_scratch();
        let pre_snapshot_core = self.core.clone();
        let target_snapshot = store.load_history_by_patch_id(target_patch_id)?;
        if let Err(err) = self.preflight_store_snapshot(&target_snapshot) {
            self.record_gate_or_digest_rejection(&target_snapshot, &err);
            return Err(err);
        }

        let store_fault = match fault {
            NarrativeMediaDeltaHotSwapFault::FailDuringStorePersist(f) => f,
            NarrativeMediaDeltaHotSwapFault::None
            | NarrativeMediaDeltaHotSwapFault::FailBeforeCommit => {
                NarrativeMediaDeltaPatchFaultInjection::None
            }
        };

        let report = match store.rollback_to_patch_id_with_fault(target_patch_id, store_fault) {
            Ok(report) => report,
            Err(err) => {
                self.core = pre_snapshot_core;
                return Err(NarrativeMediaDeltaRuntimeBridgeError::from(err));
            }
        };

        if matches!(fault, NarrativeMediaDeltaHotSwapFault::FailBeforeCommit) {
            self.core = pre_snapshot_core;
            return Err(NarrativeMediaDeltaRuntimeBridgeError::FaultInjected {
                stage: String::from("rollback_to_store_patch_id.fail_before_commit"),
            });
        }

        let prev_manifest = self.core.active_manifest.clone();
        let prev_store_snapshot = self.core.active_store_snapshot.clone();
        self.core.active_store_snapshot = Some(target_snapshot);
        self.core.logical_revision += 1;
        self.push_rollback_frame(RollbackFrame {
            previous_manifest: prev_manifest,
            previous_store_snapshot: prev_store_snapshot,
            rollback_plan: None,
            tx_seq: self.core.next_tx_seq,
            tx_kind: NarrativeMediaDeltaTxKind::RollbackToStorePatchId,
            patch_id: Some(report.restored_patch_id.clone()),
            pre_state_digest_blake3: pre_digest,
        });
        self.push_event(
            NarrativeMediaDeltaEventKind::StoreRollbackApplied,
            Some(report.restored_patch_id.clone()),
            Some(report.restored_seq),
            format!(
                "rolled back store to patch_id={} seq={}",
                report.restored_patch_id, report.restored_seq
            ),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::RollbackToStorePatchId,
            NarrativeMediaDeltaTxStatus::RolledBack,
            Some(report.restored_patch_id.clone()),
            Some(report.restored_seq),
            pre_digest,
            false,
            format!(
                "store rolled back to patch_id=`{}` (seq={})",
                report.restored_patch_id, report.restored_seq
            ),
        );
        Ok(outcome)
    }

    /// 进入 PIE 隔离会话：捕获宿主状态位级快照，允许 PIE 内独立试运行热切换与回滚。
    pub fn enter_pie_session(
        &mut self,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.pie_host_backup.is_some() {
            return Err(NarrativeMediaDeltaRuntimeBridgeError::PieSessionAlreadyActive);
        }
        let pre_digest = self.compute_state_digest_reusing_scratch();
        self.pie_host_backup = Some(self.core.clone());
        self.core.logical_revision += 1;
        self.core.stats.pie_sessions_entered += 1;
        self.push_event(
            NarrativeMediaDeltaEventKind::PieSessionEntered,
            None,
            None,
            String::from("entered PIE isolated session"),
        );
        let outcome = self.record_tx(
            NarrativeMediaDeltaTxKind::EnterPieSession,
            NarrativeMediaDeltaTxStatus::Committed,
            None,
            None,
            pre_digest,
            false,
            String::from("entered PIE session"),
        );
        Ok(outcome)
    }

    /// 退出 PIE 隔离会话：严格位级还原至进入 PIE 前的宿主编辑器状态。
    pub fn exit_pie_session(
        &mut self,
    ) -> Result<NarrativeMediaDeltaTxOutcome, NarrativeMediaDeltaRuntimeBridgeError> {
        let Some(host_state) = self.pie_host_backup.take() else {
            return Err(NarrativeMediaDeltaRuntimeBridgeError::PieSessionNotActive);
        };
        let pre_digest = self.compute_state_digest_reusing_scratch();
        self.core = host_state;
        let post_digest = self.compute_state_digest_reusing_scratch();
        let tx_digest = compute_tx_digest(
            self.core.next_tx_seq,
            self.core.logical_revision,
            NarrativeMediaDeltaTxKind::ExitPieSession,
            NarrativeMediaDeltaTxStatus::Committed,
            None,
            None,
            &pre_digest,
            &post_digest,
        );
        Ok(NarrativeMediaDeltaTxOutcome {
            tx_seq: self.core.next_tx_seq,
            logical_revision: self.core.logical_revision,
            kind: NarrativeMediaDeltaTxKind::ExitPieSession,
            status: NarrativeMediaDeltaTxStatus::Committed,
            patch_id: None,
            store_seq: self
                .core
                .active_store_snapshot
                .as_ref()
                .map(|s| s.snapshot_seq),
            pre_state_digest_blake3: pre_digest,
            post_state_digest_blake3: post_digest,
            tx_digest_blake3: tx_digest,
            recovery_applied: false,
            summary: String::from("exited PIE session and restored bit-exact host state"),
        })
    }

    /// 捕获当前运行时确定性快照（附带自校验 BLAKE3 摘要）。
    #[must_use]
    pub fn capture_snapshot(&self) -> NarrativeMediaDeltaRuntimeSnapshot {
        let summary = self.active_summary();
        let state_digest_blake3 = self.state_digest_blake3();
        let mut snapshot = NarrativeMediaDeltaRuntimeSnapshot {
            schema_version: NARRATIVE_MEDIA_DELTA_BRIDGE_SCHEMA_VERSION,
            logical_revision: self.core.logical_revision,
            pie_active: self.is_pie_active(),
            state_digest_blake3,
            active_manifest_digest_blake3: self.core.active_manifest.manifest_digest_blake3,
            active_default_locale: summary.default_locale,
            active_line_count: summary.line_count,
            active_audio_asset_count: summary.known_audio_asset_count,
            active_locale_tags: summary.active_locale_tags,
            active_store_seq: summary.active_store_seq,
            active_store_logical_patch_version: summary.active_store_logical_patch_version,
            active_store_patch_id: summary.active_store_patch_id,
            active_store_payload_blake3_hex: summary.active_store_payload_blake3_hex,
            active_store_content_blake3_hex: summary.active_store_content_blake3_hex,
            active_store_audit_status: summary.active_store_audit_status,
            policy: self.core.policy.clone(),
            stats: self.core.stats.clone(),
            history: self.core.history.clone(),
            events: self.core.events.clone(),
            diagnostics: self.core.diagnostics.clone(),
            snapshot_digest_blake3: [0u8; 32],
        };
        let mut scratch = Vec::with_capacity(512);
        snapshot.snapshot_digest_blake3 = snapshot.compute_digest_into(&mut scratch);
        snapshot
    }

    fn compute_state_digest_reusing_scratch(&mut self) -> [u8; 32] {
        let pie_active = self.pie_host_backup.is_some();
        compute_core_state_digest_into(&self.core, pie_active, &mut self.digest_scratch)
    }

    fn record_gate_or_digest_rejection(
        &mut self,
        snapshot: &NarrativeMediaDeltaPatchSnapshot,
        err: &NarrativeMediaDeltaRuntimeBridgeError,
    ) {
        self.core.stats.rejected_transactions += 1;
        self.core.stats.total_transactions += 1;
        match err {
            NarrativeMediaDeltaRuntimeBridgeError::AuditGateBlocked {
                patch_id,
                audit_status,
                gate_policy,
                blocking_issue_count,
            } => {
                self.core.stats.audit_gate_blocks += 1;
                self.push_event(
                    NarrativeMediaDeltaEventKind::AuditGateBlocked,
                    Some(patch_id.clone()),
                    Some(snapshot.snapshot_seq),
                    format!(
                        "gate={gate_policy} status={audit_status} blocking={blocking_issue_count}"
                    ),
                );
                let code = if *blocking_issue_count > 0 {
                    NarrativeMediaDeltaDiagnosticCode::BlockingIssuesPresent
                } else {
                    NarrativeMediaDeltaDiagnosticCode::AuditStatusBlocked
                };
                self.push_diagnostic(
                    NarrativeMediaDeltaDiagnosticSeverity::Error,
                    code,
                    Some(patch_id.clone()),
                    err.to_string(),
                );
            }
            NarrativeMediaDeltaRuntimeBridgeError::DualLayerDigestMismatch { .. } => {
                self.push_diagnostic(
                    NarrativeMediaDeltaDiagnosticSeverity::Error,
                    NarrativeMediaDeltaDiagnosticCode::DualLayerDigestMismatch,
                    Some(snapshot.patch_id.clone()),
                    err.to_string(),
                );
            }
            NarrativeMediaDeltaRuntimeBridgeError::ManifestDigestMismatch { .. } => {
                self.push_diagnostic(
                    NarrativeMediaDeltaDiagnosticSeverity::Error,
                    NarrativeMediaDeltaDiagnosticCode::ManifestDigestMismatch,
                    Some(snapshot.patch_id.clone()),
                    err.to_string(),
                );
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_tx(
        &mut self,
        kind: NarrativeMediaDeltaTxKind,
        status: NarrativeMediaDeltaTxStatus,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        pre_state_digest_blake3: [u8; 32],
        recovery_applied: bool,
        summary: String,
    ) -> NarrativeMediaDeltaTxOutcome {
        let tx_seq = self.core.next_tx_seq;
        self.core.next_tx_seq += 1;
        self.core.stats.total_transactions += 1;
        match status {
            NarrativeMediaDeltaTxStatus::Committed => self.core.stats.committed_transactions += 1,
            NarrativeMediaDeltaTxStatus::NoOp => self.core.stats.noop_transactions += 1,
            NarrativeMediaDeltaTxStatus::Rejected => self.core.stats.rejected_transactions += 1,
            NarrativeMediaDeltaTxStatus::RolledBack => {
                self.core.stats.rolled_back_transactions += 1;
            }
        }
        let post_state_digest_blake3 = self.compute_state_digest_reusing_scratch();
        let tx_digest_blake3 = compute_tx_digest(
            tx_seq,
            self.core.logical_revision,
            kind,
            status,
            patch_id.as_deref(),
            store_seq,
            &pre_state_digest_blake3,
            &post_state_digest_blake3,
        );
        let entry = NarrativeMediaDeltaTxHistoryEntry {
            tx_seq,
            logical_revision: self.core.logical_revision,
            kind,
            status,
            patch_id: patch_id.clone(),
            store_seq,
            pre_state_digest_blake3,
            post_state_digest_blake3,
            tx_digest_blake3,
            summary: summary.clone(),
        };
        self.core.history.push(entry);
        self.trim_ring_buffers();
        NarrativeMediaDeltaTxOutcome {
            tx_seq,
            logical_revision: self.core.logical_revision,
            kind,
            status,
            patch_id,
            store_seq,
            pre_state_digest_blake3,
            post_state_digest_blake3,
            tx_digest_blake3,
            recovery_applied,
            summary,
        }
    }

    fn push_event(
        &mut self,
        kind: NarrativeMediaDeltaEventKind,
        patch_id: Option<String>,
        store_seq: Option<u64>,
        detail: String,
    ) {
        let event_seq = self.core.next_event_seq;
        self.core.next_event_seq += 1;
        self.core.events.push(NarrativeMediaDeltaRuntimeEvent {
            event_seq,
            logical_revision: self.core.logical_revision,
            kind,
            patch_id,
            store_seq,
            detail,
        });
        self.trim_ring_buffers();
    }

    fn push_diagnostic(
        &mut self,
        severity: NarrativeMediaDeltaDiagnosticSeverity,
        code: NarrativeMediaDeltaDiagnosticCode,
        patch_id: Option<String>,
        message: String,
    ) {
        let diagnostic_seq = self.core.next_diagnostic_seq;
        self.core.next_diagnostic_seq += 1;
        self.core
            .diagnostics
            .push(NarrativeMediaDeltaRuntimeDiagnostic {
                diagnostic_seq,
                logical_revision: self.core.logical_revision,
                severity,
                code,
                patch_id,
                message,
            });
        self.trim_ring_buffers();
    }

    fn push_rollback_frame(&mut self, frame: RollbackFrame) {
        self.core.rollback_stack.push(frame);
        self.trim_ring_buffers();
    }

    fn trim_ring_buffers(&mut self) {
        trim_vec_front(&mut self.core.history, self.core.policy.max_history_len);
        trim_vec_front(&mut self.core.events, self.core.policy.max_events_len);
        trim_vec_front(
            &mut self.core.diagnostics,
            self.core.policy.max_diagnostics_len,
        );
        trim_vec_front(
            &mut self.core.rollback_stack,
            self.core.policy.max_rollback_stack_len,
        );
    }
}

impl PieParticipant for NarrativeMediaDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        NARRATIVE_MEDIA_DELTA_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_host_backup = Some(self.core.clone());
    }

    fn reset_pie_state(&mut self) {
        if let Some(saved) = self.pie_host_backup.as_ref() {
            self.core = saved.clone();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_host_backup.take() {
            self.core = saved;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest_blake3()
    }
}

// -----------------------------------------------------------------------------
// 校验与摘要辅助函数
// -----------------------------------------------------------------------------

fn audit_status_as_str(status: NarrativeMediaDeltaAuditStatus) -> &'static str {
    match status {
        NarrativeMediaDeltaAuditStatus::Passed => "passed",
        NarrativeMediaDeltaAuditStatus::Warning => "warning",
        NarrativeMediaDeltaAuditStatus::Failed => "failed",
        NarrativeMediaDeltaAuditStatus::Pending => "pending",
    }
}

fn verify_store_snapshot_dual_layer_digests(
    snapshot: &NarrativeMediaDeltaPatchSnapshot,
) -> Result<(), NarrativeMediaDeltaRuntimeBridgeError> {
    let expected_payload = snapshot.compute_payload_blake3_hex();
    if snapshot.payload_blake3_hex != expected_payload {
        return Err(
            NarrativeMediaDeltaRuntimeBridgeError::DualLayerDigestMismatch {
                layer: String::from("payload_blake3_hex"),
                expected: expected_payload,
                actual: snapshot.payload_blake3_hex.clone(),
            },
        );
    }
    let expected_content = snapshot.compute_content_blake3_hex();
    if snapshot.content_blake3_hex != expected_content {
        return Err(
            NarrativeMediaDeltaRuntimeBridgeError::DualLayerDigestMismatch {
                layer: String::from("content_blake3_hex"),
                expected: expected_content,
                actual: snapshot.content_blake3_hex.clone(),
            },
        );
    }
    snapshot.validate()?;
    Ok(())
}

fn check_store_snapshot_audit_gate(
    snapshot: &NarrativeMediaDeltaPatchSnapshot,
    policy: &NarrativeMediaDeltaRuntimePolicy,
) -> Result<(), NarrativeMediaDeltaRuntimeBridgeError> {
    let audit = &snapshot.preflight_audit;
    if policy.audit_gate_policy == NarrativeMediaDeltaAuditGatePolicy::AuditOnly {
        return Ok(());
    }
    if policy.enforce_zero_blocking_issues
        && (audit.blocking_issue_count > 0 || !audit.blocking_issues.is_empty())
    {
        return Err(NarrativeMediaDeltaRuntimeBridgeError::AuditGateBlocked {
            patch_id: snapshot.patch_id.clone(),
            audit_status: audit_status_as_str(audit.audit_status).to_owned(),
            gate_policy: policy.audit_gate_policy.as_str().to_owned(),
            blocking_issue_count: audit
                .blocking_issue_count
                .max(u32::try_from(audit.blocking_issues.len()).unwrap_or(u32::MAX)),
        });
    }
    if !policy.audit_gate_policy.allows_status(audit.audit_status) {
        return Err(NarrativeMediaDeltaRuntimeBridgeError::AuditGateBlocked {
            patch_id: snapshot.patch_id.clone(),
            audit_status: audit_status_as_str(audit.audit_status).to_owned(),
            gate_policy: policy.audit_gate_policy.as_str().to_owned(),
            blocking_issue_count: audit.blocking_issue_count,
        });
    }
    Ok(())
}

fn compute_core_state_digest_into(
    core: &BridgeCoreState,
    pie_active: bool,
    scratch: &mut Vec<u8>,
) -> [u8; 32] {
    scratch.clear();
    scratch.extend_from_slice(NARRATIVE_MEDIA_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
    push_u32(scratch, NARRATIVE_MEDIA_DELTA_BRIDGE_SCHEMA_VERSION);
    push_u64(scratch, core.logical_revision);
    push_bool(scratch, pie_active);
    scratch.extend_from_slice(&core.active_manifest.manifest_digest_blake3);
    match &core.active_store_snapshot {
        Some(snap) => {
            push_bool(scratch, true);
            push_u64(scratch, snap.snapshot_seq);
            push_u64(scratch, snap.logical_patch_version);
            push_str(scratch, &snap.patch_id);
            push_str(scratch, &snap.payload_blake3_hex);
            push_str(scratch, &snap.content_blake3_hex);
        }
        None => push_bool(scratch, false),
    }
    encode_policy_bytes(scratch, &core.policy);
    encode_stats_bytes(scratch, &core.stats);

    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(scratch);
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_tx_digest(
    tx_seq: u64,
    logical_revision: u64,
    kind: NarrativeMediaDeltaTxKind,
    status: NarrativeMediaDeltaTxStatus,
    patch_id: Option<&str>,
    store_seq: Option<u64>,
    pre_state_digest: &[u8; 32],
    post_state_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(192);
    buf.extend_from_slice(NARRATIVE_MEDIA_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
    push_u64(&mut buf, tx_seq);
    push_u64(&mut buf, logical_revision);
    buf.push(kind.tag());
    buf.push(status.tag());
    push_opt_str(&mut buf, patch_id);
    push_opt_u64(&mut buf, store_seq);
    buf.extend_from_slice(pre_state_digest);
    buf.extend_from_slice(post_state_digest);
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(&buf);
    hasher.finalize()
}

fn trim_vec_front<T>(items: &mut Vec<T>, max_len: usize) {
    if items.len() > max_len {
        let excess = items.len() - max_len;
        items.drain(0..excess);
    }
}

fn push_bool(buf: &mut Vec<u8>, value: bool) {
    buf.push(u8::from(value));
}

fn push_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_str(buf: &mut Vec<u8>, value: &str) {
    push_u64(buf, value.len() as u64);
    buf.extend_from_slice(value.as_bytes());
}

fn push_opt_str(buf: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(v) => {
            push_bool(buf, true);
            push_str(buf, v);
        }
        None => push_bool(buf, false),
    }
}

fn push_opt_u64(buf: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            push_bool(buf, true);
            push_u64(buf, v);
        }
        None => push_bool(buf, false),
    }
}

fn encode_policy_bytes(buf: &mut Vec<u8>, policy: &NarrativeMediaDeltaRuntimePolicy) {
    buf.push(policy.store_load_mode.tag());
    buf.push(policy.audit_gate_policy.tag());
    push_bool(buf, policy.enforce_zero_blocking_issues);
    push_bool(buf, policy.enforce_patch_diagnostic_clean);
    push_bool(buf, policy.require_store_base_manifest_match);
    push_bool(buf, policy.allow_noop_commits);
    push_bool(buf, policy.reject_store_writes_during_pie);
    push_u64(buf, policy.max_history_len as u64);
    push_u64(buf, policy.max_diagnostics_len as u64);
    push_u64(buf, policy.max_events_len as u64);
    push_u64(buf, policy.max_rollback_stack_len as u64);
}

fn encode_stats_bytes(buf: &mut Vec<u8>, stats: &NarrativeMediaDeltaRuntimeStats) {
    push_u64(buf, stats.total_transactions);
    push_u64(buf, stats.committed_transactions);
    push_u64(buf, stats.noop_transactions);
    push_u64(buf, stats.rejected_transactions);
    push_u64(buf, stats.rolled_back_transactions);
    push_u64(buf, stats.store_loads);
    push_u64(buf, stats.store_recoveries);
    push_u64(buf, stats.store_persists);
    push_u64(buf, stats.audit_gate_blocks);
    push_u64(buf, stats.fault_injections);
    push_u64(buf, stats.pie_sessions_entered);
    push_u64(buf, stats.pie_sessions_exited);
}

fn encode_history_entry_bytes(buf: &mut Vec<u8>, entry: &NarrativeMediaDeltaTxHistoryEntry) {
    push_u64(buf, entry.tx_seq);
    push_u64(buf, entry.logical_revision);
    buf.push(entry.kind.tag());
    buf.push(entry.status.tag());
    push_opt_str(buf, entry.patch_id.as_deref());
    push_opt_u64(buf, entry.store_seq);
    buf.extend_from_slice(&entry.pre_state_digest_blake3);
    buf.extend_from_slice(&entry.post_state_digest_blake3);
    buf.extend_from_slice(&entry.tx_digest_blake3);
    push_str(buf, &entry.summary);
}

fn encode_event_bytes(buf: &mut Vec<u8>, event: &NarrativeMediaDeltaRuntimeEvent) {
    push_u64(buf, event.event_seq);
    push_u64(buf, event.logical_revision);
    buf.push(event.kind.tag());
    push_opt_str(buf, event.patch_id.as_deref());
    push_opt_u64(buf, event.store_seq);
    push_str(buf, &event.detail);
}

fn encode_diagnostic_bytes(buf: &mut Vec<u8>, diag: &NarrativeMediaDeltaRuntimeDiagnostic) {
    push_u64(buf, diag.diagnostic_seq);
    push_u64(buf, diag.logical_revision);
    buf.push(diag.severity.tag());
    buf.push(diag.code.tag());
    push_opt_str(buf, diag.patch_id.as_deref());
    push_str(buf, &diag.message);
}

// -----------------------------------------------------------------------------
// 规范 LF RON 与确定性 JSON 序列化器（零 serde_json、零冗余分配）
// -----------------------------------------------------------------------------

fn write_escaped_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct RonWriter<'a> {
    out: &'a mut String,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn write_indent(&mut self, level: usize) {
        for _ in 0..level {
            self.out.push_str("    ");
        }
    }

    fn write_opt_str(&mut self, val: Option<&str>) {
        match val {
            Some(v) => {
                self.out.push_str("Some(");
                write_escaped_string(self.out, v);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_opt_u64(&mut self, val: Option<u64>) {
        use fmt::Write as _;
        match val {
            Some(v) => {
                let _ = write!(self.out, "Some({v})");
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_snapshot(&mut self, s: &NarrativeMediaDeltaRuntimeSnapshot) {
        use fmt::Write as _;
        self.out.push_str("(\n");
        let _ = writeln!(self.out, "    schema_version: {},", s.schema_version);
        let _ = writeln!(self.out, "    logical_revision: {},", s.logical_revision);
        let _ = writeln!(self.out, "    pie_active: {},", s.pie_active);
        self.out.push_str("    state_digest_blake3: ");
        write_escaped_string(self.out, &s.state_digest_hex());
        self.out.push_str(",\n");
        self.out.push_str("    active_manifest_digest_blake3: ");
        write_escaped_string(self.out, &s.active_manifest_digest_hex());
        self.out.push_str(",\n");
        self.out.push_str("    active_default_locale: ");
        write_escaped_string(self.out, &s.active_default_locale);
        self.out.push_str(",\n");
        let _ = writeln!(self.out, "    active_line_count: {},", s.active_line_count);
        let _ = writeln!(
            self.out,
            "    active_audio_asset_count: {},",
            s.active_audio_asset_count
        );
        self.out.push_str("    active_locale_tags: [");
        for (idx, locale) in s.active_locale_tags.iter().enumerate() {
            if idx > 0 {
                self.out.push_str(", ");
            }
            write_escaped_string(self.out, locale);
        }
        self.out.push_str("],\n");
        self.out.push_str("    active_store_seq: ");
        self.write_opt_u64(s.active_store_seq);
        self.out.push_str(",\n");
        self.out
            .push_str("    active_store_logical_patch_version: ");
        self.write_opt_u64(s.active_store_logical_patch_version);
        self.out.push_str(",\n");
        self.out.push_str("    active_store_patch_id: ");
        self.write_opt_str(s.active_store_patch_id.as_deref());
        self.out.push_str(",\n");
        self.out.push_str("    active_store_payload_blake3_hex: ");
        self.write_opt_str(s.active_store_payload_blake3_hex.as_deref());
        self.out.push_str(",\n");
        self.out.push_str("    active_store_content_blake3_hex: ");
        self.write_opt_str(s.active_store_content_blake3_hex.as_deref());
        self.out.push_str(",\n");
        self.out.push_str("    active_store_audit_status: ");
        self.write_opt_str(s.active_store_audit_status.as_deref());
        self.out.push_str(",\n");

        self.out.push_str("    policy: (\n");
        self.out.push_str("        store_load_mode: ");
        write_escaped_string(self.out, s.policy.store_load_mode.as_str());
        self.out.push_str(",\n");
        self.out.push_str("        audit_gate_policy: ");
        write_escaped_string(self.out, s.policy.audit_gate_policy.as_str());
        self.out.push_str(",\n");
        let _ = writeln!(
            self.out,
            "        enforce_zero_blocking_issues: {},",
            s.policy.enforce_zero_blocking_issues
        );
        let _ = writeln!(
            self.out,
            "        enforce_patch_diagnostic_clean: {},",
            s.policy.enforce_patch_diagnostic_clean
        );
        let _ = writeln!(
            self.out,
            "        require_store_base_manifest_match: {},",
            s.policy.require_store_base_manifest_match
        );
        let _ = writeln!(
            self.out,
            "        allow_noop_commits: {},",
            s.policy.allow_noop_commits
        );
        let _ = writeln!(
            self.out,
            "        reject_store_writes_during_pie: {},",
            s.policy.reject_store_writes_during_pie
        );
        let _ = writeln!(
            self.out,
            "        max_history_len: {},",
            s.policy.max_history_len
        );
        let _ = writeln!(
            self.out,
            "        max_diagnostics_len: {},",
            s.policy.max_diagnostics_len
        );
        let _ = writeln!(
            self.out,
            "        max_events_len: {},",
            s.policy.max_events_len
        );
        let _ = writeln!(
            self.out,
            "        max_rollback_stack_len: {},",
            s.policy.max_rollback_stack_len
        );
        self.out.push_str("    ),\n");

        self.out.push_str("    stats: (\n");
        let _ = writeln!(
            self.out,
            "        total_transactions: {},",
            s.stats.total_transactions
        );
        let _ = writeln!(
            self.out,
            "        committed_transactions: {},",
            s.stats.committed_transactions
        );
        let _ = writeln!(
            self.out,
            "        noop_transactions: {},",
            s.stats.noop_transactions
        );
        let _ = writeln!(
            self.out,
            "        rejected_transactions: {},",
            s.stats.rejected_transactions
        );
        let _ = writeln!(
            self.out,
            "        rolled_back_transactions: {},",
            s.stats.rolled_back_transactions
        );
        let _ = writeln!(self.out, "        store_loads: {},", s.stats.store_loads);
        let _ = writeln!(
            self.out,
            "        store_recoveries: {},",
            s.stats.store_recoveries
        );
        let _ = writeln!(
            self.out,
            "        store_persists: {},",
            s.stats.store_persists
        );
        let _ = writeln!(
            self.out,
            "        audit_gate_blocks: {},",
            s.stats.audit_gate_blocks
        );
        let _ = writeln!(
            self.out,
            "        fault_injections: {},",
            s.stats.fault_injections
        );
        let _ = writeln!(
            self.out,
            "        pie_sessions_entered: {},",
            s.stats.pie_sessions_entered
        );
        let _ = writeln!(
            self.out,
            "        pie_sessions_exited: {},",
            s.stats.pie_sessions_exited
        );
        self.out.push_str("    ),\n");

        self.out.push_str("    history: [\n");
        for item in &s.history {
            self.write_indent(2);
            self.out.push_str("(\n");
            let _ = writeln!(self.out, "            tx_seq: {},", item.tx_seq);
            let _ = writeln!(
                self.out,
                "            logical_revision: {},",
                item.logical_revision
            );
            self.out.push_str("            kind: ");
            write_escaped_string(self.out, item.kind.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            status: ");
            write_escaped_string(self.out, item.status.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            patch_id: ");
            self.write_opt_str(item.patch_id.as_deref());
            self.out.push_str(",\n");
            self.out.push_str("            store_seq: ");
            self.write_opt_u64(item.store_seq);
            self.out.push_str(",\n");
            self.out.push_str("            pre_state_digest_blake3: ");
            write_escaped_string(self.out, &item.pre_state_digest_hex());
            self.out.push_str(",\n");
            self.out.push_str("            post_state_digest_blake3: ");
            write_escaped_string(self.out, &item.post_state_digest_hex());
            self.out.push_str(",\n");
            self.out.push_str("            tx_digest_blake3: ");
            write_escaped_string(self.out, &item.tx_digest_hex());
            self.out.push_str(",\n");
            self.out.push_str("            summary: ");
            write_escaped_string(self.out, &item.summary);
            self.out.push_str(",\n");
            self.write_indent(2);
            self.out.push_str("),\n");
        }
        self.out.push_str("    ],\n");

        self.out.push_str("    events: [\n");
        for item in &s.events {
            self.write_indent(2);
            self.out.push_str("(\n");
            let _ = writeln!(self.out, "            event_seq: {},", item.event_seq);
            let _ = writeln!(
                self.out,
                "            logical_revision: {},",
                item.logical_revision
            );
            self.out.push_str("            kind: ");
            write_escaped_string(self.out, item.kind.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            patch_id: ");
            self.write_opt_str(item.patch_id.as_deref());
            self.out.push_str(",\n");
            self.out.push_str("            store_seq: ");
            self.write_opt_u64(item.store_seq);
            self.out.push_str(",\n");
            self.out.push_str("            detail: ");
            write_escaped_string(self.out, &item.detail);
            self.out.push_str(",\n");
            self.write_indent(2);
            self.out.push_str("),\n");
        }
        self.out.push_str("    ],\n");

        self.out.push_str("    diagnostics: [\n");
        for item in &s.diagnostics {
            self.write_indent(2);
            self.out.push_str("(\n");
            let _ = writeln!(
                self.out,
                "            diagnostic_seq: {},",
                item.diagnostic_seq
            );
            let _ = writeln!(
                self.out,
                "            logical_revision: {},",
                item.logical_revision
            );
            self.out.push_str("            severity: ");
            write_escaped_string(self.out, item.severity.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            code: ");
            write_escaped_string(self.out, item.code.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            patch_id: ");
            self.write_opt_str(item.patch_id.as_deref());
            self.out.push_str(",\n");
            self.out.push_str("            message: ");
            write_escaped_string(self.out, &item.message);
            self.out.push_str(",\n");
            self.write_indent(2);
            self.out.push_str("),\n");
        }
        self.out.push_str("    ],\n");

        self.out.push_str("    snapshot_digest_blake3: ");
        write_escaped_string(self.out, &s.snapshot_digest_hex());
        self.out.push_str(",\n");
        self.out.push_str(")\n");
    }
}

struct JsonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String, pretty: bool) -> Self {
        Self { out, pretty }
    }

    fn nl(&mut self, indent: usize) {
        if self.pretty {
            self.out.push('\n');
            for _ in 0..indent {
                self.out.push_str("  ");
            }
        }
    }

    fn sep(&mut self) {
        if self.pretty {
            self.out.push_str(": ");
        } else {
            self.out.push(':');
        }
    }

    fn key(&mut self, name: &str, indent: usize, first: bool) {
        if !first {
            self.out.push(',');
        }
        self.nl(indent);
        write_escaped_string(self.out, name);
        self.sep();
    }

    fn opt_str(&mut self, val: Option<&str>) {
        match val {
            Some(v) => write_escaped_string(self.out, v),
            None => self.out.push_str("null"),
        }
    }

    fn opt_u64(&mut self, val: Option<u64>) {
        use fmt::Write as _;
        match val {
            Some(v) => {
                let _ = write!(self.out, "{v}");
            }
            None => self.out.push_str("null"),
        }
    }

    fn write_snapshot(&mut self, s: &NarrativeMediaDeltaRuntimeSnapshot) {
        use fmt::Write as _;
        self.out.push('{');
        self.key("schema_version", 1, true);
        let _ = write!(self.out, "{}", s.schema_version);
        self.key("logical_revision", 1, false);
        let _ = write!(self.out, "{}", s.logical_revision);
        self.key("pie_active", 1, false);
        let _ = write!(self.out, "{}", s.pie_active);
        self.key("state_digest_blake3", 1, false);
        write_escaped_string(self.out, &s.state_digest_hex());
        self.key("active_manifest_digest_blake3", 1, false);
        write_escaped_string(self.out, &s.active_manifest_digest_hex());
        self.key("active_default_locale", 1, false);
        write_escaped_string(self.out, &s.active_default_locale);
        self.key("active_line_count", 1, false);
        let _ = write!(self.out, "{}", s.active_line_count);
        self.key("active_audio_asset_count", 1, false);
        let _ = write!(self.out, "{}", s.active_audio_asset_count);
        self.key("active_locale_tags", 1, false);
        self.out.push('[');
        for (idx, locale) in s.active_locale_tags.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            write_escaped_string(self.out, locale);
        }
        self.out.push(']');
        self.key("active_store_seq", 1, false);
        self.opt_u64(s.active_store_seq);
        self.key("active_store_logical_patch_version", 1, false);
        self.opt_u64(s.active_store_logical_patch_version);
        self.key("active_store_patch_id", 1, false);
        self.opt_str(s.active_store_patch_id.as_deref());
        self.key("active_store_payload_blake3_hex", 1, false);
        self.opt_str(s.active_store_payload_blake3_hex.as_deref());
        self.key("active_store_content_blake3_hex", 1, false);
        self.opt_str(s.active_store_content_blake3_hex.as_deref());
        self.key("active_store_audit_status", 1, false);
        self.opt_str(s.active_store_audit_status.as_deref());

        self.key("policy", 1, false);
        self.out.push('{');
        self.key("store_load_mode", 2, true);
        write_escaped_string(self.out, s.policy.store_load_mode.as_str());
        self.key("audit_gate_policy", 2, false);
        write_escaped_string(self.out, s.policy.audit_gate_policy.as_str());
        self.key("enforce_zero_blocking_issues", 2, false);
        let _ = write!(self.out, "{}", s.policy.enforce_zero_blocking_issues);
        self.key("enforce_patch_diagnostic_clean", 2, false);
        let _ = write!(self.out, "{}", s.policy.enforce_patch_diagnostic_clean);
        self.key("require_store_base_manifest_match", 2, false);
        let _ = write!(self.out, "{}", s.policy.require_store_base_manifest_match);
        self.key("allow_noop_commits", 2, false);
        let _ = write!(self.out, "{}", s.policy.allow_noop_commits);
        self.key("reject_store_writes_during_pie", 2, false);
        let _ = write!(self.out, "{}", s.policy.reject_store_writes_during_pie);
        self.key("max_history_len", 2, false);
        let _ = write!(self.out, "{}", s.policy.max_history_len);
        self.key("max_diagnostics_len", 2, false);
        let _ = write!(self.out, "{}", s.policy.max_diagnostics_len);
        self.key("max_events_len", 2, false);
        let _ = write!(self.out, "{}", s.policy.max_events_len);
        self.key("max_rollback_stack_len", 2, false);
        let _ = write!(self.out, "{}", s.policy.max_rollback_stack_len);
        self.nl(1);
        self.out.push('}');

        self.key("stats", 1, false);
        self.out.push('{');
        self.key("total_transactions", 2, true);
        let _ = write!(self.out, "{}", s.stats.total_transactions);
        self.key("committed_transactions", 2, false);
        let _ = write!(self.out, "{}", s.stats.committed_transactions);
        self.key("noop_transactions", 2, false);
        let _ = write!(self.out, "{}", s.stats.noop_transactions);
        self.key("rejected_transactions", 2, false);
        let _ = write!(self.out, "{}", s.stats.rejected_transactions);
        self.key("rolled_back_transactions", 2, false);
        let _ = write!(self.out, "{}", s.stats.rolled_back_transactions);
        self.key("store_loads", 2, false);
        let _ = write!(self.out, "{}", s.stats.store_loads);
        self.key("store_recoveries", 2, false);
        let _ = write!(self.out, "{}", s.stats.store_recoveries);
        self.key("store_persists", 2, false);
        let _ = write!(self.out, "{}", s.stats.store_persists);
        self.key("audit_gate_blocks", 2, false);
        let _ = write!(self.out, "{}", s.stats.audit_gate_blocks);
        self.key("fault_injections", 2, false);
        let _ = write!(self.out, "{}", s.stats.fault_injections);
        self.key("pie_sessions_entered", 2, false);
        let _ = write!(self.out, "{}", s.stats.pie_sessions_entered);
        self.key("pie_sessions_exited", 2, false);
        let _ = write!(self.out, "{}", s.stats.pie_sessions_exited);
        self.nl(1);
        self.out.push('}');

        self.key("history", 1, false);
        self.out.push('[');
        for (idx, item) in s.history.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.nl(2);
            self.out.push('{');
            self.key("tx_seq", 3, true);
            let _ = write!(self.out, "{}", item.tx_seq);
            self.key("logical_revision", 3, false);
            let _ = write!(self.out, "{}", item.logical_revision);
            self.key("kind", 3, false);
            write_escaped_string(self.out, item.kind.as_str());
            self.key("status", 3, false);
            write_escaped_string(self.out, item.status.as_str());
            self.key("patch_id", 3, false);
            self.opt_str(item.patch_id.as_deref());
            self.key("store_seq", 3, false);
            self.opt_u64(item.store_seq);
            self.key("pre_state_digest_blake3", 3, false);
            write_escaped_string(self.out, &item.pre_state_digest_hex());
            self.key("post_state_digest_blake3", 3, false);
            write_escaped_string(self.out, &item.post_state_digest_hex());
            self.key("tx_digest_blake3", 3, false);
            write_escaped_string(self.out, &item.tx_digest_hex());
            self.key("summary", 3, false);
            write_escaped_string(self.out, &item.summary);
            self.nl(2);
            self.out.push('}');
        }
        if !s.history.is_empty() {
            self.nl(1);
        }
        self.out.push(']');

        self.key("events", 1, false);
        self.out.push('[');
        for (idx, item) in s.events.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.nl(2);
            self.out.push('{');
            self.key("event_seq", 3, true);
            let _ = write!(self.out, "{}", item.event_seq);
            self.key("logical_revision", 3, false);
            let _ = write!(self.out, "{}", item.logical_revision);
            self.key("kind", 3, false);
            write_escaped_string(self.out, item.kind.as_str());
            self.key("patch_id", 3, false);
            self.opt_str(item.patch_id.as_deref());
            self.key("store_seq", 3, false);
            self.opt_u64(item.store_seq);
            self.key("detail", 3, false);
            write_escaped_string(self.out, &item.detail);
            self.nl(2);
            self.out.push('}');
        }
        if !s.events.is_empty() {
            self.nl(1);
        }
        self.out.push(']');

        self.key("diagnostics", 1, false);
        self.out.push('[');
        for (idx, item) in s.diagnostics.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.nl(2);
            self.out.push('{');
            self.key("diagnostic_seq", 3, true);
            let _ = write!(self.out, "{}", item.diagnostic_seq);
            self.key("logical_revision", 3, false);
            let _ = write!(self.out, "{}", item.logical_revision);
            self.key("severity", 3, false);
            write_escaped_string(self.out, item.severity.as_str());
            self.key("code", 3, false);
            write_escaped_string(self.out, item.code.as_str());
            self.key("patch_id", 3, false);
            self.opt_str(item.patch_id.as_deref());
            self.key("message", 3, false);
            write_escaped_string(self.out, &item.message);
            self.nl(2);
            self.out.push('}');
        }
        if !s.diagnostics.is_empty() {
            self.nl(1);
        }
        self.out.push(']');

        self.key("snapshot_digest_blake3", 1, false);
        write_escaped_string(self.out, &s.snapshot_digest_hex());
        self.nl(0);
        self.out.push('}');
        if self.pretty {
            self.out.push('\n');
        }
    }
}

// -----------------------------------------------------------------------------
// 手写零依赖 RON / JSON 解析器（确定性严格字段校验）
// -----------------------------------------------------------------------------

struct StrCursor<'a> {
    src: &'a str,
    pos: usize,
    format: &'static str,
}

impl<'a> StrCursor<'a> {
    fn new(src: &'a str, format: &'static str) -> Self {
        Self {
            src,
            pos: 0,
            format,
        }
    }

    fn err(&self, detail: impl Into<String>) -> NarrativeMediaDeltaRuntimeBridgeError {
        NarrativeMediaDeltaRuntimeBridgeError::ParseError {
            format: String::from(self.format),
            detail: detail.into(),
        }
    }

    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.remaining().chars().next() {
            if ch.is_ascii_whitespace() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<char> {
        self.skip_ws();
        self.remaining().chars().next()
    }

    fn expect_char(&mut self, expected: char) -> Result<(), NarrativeMediaDeltaRuntimeBridgeError> {
        self.skip_ws();
        match self.remaining().chars().next() {
            Some(ch) if ch == expected => {
                self.pos += ch.len_utf8();
                Ok(())
            }
            other => Err(self.err(format!("expected `{expected}`, found `{other:?}`"))),
        }
    }

    fn consume_keyword(&mut self, kw: &str) -> bool {
        self.skip_ws();
        if self.remaining().starts_with(kw) {
            let next_char = self.remaining()[kw.len()..].chars().next();
            if next_char.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_') {
                self.pos += kw.len();
                return true;
            }
        }
        false
    }

    fn parse_ident(&mut self) -> Result<String, NarrativeMediaDeltaRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        for ch in self.remaining().chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_string(&mut self) -> Result<String, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('"')?;
        let mut out = String::new();
        while !self.is_eof() {
            let ch = self
                .remaining()
                .chars()
                .next()
                .ok_or_else(|| self.err("unterminated string"))?;
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let esc = self
                        .remaining()
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unterminated escape"))?;
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            if self.remaining().len() < 4 {
                                return Err(self.err("invalid \\u escape"));
                            }
                            let hex = &self.remaining()[..4];
                            self.pos += 4;
                            let code = u32::from_str_radix(hex, 16)
                                .map_err(|_| self.err("invalid hex in \\u escape"))?;
                            let decoded = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(decoded);
                        }
                        other => return Err(self.err(format!("unsupported escape `\\{other}`"))),
                    }
                }
                other => out.push(other),
            }
        }
        Err(self.err("unterminated string literal"))
    }

    fn parse_bool(&mut self) -> Result<bool, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.consume_keyword("true") {
            Ok(true)
        } else if self.consume_keyword("false") {
            Ok(false)
        } else {
            Err(self.err("expected boolean"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, NarrativeMediaDeltaRuntimeBridgeError> {
        self.skip_ws();
        let start = self.pos;
        for ch in self.remaining().chars() {
            if ch.is_ascii_digit() {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected unsigned integer"));
        }
        self.src[start..self.pos]
            .parse::<u64>()
            .map_err(|e| self.err(format!("invalid u64: {e}")))
    }

    fn parse_u32(&mut self) -> Result<u32, NarrativeMediaDeltaRuntimeBridgeError> {
        u32::try_from(self.parse_u64()?).map_err(|_| self.err("u32 overflow"))
    }

    fn parse_usize(&mut self) -> Result<usize, NarrativeMediaDeltaRuntimeBridgeError> {
        usize::try_from(self.parse_u64()?).map_err(|_| self.err("usize overflow"))
    }

    fn parse_hash32(&mut self) -> Result<[u8; 32], NarrativeMediaDeltaRuntimeBridgeError> {
        let hex = self.parse_string()?;
        hex_to_hash(&hex).ok_or_else(|| self.err(format!("invalid 64-hex BLAKE3 digest: `{hex}`")))
    }

    fn parse_ron_opt_str(
        &mut self,
    ) -> Result<Option<String>, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.consume_keyword("None") {
            Ok(None)
        } else if self.consume_keyword("Some") {
            self.expect_char('(')?;
            let val = self.parse_string()?;
            self.expect_char(')')?;
            Ok(Some(val))
        } else {
            Err(self.err("expected Some(...) or None"))
        }
    }

    fn parse_ron_opt_u64(&mut self) -> Result<Option<u64>, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.consume_keyword("None") {
            Ok(None)
        } else if self.consume_keyword("Some") {
            self.expect_char('(')?;
            let val = self.parse_u64()?;
            self.expect_char(')')?;
            Ok(Some(val))
        } else {
            Err(self.err("expected Some(...) or None"))
        }
    }

    fn parse_json_opt_str(
        &mut self,
    ) -> Result<Option<String>, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.consume_keyword("null") {
            Ok(None)
        } else {
            Ok(Some(self.parse_string()?))
        }
    }

    fn parse_json_opt_u64(&mut self) -> Result<Option<u64>, NarrativeMediaDeltaRuntimeBridgeError> {
        if self.consume_keyword("null") {
            Ok(None)
        } else {
            Ok(Some(self.parse_u64()?))
        }
    }

    fn parse_string_set(
        &mut self,
    ) -> Result<BTreeSet<String>, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('[')?;
        let mut out = BTreeSet::new();
        loop {
            if self.peek() == Some(']') {
                self.expect_char(']')?;
                break;
            }
            out.insert(self.parse_string()?);
            if self.peek() == Some(',') {
                self.expect_char(',')?;
            } else {
                self.expect_char(']')?;
                break;
            }
        }
        Ok(out)
    }

    fn expect_field_ron(
        &mut self,
        name: &str,
    ) -> Result<(), NarrativeMediaDeltaRuntimeBridgeError> {
        let found = self.parse_ident()?;
        if found != name {
            return Err(self.err(format!("expected RON field `{name}`, found `{found}`")));
        }
        self.expect_char(':')
    }

    fn expect_field_json(
        &mut self,
        name: &str,
    ) -> Result<(), NarrativeMediaDeltaRuntimeBridgeError> {
        let found = self.parse_string()?;
        if found != name {
            return Err(self.err(format!("expected JSON field `{name}`, found `{found}`")));
        }
        self.expect_char(':')
    }

    fn consume_optional_comma(&mut self) {
        if self.peek() == Some(',') {
            let _ = self.expect_char(',');
        }
    }

    fn parse_ron_snapshot(
        &mut self,
    ) -> Result<NarrativeMediaDeltaRuntimeSnapshot, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('(')?;
        self.expect_field_ron("schema_version")?;
        let schema_version = self.parse_u32()?;
        self.expect_char(',')?;
        self.expect_field_ron("logical_revision")?;
        let logical_revision = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("pie_active")?;
        let pie_active = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_ron("state_digest_blake3")?;
        let state_digest_blake3 = self.parse_hash32()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_manifest_digest_blake3")?;
        let active_manifest_digest_blake3 = self.parse_hash32()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_default_locale")?;
        let active_default_locale = self.parse_string()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_line_count")?;
        let active_line_count = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_audio_asset_count")?;
        let active_audio_asset_count = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_locale_tags")?;
        let active_locale_tags = self.parse_string_set()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_store_seq")?;
        let active_store_seq = self.parse_ron_opt_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_store_logical_patch_version")?;
        let active_store_logical_patch_version = self.parse_ron_opt_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_store_patch_id")?;
        let active_store_patch_id = self.parse_ron_opt_str()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_store_payload_blake3_hex")?;
        let active_store_payload_blake3_hex = self.parse_ron_opt_str()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_store_content_blake3_hex")?;
        let active_store_content_blake3_hex = self.parse_ron_opt_str()?;
        self.expect_char(',')?;
        self.expect_field_ron("active_store_audit_status")?;
        let active_store_audit_status = self.parse_ron_opt_str()?;
        self.expect_char(',')?;

        self.expect_field_ron("policy")?;
        let policy = self.parse_ron_policy()?;
        self.expect_char(',')?;
        self.expect_field_ron("stats")?;
        let stats = self.parse_ron_stats()?;
        self.expect_char(',')?;
        self.expect_field_ron("history")?;
        let history = self.parse_ron_history()?;
        self.expect_char(',')?;
        self.expect_field_ron("events")?;
        let events = self.parse_ron_events()?;
        self.expect_char(',')?;
        self.expect_field_ron("diagnostics")?;
        let diagnostics = self.parse_ron_diagnostics()?;
        self.expect_char(',')?;
        self.expect_field_ron("snapshot_digest_blake3")?;
        let snapshot_digest_blake3 = self.parse_hash32()?;
        self.consume_optional_comma();
        self.expect_char(')')?;

        Ok(NarrativeMediaDeltaRuntimeSnapshot {
            schema_version,
            logical_revision,
            pie_active,
            state_digest_blake3,
            active_manifest_digest_blake3,
            active_default_locale,
            active_line_count,
            active_audio_asset_count,
            active_locale_tags,
            active_store_seq,
            active_store_logical_patch_version,
            active_store_patch_id,
            active_store_payload_blake3_hex,
            active_store_content_blake3_hex,
            active_store_audit_status,
            policy,
            stats,
            history,
            events,
            diagnostics,
            snapshot_digest_blake3,
        })
    }

    fn parse_ron_policy(
        &mut self,
    ) -> Result<NarrativeMediaDeltaRuntimePolicy, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('(')?;
        self.expect_field_ron("store_load_mode")?;
        let store_load_mode = NarrativeMediaDeltaStoreLoadMode::parse_str(&self.parse_string()?)?;
        self.expect_char(',')?;
        self.expect_field_ron("audit_gate_policy")?;
        let audit_gate_policy =
            NarrativeMediaDeltaAuditGatePolicy::parse_str(&self.parse_string()?)?;
        self.expect_char(',')?;
        self.expect_field_ron("enforce_zero_blocking_issues")?;
        let enforce_zero_blocking_issues = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_ron("enforce_patch_diagnostic_clean")?;
        let enforce_patch_diagnostic_clean = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_ron("require_store_base_manifest_match")?;
        let require_store_base_manifest_match = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_ron("allow_noop_commits")?;
        let allow_noop_commits = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_ron("reject_store_writes_during_pie")?;
        let reject_store_writes_during_pie = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_ron("max_history_len")?;
        let max_history_len = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_ron("max_diagnostics_len")?;
        let max_diagnostics_len = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_ron("max_events_len")?;
        let max_events_len = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_ron("max_rollback_stack_len")?;
        let max_rollback_stack_len = self.parse_usize()?;
        self.consume_optional_comma();
        self.expect_char(')')?;
        Ok(NarrativeMediaDeltaRuntimePolicy {
            store_load_mode,
            audit_gate_policy,
            enforce_zero_blocking_issues,
            enforce_patch_diagnostic_clean,
            require_store_base_manifest_match,
            allow_noop_commits,
            reject_store_writes_during_pie,
            max_history_len,
            max_diagnostics_len,
            max_events_len,
            max_rollback_stack_len,
        })
    }

    fn parse_ron_stats(
        &mut self,
    ) -> Result<NarrativeMediaDeltaRuntimeStats, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('(')?;
        self.expect_field_ron("total_transactions")?;
        let total_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("committed_transactions")?;
        let committed_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("noop_transactions")?;
        let noop_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("rejected_transactions")?;
        let rejected_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("rolled_back_transactions")?;
        let rolled_back_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("store_loads")?;
        let store_loads = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("store_recoveries")?;
        let store_recoveries = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("store_persists")?;
        let store_persists = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("audit_gate_blocks")?;
        let audit_gate_blocks = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("fault_injections")?;
        let fault_injections = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("pie_sessions_entered")?;
        let pie_sessions_entered = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_ron("pie_sessions_exited")?;
        let pie_sessions_exited = self.parse_u64()?;
        self.consume_optional_comma();
        self.expect_char(')')?;
        Ok(NarrativeMediaDeltaRuntimeStats {
            total_transactions,
            committed_transactions,
            noop_transactions,
            rejected_transactions,
            rolled_back_transactions,
            store_loads,
            store_recoveries,
            store_persists,
            audit_gate_blocks,
            fault_injections,
            pie_sessions_entered,
            pie_sessions_exited,
        })
    }

    fn parse_ron_history(
        &mut self,
    ) -> Result<Vec<NarrativeMediaDeltaTxHistoryEntry>, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('[')?;
        let mut out = Vec::new();
        loop {
            if self.peek() == Some(']') {
                self.expect_char(']')?;
                break;
            }
            self.expect_char('(')?;
            self.expect_field_ron("tx_seq")?;
            let tx_seq = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_ron("logical_revision")?;
            let logical_revision = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_ron("kind")?;
            let kind = NarrativeMediaDeltaTxKind::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_ron("status")?;
            let status = NarrativeMediaDeltaTxStatus::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_ron("patch_id")?;
            let patch_id = self.parse_ron_opt_str()?;
            self.expect_char(',')?;
            self.expect_field_ron("store_seq")?;
            let store_seq = self.parse_ron_opt_u64()?;
            self.expect_char(',')?;
            self.expect_field_ron("pre_state_digest_blake3")?;
            let pre_state_digest_blake3 = self.parse_hash32()?;
            self.expect_char(',')?;
            self.expect_field_ron("post_state_digest_blake3")?;
            let post_state_digest_blake3 = self.parse_hash32()?;
            self.expect_char(',')?;
            self.expect_field_ron("tx_digest_blake3")?;
            let tx_digest_blake3 = self.parse_hash32()?;
            self.expect_char(',')?;
            self.expect_field_ron("summary")?;
            let summary = self.parse_string()?;
            self.consume_optional_comma();
            self.expect_char(')')?;
            out.push(NarrativeMediaDeltaTxHistoryEntry {
                tx_seq,
                logical_revision,
                kind,
                status,
                patch_id,
                store_seq,
                pre_state_digest_blake3,
                post_state_digest_blake3,
                tx_digest_blake3,
                summary,
            });
            self.consume_optional_comma();
        }
        Ok(out)
    }

    fn parse_ron_events(
        &mut self,
    ) -> Result<Vec<NarrativeMediaDeltaRuntimeEvent>, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('[')?;
        let mut out = Vec::new();
        loop {
            if self.peek() == Some(']') {
                self.expect_char(']')?;
                break;
            }
            self.expect_char('(')?;
            self.expect_field_ron("event_seq")?;
            let event_seq = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_ron("logical_revision")?;
            let logical_revision = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_ron("kind")?;
            let kind = NarrativeMediaDeltaEventKind::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_ron("patch_id")?;
            let patch_id = self.parse_ron_opt_str()?;
            self.expect_char(',')?;
            self.expect_field_ron("store_seq")?;
            let store_seq = self.parse_ron_opt_u64()?;
            self.expect_char(',')?;
            self.expect_field_ron("detail")?;
            let detail = self.parse_string()?;
            self.consume_optional_comma();
            self.expect_char(')')?;
            out.push(NarrativeMediaDeltaRuntimeEvent {
                event_seq,
                logical_revision,
                kind,
                patch_id,
                store_seq,
                detail,
            });
            self.consume_optional_comma();
        }
        Ok(out)
    }

    fn parse_ron_diagnostics(
        &mut self,
    ) -> Result<Vec<NarrativeMediaDeltaRuntimeDiagnostic>, NarrativeMediaDeltaRuntimeBridgeError>
    {
        self.expect_char('[')?;
        let mut out = Vec::new();
        loop {
            if self.peek() == Some(']') {
                self.expect_char(']')?;
                break;
            }
            self.expect_char('(')?;
            self.expect_field_ron("diagnostic_seq")?;
            let diagnostic_seq = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_ron("logical_revision")?;
            let logical_revision = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_ron("severity")?;
            let severity = NarrativeMediaDeltaDiagnosticSeverity::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_ron("code")?;
            let code = NarrativeMediaDeltaDiagnosticCode::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_ron("patch_id")?;
            let patch_id = self.parse_ron_opt_str()?;
            self.expect_char(',')?;
            self.expect_field_ron("message")?;
            let message = self.parse_string()?;
            self.consume_optional_comma();
            self.expect_char(')')?;
            out.push(NarrativeMediaDeltaRuntimeDiagnostic {
                diagnostic_seq,
                logical_revision,
                severity,
                code,
                patch_id,
                message,
            });
            self.consume_optional_comma();
        }
        Ok(out)
    }

    fn parse_json_snapshot(
        &mut self,
    ) -> Result<NarrativeMediaDeltaRuntimeSnapshot, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('{')?;
        self.expect_field_json("schema_version")?;
        let schema_version = self.parse_u32()?;
        self.expect_char(',')?;
        self.expect_field_json("logical_revision")?;
        let logical_revision = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("pie_active")?;
        let pie_active = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_json("state_digest_blake3")?;
        let state_digest_blake3 = self.parse_hash32()?;
        self.expect_char(',')?;
        self.expect_field_json("active_manifest_digest_blake3")?;
        let active_manifest_digest_blake3 = self.parse_hash32()?;
        self.expect_char(',')?;
        self.expect_field_json("active_default_locale")?;
        let active_default_locale = self.parse_string()?;
        self.expect_char(',')?;
        self.expect_field_json("active_line_count")?;
        let active_line_count = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_json("active_audio_asset_count")?;
        let active_audio_asset_count = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_json("active_locale_tags")?;
        let active_locale_tags = self.parse_string_set()?;
        self.expect_char(',')?;
        self.expect_field_json("active_store_seq")?;
        let active_store_seq = self.parse_json_opt_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("active_store_logical_patch_version")?;
        let active_store_logical_patch_version = self.parse_json_opt_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("active_store_patch_id")?;
        let active_store_patch_id = self.parse_json_opt_str()?;
        self.expect_char(',')?;
        self.expect_field_json("active_store_payload_blake3_hex")?;
        let active_store_payload_blake3_hex = self.parse_json_opt_str()?;
        self.expect_char(',')?;
        self.expect_field_json("active_store_content_blake3_hex")?;
        let active_store_content_blake3_hex = self.parse_json_opt_str()?;
        self.expect_char(',')?;
        self.expect_field_json("active_store_audit_status")?;
        let active_store_audit_status = self.parse_json_opt_str()?;
        self.expect_char(',')?;

        self.expect_field_json("policy")?;
        let policy = self.parse_json_policy()?;
        self.expect_char(',')?;
        self.expect_field_json("stats")?;
        let stats = self.parse_json_stats()?;
        self.expect_char(',')?;
        self.expect_field_json("history")?;
        let history = self.parse_json_history()?;
        self.expect_char(',')?;
        self.expect_field_json("events")?;
        let events = self.parse_json_events()?;
        self.expect_char(',')?;
        self.expect_field_json("diagnostics")?;
        let diagnostics = self.parse_json_diagnostics()?;
        self.expect_char(',')?;
        self.expect_field_json("snapshot_digest_blake3")?;
        let snapshot_digest_blake3 = self.parse_hash32()?;
        self.expect_char('}')?;

        Ok(NarrativeMediaDeltaRuntimeSnapshot {
            schema_version,
            logical_revision,
            pie_active,
            state_digest_blake3,
            active_manifest_digest_blake3,
            active_default_locale,
            active_line_count,
            active_audio_asset_count,
            active_locale_tags,
            active_store_seq,
            active_store_logical_patch_version,
            active_store_patch_id,
            active_store_payload_blake3_hex,
            active_store_content_blake3_hex,
            active_store_audit_status,
            policy,
            stats,
            history,
            events,
            diagnostics,
            snapshot_digest_blake3,
        })
    }

    fn parse_json_policy(
        &mut self,
    ) -> Result<NarrativeMediaDeltaRuntimePolicy, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('{')?;
        self.expect_field_json("store_load_mode")?;
        let store_load_mode = NarrativeMediaDeltaStoreLoadMode::parse_str(&self.parse_string()?)?;
        self.expect_char(',')?;
        self.expect_field_json("audit_gate_policy")?;
        let audit_gate_policy =
            NarrativeMediaDeltaAuditGatePolicy::parse_str(&self.parse_string()?)?;
        self.expect_char(',')?;
        self.expect_field_json("enforce_zero_blocking_issues")?;
        let enforce_zero_blocking_issues = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_json("enforce_patch_diagnostic_clean")?;
        let enforce_patch_diagnostic_clean = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_json("require_store_base_manifest_match")?;
        let require_store_base_manifest_match = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_json("allow_noop_commits")?;
        let allow_noop_commits = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_json("reject_store_writes_during_pie")?;
        let reject_store_writes_during_pie = self.parse_bool()?;
        self.expect_char(',')?;
        self.expect_field_json("max_history_len")?;
        let max_history_len = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_json("max_diagnostics_len")?;
        let max_diagnostics_len = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_json("max_events_len")?;
        let max_events_len = self.parse_usize()?;
        self.expect_char(',')?;
        self.expect_field_json("max_rollback_stack_len")?;
        let max_rollback_stack_len = self.parse_usize()?;
        self.expect_char('}')?;
        Ok(NarrativeMediaDeltaRuntimePolicy {
            store_load_mode,
            audit_gate_policy,
            enforce_zero_blocking_issues,
            enforce_patch_diagnostic_clean,
            require_store_base_manifest_match,
            allow_noop_commits,
            reject_store_writes_during_pie,
            max_history_len,
            max_diagnostics_len,
            max_events_len,
            max_rollback_stack_len,
        })
    }

    fn parse_json_stats(
        &mut self,
    ) -> Result<NarrativeMediaDeltaRuntimeStats, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('{')?;
        self.expect_field_json("total_transactions")?;
        let total_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("committed_transactions")?;
        let committed_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("noop_transactions")?;
        let noop_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("rejected_transactions")?;
        let rejected_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("rolled_back_transactions")?;
        let rolled_back_transactions = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("store_loads")?;
        let store_loads = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("store_recoveries")?;
        let store_recoveries = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("store_persists")?;
        let store_persists = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("audit_gate_blocks")?;
        let audit_gate_blocks = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("fault_injections")?;
        let fault_injections = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("pie_sessions_entered")?;
        let pie_sessions_entered = self.parse_u64()?;
        self.expect_char(',')?;
        self.expect_field_json("pie_sessions_exited")?;
        let pie_sessions_exited = self.parse_u64()?;
        self.expect_char('}')?;
        Ok(NarrativeMediaDeltaRuntimeStats {
            total_transactions,
            committed_transactions,
            noop_transactions,
            rejected_transactions,
            rolled_back_transactions,
            store_loads,
            store_recoveries,
            store_persists,
            audit_gate_blocks,
            fault_injections,
            pie_sessions_entered,
            pie_sessions_exited,
        })
    }

    fn parse_json_history(
        &mut self,
    ) -> Result<Vec<NarrativeMediaDeltaTxHistoryEntry>, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('[')?;
        let mut out = Vec::new();
        loop {
            if self.peek() == Some(']') {
                self.expect_char(']')?;
                break;
            }
            self.expect_char('{')?;
            self.expect_field_json("tx_seq")?;
            let tx_seq = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_json("logical_revision")?;
            let logical_revision = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_json("kind")?;
            let kind = NarrativeMediaDeltaTxKind::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_json("status")?;
            let status = NarrativeMediaDeltaTxStatus::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_json("patch_id")?;
            let patch_id = self.parse_json_opt_str()?;
            self.expect_char(',')?;
            self.expect_field_json("store_seq")?;
            let store_seq = self.parse_json_opt_u64()?;
            self.expect_char(',')?;
            self.expect_field_json("pre_state_digest_blake3")?;
            let pre_state_digest_blake3 = self.parse_hash32()?;
            self.expect_char(',')?;
            self.expect_field_json("post_state_digest_blake3")?;
            let post_state_digest_blake3 = self.parse_hash32()?;
            self.expect_char(',')?;
            self.expect_field_json("tx_digest_blake3")?;
            let tx_digest_blake3 = self.parse_hash32()?;
            self.expect_char(',')?;
            self.expect_field_json("summary")?;
            let summary = self.parse_string()?;
            self.expect_char('}')?;
            out.push(NarrativeMediaDeltaTxHistoryEntry {
                tx_seq,
                logical_revision,
                kind,
                status,
                patch_id,
                store_seq,
                pre_state_digest_blake3,
                post_state_digest_blake3,
                tx_digest_blake3,
                summary,
            });
            if self.peek() == Some(',') {
                self.expect_char(',')?;
            } else {
                self.expect_char(']')?;
                break;
            }
        }
        Ok(out)
    }

    fn parse_json_events(
        &mut self,
    ) -> Result<Vec<NarrativeMediaDeltaRuntimeEvent>, NarrativeMediaDeltaRuntimeBridgeError> {
        self.expect_char('[')?;
        let mut out = Vec::new();
        loop {
            if self.peek() == Some(']') {
                self.expect_char(']')?;
                break;
            }
            self.expect_char('{')?;
            self.expect_field_json("event_seq")?;
            let event_seq = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_json("logical_revision")?;
            let logical_revision = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_json("kind")?;
            let kind = NarrativeMediaDeltaEventKind::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_json("patch_id")?;
            let patch_id = self.parse_json_opt_str()?;
            self.expect_char(',')?;
            self.expect_field_json("store_seq")?;
            let store_seq = self.parse_json_opt_u64()?;
            self.expect_char(',')?;
            self.expect_field_json("detail")?;
            let detail = self.parse_string()?;
            self.expect_char('}')?;
            out.push(NarrativeMediaDeltaRuntimeEvent {
                event_seq,
                logical_revision,
                kind,
                patch_id,
                store_seq,
                detail,
            });
            if self.peek() == Some(',') {
                self.expect_char(',')?;
            } else {
                self.expect_char(']')?;
                break;
            }
        }
        Ok(out)
    }

    fn parse_json_diagnostics(
        &mut self,
    ) -> Result<Vec<NarrativeMediaDeltaRuntimeDiagnostic>, NarrativeMediaDeltaRuntimeBridgeError>
    {
        self.expect_char('[')?;
        let mut out = Vec::new();
        loop {
            if self.peek() == Some(']') {
                self.expect_char(']')?;
                break;
            }
            self.expect_char('{')?;
            self.expect_field_json("diagnostic_seq")?;
            let diagnostic_seq = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_json("logical_revision")?;
            let logical_revision = self.parse_u64()?;
            self.expect_char(',')?;
            self.expect_field_json("severity")?;
            let severity = NarrativeMediaDeltaDiagnosticSeverity::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_json("code")?;
            let code = NarrativeMediaDeltaDiagnosticCode::parse_str(&self.parse_string()?)?;
            self.expect_char(',')?;
            self.expect_field_json("patch_id")?;
            let patch_id = self.parse_json_opt_str()?;
            self.expect_char(',')?;
            self.expect_field_json("message")?;
            let message = self.parse_string()?;
            self.expect_char('}')?;
            out.push(NarrativeMediaDeltaRuntimeDiagnostic {
                diagnostic_seq,
                logical_revision,
                severity,
                code,
                patch_id,
                message,
            });
            if self.peek() == Some(',') {
                self.expect_char(',')?;
            } else {
                self.expect_char(']')?;
                break;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use unbound_engine_assets::narrative_media_bundle::{
        NarrativeLineSpec, NarrativeMediaBindingEntry, SubtitleCue,
    };
    use unbound_engine_assets::{MountLayerOrigin, MountLayerTier};
    use unbound_engine_persist::narrative_media_delta_patch_store::{
        NarrativeMediaDeltaAuditFinding, NarrativeMediaDeltaLayerTier,
        NarrativeMediaDeltaOpKind as StoreDeltaOpKind, NarrativeMediaDeltaPreflightAudit,
        NarrativeMediaLocaleCoverageDelta, NarrativeMediaVoiceoverTrackDelta,
    };

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "unbound_nmd_bridge_unit_{tag}_{}_{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp unit dir");
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn hex_digest(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn make_manifest(with_zh_line: bool) -> NarrativeMediaBundleManifest {
        let mut builder = NarrativeMediaBundleManifest::builder()
            .with_default_locale("en-US")
            .register_known_audio_asset("audio/en/intro_01.ogg")
            .register_line(
                NarrativeLineSpec::new("line.intro.01", "scene.intro", "sub.intro.01")
                    .expect("valid line spec"),
            )
            .add_binding(
                NarrativeMediaBindingEntry::new(
                    "line.intro.01",
                    "en-US",
                    MountLayerOrigin {
                        mount_id: String::from("base"),
                        tier: MountLayerTier::Base,
                        priority: 0,
                    },
                    Some(String::from("audio/en/intro_01.ogg")),
                    Some(hex_digest('a')),
                    4096,
                    1200,
                    Some(String::from("sub.intro.01")),
                    vec![SubtitleCue {
                        start_ms: 0,
                        end_ms: 1200,
                        subtitle_key: String::from("sub.intro.01"),
                    }],
                    Vec::new(),
                )
                .expect("valid en binding"),
            );
        if with_zh_line {
            builder = builder
                .register_known_audio_asset("audio/zh/intro_01.ogg")
                .add_binding(
                    NarrativeMediaBindingEntry::new(
                        "line.intro.01",
                        "zh-CN",
                        MountLayerOrigin {
                            mount_id: String::from("patch_zh"),
                            tier: MountLayerTier::Patch(10),
                            priority: 10,
                        },
                        Some(String::from("audio/zh/intro_01.ogg")),
                        Some(hex_digest('b')),
                        4608,
                        1300,
                        Some(String::from("sub.intro.01.zh")),
                        vec![SubtitleCue {
                            start_ms: 0,
                            end_ms: 1300,
                            subtitle_key: String::from("sub.intro.01.zh"),
                        }],
                        Vec::new(),
                    )
                    .expect("valid zh binding"),
                );
        }
        builder.build().expect("valid manifest")
    }

    fn make_store_snapshot(
        seq: u64,
        patch_id: &str,
        base_hex: &str,
        target_hex: &str,
        audit_status: NarrativeMediaDeltaAuditStatus,
        blocking: Vec<NarrativeMediaDeltaAuditFinding>,
    ) -> NarrativeMediaDeltaPatchSnapshot {
        let voiceovers = vec![NarrativeMediaVoiceoverTrackDelta {
            line_id: String::from("line.intro.01"),
            locale: String::from("zh-CN"),
            op_kind: StoreDeltaOpKind::Add,
            layer_tier: NarrativeMediaDeltaLayerTier::Patch,
            previous_audio_path: None,
            next_audio_path: Some(String::from("audio/zh/intro_01.ogg")),
            previous_audio_blake3_hex: None,
            next_audio_blake3_hex: Some(hex_digest('b')),
            previous_byte_len: 0,
            next_byte_len: 4608,
            previous_duration_ms: 0,
            next_duration_ms: 1300,
            previous_lip_sync_cues: 0,
            next_lip_sync_cues: 0,
        }];
        let mut coverage = BTreeMap::new();
        coverage.insert(
            String::from("zh-CN"),
            NarrativeMediaLocaleCoverageDelta::new("zh-CN", 1, 1, 1, 0, 4608, 0, hex_digest('c'))
                .expect("valid coverage"),
        );
        let audit = NarrativeMediaDeltaPreflightAudit::from_deltas(
            "unit-auditor",
            seq * 10,
            &voiceovers,
            &[],
            &[],
            &coverage,
            blocking,
            Vec::new(),
            audit_status,
        )
        .expect("valid audit");
        NarrativeMediaDeltaPatchSnapshot::with_metadata(
            seq,
            seq,
            patch_id,
            "en-US",
            "en-US",
            base_hex,
            target_hex,
            voiceovers,
            Vec::new(),
            Vec::new(),
            coverage,
            audit,
            BTreeSet::new(),
            BTreeMap::new(),
        )
        .expect("valid store snapshot")
    }

    #[test]
    fn unit_strict_vs_safe_recover_store_load() {
        let tmp = TempDirGuard::new("strict_safe");
        let store = NarrativeMediaDeltaPatchStore::new(&tmp.0);
        let base = make_manifest(false);
        let target = make_manifest(true);
        let snap1 = make_store_snapshot(
            1,
            "patch.zh.v1",
            &base.manifest_digest_hex(),
            &target.manifest_digest_hex(),
            NarrativeMediaDeltaAuditStatus::Passed,
            Vec::new(),
        );
        store.save_snapshot(&snap1).expect("save snap1");

        // Corrupt active file so Strict fails while SafeRecover degrades/recovers cleanly.
        fs::write(store.active_snapshot_path(), "CORRUPTED_RON_PAYLOAD")
            .expect("corrupt active file");

        let strict_err = NarrativeMediaDeltaPatchRuntimeBridge::from_store(
            &store,
            base.clone(),
            NarrativeMediaDeltaRuntimePolicy::default()
                .with_store_load_mode(NarrativeMediaDeltaStoreLoadMode::Strict),
        )
        .expect_err("strict mode must fail on corrupted active file");
        assert_eq!(strict_err.error_code(), "NMD_BRIDGE_STORE");

        let (bridge, outcome) = NarrativeMediaDeltaPatchRuntimeBridge::from_store(
            &store,
            base,
            NarrativeMediaDeltaRuntimePolicy::default()
                .with_store_load_mode(NarrativeMediaDeltaStoreLoadMode::SafeRecover),
        )
        .expect("safe recover must succeed");
        assert!(outcome.recovery_applied);
        assert_eq!(bridge.stats().store_recoveries, 1);
        assert_eq!(
            bridge.active_store_snapshot().map(|s| s.patch_id.as_str()),
            Some("patch.zh.v1")
        );
    }

    #[test]
    fn unit_dual_layer_digest_and_audit_gate_blocking() {
        let base = make_manifest(false);
        let target = make_manifest(true);
        let mut bridge = NarrativeMediaDeltaPatchRuntimeBridge::new(
            base.clone(),
            NarrativeMediaDeltaRuntimePolicy::default(),
        )
        .expect("bridge");

        // Tamper payload_blake3_hex -> rejected before state mutation.
        let mut tampered = make_store_snapshot(
            1,
            "patch.tampered",
            &base.manifest_digest_hex(),
            &target.manifest_digest_hex(),
            NarrativeMediaDeltaAuditStatus::Passed,
            Vec::new(),
        );
        tampered.payload_blake3_hex = hex_digest('f');
        let err = bridge
            .apply_store_snapshot(tampered, NarrativeMediaDeltaHotSwapFault::None)
            .expect_err("tampered payload digest must fail");
        assert_eq!(err.error_code(), "NMD_BRIDGE_DUAL_LAYER_DIGEST_MISMATCH");

        // Audit Failed + blocking finding -> rejected by RequirePassed gate.
        let blocked = make_store_snapshot(
            2,
            "patch.blocked",
            &base.manifest_digest_hex(),
            &target.manifest_digest_hex(),
            NarrativeMediaDeltaAuditStatus::Failed,
            vec![NarrativeMediaDeltaAuditFinding {
                code: String::from("MISSING_VOICEOVER"),
                locale: Some(String::from("zh-CN")),
                target_id: String::from("line.intro.01"),
                detail: String::from("voiceover missing"),
            }],
        );
        let err = bridge
            .apply_store_snapshot(blocked, NarrativeMediaDeltaHotSwapFault::None)
            .expect_err("failed audit must be blocked");
        assert_eq!(err.error_code(), "NMD_BRIDGE_AUDIT_GATE_BLOCKED");
        assert_eq!(bridge.stats().audit_gate_blocks, 1);
    }

    #[test]
    fn unit_fault_injection_atomic_rollback_and_pie_isolation() {
        let base = make_manifest(false);
        let target = make_manifest(true);
        let patch = plan_narrative_media_delta(&base, &target).expect("plan patch");
        let mut bridge = NarrativeMediaDeltaPatchRuntimeBridge::new(
            base.clone(),
            NarrativeMediaDeltaRuntimePolicy::default(),
        )
        .expect("bridge");

        let pre_digest = bridge.state_digest_blake3();
        let err = bridge
            .apply_delta_patch_with_fault(&patch, NarrativeMediaDeltaHotSwapFault::FailBeforeCommit)
            .expect_err("injected fault must fail");
        assert_eq!(err.error_code(), "NMD_BRIDGE_FAULT_INJECTED");
        assert_eq!(bridge.state_digest_blake3(), pre_digest);

        // PIE session isolation + bit-exact host restore.
        let host_hash = bridge.state_hash();
        bridge.enter_pie_session().expect("enter pie");
        assert!(bridge.is_pie_active());
        bridge
            .apply_delta_patch(&patch)
            .expect("apply patch inside pie");
        assert_ne!(bridge.state_hash(), host_hash);
        bridge.exit_pie_session().expect("exit pie");
        assert!(!bridge.is_pie_active());
        assert_eq!(bridge.state_hash(), host_hash);
        assert_eq!(bridge.state_digest_blake3(), pre_digest);
    }

    #[test]
    fn unit_snapshot_ron_and_json_deterministic_roundtrip() {
        let base = make_manifest(false);
        let target = make_manifest(true);
        let mut bridge = NarrativeMediaDeltaPatchRuntimeBridge::new(
            base,
            NarrativeMediaDeltaRuntimePolicy::default(),
        )
        .expect("bridge");
        bridge.apply_target_manifest(&target).expect("apply target");

        let snap = bridge.capture_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron_buf = String::new();
        snap.to_canonical_ron_into(&mut ron_buf);
        assert!(!ron_buf.contains('\r'));
        let parsed_ron = NarrativeMediaDeltaRuntimeSnapshot::from_ron_str(&ron_buf)
            .expect("parse canonical RON");
        assert_eq!(parsed_ron, snap);

        let mut json_buf = String::new();
        snap.to_deterministic_json_into(&mut json_buf, true);
        assert!(!json_buf.contains('\r'));
        let parsed_json = NarrativeMediaDeltaRuntimeSnapshot::from_json_str(&json_buf)
            .expect("parse deterministic JSON");
        assert_eq!(parsed_json, snap);
    }
}
