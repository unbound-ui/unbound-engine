//! 本地化复数规则增量补丁运行时热切换与 PIE 隔离桥接器（Spec #297 / #228）。
//!
//! 职责边界：
//! - 衔接资产层 `unbound_engine_assets::i18n_plural_rule_delta_patch` 与持久化层
//!   `unbound_engine_persist::i18n_plural_rule_delta_patch_store`，提供确定性、
//!   零副作用拒绝路径、可回滚的运行时热切换状态机；
//! - 支持 `Strict` / `SafeRecover` 启动加载、双 BLAKE3 完整性校验（资产层载荷/信封摘要与
//!   持久化层内容/审计链摘要一致性）以及受保护 `base_locale` / `protected_key_prefixes` 审批门禁；
//! - 实现 `unbound_engine_core::PieParticipant`，默认 `block_persistence_during_pie = true`，
//!   确保 Play-In-Editor 会话冻结编辑态、隔离运行时变更并在退出后位级精确恢复；
//! - 提供验证、暂存、原子切换、持久化/提交 4 阶段确定性故障注入钩子与规范化 LF RON/JSON
//!   `*_into` 导出与严格解析编解码器。

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use unbound_engine_assets::i18n_plural_rule_delta_patch::{
    I18nPluralRuleDeltaDiagnosticCode, I18nPluralRuleDeltaDiagnosticReport,
    I18nPluralRuleDeltaError, I18nPluralRuleDeltaPatch, I18nPluralRuleDeltaPreflightOptions,
    I18nPluralRuleDeltaRollbackPlan, I18nPluralRuleDeltaVerificationReport, I18nPluralRuleSnapshot,
    LocalePluralRuleSet, PlaceholderFormatContract, PlaceholderSlotSpec, PlaceholderValueType,
    PluralIntRange, PluralModuloCondition, PluralPredicateClause, PluralRuleBranch,
    PluralRuleCategory, apply_i18n_plural_rule_delta_cloned_with_options,
    apply_i18n_plural_rule_delta_rollback_cloned, build_i18n_plural_rule_rollback_plan,
    plan_i18n_plural_rule_delta, preflight_i18n_plural_rule_delta_with_options,
    validate_plural_approval_token,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};
use unbound_engine_persist::i18n_plural_rule_delta_patch_store::{
    I18nLocalePluralRuleSet, I18nPluralCategory, I18nPluralIntRange, I18nPluralModuloCondition,
    I18nPluralPlaceholderContract, I18nPluralPlaceholderSlotSpec, I18nPluralPlaceholderValueType,
    I18nPluralPredicateClause, I18nPluralRuleBaselineSnapshot, I18nPluralRuleBranch,
    I18nPluralRuleDeltaApprovalOptions, I18nPluralRuleDeltaPatchFaultInjection,
    I18nPluralRuleDeltaPatchRecoverySource, I18nPluralRuleDeltaPatchSnapshot,
    I18nPluralRuleDeltaPatchStore, I18nPluralRuleDeltaPatchStoreError,
    I18nPluralRuleDeltaPreflightVerdict,
};

/// 桥接器快照协议版本号。
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者名称。
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "i18n_plural_rule_delta_patch_runtime_bridge";
/// 桥接器运行态 BLAKE3 域分离标签。
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.i18n_plural_rule_delta_patch_runtime_bridge.state.v1";
/// 事务记录 BLAKE3 域分离标签。
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.i18n_plural_rule_delta_patch_runtime_bridge.tx.v1";
/// 运行时诊断快照自校验 BLAKE3 域分离标签。
pub const I18N_PLURAL_RULE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound.engine.i18n_plural_rule_delta_patch_runtime_bridge.snapshot.v1";

/// 默认有界事务历史队列容量。
pub const DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_HISTORY_LEN: usize = 64;
/// 默认有界诊断队列容量。
pub const DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_DIAGNOSTICS_LEN: usize = 128;
/// 默认有界审计事件队列容量。
pub const DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_EVENTS_LEN: usize = 128;
/// 默认有界事务回滚栈容量。
pub const DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_ROLLBACK_STACK_LEN: usize = 32;

const MAX_RUNTIME_SNAPSHOT_BYTES: usize = 512 * 1024;

/// 持久化仓启动加载模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaStoreLoadMode {
    /// 严格模式：活跃快照损坏、缺失校验或摘要失配时直接报错且保持当前态不变。
    Strict,
    /// 安全恢复模式：自动隔离损坏文件并尝试从备份或历史恢复。
    SafeRecover,
}

impl I18nPluralRuleDeltaStoreLoadMode {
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
pub enum I18nPluralRuleDeltaAuditGatePolicy {
    /// 仅放行完全无警告、无受保护 `base_locale` / 前缀 / 区域 / 契约变更的补丁。
    StrictApprovedOnly,
    /// 允许携带显式策略授权与有效审批令牌的受保护区变更。
    AllowWarningWithPolicy,
    /// 放行所有通过双 BLAKE3 与结构校验的补丁（用于受控测试或离线迁移）。
    AllowAllValidated,
}

impl I18nPluralRuleDeltaAuditGatePolicy {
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
pub enum I18nPluralRuleDeltaGateVerdict {
    /// 允许执行热切换。
    Allow,
    /// 需要额外审批策略或有效审批令牌。
    ApprovalRequired,
    /// 硬阻断（校验失败、摘要篡改或策略明确禁止）。
    Blocked,
}

impl I18nPluralRuleDeltaGateVerdict {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::ApprovalRequired => "ApprovalRequired",
            Self::Blocked => "Blocked",
        }
    }
}

/// 4 阶段确定性故障注入钩子（验证、暂存、原子切换、持久化/提交）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum I18nPluralRuleDeltaHotSwapFault {
    /// 无故障注入。
    #[default]
    None,
    /// 阶段 1：验证阶段注入故障（零内存与磁盘副作用）。
    FailDuringValidation,
    /// 阶段 2：暂存阶段注入故障（内存试应用后、切换与落盘前中止，零副作用）。
    FailDuringStaging,
    /// 阶段 3：原子切换阶段注入故障（持久化准备完成后、原子切换提交前中止，零副作用）。
    FailDuringAtomicSwap,
    /// 阶段 4：持久化/提交阶段注入故障（透传存储层原子写故障或中止提交，零内存污染）。
    FailDuringPersist(I18nPluralRuleDeltaPatchFaultInjection),
}

impl I18nPluralRuleDeltaHotSwapFault {
    /// 返回故障阶段稳定名称。
    pub const fn stage_name(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::FailDuringValidation => "Validation",
            Self::FailDuringStaging => "Staging",
            Self::FailDuringAtomicSwap => "AtomicSwap",
            Self::FailDuringPersist(_) => "PersistCommit",
        }
    }
}

/// 事务状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaTxStatus {
    /// 已提交生效。
    Committed,
    /// 幂等空操作（目标与当前一致）。
    IdempotentNoop,
    /// 已执行回滚。
    RolledBack,
    /// 已拒绝或故障中止（零副作用）。
    Rejected,
}

impl I18nPluralRuleDeltaTxStatus {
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
pub enum I18nPluralRuleDeltaDiagnosticSeverity {
    /// 信息。
    Info,
    /// 警告。
    Warning,
    /// 错误。
    Error,
}

impl I18nPluralRuleDeltaDiagnosticSeverity {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }
}

/// 运行时诊断代码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaRuntimeDiagnosticCode {
    /// 双 BLAKE3 完整性校验失败。
    DoubleBlake3DigestMismatch,
    /// 受保护 `base_locale` 变更被门禁阻断或缺少审批。
    ProtectedBaseLocaleMutationBlocked,
    /// 受保护区域复数规则变更被门禁阻断或缺少审批。
    ProtectedLocaleMutationBlocked,
    /// 受保护消息键前缀变更被门禁阻断或缺少审批。
    ProtectedPrefixMutationBlocked,
    /// 受保护占位符格式契约变更被门禁阻断或缺少审批。
    ProtectedContractMutationBlocked,
    /// 审批令牌缺失、格式非法或与策略要求不匹配。
    ApprovalTokenRequiredOrInvalid,
    /// 资产层预检返回错误诊断。
    PreflightDiagnosticError,
    /// 资产层预检返回警告诊断。
    PreflightDiagnosticWarning,
    /// 持久化层预检审计阻断或需审批。
    StoreAuditBlocked,
    /// 安全恢复模式触发隔离或回退恢复。
    StoreLoadRecovered,
    /// PIE 会话中尝试持久化写盘被拦截。
    PiePersistenceBlocked,
    /// 触发确定性故障注入并无损中止。
    FaultInjected,
    /// 已执行事务或存储回滚。
    RollbackExecuted,
}

impl I18nPluralRuleDeltaRuntimeDiagnosticCode {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DoubleBlake3DigestMismatch => "DoubleBlake3DigestMismatch",
            Self::ProtectedBaseLocaleMutationBlocked => "ProtectedBaseLocaleMutationBlocked",
            Self::ProtectedLocaleMutationBlocked => "ProtectedLocaleMutationBlocked",
            Self::ProtectedPrefixMutationBlocked => "ProtectedPrefixMutationBlocked",
            Self::ProtectedContractMutationBlocked => "ProtectedContractMutationBlocked",
            Self::ApprovalTokenRequiredOrInvalid => "ApprovalTokenRequiredOrInvalid",
            Self::PreflightDiagnosticError => "PreflightDiagnosticError",
            Self::PreflightDiagnosticWarning => "PreflightDiagnosticWarning",
            Self::StoreAuditBlocked => "StoreAuditBlocked",
            Self::StoreLoadRecovered => "StoreLoadRecovered",
            Self::PiePersistenceBlocked => "PiePersistenceBlocked",
            Self::FaultInjected => "FaultInjected",
            Self::RollbackExecuted => "RollbackExecuted",
        }
    }
}

/// 运行时审计事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nPluralRuleDeltaEventKind {
    /// 桥接器初始化完成。
    Initialized,
    /// 持久化仓正常加载完成。
    StoreLoaded,
    /// 持久化仓通过安全恢复模式加载完成。
    StoreRecovered,
    /// 补丁事务提交生效。
    PatchCommitted,
    /// 补丁幂等重放空操作。
    PatchIdempotentNoop,
    /// 补丁被门禁拒绝或校验失败。
    PatchRejected,
    /// 事务或存储回滚完成。
    RolledBack,
    /// 存储历史重放完成。
    StoreHistoryReplayed,
    /// 进入 PIE 隔离会话。
    PieEntered,
    /// 退出 PIE 隔离会话并恢复编辑态基线。
    PieExited,
    /// 故障注入触发并无损回滚。
    FaultInjected,
}

impl I18nPluralRuleDeltaEventKind {
    /// 返回稳定标识符。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initialized => "Initialized",
            Self::StoreLoaded => "StoreLoaded",
            Self::StoreRecovered => "StoreRecovered",
            Self::PatchCommitted => "PatchCommitted",
            Self::PatchIdempotentNoop => "PatchIdempotentNoop",
            Self::PatchRejected => "PatchRejected",
            Self::RolledBack => "RolledBack",
            Self::StoreHistoryReplayed => "StoreHistoryReplayed",
            Self::PieEntered => "PieEntered",
            Self::PieExited => "PieExited",
            Self::FaultInjected => "FaultInjected",
        }
    }
}

/// 运行时桥接器策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaRuntimePolicy {
    /// 审计门禁模式。
    pub audit_gate_policy: I18nPluralRuleDeltaAuditGatePolicy,
    /// 是否允许幂等重放。
    pub allow_noop_replay: bool,
    /// 是否强制修订号严格递增步进。
    pub strict_revision_step: bool,
    /// 是否禁止将必填占位符槽位降级为可选。
    pub disallow_downgrade_required_slots: bool,
    /// 是否允许变更受保护 `base_locale`（仍需有效审批令牌）。
    pub allow_base_locale_mutation: bool,
    /// 是否允许变更受保护前缀或受保护前缀覆盖的契约（仍需有效审批令牌）。
    pub allow_protected_prefix_mutation: bool,
    /// 显式白名单授权的受保护区域集合。
    pub approved_protected_locales: BTreeSet<String>,
    /// 显式白名单授权的受保护消息键集合。
    pub approved_protected_keys: BTreeSet<String>,
    /// 若设置，敏感变更时必须携带完全匹配的审批令牌。
    pub required_approval_token: Option<String>,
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

impl Default for I18nPluralRuleDeltaRuntimePolicy {
    fn default() -> Self {
        Self {
            audit_gate_policy: I18nPluralRuleDeltaAuditGatePolicy::AllowWarningWithPolicy,
            allow_noop_replay: true,
            strict_revision_step: true,
            disallow_downgrade_required_slots: true,
            allow_base_locale_mutation: false,
            allow_protected_prefix_mutation: false,
            approved_protected_locales: BTreeSet::new(),
            approved_protected_keys: BTreeSet::new(),
            required_approval_token: None,
            block_persistence_during_pie: true,
            max_history_len: DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_I18N_PLURAL_RULE_DELTA_ROLLBACK_STACK_LEN,
        }
    }
}

impl I18nPluralRuleDeltaRuntimePolicy {
    /// 校验策略合法性。
    pub fn validate(&self) -> Result<(), I18nPluralRuleDeltaBridgeError> {
        if self.max_history_len == 0 {
            return Err(I18nPluralRuleDeltaBridgeError::InvalidPolicy(String::from(
                "max_history_len must be >= 1",
            )));
        }
        if self.max_diagnostics_len == 0 {
            return Err(I18nPluralRuleDeltaBridgeError::InvalidPolicy(String::from(
                "max_diagnostics_len must be >= 1",
            )));
        }
        if self.max_events_len == 0 {
            return Err(I18nPluralRuleDeltaBridgeError::InvalidPolicy(String::from(
                "max_events_len must be >= 1",
            )));
        }
        if self.max_rollback_stack_len == 0 {
            return Err(I18nPluralRuleDeltaBridgeError::InvalidPolicy(String::from(
                "max_rollback_stack_len must be >= 1",
            )));
        }
        if let Some(token) = &self.required_approval_token {
            validate_plural_approval_token(token).map_err(|err| {
                I18nPluralRuleDeltaBridgeError::InvalidPolicy(format!(
                    "invalid required_approval_token: {err}"
                ))
            })?;
        }
        Ok(())
    }

    fn build_preflight_options(
        &self,
        approval_token: Option<&str>,
    ) -> I18nPluralRuleDeltaPreflightOptions {
        if self.audit_gate_policy == I18nPluralRuleDeltaAuditGatePolicy::AllowAllValidated {
            return I18nPluralRuleDeltaPreflightOptions {
                allow_noop_replay: self.allow_noop_replay,
                allow_protected_mutation: true,
                approval_token: Some(
                    approval_token
                        .unwrap_or("approval-i18n-plural-all")
                        .to_owned(),
                ),
                required_approval_token: self.required_approval_token.clone(),
                strict_revision_step: false,
                disallow_downgrade_required_slots: false,
            };
        }
        let allow_protected = self.allow_base_locale_mutation
            || self.allow_protected_prefix_mutation
            || !self.approved_protected_locales.is_empty()
            || !self.approved_protected_keys.is_empty();
        I18nPluralRuleDeltaPreflightOptions {
            allow_noop_replay: self.allow_noop_replay,
            allow_protected_mutation: allow_protected,
            approval_token: approval_token.map(String::from),
            required_approval_token: self.required_approval_token.clone(),
            strict_revision_step: self.strict_revision_step,
            disallow_downgrade_required_slots: self.disallow_downgrade_required_slots,
        }
    }

    fn build_store_approval_options(
        &self,
        approval_token: Option<&str>,
        allow_revision_regression: bool,
    ) -> I18nPluralRuleDeltaApprovalOptions {
        if self.audit_gate_policy == I18nPluralRuleDeltaAuditGatePolicy::AllowAllValidated {
            let mut opts = I18nPluralRuleDeltaApprovalOptions::allow_all();
            opts.allow_revision_regression = allow_revision_regression;
            opts.allow_noop_patch = self.allow_noop_replay;
            if let Some(tok) = approval_token {
                opts.approval_token = Some(tok.to_owned());
            }
            return opts;
        }
        I18nPluralRuleDeltaApprovalOptions {
            allow_base_locale_mutation: self.allow_base_locale_mutation,
            allow_protected_prefix_mutation: self.allow_protected_prefix_mutation,
            approved_protected_locales: self.approved_protected_locales.clone(),
            approved_protected_keys: self.approved_protected_keys.clone(),
            approval_token: approval_token.map(String::from),
            required_approval_token: self.required_approval_token.clone(),
            allow_revision_regression,
            allow_noop_patch: self.allow_noop_replay,
        }
    }
}

/// 持久化提交请求参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPersistRequest {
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

impl I18nPluralRuleDeltaPersistRequest {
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
pub struct I18nPluralRuleDeltaGateDecision {
    /// 门禁最终判决。
    pub verdict: I18nPluralRuleDeltaGateVerdict,
    /// 当前生效门禁策略。
    pub policy: I18nPluralRuleDeltaAuditGatePolicy,
    /// 资产层预检是否通过。
    pub preflight_passed: bool,
    /// 持久化层预检审计判决（如有）。
    pub store_verdict: Option<I18nPluralRuleDeltaPreflightVerdict>,
    /// 补丁是否触及受保护 `base_locale`。
    pub touches_base_locale: bool,
    /// 补丁是否触及受保护前缀。
    pub touches_protected_prefix: bool,
    /// 补丁触及的受保护区域集合。
    pub touched_protected_locales: BTreeSet<String>,
    /// 补丁触及的受保护消息键集合。
    pub touched_protected_keys: BTreeSet<String>,
    /// 错误级诊断条数。
    pub error_count: usize,
    /// 警告级诊断条数。
    pub warning_count: usize,
    /// 拒绝或待审批原因列表。
    pub reasons: Vec<String>,
}

/// 零副作用预检结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPreviewOutcome {
    /// 门禁评估结论。
    pub gate: I18nPluralRuleDeltaGateDecision,
    /// 补丁双层 BLAKE3 摘要（十六进制）。
    pub patch_digest_hex: String,
    /// 补丁载荷 BLAKE3 摘要（十六进制）。
    pub payload_digest_hex: String,
    /// 目标修订号。
    pub target_revision: u64,
    /// 目标快照 BLAKE3 摘要（十六进制）。
    pub target_digest_hex: String,
    /// 是否为幂等重放。
    pub is_noop_replay: bool,
    /// 补丁变更总数。
    pub total_changes: u64,
    /// 资产层验证报告。
    pub verification_report: I18nPluralRuleDeltaVerificationReport,
    /// 资产层诊断报告。
    pub diagnostic_report: I18nPluralRuleDeltaDiagnosticReport,
}

/// 热切换执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaHotSwapOutcome {
    /// 事务序号。
    pub tx_id: u64,
    /// 事务状态。
    pub status: I18nPluralRuleDeltaTxStatus,
    /// 门禁决策。
    pub gate: I18nPluralRuleDeltaGateDecision,
    /// 切换前修订号。
    pub previous_revision: u64,
    /// 切换后修订号。
    pub active_revision: u64,
    /// 切换前快照摘要（十六进制）。
    pub previous_digest_hex: String,
    /// 切换后快照摘要（十六进制）。
    pub active_digest_hex: String,
    /// 补丁双层摘要（十六进制）。
    pub patch_digest_hex: String,
    /// 事务确定性摘要（十六进制）。
    pub tx_digest_hex: String,
    /// 是否同时持久化到存储层。
    pub persisted: bool,
    /// 持久化序列号（如有）。
    pub persisted_sequence: Option<u64>,
    /// 持久化审计链哈希（如有）。
    pub persisted_audit_hash: Option<String>,
    /// 变更总数。
    pub total_changes: u64,
}

/// 持久化仓加载结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaStoreLoadOutcome {
    /// 使用的加载模式。
    pub mode: I18nPluralRuleDeltaStoreLoadMode,
    /// 加载到的活跃补丁 ID（空仓时为 `None`）。
    pub loaded_patch_id: Option<String>,
    /// 加载到的序列号。
    pub loaded_sequence: Option<u64>,
    /// 加载到的审计链哈希。
    pub loaded_audit_hash: Option<String>,
    /// 加载后的活跃修订号。
    pub active_revision: u64,
    /// 加载后的活跃快照摘要（十六进制）。
    pub active_digest_hex: String,
    /// 是否触发了自动恢复动作。
    pub recovered: bool,
    /// 恢复来源（如有）。
    pub recovery_source: Option<I18nPluralRuleDeltaPatchRecoverySource>,
    /// 隔离的损坏文件数量。
    pub quarantined_file_count: usize,
    /// 从初始基线重放的补丁数量。
    pub replayed_patch_count: usize,
}

/// 回滚执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaRollbackOutcome {
    /// 事务序号。
    pub tx_id: u64,
    /// 回滚前修订号。
    pub from_revision: u64,
    /// 回滚后修订号。
    pub restored_revision: u64,
    /// 回滚前摘要（十六进制）。
    pub from_digest_hex: String,
    /// 回滚后摘要（十六进制）。
    pub restored_digest_hex: String,
    /// 是否写入了持久化存储回滚记录。
    pub persisted_rollback_sequence: Option<u64>,
    /// 持久化存储回滚后审计哈希。
    pub persisted_audit_hash: Option<String>,
}

/// 历史重放执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaReplayOutcome {
    /// 起始修订号。
    pub initial_revision: u64,
    /// 最终修订号。
    pub final_revision: u64,
    /// 重放应用的序列号列表。
    pub applied_sequences: Vec<u64>,
    /// 重放应用的补丁 ID 列表。
    pub applied_patch_ids: Vec<String>,
    /// 重放结束时的审计链头部哈希。
    pub head_audit_hash: String,
    /// 重放后的活跃快照摘要（十六进制）。
    pub active_digest_hex: String,
}

/// 运行时诊断条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaRuntimeDiagnostic {
    /// 发生时的逻辑刻。
    pub logical_tick: u64,
    /// 诊断严重级别。
    pub severity: I18nPluralRuleDeltaDiagnosticSeverity,
    /// 稳定诊断代码。
    pub code: I18nPluralRuleDeltaRuntimeDiagnosticCode,
    /// 关联主体（如补丁 ID、区域或键名）。
    pub subject: String,
    /// 可读诊断说明。
    pub message: String,
}

/// 运行时审计事件条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaRuntimeEvent {
    /// 单调递增事件序号。
    pub event_id: u64,
    /// 发生时的逻辑刻。
    pub logical_tick: u64,
    /// 事件类别。
    pub kind: I18nPluralRuleDeltaEventKind,
    /// 关联补丁 ID（如有）。
    pub patch_id: Option<String>,
    /// 变更前修订号。
    pub from_revision: u64,
    /// 变更后修订号。
    pub to_revision: u64,
    /// 简要事件说明。
    pub detail: String,
}

/// 事务历史记录条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaTxRecord {
    /// 事务序号。
    pub tx_id: u64,
    /// 发生时的逻辑刻。
    pub logical_tick: u64,
    /// 事务状态。
    pub status: I18nPluralRuleDeltaTxStatus,
    /// 关联补丁 ID（如有）。
    pub patch_id: Option<String>,
    /// 变更前修订号。
    pub from_revision: u64,
    /// 变更后修订号。
    pub to_revision: u64,
    /// 变更前快照摘要（十六进制）。
    pub from_digest_hex: String,
    /// 变更后快照摘要（十六进制）。
    pub to_digest_hex: String,
    /// 补丁双层摘要（十六进制）。
    pub patch_digest_hex: String,
    /// 持久化序列号（如有）。
    pub persisted_sequence: Option<u64>,
    /// 事务确定性摘要（十六进制）。
    pub tx_digest_hex: String,
}

/// 桥接器状态摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaStatusSummary {
    /// 工作区标识。
    pub workspace_id: String,
    /// 当前逻辑刻。
    pub logical_tick: u64,
    /// 当前活跃修订号。
    pub active_revision: u64,
    /// 当前基础区域。
    pub base_locale: String,
    /// 当前活跃快照摘要（十六进制）。
    pub active_digest_hex: String,
    /// 当前桥接器完整运行态哈希（十六进制）。
    pub state_hash_hex: String,
    /// 是否处于 PIE 会话中。
    pub pie_active: bool,
    /// 当前内存回滚栈深度。
    pub rollback_depth: usize,
    /// 最近持久化的序列号。
    pub last_persisted_sequence: Option<u64>,
    /// 最近持久化的审计链哈希。
    pub last_audit_hash: Option<String>,
    /// 当前复数规则区域数量。
    pub locale_count: usize,
    /// 当前受保护区域数量。
    pub protected_locale_count: usize,
    /// 当前占位符契约数量。
    pub contract_count: usize,
    /// 当前受保护契约数量。
    pub protected_contract_count: usize,
    /// 当前受保护消息键前缀数量。
    pub protected_prefix_count: usize,
    /// 历史事务条数。
    pub history_len: usize,
    /// 诊断条数。
    pub diagnostic_count: usize,
    /// 审计事件条数。
    pub event_count: usize,
}

/// 运行时确定性诊断快照（支持规范化 LF RON/JSON 零额外分配 `*_into` 编解码与自校验）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaRuntimeSnapshot {
    /// 协议版本号。
    pub schema_version: u32,
    /// 工作区标识。
    pub workspace_id: String,
    /// 当前逻辑刻。
    pub logical_tick: u64,
    /// 当前活跃修订号。
    pub active_revision: u64,
    /// 当前基础区域。
    pub base_locale: String,
    /// 当前活跃资产快照 BLAKE3 摘要（十六进制）。
    pub active_digest_hex: String,
    /// 当前桥接器运行态 BLAKE3 哈希（十六进制）。
    pub state_hash_hex: String,
    /// 是否处于 PIE 会话中。
    pub pie_active: bool,
    /// 当前内存回滚栈深度。
    pub rollback_depth: usize,
    /// 最近持久化的序列号。
    pub last_persisted_sequence: Option<u64>,
    /// 最近持久化的审计链哈希。
    pub last_audit_hash: Option<String>,
    /// 下一事务 ID。
    pub next_tx_id: u64,
    /// 下一事件 ID。
    pub next_event_id: u64,
    /// 区域复数规则数量。
    pub locale_count: usize,
    /// 占位符契约数量。
    pub contract_count: usize,
    /// 受保护消息键前缀集合（有序）。
    pub protected_key_prefixes: BTreeSet<String>,
    /// 已配置区域集合（有序）。
    pub configured_locales: BTreeSet<String>,
    /// 事务历史条数。
    pub history_len: usize,
    /// 诊断条数。
    pub diagnostic_count: usize,
    /// 审计事件条数。
    pub event_count: usize,
    /// 本快照自校验 BLAKE3 摘要（十六进制）。
    pub self_digest_hex: String,
}

/// 运行时桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nPluralRuleDeltaBridgeError {
    /// 策略配置非法。
    InvalidPolicy(String),
    /// 工作区不匹配。
    WorkspaceMismatch {
        /// 期望工作区。
        expected: String,
        /// 实际工作区。
        actual: String,
    },
    /// 资产层增量补丁错误。
    AssetDelta(I18nPluralRuleDeltaError),
    /// 持久化存储层错误。
    Store(I18nPluralRuleDeltaPatchStoreError),
    /// 双 BLAKE3 完整性校验失败。
    DoubleBlake3IntegrityMismatch {
        /// 失配所在层或字段。
        layer: &'static str,
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
    /// 门禁硬阻断。
    GateBlocked(I18nPluralRuleDeltaGateDecision),
    /// 门禁要求额外审批授权或有效令牌。
    GateApprovalRequired(I18nPluralRuleDeltaGateDecision),
    /// 已处于 PIE 会话中，禁止重复进入。
    PieAlreadyActive,
    /// 当前未处于 PIE 会话中，无法退出。
    PieNotActive,
    /// PIE 会话中策略禁止持久化写盘。
    PiePersistenceBlocked,
    /// 内存回滚栈为空。
    EmptyRollbackStack,
    /// 触发确定性故障注入。
    FaultInjected {
        /// 注入阶段标识。
        stage: &'static str,
        /// 故障原因说明。
        reason: String,
    },
    /// 序列化或反序列化错误。
    CodecError(String),
    /// 运行时快照自校验摘要不匹配。
    SnapshotDigestMismatch {
        /// 期望摘要。
        expected: String,
        /// 实际摘要。
        actual: String,
    },
}

impl fmt::Display for I18nPluralRuleDeltaBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(msg) => write!(f, "invalid runtime policy: {msg}"),
            Self::WorkspaceMismatch { expected, actual } => {
                write!(
                    f,
                    "workspace mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::AssetDelta(err) => write!(f, "asset plural rule delta error: {err}"),
            Self::Store(err) => write!(f, "plural rule delta patch store error: {err}"),
            Self::DoubleBlake3IntegrityMismatch {
                layer,
                expected,
                actual,
            } => write!(
                f,
                "double BLAKE3 integrity mismatch at {layer}: expected {expected}, actual {actual}"
            ),
            Self::GateBlocked(decision) => write!(
                f,
                "plural rule delta gate blocked (policy={}, reasons={})",
                decision.policy.as_str(),
                decision.reasons.join("; ")
            ),
            Self::GateApprovalRequired(decision) => write!(
                f,
                "plural rule delta gate requires approval (policy={}, reasons={})",
                decision.policy.as_str(),
                decision.reasons.join("; ")
            ),
            Self::PieAlreadyActive => write!(f, "PIE session is already active"),
            Self::PieNotActive => write!(f, "PIE session is not active"),
            Self::PiePersistenceBlocked => {
                write!(f, "persistence is blocked during an active PIE session")
            }
            Self::EmptyRollbackStack => write!(f, "runtime rollback stack is empty"),
            Self::FaultInjected { stage, reason } => {
                write!(f, "injected fault at stage {stage}: {reason}")
            }
            Self::CodecError(msg) => write!(f, "runtime snapshot codec error: {msg}"),
            Self::SnapshotDigestMismatch { expected, actual } => {
                write!(
                    f,
                    "runtime snapshot self digest mismatch: expected {expected}, actual {actual}"
                )
            }
        }
    }
}

impl std::error::Error for I18nPluralRuleDeltaBridgeError {}

impl From<I18nPluralRuleDeltaError> for I18nPluralRuleDeltaBridgeError {
    fn from(err: I18nPluralRuleDeltaError) -> Self {
        Self::AssetDelta(err)
    }
}

impl From<I18nPluralRuleDeltaPatchStoreError> for I18nPluralRuleDeltaBridgeError {
    fn from(err: I18nPluralRuleDeltaPatchStoreError) -> Self {
        Self::Store(err)
    }
}

#[derive(Debug, Clone)]
struct RollbackStackEntry {
    tx_id: u64,
    rollback_plan: I18nPluralRuleDeltaRollbackPlan,
    previous_snapshot: I18nPluralRuleSnapshot,
    previous_persisted_sequence: Option<u64>,
    previous_audit_hash: Option<String>,
}

#[derive(Debug, Clone)]
struct PieBaselineState {
    active_snapshot: I18nPluralRuleSnapshot,
    policy: I18nPluralRuleDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_event_id: u64,
    last_persisted_sequence: Option<u64>,
    last_audit_hash: Option<String>,
    rollback_stack: VecDeque<RollbackStackEntry>,
    history: VecDeque<I18nPluralRuleDeltaTxRecord>,
    diagnostics: VecDeque<I18nPluralRuleDeltaRuntimeDiagnostic>,
    events: VecDeque<I18nPluralRuleDeltaRuntimeEvent>,
}

/// 本地化复数规则增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct I18nPluralRuleDeltaPatchRuntimeBridge {
    initial_snapshot: I18nPluralRuleSnapshot,
    active_snapshot: I18nPluralRuleSnapshot,
    policy: I18nPluralRuleDeltaRuntimePolicy,
    logical_tick: u64,
    next_tx_id: u64,
    next_event_id: u64,
    last_persisted_sequence: Option<u64>,
    last_audit_hash: Option<String>,
    rollback_stack: VecDeque<RollbackStackEntry>,
    history: VecDeque<I18nPluralRuleDeltaTxRecord>,
    diagnostics: VecDeque<I18nPluralRuleDeltaRuntimeDiagnostic>,
    events: VecDeque<I18nPluralRuleDeltaRuntimeEvent>,
    pie_baseline: Option<PieBaselineState>,
}

impl I18nPluralRuleDeltaPatchRuntimeBridge {
    /// 以经过结构与 BLAKE3 自校验的初始快照与策略创建桥接器。
    pub fn new(
        initial_snapshot: I18nPluralRuleSnapshot,
        policy: I18nPluralRuleDeltaRuntimePolicy,
    ) -> Result<Self, I18nPluralRuleDeltaBridgeError> {
        policy.validate()?;
        initial_snapshot.validate_structure()?;
        initial_snapshot.verify_self_digest()?;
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
            I18nPluralRuleDeltaEventKind::Initialized,
            None,
            initial_rev,
            initial_rev,
            String::from("plural rule delta runtime bridge initialized"),
        );
        Ok(bridge)
    }

    /// 返回当前策略只读引用。
    pub const fn policy(&self) -> &I18nPluralRuleDeltaRuntimePolicy {
        &self.policy
    }

    /// 校验并更新运行时策略。
    pub fn set_policy(
        &mut self,
        policy: I18nPluralRuleDeltaRuntimePolicy,
    ) -> Result<(), I18nPluralRuleDeltaBridgeError> {
        policy.validate()?;
        self.policy = policy;
        self.trim_bounded_queues();
        Ok(())
    }

    /// 返回初始基线快照。
    pub const fn initial_snapshot(&self) -> &I18nPluralRuleSnapshot {
        &self.initial_snapshot
    }

    /// 返回当前活跃快照。
    pub const fn active_snapshot(&self) -> &I18nPluralRuleSnapshot {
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
    pub const fn history(&self) -> &VecDeque<I18nPluralRuleDeltaTxRecord> {
        &self.history
    }

    /// 运行时诊断队列。
    pub const fn diagnostics(&self) -> &VecDeque<I18nPluralRuleDeltaRuntimeDiagnostic> {
        &self.diagnostics
    }

    /// 运行时事件队列。
    pub const fn events(&self) -> &VecDeque<I18nPluralRuleDeltaRuntimeEvent> {
        &self.events
    }

    /// 基于当前活跃快照对指定区域与计数执行确定性复数分类；未找到区域时回退至 `base_locale`。
    pub fn classify_plural(&self, locale: &str, count: u64) -> Option<PluralRuleCategory> {
        if let Some(rule_set) = self.active_snapshot.plural_rules.get(locale) {
            return Some(rule_set.classify(count));
        }
        self.active_snapshot
            .plural_rules
            .get(&self.active_snapshot.base_locale)
            .map(|rule_set| rule_set.classify(count))
    }

    /// 查询当前活跃快照中指定消息键的占位符格式契约。
    pub fn placeholder_contract(&self, message_key: &str) -> Option<&PlaceholderFormatContract> {
        self.active_snapshot.placeholder_contracts.get(message_key)
    }

    /// 进入 PIE 试玩会话并捕获基线，返回进入前的状态哈希。
    pub fn enter_pie_session(&mut self) -> Result<[u8; 32], I18nPluralRuleDeltaBridgeError> {
        if self.pie_baseline.is_some() {
            return Err(I18nPluralRuleDeltaBridgeError::PieAlreadyActive);
        }
        let pre_hash = self.state_hash();
        self.capture_pie_snapshot();
        let rev = self.active_snapshot.revision;
        self.push_event(
            I18nPluralRuleDeltaEventKind::PieEntered,
            None,
            rev,
            rev,
            String::from("entered PIE session"),
        );
        Ok(pre_hash)
    }

    /// 退出 PIE 试玩会话并位级精确还原基线，返回退出后的状态哈希。
    pub fn exit_pie_session(&mut self) -> Result<[u8; 32], I18nPluralRuleDeltaBridgeError> {
        if self.pie_baseline.is_none() {
            return Err(I18nPluralRuleDeltaBridgeError::PieNotActive);
        }
        self.restore_pie_snapshot();
        Ok(self.state_hash())
    }

    /// 零副作用预检资产层增量补丁（含双 BLAKE3 校验与受保护区门禁评估）。
    pub fn preview_asset_patch(
        &self,
        patch: &I18nPluralRuleDeltaPatch,
        approval_token: Option<&str>,
    ) -> Result<I18nPluralRuleDeltaPreviewOutcome, I18nPluralRuleDeltaBridgeError> {
        verify_asset_patch_double_blake3(patch)?;
        self.ensure_workspace_match(&patch.workspace_id)?;
        let preflight_opts = self.policy.build_preflight_options(approval_token);
        let verification = preflight_i18n_plural_rule_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        );
        let gate = self.evaluate_gate(patch, &verification, None, approval_token);
        Ok(I18nPluralRuleDeltaPreviewOutcome {
            gate,
            patch_digest_hex: hash_to_hex(&patch.patch_digest_blake3),
            payload_digest_hex: hash_to_hex(&patch.payload_digest_blake3),
            target_revision: patch.target_revision,
            target_digest_hex: hash_to_hex(&patch.target_digest_blake3),
            is_noop_replay: verification.is_noop_replay,
            total_changes: patch.stats.total_changes(),
            diagnostic_report: verification.diagnostic_report.clone(),
            verification_report: verification,
        })
    }

    /// 基于目标快照自动规划增量补丁并执行零副作用预检。
    pub fn preview_target_snapshot(
        &self,
        target_snapshot: &I18nPluralRuleSnapshot,
        approval_token: Option<&str>,
    ) -> Result<I18nPluralRuleDeltaPreviewOutcome, I18nPluralRuleDeltaBridgeError> {
        target_snapshot.validate_structure()?;
        target_snapshot.verify_self_digest()?;
        let patch = plan_i18n_plural_rule_delta(&self.active_snapshot, target_snapshot)?;
        self.preview_asset_patch(&patch, approval_token)
    }

    /// 零副作用预检持久化层增量补丁快照（校验双 BLAKE3 内容/审计哈希与基线一致性）。
    pub fn preview_store_snapshot(
        &self,
        store_snapshot: &I18nPluralRuleDeltaPatchSnapshot,
        approval_token: Option<&str>,
    ) -> Result<I18nPluralRuleDeltaPreviewOutcome, I18nPluralRuleDeltaBridgeError> {
        verify_store_snapshot_double_blake3(store_snapshot)?;
        store_snapshot.validate()?;
        self.ensure_workspace_match(&store_snapshot.workspace_id)?;

        let current_baseline = asset_snapshot_to_persist_baseline(&self.active_snapshot)?;
        let current_digest = current_baseline.compute_digest_hex()?;
        if store_snapshot.base_snapshot_blake3_hex != current_digest {
            return Err(
                I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                    layer: "store.base_snapshot_blake3_hex",
                    expected: current_digest,
                    actual: store_snapshot.base_snapshot_blake3_hex.clone(),
                },
            );
        }

        let target_baseline = store_snapshot.apply_to_baseline(
            &current_baseline,
            &I18nPluralRuleDeltaApprovalOptions::allow_all(),
        )?;
        let target_asset = persist_baseline_to_asset_snapshot(&target_baseline)?;
        let patch = plan_i18n_plural_rule_delta(&self.active_snapshot, &target_asset)?;
        let preflight_opts = self.policy.build_preflight_options(approval_token);
        let verification = preflight_i18n_plural_rule_delta_with_options(
            &self.active_snapshot,
            &patch,
            &preflight_opts,
        );
        let gate = self.evaluate_gate(
            &patch,
            &verification,
            Some(store_snapshot.preflight_audit.verdict),
            approval_token,
        );
        Ok(I18nPluralRuleDeltaPreviewOutcome {
            gate,
            patch_digest_hex: hash_to_hex(&patch.patch_digest_blake3),
            payload_digest_hex: hash_to_hex(&patch.payload_digest_blake3),
            target_revision: patch.target_revision,
            target_digest_hex: hash_to_hex(&target_asset.snapshot_digest_blake3),
            is_noop_replay: verification.is_noop_replay,
            total_changes: patch.stats.total_changes(),
            diagnostic_report: verification.diagnostic_report.clone(),
            verification_report: verification,
        })
    }

    /// 从持久化仓加载最新状态，支持 `Strict` 与 `SafeRecover` 两种策略。
    pub fn load_from_store(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        mode: I18nPluralRuleDeltaStoreLoadMode,
    ) -> Result<I18nPluralRuleDeltaStoreLoadOutcome, I18nPluralRuleDeltaBridgeError> {
        let (active_patch_opt, recovered, recovery_source, quarantined_count) = match mode {
            I18nPluralRuleDeltaStoreLoadMode::Strict => {
                let loaded = store.load_active()?;
                (loaded, false, None, 0)
            }
            I18nPluralRuleDeltaStoreLoadMode::SafeRecover => {
                let safe = store.load_active_safe()?;
                let had_recovery = safe.recovery.had_recovery_actions();
                let q_count = safe.recovery.quarantined_files.len();
                (safe.snapshot, had_recovery, safe.source, q_count)
            }
        };

        let Some(active_patch) = active_patch_opt else {
            return Ok(I18nPluralRuleDeltaStoreLoadOutcome {
                mode,
                loaded_patch_id: None,
                loaded_sequence: None,
                loaded_audit_hash: None,
                active_revision: self.active_snapshot.revision,
                active_digest_hex: hash_to_hex(&self.active_snapshot.snapshot_digest_blake3),
                recovered,
                recovery_source,
                quarantined_file_count: quarantined_count,
                replayed_patch_count: 0,
            });
        };

        verify_store_snapshot_double_blake3(&active_patch)?;
        active_patch.validate()?;
        self.ensure_workspace_match(&active_patch.workspace_id)?;

        let current_baseline = asset_snapshot_to_persist_baseline(&self.active_snapshot)?;
        let current_baseline_digest = current_baseline.compute_digest_hex()?;

        let mut replay_opts = I18nPluralRuleDeltaApprovalOptions::allow_all();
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

        next_asset_snapshot.validate_structure()?;
        next_asset_snapshot.verify_self_digest()?;

        let prev_rev = self.active_snapshot.revision;
        let next_rev = next_asset_snapshot.revision;
        let next_digest = hash_to_hex(&next_asset_snapshot.snapshot_digest_blake3);
        self.active_snapshot = next_asset_snapshot;
        self.last_persisted_sequence = Some(active_patch.sequence);
        self.last_audit_hash = Some(active_patch.audit_hash.clone());

        if recovered {
            self.push_diagnostic(
                I18nPluralRuleDeltaDiagnosticSeverity::Warning,
                I18nPluralRuleDeltaRuntimeDiagnosticCode::StoreLoadRecovered,
                active_patch.patch_id.clone(),
                format!(
                    "recovered store state at sequence {} (quarantined={quarantined_count})",
                    active_patch.sequence
                ),
            );
            self.push_event(
                I18nPluralRuleDeltaEventKind::StoreRecovered,
                Some(active_patch.patch_id.clone()),
                prev_rev,
                next_rev,
                format!("safe recovered sequence {}", active_patch.sequence),
            );
        } else {
            self.push_event(
                I18nPluralRuleDeltaEventKind::StoreLoaded,
                Some(active_patch.patch_id.clone()),
                prev_rev,
                next_rev,
                format!("loaded sequence {}", active_patch.sequence),
            );
        }

        Ok(I18nPluralRuleDeltaStoreLoadOutcome {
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
        patch: &I18nPluralRuleDeltaPatch,
        store: Option<&I18nPluralRuleDeltaPatchStore>,
        persist_req: Option<&I18nPluralRuleDeltaPersistRequest>,
        fault: I18nPluralRuleDeltaHotSwapFault,
    ) -> Result<I18nPluralRuleDeltaHotSwapOutcome, I18nPluralRuleDeltaBridgeError> {
        let approval_token = persist_req.and_then(|req| req.approval_token.as_deref());
        let wants_persist = store.is_some() || persist_req.is_some();
        if wants_persist && self.is_pie_active() && self.policy.block_persistence_during_pie {
            self.push_diagnostic(
                I18nPluralRuleDeltaDiagnosticSeverity::Warning,
                I18nPluralRuleDeltaRuntimeDiagnosticCode::PiePersistenceBlocked,
                patch.workspace_id.clone(),
                String::from("persistence blocked during active PIE session"),
            );
            return Err(I18nPluralRuleDeltaBridgeError::PiePersistenceBlocked);
        }

        if let Err(err) = verify_asset_patch_double_blake3(patch) {
            self.push_diagnostic(
                I18nPluralRuleDeltaDiagnosticSeverity::Error,
                I18nPluralRuleDeltaRuntimeDiagnosticCode::DoubleBlake3DigestMismatch,
                patch.workspace_id.clone(),
                err.to_string(),
            );
            return Err(err);
        }
        self.ensure_workspace_match(&patch.workspace_id)?;

        let preflight_opts = self.policy.build_preflight_options(approval_token);
        let verification = preflight_i18n_plural_rule_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        );
        let gate = self.evaluate_gate(patch, &verification, None, approval_token);
        let patch_id_opt = persist_req.map(|r| r.patch_id.clone());

        match gate.verdict {
            I18nPluralRuleDeltaGateVerdict::Blocked => {
                self.record_gate_rejection(&gate, patch_id_opt.as_deref(), patch);
                return Err(I18nPluralRuleDeltaBridgeError::GateBlocked(gate));
            }
            I18nPluralRuleDeltaGateVerdict::ApprovalRequired => {
                self.record_gate_rejection(&gate, patch_id_opt.as_deref(), patch);
                return Err(I18nPluralRuleDeltaBridgeError::GateApprovalRequired(gate));
            }
            I18nPluralRuleDeltaGateVerdict::Allow => {}
        }

        if matches!(fault, I18nPluralRuleDeltaHotSwapFault::FailDuringValidation) {
            return Err(self.record_fault(
                fault.stage_name(),
                patch_id_opt.as_deref(),
                "injected failure during validation stage",
            ));
        }

        let (candidate_snapshot, apply_outcome) = apply_i18n_plural_rule_delta_cloned_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        )?;
        candidate_snapshot.validate_structure()?;
        candidate_snapshot.verify_self_digest()?;

        let rollback_plan = if apply_outcome.was_noop_replay {
            None
        } else {
            Some(build_i18n_plural_rule_rollback_plan(
                &self.active_snapshot,
                &candidate_snapshot,
                patch,
            )?)
        };

        if matches!(fault, I18nPluralRuleDeltaHotSwapFault::FailDuringStaging) {
            return Err(self.record_fault(
                fault.stage_name(),
                patch_id_opt.as_deref(),
                "injected failure during staging stage before atomic swap",
            ));
        }

        let mut prepared_store_snapshot: Option<(
            &I18nPluralRuleDeltaPatchStore,
            I18nPluralRuleDeltaPatchSnapshot,
            I18nPluralRuleDeltaApprovalOptions,
        )> = None;

        if let (Some(target_store), Some(req)) = (store, persist_req) {
            let base_persist = asset_snapshot_to_persist_baseline(&self.active_snapshot)?;
            let target_persist = asset_snapshot_to_persist_baseline(&candidate_snapshot)?;
            let prev_audit_hash = target_store.load_active()?.map(|s| s.audit_hash);
            let store_snap = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
                req.patch_id.clone(),
                req.sequence,
                req.author.clone(),
                req.reason.clone(),
                prev_audit_hash,
                &base_persist,
                &target_persist,
                req.approval_notes.clone(),
            )?;
            verify_store_snapshot_double_blake3(&store_snap)?;
            let store_opts = self
                .policy
                .build_store_approval_options(req.approval_token.as_deref(), false);
            store_snap.check_protected_approval(&store_opts)?;
            prepared_store_snapshot = Some((target_store, store_snap, store_opts));
        } else if store.is_some() != persist_req.is_some() {
            return Err(I18nPluralRuleDeltaBridgeError::InvalidPolicy(String::from(
                "store and persist_req must both be Some or both be None",
            )));
        }

        if matches!(fault, I18nPluralRuleDeltaHotSwapFault::FailDuringAtomicSwap) {
            return Err(self.record_fault(
                fault.stage_name(),
                patch_id_opt.as_deref(),
                "injected failure during atomic swap stage before commit",
            ));
        }

        let store_fault = match fault {
            I18nPluralRuleDeltaHotSwapFault::FailDuringPersist(inner) => inner,
            _ => I18nPluralRuleDeltaPatchFaultInjection::None,
        };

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
        } else if store_fault != I18nPluralRuleDeltaPatchFaultInjection::None {
            return Err(self.record_fault(
                fault.stage_name(),
                patch_id_opt.as_deref(),
                "injected failure during persist/commit stage",
            ));
        }

        let previous_snapshot = self.active_snapshot.clone();
        let previous_revision = previous_snapshot.revision;
        let previous_digest_hex = hash_to_hex(&previous_snapshot.snapshot_digest_blake3);
        let active_revision = candidate_snapshot.revision;
        let active_digest_hex = hash_to_hex(&candidate_snapshot.snapshot_digest_blake3);
        let patch_digest_hex = hash_to_hex(&patch.patch_digest_blake3);

        let tx_id = self.allocate_tx_id();
        let status = if apply_outcome.was_noop_replay {
            I18nPluralRuleDeltaTxStatus::IdempotentNoop
        } else {
            I18nPluralRuleDeltaTxStatus::Committed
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

        self.push_history(I18nPluralRuleDeltaTxRecord {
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

        let event_kind = if apply_outcome.was_noop_replay {
            I18nPluralRuleDeltaEventKind::PatchIdempotentNoop
        } else {
            I18nPluralRuleDeltaEventKind::PatchCommitted
        };
        self.push_event(
            event_kind,
            patch_id_opt,
            previous_revision,
            active_revision,
            format!(
                "tx#{tx_id} {} (changes={}, persisted={persisted})",
                status.as_str(),
                patch.stats.total_changes()
            ),
        );

        Ok(I18nPluralRuleDeltaHotSwapOutcome {
            tx_id,
            status,
            gate,
            previous_revision,
            active_revision,
            previous_digest_hex,
            active_digest_hex,
            patch_digest_hex,
            tx_digest_hex,
            persisted,
            persisted_sequence,
            persisted_audit_hash,
            total_changes: patch.stats.total_changes(),
        })
    }

    /// 自动计算当前活跃态到目标快照的增量补丁并执行热切换。
    pub fn hot_swap_to_target_snapshot(
        &mut self,
        target_snapshot: &I18nPluralRuleSnapshot,
        store: Option<&I18nPluralRuleDeltaPatchStore>,
        persist_req: Option<&I18nPluralRuleDeltaPersistRequest>,
        fault: I18nPluralRuleDeltaHotSwapFault,
    ) -> Result<I18nPluralRuleDeltaHotSwapOutcome, I18nPluralRuleDeltaBridgeError> {
        target_snapshot.validate_structure()?;
        target_snapshot.verify_self_digest()?;
        let patch = plan_i18n_plural_rule_delta(&self.active_snapshot, target_snapshot)?;
        self.apply_asset_patch(&patch, store, persist_req, fault)
    }

    /// 将已校验的持久化层补丁快照热切换到内存运行态（不重复写盘）。
    pub fn apply_store_snapshot(
        &mut self,
        store_snapshot: &I18nPluralRuleDeltaPatchSnapshot,
        approval_token: Option<&str>,
        fault: I18nPluralRuleDeltaHotSwapFault,
    ) -> Result<I18nPluralRuleDeltaHotSwapOutcome, I18nPluralRuleDeltaBridgeError> {
        verify_store_snapshot_double_blake3(store_snapshot)?;
        store_snapshot.validate()?;
        self.ensure_workspace_match(&store_snapshot.workspace_id)?;

        let current_baseline = asset_snapshot_to_persist_baseline(&self.active_snapshot)?;
        let current_digest = current_baseline.compute_digest_hex()?;
        if store_snapshot.base_snapshot_blake3_hex != current_digest {
            return Err(
                I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                    layer: "store.base_snapshot_blake3_hex",
                    expected: current_digest,
                    actual: store_snapshot.base_snapshot_blake3_hex.clone(),
                },
            );
        }

        let target_baseline = store_snapshot.apply_to_baseline(
            &current_baseline,
            &I18nPluralRuleDeltaApprovalOptions::allow_all(),
        )?;
        let target_asset = persist_baseline_to_asset_snapshot(&target_baseline)?;
        let patch = plan_i18n_plural_rule_delta(&self.active_snapshot, &target_asset)?;

        let dummy_req = approval_token.map(|tok| {
            I18nPluralRuleDeltaPersistRequest::new(
                store_snapshot.patch_id.clone(),
                store_snapshot.sequence,
                store_snapshot.author.clone(),
                store_snapshot.reason.clone(),
            )
            .with_approval_token(tok)
        });
        let outcome = self.apply_asset_patch_in_memory(
            &patch,
            Some(store_snapshot.patch_id.as_str()),
            Some(store_snapshot.preflight_audit.verdict),
            dummy_req.as_ref().and_then(|r| r.approval_token.as_deref()),
            fault,
        )?;
        self.last_persisted_sequence = Some(store_snapshot.sequence);
        self.last_audit_hash = Some(store_snapshot.audit_hash.clone());
        Ok(outcome)
    }

    /// 原子回滚最近一次内存热切换事务。
    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<I18nPluralRuleDeltaRollbackOutcome, I18nPluralRuleDeltaBridgeError> {
        let Some(entry) = self.rollback_stack.pop_back() else {
            return Err(I18nPluralRuleDeltaBridgeError::EmptyRollbackStack);
        };

        let (restored, _outcome) = apply_i18n_plural_rule_delta_rollback_cloned(
            &self.active_snapshot,
            &entry.rollback_plan,
        )?;
        restored.validate_structure()?;
        restored.verify_self_digest()?;

        if restored.snapshot_digest_blake3 != entry.previous_snapshot.snapshot_digest_blake3 {
            let expected = hash_to_hex(&entry.previous_snapshot.snapshot_digest_blake3);
            let actual = hash_to_hex(&restored.snapshot_digest_blake3);
            self.rollback_stack.push_back(entry);
            return Err(
                I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                    layer: "rollback.restored_snapshot_digest",
                    expected,
                    actual,
                },
            );
        }

        let from_revision = self.active_snapshot.revision;
        let from_digest_hex = hash_to_hex(&self.active_snapshot.snapshot_digest_blake3);
        let restored_revision = restored.revision;
        let restored_digest_hex = hash_to_hex(&restored.snapshot_digest_blake3);
        let patch_digest_hex = hash_to_hex(&entry.rollback_plan.rollback_digest_blake3);

        self.active_snapshot = restored;
        self.last_persisted_sequence = entry.previous_persisted_sequence;
        self.last_audit_hash = entry.previous_audit_hash;

        let tx_id = self.allocate_tx_id();
        let tx_digest_hex = compute_tx_digest_hex(
            tx_id,
            self.logical_tick,
            I18nPluralRuleDeltaTxStatus::RolledBack,
            from_revision,
            restored_revision,
            &from_digest_hex,
            &restored_digest_hex,
            &patch_digest_hex,
            self.last_persisted_sequence,
        );

        self.push_history(I18nPluralRuleDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status: I18nPluralRuleDeltaTxStatus::RolledBack,
            patch_id: Some(format!("rollback-tx-{}", entry.tx_id)),
            from_revision,
            to_revision: restored_revision,
            from_digest_hex: from_digest_hex.clone(),
            to_digest_hex: restored_digest_hex.clone(),
            patch_digest_hex,
            persisted_sequence: self.last_persisted_sequence,
            tx_digest_hex,
        });
        self.push_diagnostic(
            I18nPluralRuleDeltaDiagnosticSeverity::Info,
            I18nPluralRuleDeltaRuntimeDiagnosticCode::RollbackExecuted,
            format!("tx#{}", entry.tx_id),
            format!("rolled back revision {from_revision} -> {restored_revision}"),
        );
        self.push_event(
            I18nPluralRuleDeltaEventKind::RolledBack,
            Some(format!("rollback-tx-{}", entry.tx_id)),
            from_revision,
            restored_revision,
            format!("rolled back tx#{}", entry.tx_id),
        );

        Ok(I18nPluralRuleDeltaRollbackOutcome {
            tx_id,
            from_revision,
            restored_revision,
            from_digest_hex,
            restored_digest_hex,
            persisted_rollback_sequence: None,
            persisted_audit_hash: None,
        })
    }

    /// 将持久化仓与运行时状态同步回滚到指定历史序列号。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        approval_token: Option<&str>,
    ) -> Result<I18nPluralRuleDeltaRollbackOutcome, I18nPluralRuleDeltaBridgeError> {
        if self.is_pie_active() && self.policy.block_persistence_during_pie {
            self.push_diagnostic(
                I18nPluralRuleDeltaDiagnosticSeverity::Warning,
                I18nPluralRuleDeltaRuntimeDiagnosticCode::PiePersistenceBlocked,
                format!("seq:{target_sequence}"),
                String::from("store rollback blocked during active PIE session"),
            );
            return Err(I18nPluralRuleDeltaBridgeError::PiePersistenceBlocked);
        }

        let initial_base = asset_snapshot_to_persist_baseline(&self.initial_snapshot)?;
        let mut replay_opts = I18nPluralRuleDeltaApprovalOptions::allow_all();
        replay_opts.allow_revision_regression = true;
        replay_opts.allow_noop_patch = true;
        let replayed = store.replay_history_onto_baseline(
            &initial_base,
            Some(target_sequence),
            &replay_opts,
        )?;
        let restored_asset = persist_baseline_to_asset_snapshot(&replayed.resulting_snapshot)?;

        let store_opts = self
            .policy
            .build_store_approval_options(approval_token, true);
        let rollback_report = store.rollback_to_sequence_with_options(
            target_sequence,
            rollback_patch_id,
            author,
            reason,
            &store_opts,
        )?;

        let from_revision = self.active_snapshot.revision;
        let from_digest_hex = hash_to_hex(&self.active_snapshot.snapshot_digest_blake3);
        let restored_revision = restored_asset.revision;
        let restored_digest_hex = hash_to_hex(&restored_asset.snapshot_digest_blake3);

        self.active_snapshot = restored_asset;
        self.last_persisted_sequence = Some(rollback_report.new_sequence);
        self.last_audit_hash = Some(rollback_report.snapshot.audit_hash.clone());
        self.rollback_stack.clear();

        let tx_id = self.allocate_tx_id();
        let tx_digest_hex = compute_tx_digest_hex(
            tx_id,
            self.logical_tick,
            I18nPluralRuleDeltaTxStatus::RolledBack,
            from_revision,
            restored_revision,
            &from_digest_hex,
            &restored_digest_hex,
            &rollback_report.snapshot.content_blake3_hex,
            Some(rollback_report.new_sequence),
        );
        self.push_history(I18nPluralRuleDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status: I18nPluralRuleDeltaTxStatus::RolledBack,
            patch_id: Some(rollback_report.snapshot.patch_id.clone()),
            from_revision,
            to_revision: restored_revision,
            from_digest_hex: from_digest_hex.clone(),
            to_digest_hex: restored_digest_hex.clone(),
            patch_digest_hex: rollback_report.snapshot.content_blake3_hex.clone(),
            persisted_sequence: Some(rollback_report.new_sequence),
            tx_digest_hex,
        });
        self.push_event(
            I18nPluralRuleDeltaEventKind::RolledBack,
            Some(rollback_report.snapshot.patch_id),
            from_revision,
            restored_revision,
            format!("store rolled back to sequence {target_sequence}"),
        );

        Ok(I18nPluralRuleDeltaRollbackOutcome {
            tx_id,
            from_revision,
            restored_revision,
            from_digest_hex,
            restored_digest_hex,
            persisted_rollback_sequence: Some(rollback_report.new_sequence),
            persisted_audit_hash: Some(rollback_report.snapshot.audit_hash),
        })
    }

    /// 按历史补丁 ID 同步回滚持久化仓与运行时状态。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        approval_token: Option<&str>,
    ) -> Result<I18nPluralRuleDeltaRollbackOutcome, I18nPluralRuleDeltaBridgeError> {
        let summaries = store.list_history()?;
        let found = summaries
            .into_iter()
            .find(|s| s.patch_id == target_patch_id)
            .ok_or_else(|| I18nPluralRuleDeltaPatchStoreError::NotFound {
                target: format!("history patch_id {target_patch_id:?}"),
            })?;
        self.rollback_to_store_sequence(
            store,
            found.sequence,
            rollback_patch_id,
            author,
            reason,
            approval_token,
        )
    }

    /// 从初始基线按序重放持久化仓历史补丁，直至指定序列号（或最新）。
    pub fn replay_store_history(
        &mut self,
        store: &I18nPluralRuleDeltaPatchStore,
        up_to_sequence: Option<u64>,
    ) -> Result<I18nPluralRuleDeltaReplayOutcome, I18nPluralRuleDeltaBridgeError> {
        store.verify_audit_chain()?;
        let initial_base = asset_snapshot_to_persist_baseline(&self.initial_snapshot)?;
        let mut replay_opts = I18nPluralRuleDeltaApprovalOptions::allow_all();
        replay_opts.allow_revision_regression = true;
        replay_opts.allow_noop_patch = true;
        let report =
            store.replay_history_onto_baseline(&initial_base, up_to_sequence, &replay_opts)?;
        let next_asset = persist_baseline_to_asset_snapshot(&report.resulting_snapshot)?;

        let prev_rev = self.active_snapshot.revision;
        let next_rev = next_asset.revision;
        let active_digest_hex = hash_to_hex(&next_asset.snapshot_digest_blake3);

        self.active_snapshot = next_asset;
        self.last_persisted_sequence = report.applied_sequences.last().copied();
        self.last_audit_hash = Some(report.head_audit_hash.clone());
        self.rollback_stack.clear();

        self.push_event(
            I18nPluralRuleDeltaEventKind::StoreHistoryReplayed,
            report.applied_patch_ids.last().cloned(),
            prev_rev,
            next_rev,
            format!("replayed {} patches", report.applied_sequences.len()),
        );

        Ok(I18nPluralRuleDeltaReplayOutcome {
            initial_revision: report.initial_revision,
            final_revision: report.final_revision,
            applied_sequences: report.applied_sequences,
            applied_patch_ids: report.applied_patch_ids,
            head_audit_hash: report.head_audit_hash,
            active_digest_hex,
        })
    }

    /// 返回当前桥接器状态摘要。
    pub fn status_summary(&self) -> I18nPluralRuleDeltaStatusSummary {
        let audit = self.active_snapshot.audit_summary();
        I18nPluralRuleDeltaStatusSummary {
            workspace_id: self.active_snapshot.workspace_id.clone(),
            logical_tick: self.logical_tick,
            active_revision: self.active_snapshot.revision,
            base_locale: self.active_snapshot.base_locale.clone(),
            active_digest_hex: hash_to_hex(&self.active_snapshot.snapshot_digest_blake3),
            state_hash_hex: hash_to_hex(&self.state_hash()),
            pie_active: self.is_pie_active(),
            rollback_depth: self.rollback_stack.len(),
            last_persisted_sequence: self.last_persisted_sequence,
            last_audit_hash: self.last_audit_hash.clone(),
            locale_count: audit.locale_count as usize,
            protected_locale_count: audit.protected_locale_count as usize,
            contract_count: audit.contract_count as usize,
            protected_contract_count: audit.protected_contract_count as usize,
            protected_prefix_count: audit.protected_prefix_count as usize,
            history_len: self.history.len(),
            diagnostic_count: self.diagnostics.len(),
            event_count: self.events.len(),
        }
    }

    /// 捕获自校验运行时确定性快照。
    pub fn capture_runtime_snapshot(&self) -> I18nPluralRuleDeltaRuntimeSnapshot {
        let configured_locales: BTreeSet<String> =
            self.active_snapshot.plural_rules.keys().cloned().collect();
        let mut snap = I18nPluralRuleDeltaRuntimeSnapshot {
            schema_version: I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION,
            workspace_id: self.active_snapshot.workspace_id.clone(),
            logical_tick: self.logical_tick,
            active_revision: self.active_snapshot.revision,
            base_locale: self.active_snapshot.base_locale.clone(),
            active_digest_hex: hash_to_hex(&self.active_snapshot.snapshot_digest_blake3),
            state_hash_hex: hash_to_hex(&self.state_hash()),
            pie_active: self.is_pie_active(),
            rollback_depth: self.rollback_stack.len(),
            last_persisted_sequence: self.last_persisted_sequence,
            last_audit_hash: self.last_audit_hash.clone(),
            next_tx_id: self.next_tx_id,
            next_event_id: self.next_event_id,
            locale_count: self.active_snapshot.plural_rules.len(),
            contract_count: self.active_snapshot.placeholder_contracts.len(),
            protected_key_prefixes: self.active_snapshot.protected_key_prefixes.clone(),
            configured_locales,
            history_len: self.history.len(),
            diagnostic_count: self.diagnostics.len(),
            event_count: self.events.len(),
            self_digest_hex: String::new(),
        };
        snap.self_digest_hex = snap.compute_self_digest_hex();
        snap
    }

    fn apply_asset_patch_in_memory(
        &mut self,
        patch: &I18nPluralRuleDeltaPatch,
        patch_id: Option<&str>,
        store_verdict: Option<I18nPluralRuleDeltaPreflightVerdict>,
        approval_token: Option<&str>,
        fault: I18nPluralRuleDeltaHotSwapFault,
    ) -> Result<I18nPluralRuleDeltaHotSwapOutcome, I18nPluralRuleDeltaBridgeError> {
        verify_asset_patch_double_blake3(patch)?;
        self.ensure_workspace_match(&patch.workspace_id)?;

        let preflight_opts = self.policy.build_preflight_options(approval_token);
        let verification = preflight_i18n_plural_rule_delta_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        );
        let gate = self.evaluate_gate(patch, &verification, store_verdict, approval_token);
        match gate.verdict {
            I18nPluralRuleDeltaGateVerdict::Blocked => {
                self.record_gate_rejection(&gate, patch_id, patch);
                return Err(I18nPluralRuleDeltaBridgeError::GateBlocked(gate));
            }
            I18nPluralRuleDeltaGateVerdict::ApprovalRequired => {
                self.record_gate_rejection(&gate, patch_id, patch);
                return Err(I18nPluralRuleDeltaBridgeError::GateApprovalRequired(gate));
            }
            I18nPluralRuleDeltaGateVerdict::Allow => {}
        }

        if matches!(fault, I18nPluralRuleDeltaHotSwapFault::FailDuringValidation) {
            return Err(self.record_fault(
                fault.stage_name(),
                patch_id,
                "injected failure during validation stage",
            ));
        }

        let (candidate_snapshot, apply_outcome) = apply_i18n_plural_rule_delta_cloned_with_options(
            &self.active_snapshot,
            patch,
            &preflight_opts,
        )?;
        candidate_snapshot.validate_structure()?;
        candidate_snapshot.verify_self_digest()?;

        let rollback_plan = if apply_outcome.was_noop_replay {
            None
        } else {
            Some(build_i18n_plural_rule_rollback_plan(
                &self.active_snapshot,
                &candidate_snapshot,
                patch,
            )?)
        };

        if matches!(fault, I18nPluralRuleDeltaHotSwapFault::FailDuringStaging) {
            return Err(self.record_fault(
                fault.stage_name(),
                patch_id,
                "injected failure during staging stage",
            ));
        }
        if matches!(fault, I18nPluralRuleDeltaHotSwapFault::FailDuringAtomicSwap) {
            return Err(self.record_fault(
                fault.stage_name(),
                patch_id,
                "injected failure during atomic swap stage",
            ));
        }
        if matches!(
            fault,
            I18nPluralRuleDeltaHotSwapFault::FailDuringPersist(inner)
                if inner != I18nPluralRuleDeltaPatchFaultInjection::None
        ) {
            return Err(self.record_fault(
                fault.stage_name(),
                patch_id,
                "injected failure during persist/commit stage",
            ));
        }

        let previous_snapshot = self.active_snapshot.clone();
        let previous_revision = previous_snapshot.revision;
        let previous_digest_hex = hash_to_hex(&previous_snapshot.snapshot_digest_blake3);
        let active_revision = candidate_snapshot.revision;
        let active_digest_hex = hash_to_hex(&candidate_snapshot.snapshot_digest_blake3);
        let patch_digest_hex = hash_to_hex(&patch.patch_digest_blake3);

        let tx_id = self.allocate_tx_id();
        let status = if apply_outcome.was_noop_replay {
            I18nPluralRuleDeltaTxStatus::IdempotentNoop
        } else {
            I18nPluralRuleDeltaTxStatus::Committed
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
            self.last_persisted_sequence,
        );

        self.push_history(I18nPluralRuleDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status,
            patch_id: patch_id.map(String::from),
            from_revision: previous_revision,
            to_revision: active_revision,
            from_digest_hex: previous_digest_hex.clone(),
            to_digest_hex: active_digest_hex.clone(),
            patch_digest_hex: patch_digest_hex.clone(),
            persisted_sequence: self.last_persisted_sequence,
            tx_digest_hex: tx_digest_hex.clone(),
        });
        let event_kind = if apply_outcome.was_noop_replay {
            I18nPluralRuleDeltaEventKind::PatchIdempotentNoop
        } else {
            I18nPluralRuleDeltaEventKind::PatchCommitted
        };
        self.push_event(
            event_kind,
            patch_id.map(String::from),
            previous_revision,
            active_revision,
            format!("in-memory tx#{tx_id} {}", status.as_str()),
        );

        Ok(I18nPluralRuleDeltaHotSwapOutcome {
            tx_id,
            status,
            gate,
            previous_revision,
            active_revision,
            previous_digest_hex,
            active_digest_hex,
            patch_digest_hex,
            tx_digest_hex,
            persisted: false,
            persisted_sequence: self.last_persisted_sequence,
            persisted_audit_hash: self.last_audit_hash.clone(),
            total_changes: patch.stats.total_changes(),
        })
    }

    fn ensure_workspace_match(
        &self,
        workspace_id: &str,
    ) -> Result<(), I18nPluralRuleDeltaBridgeError> {
        if workspace_id != self.active_snapshot.workspace_id {
            return Err(I18nPluralRuleDeltaBridgeError::WorkspaceMismatch {
                expected: self.active_snapshot.workspace_id.clone(),
                actual: workspace_id.to_owned(),
            });
        }
        Ok(())
    }

    fn evaluate_gate(
        &self,
        patch: &I18nPluralRuleDeltaPatch,
        verification: &I18nPluralRuleDeltaVerificationReport,
        store_verdict: Option<I18nPluralRuleDeltaPreflightVerdict>,
        approval_token: Option<&str>,
    ) -> I18nPluralRuleDeltaGateDecision {
        let touches_base_locale = patch.base_locale_delta.is_some();
        let touches_protected_prefix = !patch.protected_prefix_deltas.is_empty();

        let mut touched_protected_locales = BTreeSet::new();
        for delta in &patch.locale_rule_deltas {
            let prev_protected = self.active_snapshot.is_locale_protected(&delta.locale);
            let next_protected = delta.next.as_ref().is_some_and(|rule| {
                rule.protected || rule.locale == self.active_snapshot.base_locale
            });
            if prev_protected || next_protected {
                touched_protected_locales.insert(delta.locale.clone());
            }
        }

        let mut touched_protected_keys = BTreeSet::new();
        for delta in &patch.placeholder_contract_deltas {
            let prev_protected = self.active_snapshot.is_key_protected(&delta.message_key);
            let next_protected = delta.next.as_ref().is_some_and(|c| {
                c.protected || self.active_snapshot.is_key_protected(&c.message_key)
            });
            if prev_protected || next_protected {
                touched_protected_keys.insert(delta.message_key.clone());
            }
        }

        let mut reasons = Vec::new();
        let mut verdict = I18nPluralRuleDeltaGateVerdict::Allow;

        let token_valid = match approval_token {
            Some(tok) => {
                if validate_plural_approval_token(tok).is_err() {
                    reasons.push(String::from("approval_token format is invalid"));
                    false
                } else if let Some(required) = &self.policy.required_approval_token {
                    if tok == required {
                        true
                    } else {
                        reasons.push(String::from(
                            "approval_token does not match policy required_approval_token",
                        ));
                        false
                    }
                } else {
                    true
                }
            }
            None => false,
        };

        let mut has_hard_error = false;
        let mut has_approval_error = false;
        for diag in &verification.diagnostic_report.diagnostics {
            if diag.severity
                == unbound_engine_assets::i18n_plural_rule_delta_patch::I18nPluralRuleDeltaDiagnosticSeverity::Error
            {
                match diag.code {
                    I18nPluralRuleDeltaDiagnosticCode::ProtectedBaseLocaleViolation
                    | I18nPluralRuleDeltaDiagnosticCode::ProtectedLocaleViolation
                    | I18nPluralRuleDeltaDiagnosticCode::ProtectedContractViolation
                    | I18nPluralRuleDeltaDiagnosticCode::ProtectedPrefixViolation
                    | I18nPluralRuleDeltaDiagnosticCode::ApprovalTokenInvalid => {
                        has_approval_error = true;
                        reasons.push(format!("{}: {}", diag.code.as_str(), diag.message));
                    }
                    _ => {
                        has_hard_error = true;
                        reasons.push(format!("{}: {}", diag.code.as_str(), diag.message));
                    }
                }
            }
        }

        if has_hard_error {
            verdict = I18nPluralRuleDeltaGateVerdict::Blocked;
        }

        if let Some(sv) = store_verdict {
            match sv {
                I18nPluralRuleDeltaPreflightVerdict::Blocked => {
                    verdict = I18nPluralRuleDeltaGateVerdict::Blocked;
                    reasons.push(String::from("store preflight audit verdict is Blocked"));
                }
                I18nPluralRuleDeltaPreflightVerdict::Warning
                    if self.policy.audit_gate_policy
                        == I18nPluralRuleDeltaAuditGatePolicy::StrictApprovedOnly =>
                {
                    verdict = I18nPluralRuleDeltaGateVerdict::Blocked;
                    reasons.push(String::from(
                        "StrictApprovedOnly forbids store preflight audit Warning verdict",
                    ));
                }
                I18nPluralRuleDeltaPreflightVerdict::Warning
                    if self.policy.audit_gate_policy
                        != I18nPluralRuleDeltaAuditGatePolicy::AllowAllValidated
                        && verdict != I18nPluralRuleDeltaGateVerdict::Blocked
                        && !token_valid =>
                {
                    verdict = I18nPluralRuleDeltaGateVerdict::ApprovalRequired;
                    reasons.push(String::from(
                        "store preflight audit warning requires valid approval_token",
                    ));
                }
                _ => {}
            }
        }

        let any_protected_touch = touches_base_locale
            || touches_protected_prefix
            || !touched_protected_locales.is_empty()
            || !touched_protected_keys.is_empty();

        match self.policy.audit_gate_policy {
            I18nPluralRuleDeltaAuditGatePolicy::StrictApprovedOnly => {
                if any_protected_touch {
                    verdict = I18nPluralRuleDeltaGateVerdict::Blocked;
                    reasons.push(String::from(
                        "StrictApprovedOnly forbids base_locale, protected prefix, or protected entry mutation",
                    ));
                } else if verification.warning_count > 0
                    && verdict == I18nPluralRuleDeltaGateVerdict::Allow
                {
                    verdict = I18nPluralRuleDeltaGateVerdict::Blocked;
                    reasons.push(format!(
                        "StrictApprovedOnly forbids preflight warnings (count={})",
                        verification.warning_count
                    ));
                }
            }
            I18nPluralRuleDeltaAuditGatePolicy::AllowWarningWithPolicy => {
                if verdict != I18nPluralRuleDeltaGateVerdict::Blocked {
                    if touches_base_locale
                        && (!self.policy.allow_base_locale_mutation || !token_valid)
                    {
                        verdict = I18nPluralRuleDeltaGateVerdict::ApprovalRequired;
                        reasons.push(String::from(
                            "base_locale mutation requires allow_base_locale_mutation and valid approval_token",
                        ));
                    }
                    if touches_protected_prefix
                        && (!self.policy.allow_protected_prefix_mutation || !token_valid)
                    {
                        verdict = I18nPluralRuleDeltaGateVerdict::ApprovalRequired;
                        reasons.push(String::from(
                            "protected_key_prefixes mutation requires allow_protected_prefix_mutation and valid approval_token",
                        ));
                    }
                    for locale in &touched_protected_locales {
                        let approved = token_valid
                            && (self.policy.allow_base_locale_mutation
                                || self.policy.approved_protected_locales.contains(locale));
                        if !approved {
                            verdict = I18nPluralRuleDeltaGateVerdict::ApprovalRequired;
                            reasons.push(format!(
                                "protected locale {locale:?} mutation requires policy approval and valid approval_token"
                            ));
                        }
                    }
                    for key in &touched_protected_keys {
                        let approved = token_valid
                            && (self.policy.allow_protected_prefix_mutation
                                || self.policy.approved_protected_keys.contains(key));
                        if !approved {
                            verdict = I18nPluralRuleDeltaGateVerdict::ApprovalRequired;
                            reasons.push(format!(
                                "protected contract key {key:?} mutation requires policy approval and valid approval_token"
                            ));
                        }
                    }
                    if has_approval_error && verdict == I18nPluralRuleDeltaGateVerdict::Allow {
                        verdict = I18nPluralRuleDeltaGateVerdict::ApprovalRequired;
                    }
                }
            }
            I18nPluralRuleDeltaAuditGatePolicy::AllowAllValidated => {}
        }

        I18nPluralRuleDeltaGateDecision {
            verdict,
            policy: self.policy.audit_gate_policy,
            preflight_passed: verification.verified,
            store_verdict,
            touches_base_locale,
            touches_protected_prefix,
            touched_protected_locales,
            touched_protected_keys,
            error_count: verification.error_count as usize,
            warning_count: verification.warning_count as usize,
            reasons,
        }
    }

    fn record_gate_rejection(
        &mut self,
        gate: &I18nPluralRuleDeltaGateDecision,
        patch_id: Option<&str>,
        patch: &I18nPluralRuleDeltaPatch,
    ) {
        let code = if gate.touches_base_locale {
            I18nPluralRuleDeltaRuntimeDiagnosticCode::ProtectedBaseLocaleMutationBlocked
        } else if gate.touches_protected_prefix {
            I18nPluralRuleDeltaRuntimeDiagnosticCode::ProtectedPrefixMutationBlocked
        } else if !gate.touched_protected_locales.is_empty() {
            I18nPluralRuleDeltaRuntimeDiagnosticCode::ProtectedLocaleMutationBlocked
        } else if !gate.touched_protected_keys.is_empty() {
            I18nPluralRuleDeltaRuntimeDiagnosticCode::ProtectedContractMutationBlocked
        } else if gate.store_verdict.is_some() {
            I18nPluralRuleDeltaRuntimeDiagnosticCode::StoreAuditBlocked
        } else {
            I18nPluralRuleDeltaRuntimeDiagnosticCode::PreflightDiagnosticError
        };

        let rev = self.active_snapshot.revision;
        let active_digest = hash_to_hex(&self.active_snapshot.snapshot_digest_blake3);
        let patch_digest = hash_to_hex(&patch.patch_digest_blake3);
        let subject = patch_id
            .map(String::from)
            .unwrap_or_else(|| patch.workspace_id.clone());
        let msg = if gate.reasons.is_empty() {
            format!("gate verdict {}", gate.verdict.as_str())
        } else {
            gate.reasons.join("; ")
        };

        self.push_diagnostic(
            I18nPluralRuleDeltaDiagnosticSeverity::Error,
            code,
            subject,
            msg.clone(),
        );

        let tx_id = self.allocate_tx_id();
        let tx_digest_hex = compute_tx_digest_hex(
            tx_id,
            self.logical_tick,
            I18nPluralRuleDeltaTxStatus::Rejected,
            rev,
            rev,
            &active_digest,
            &active_digest,
            &patch_digest,
            self.last_persisted_sequence,
        );
        self.push_history(I18nPluralRuleDeltaTxRecord {
            tx_id,
            logical_tick: self.logical_tick,
            status: I18nPluralRuleDeltaTxStatus::Rejected,
            patch_id: patch_id.map(String::from),
            from_revision: rev,
            to_revision: rev,
            from_digest_hex: active_digest.clone(),
            to_digest_hex: active_digest,
            patch_digest_hex: patch_digest,
            persisted_sequence: self.last_persisted_sequence,
            tx_digest_hex,
        });
        self.push_event(
            I18nPluralRuleDeltaEventKind::PatchRejected,
            patch_id.map(String::from),
            rev,
            rev,
            msg,
        );
    }

    fn record_fault(
        &mut self,
        stage: &'static str,
        patch_id: Option<&str>,
        reason: &str,
    ) -> I18nPluralRuleDeltaBridgeError {
        let rev = self.active_snapshot.revision;
        self.push_diagnostic(
            I18nPluralRuleDeltaDiagnosticSeverity::Warning,
            I18nPluralRuleDeltaRuntimeDiagnosticCode::FaultInjected,
            patch_id
                .map(String::from)
                .unwrap_or_else(|| String::from(stage)),
            format!("{stage}: {reason}"),
        );
        self.push_event(
            I18nPluralRuleDeltaEventKind::FaultInjected,
            patch_id.map(String::from),
            rev,
            rev,
            format!("{stage}: {reason}"),
        );
        I18nPluralRuleDeltaBridgeError::FaultInjected {
            stage,
            reason: reason.to_owned(),
        }
    }

    fn allocate_tx_id(&mut self) -> u64 {
        let id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        id
    }

    fn push_rollback_entry(&mut self, entry: RollbackStackEntry) {
        self.rollback_stack.push_back(entry);
        while self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            self.rollback_stack.pop_front();
        }
    }

    fn push_history(&mut self, record: I18nPluralRuleDeltaTxRecord) {
        self.history.push_back(record);
        while self.history.len() > self.policy.max_history_len {
            self.history.pop_front();
        }
    }

    fn push_diagnostic(
        &mut self,
        severity: I18nPluralRuleDeltaDiagnosticSeverity,
        code: I18nPluralRuleDeltaRuntimeDiagnosticCode,
        subject: String,
        message: String,
    ) {
        self.diagnostics
            .push_back(I18nPluralRuleDeltaRuntimeDiagnostic {
                logical_tick: self.logical_tick,
                severity,
                code,
                subject,
                message,
            });
        while self.diagnostics.len() > self.policy.max_diagnostics_len {
            self.diagnostics.pop_front();
        }
    }

    fn push_event(
        &mut self,
        kind: I18nPluralRuleDeltaEventKind,
        patch_id: Option<String>,
        from_revision: u64,
        to_revision: u64,
        detail: String,
    ) {
        let event_id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        self.events.push_back(I18nPluralRuleDeltaRuntimeEvent {
            event_id,
            logical_tick: self.logical_tick,
            kind,
            patch_id,
            from_revision,
            to_revision,
            detail,
        });
        while self.events.len() > self.policy.max_events_len {
            self.events.pop_front();
        }
    }

    fn trim_bounded_queues(&mut self) {
        while self.history.len() > self.policy.max_history_len {
            self.history.pop_front();
        }
        while self.diagnostics.len() > self.policy.max_diagnostics_len {
            self.diagnostics.pop_front();
        }
        while self.events.len() > self.policy.max_events_len {
            self.events.pop_front();
        }
        while self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            self.rollback_stack.pop_front();
        }
    }
}

impl PieParticipant for I18nPluralRuleDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        I18N_PLURAL_RULE_DELTA_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_baseline = Some(PieBaselineState {
            active_snapshot: self.active_snapshot.clone(),
            policy: self.policy.clone(),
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
        self.events.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(baseline) = self.pie_baseline.take() {
            self.active_snapshot = baseline.active_snapshot;
            self.policy = baseline.policy;
            self.logical_tick = baseline.logical_tick;
            self.next_tx_id = baseline.next_tx_id;
            self.next_event_id = baseline.next_event_id;
            self.last_persisted_sequence = baseline.last_persisted_sequence;
            self.last_audit_hash = baseline.last_audit_hash;
            self.rollback_stack = baseline.rollback_stack;
            self.history = baseline.history;
            self.diagnostics = baseline.diagnostics;
            self.events = baseline.events;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.write_bytes(I18N_PLURAL_RULE_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        h.write_u32(I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION);
        h.write_str(&self.active_snapshot.workspace_id);
        h.write_u64(self.active_snapshot.revision);
        h.write_str(&self.active_snapshot.base_locale);
        h.write_bytes(&self.active_snapshot.snapshot_digest_blake3);
        h.write_u64(self.logical_tick);
        h.write_u64(self.next_tx_id);
        h.write_u64(self.next_event_id);
        h.write_bool(self.pie_baseline.is_some());
        h.write_u64(self.rollback_stack.len() as u64);
        match self.last_persisted_sequence {
            Some(seq) => {
                h.write_bool(true);
                h.write_u64(seq);
            }
            None => h.write_bool(false),
        }
        match &self.last_audit_hash {
            Some(hash) => {
                h.write_bool(true);
                h.write_str(hash);
            }
            None => h.write_bool(false),
        }
        h.write_u64(self.history.len() as u64);
        for rec in &self.history {
            h.write_u64(rec.tx_id);
            h.write_str(&rec.tx_digest_hex);
        }
        h.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            h.write_u64(diag.logical_tick);
            h.write_str(diag.severity.as_str());
            h.write_str(diag.code.as_str());
            h.write_str(&diag.subject);
            h.write_str(&diag.message);
        }
        h.write_u64(self.events.len() as u64);
        for evt in &self.events {
            h.write_u64(evt.event_id);
            h.write_u64(evt.logical_tick);
            h.write_str(evt.kind.as_str());
            h.write_u64(evt.from_revision);
            h.write_u64(evt.to_revision);
            h.write_str(&evt.detail);
        }
        h.finalize()
    }
}

fn verify_asset_patch_double_blake3(
    patch: &I18nPluralRuleDeltaPatch,
) -> Result<(), I18nPluralRuleDeltaBridgeError> {
    let computed_payload = patch.compute_payload_digest_blake3();
    if computed_payload != patch.payload_digest_blake3 {
        return Err(
            I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                layer: "asset.payload_digest_blake3",
                expected: hash_to_hex(&computed_payload),
                actual: hash_to_hex(&patch.payload_digest_blake3),
            },
        );
    }
    let computed_patch = patch.compute_patch_digest_blake3();
    if computed_patch != patch.patch_digest_blake3 {
        return Err(
            I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                layer: "asset.patch_digest_blake3",
                expected: hash_to_hex(&computed_patch),
                actual: hash_to_hex(&patch.patch_digest_blake3),
            },
        );
    }
    Ok(())
}

fn verify_store_snapshot_double_blake3(
    snap: &I18nPluralRuleDeltaPatchSnapshot,
) -> Result<(), I18nPluralRuleDeltaBridgeError> {
    let computed_content = snap.compute_content_blake3_hex()?;
    if computed_content != snap.content_blake3_hex {
        return Err(
            I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                layer: "store.content_blake3_hex",
                expected: computed_content,
                actual: snap.content_blake3_hex.clone(),
            },
        );
    }
    let computed_audit = snap.compute_audit_hash()?;
    if computed_audit != snap.audit_hash {
        return Err(
            I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                layer: "store.audit_hash",
                expected: computed_audit,
                actual: snap.audit_hash.clone(),
            },
        );
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
fn compute_tx_digest_hex(
    tx_id: u64,
    logical_tick: u64,
    status: I18nPluralRuleDeltaTxStatus,
    from_revision: u64,
    to_revision: u64,
    from_digest_hex: &str,
    to_digest_hex: &str,
    patch_digest_hex: &str,
    persisted_sequence: Option<u64>,
) -> String {
    let mut h = Blake3Hasher::new();
    h.write_bytes(I18N_PLURAL_RULE_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
    h.write_u64(tx_id);
    h.write_u64(logical_tick);
    h.write_str(status.as_str());
    h.write_u64(from_revision);
    h.write_u64(to_revision);
    h.write_str(from_digest_hex);
    h.write_str(to_digest_hex);
    h.write_str(patch_digest_hex);
    match persisted_sequence {
        Some(seq) => {
            h.write_bool(true);
            h.write_u64(seq);
        }
        None => h.write_bool(false),
    }
    hash_to_hex(&h.finalize())
}

fn asset_category_to_persist(cat: PluralRuleCategory) -> I18nPluralCategory {
    match cat {
        PluralRuleCategory::Zero => I18nPluralCategory::Zero,
        PluralRuleCategory::One => I18nPluralCategory::One,
        PluralRuleCategory::Two => I18nPluralCategory::Two,
        PluralRuleCategory::Few => I18nPluralCategory::Few,
        PluralRuleCategory::Many => I18nPluralCategory::Many,
        PluralRuleCategory::Other => I18nPluralCategory::Other,
    }
}

fn persist_category_to_asset(cat: I18nPluralCategory) -> PluralRuleCategory {
    match cat {
        I18nPluralCategory::Zero => PluralRuleCategory::Zero,
        I18nPluralCategory::One => PluralRuleCategory::One,
        I18nPluralCategory::Two => PluralRuleCategory::Two,
        I18nPluralCategory::Few => PluralRuleCategory::Few,
        I18nPluralCategory::Many => PluralRuleCategory::Many,
        I18nPluralCategory::Other => PluralRuleCategory::Other,
    }
}

fn asset_value_type_to_persist(vt: PlaceholderValueType) -> I18nPluralPlaceholderValueType {
    match vt {
        PlaceholderValueType::String => I18nPluralPlaceholderValueType::String,
        PlaceholderValueType::Int => I18nPluralPlaceholderValueType::Int,
        PlaceholderValueType::Uint => I18nPluralPlaceholderValueType::Uint,
        PlaceholderValueType::FixedDecimal => I18nPluralPlaceholderValueType::FixedDecimal,
        PlaceholderValueType::Identifier => I18nPluralPlaceholderValueType::Identifier,
        PlaceholderValueType::LocaleTag => I18nPluralPlaceholderValueType::LocaleTag,
    }
}

fn persist_value_type_to_asset(vt: I18nPluralPlaceholderValueType) -> PlaceholderValueType {
    match vt {
        I18nPluralPlaceholderValueType::String => PlaceholderValueType::String,
        I18nPluralPlaceholderValueType::Int => PlaceholderValueType::Int,
        I18nPluralPlaceholderValueType::Uint => PlaceholderValueType::Uint,
        I18nPluralPlaceholderValueType::FixedDecimal => PlaceholderValueType::FixedDecimal,
        I18nPluralPlaceholderValueType::Identifier => PlaceholderValueType::Identifier,
        I18nPluralPlaceholderValueType::LocaleTag => PlaceholderValueType::LocaleTag,
    }
}

fn asset_snapshot_to_persist_baseline(
    snapshot: &I18nPluralRuleSnapshot,
) -> Result<I18nPluralRuleBaselineSnapshot, I18nPluralRuleDeltaBridgeError> {
    let mut plural_rules = BTreeMap::new();
    for (locale, rule) in &snapshot.plural_rules {
        let branches = rule
            .branches
            .iter()
            .map(|b| I18nPluralRuleBranch {
                category: asset_category_to_persist(b.category),
                clauses: b
                    .clauses
                    .iter()
                    .map(|cl| I18nPluralPredicateClause {
                        conditions: cl
                            .conditions
                            .iter()
                            .map(|cond| I18nPluralModuloCondition {
                                divisor: cond.divisor,
                                ranges: cond
                                    .ranges
                                    .iter()
                                    .map(|r| I18nPluralIntRange {
                                        min: r.min,
                                        max: r.max,
                                    })
                                    .collect(),
                                negated: cond.negated,
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect();
        plural_rules.insert(
            locale.clone(),
            I18nLocalePluralRuleSet {
                locale: rule.locale.clone(),
                branches,
                protected: rule.protected,
                custom_overrides: BTreeMap::new(),
                notes: rule.notes.clone(),
            },
        );
    }

    let mut placeholder_contracts = BTreeMap::new();
    for (key, contract) in &snapshot.placeholder_contracts {
        let slots = contract
            .slots
            .iter()
            .map(|(slot_name, spec)| {
                (
                    slot_name.clone(),
                    I18nPluralPlaceholderSlotSpec {
                        name: spec.name.clone(),
                        value_type: asset_value_type_to_persist(spec.value_type),
                        required: spec.required,
                        plural_driver: spec.plural_driver,
                        format_hint: spec.format_hint.clone(),
                    },
                )
            })
            .collect();
        placeholder_contracts.insert(
            key.clone(),
            I18nPluralPlaceholderContract {
                message_key: contract.message_key.clone(),
                slots,
                plural_required: contract.plural_required,
                allow_extra_placeholders: contract.allow_extra_placeholders,
                protected: contract.protected,
                custom_overrides: BTreeMap::new(),
                tags: contract.tags.clone(),
            },
        );
    }

    let baseline = I18nPluralRuleBaselineSnapshot {
        workspace_id: snapshot.workspace_id.clone(),
        revision: snapshot.revision,
        base_locale: snapshot.base_locale.clone(),
        protected_key_prefixes: snapshot.protected_key_prefixes.clone(),
        plural_rules,
        placeholder_contracts,
        metadata: snapshot.metadata.clone(),
    };
    baseline.validate()?;
    Ok(baseline)
}

fn persist_baseline_to_asset_snapshot(
    baseline: &I18nPluralRuleBaselineSnapshot,
) -> Result<I18nPluralRuleSnapshot, I18nPluralRuleDeltaBridgeError> {
    baseline.validate()?;
    let mut plural_rules = BTreeMap::new();
    for (locale, rule) in &baseline.plural_rules {
        let branches = rule
            .branches
            .iter()
            .map(|b| PluralRuleBranch {
                category: persist_category_to_asset(b.category),
                clauses: b
                    .clauses
                    .iter()
                    .map(|cl| PluralPredicateClause {
                        conditions: cl
                            .conditions
                            .iter()
                            .map(|cond| PluralModuloCondition {
                                divisor: cond.divisor,
                                ranges: cond
                                    .ranges
                                    .iter()
                                    .map(|r| PluralIntRange {
                                        min: r.min,
                                        max: r.max,
                                    })
                                    .collect(),
                                negated: cond.negated,
                            })
                            .collect(),
                    })
                    .collect(),
            })
            .collect();
        plural_rules.insert(
            locale.clone(),
            LocalePluralRuleSet {
                locale: rule.locale.clone(),
                branches,
                protected: rule.protected,
                notes: rule.notes.clone(),
            },
        );
    }

    let mut placeholder_contracts = BTreeMap::new();
    for (key, contract) in &baseline.placeholder_contracts {
        let slots = contract
            .slots
            .iter()
            .map(|(slot_name, spec)| {
                (
                    slot_name.clone(),
                    PlaceholderSlotSpec {
                        name: spec.name.clone(),
                        value_type: persist_value_type_to_asset(spec.value_type),
                        required: spec.required,
                        plural_driver: spec.plural_driver,
                        format_hint: spec.format_hint.clone(),
                    },
                )
            })
            .collect();
        placeholder_contracts.insert(
            key.clone(),
            PlaceholderFormatContract {
                message_key: contract.message_key.clone(),
                slots,
                plural_required: contract.plural_required,
                allow_extra_placeholders: contract.allow_extra_placeholders,
                protected: contract.protected,
                tags: contract.tags.clone(),
            },
        );
    }

    let mut snap = I18nPluralRuleSnapshot {
        schema_version:
            unbound_engine_assets::i18n_plural_rule_delta_patch::I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION,
        workspace_id: baseline.workspace_id.clone(),
        revision: baseline.revision,
        base_locale: baseline.base_locale.clone(),
        protected_key_prefixes: baseline.protected_key_prefixes.clone(),
        plural_rules,
        placeholder_contracts,
        metadata: baseline.metadata.clone(),
        snapshot_digest_blake3: [0u8; 32],
    };
    snap.recompute_digest();
    snap.validate_structure()?;
    snap.verify_self_digest()?;
    Ok(snap)
}

impl I18nPluralRuleDeltaRuntimeSnapshot {
    /// 计算本快照的确定性自校验 BLAKE3 摘要（十六进制）。
    pub fn compute_self_digest_hex(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.write_bytes(I18N_PLURAL_RULE_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
        h.write_u32(self.schema_version);
        h.write_str(&self.workspace_id);
        h.write_u64(self.logical_tick);
        h.write_u64(self.active_revision);
        h.write_str(&self.base_locale);
        h.write_str(&self.active_digest_hex);
        h.write_str(&self.state_hash_hex);
        h.write_bool(self.pie_active);
        h.write_u64(self.rollback_depth as u64);
        match self.last_persisted_sequence {
            Some(seq) => {
                h.write_bool(true);
                h.write_u64(seq);
            }
            None => h.write_bool(false),
        }
        match &self.last_audit_hash {
            Some(hash) => {
                h.write_bool(true);
                h.write_str(hash);
            }
            None => h.write_bool(false),
        }
        h.write_u64(self.next_tx_id);
        h.write_u64(self.next_event_id);
        h.write_u64(self.locale_count as u64);
        h.write_u64(self.contract_count as u64);
        h.write_u64(self.protected_key_prefixes.len() as u64);
        for prefix in &self.protected_key_prefixes {
            h.write_str(prefix);
        }
        h.write_u64(self.configured_locales.len() as u64);
        for locale in &self.configured_locales {
            h.write_str(locale);
        }
        h.write_u64(self.history_len as u64);
        h.write_u64(self.diagnostic_count as u64);
        h.write_u64(self.event_count as u64);
        hash_to_hex(&h.finalize())
    }

    /// 校验自校验摘要是否一致。
    pub fn verify_self_digest(&self) -> bool {
        self.compute_self_digest_hex() == self.self_digest_hex
    }

    /// 执行完整结构与摘要校验。
    pub fn validate_integrity(&self) -> Result<(), I18nPluralRuleDeltaBridgeError> {
        if self.schema_version != I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION {
            return Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                "unsupported schema_version: expected {}, found {}",
                I18N_PLURAL_RULE_DELTA_BRIDGE_SCHEMA_VERSION, self.schema_version
            )));
        }
        let expected = self.compute_self_digest_hex();
        if expected != self.self_digest_hex {
            return Err(I18nPluralRuleDeltaBridgeError::SnapshotDigestMismatch {
                expected,
                actual: self.self_digest_hex.clone(),
            });
        }
        Ok(())
    }

    /// 写入规范化 LF RON 到复用缓冲区（清空后覆盖写入，零 `\r` 漂移）。
    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        out.push_str("(\n");
        push_ron_u32(out, "schema_version", self.schema_version);
        push_ron_str(out, "workspace_id", &self.workspace_id);
        push_ron_u64(out, "logical_tick", self.logical_tick);
        push_ron_u64(out, "active_revision", self.active_revision);
        push_ron_str(out, "base_locale", &self.base_locale);
        push_ron_str(out, "active_digest_hex", &self.active_digest_hex);
        push_ron_str(out, "state_hash_hex", &self.state_hash_hex);
        push_ron_bool(out, "pie_active", self.pie_active);
        push_ron_u64(out, "rollback_depth", self.rollback_depth as u64);
        push_ron_opt_u64(out, "last_persisted_sequence", self.last_persisted_sequence);
        push_ron_opt_str(out, "last_audit_hash", self.last_audit_hash.as_deref());
        push_ron_u64(out, "next_tx_id", self.next_tx_id);
        push_ron_u64(out, "next_event_id", self.next_event_id);
        push_ron_u64(out, "locale_count", self.locale_count as u64);
        push_ron_u64(out, "contract_count", self.contract_count as u64);
        push_ron_str_set(out, "protected_key_prefixes", &self.protected_key_prefixes);
        push_ron_str_set(out, "configured_locales", &self.configured_locales);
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
    pub fn from_ron_str(raw: &str) -> Result<Self, I18nPluralRuleDeltaBridgeError> {
        if raw.len() > MAX_RUNTIME_SNAPSHOT_BYTES {
            return Err(I18nPluralRuleDeltaBridgeError::CodecError(String::from(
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

    /// 写入规范化 LF JSON 到复用缓冲区（清空后覆盖写入，零 `\r` 漂移）。
    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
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
        push_json_str(out, ind, sep, "base_locale", &self.base_locale, true, nl);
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
            "locale_count",
            self.locale_count as u64,
            true,
            nl,
        );
        push_json_u64(
            out,
            ind,
            sep,
            "contract_count",
            self.contract_count as u64,
            true,
            nl,
        );
        push_json_str_set(
            out,
            ind,
            sep,
            "protected_key_prefixes",
            &self.protected_key_prefixes,
            true,
            nl,
        );
        push_json_str_set(
            out,
            ind,
            sep,
            "configured_locales",
            &self.configured_locales,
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

    /// 序列化为规范化 LF JSON 字符串。
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    /// 从规范化 JSON 严格反序列化（拒绝未知字段、重复键、尾随 token 与篡改摘要）。
    pub fn from_json_str(raw: &str) -> Result<Self, I18nPluralRuleDeltaBridgeError> {
        if raw.len() > MAX_RUNTIME_SNAPSHOT_BYTES {
            return Err(I18nPluralRuleDeltaBridgeError::CodecError(String::from(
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
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_ron_u32(out: &mut String, key: &str, val: u32) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "  {key}: {val},");
}

fn push_ron_u64(out: &mut String, key: &str, val: u64) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "  {key}: {val},");
}

fn push_ron_bool(out: &mut String, key: &str, val: bool) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "  {key}: {val},");
}

fn push_ron_str(out: &mut String, key: &str, val: &str) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": ");
    push_escaped_str(out, val);
    out.push_str(",\n");
}

fn push_ron_opt_u64(out: &mut String, key: &str, val: Option<u64>) {
    use std::fmt::Write as _;
    match val {
        Some(v) => {
            let _ = writeln!(out, "  {key}: Some({v}),");
        }
        None => {
            let _ = writeln!(out, "  {key}: None,");
        }
    }
}

fn push_ron_opt_str(out: &mut String, key: &str, val: Option<&str>) {
    out.push_str("  ");
    out.push_str(key);
    out.push_str(": ");
    match val {
        Some(s) => {
            out.push_str("Some(");
            push_escaped_str(out, s);
            out.push_str("),\n");
        }
        None => out.push_str("None,\n"),
    }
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
    use std::fmt::Write as _;
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    let _ = write!(out, "{val}");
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
    use std::fmt::Write as _;
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    let _ = write!(out, "{val}");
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
    use std::fmt::Write as _;
    out.push_str(ind);
    push_escaped_str(out, key);
    out.push_str(sep);
    match val {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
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

struct StrictParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> StrictParser<'a> {
    fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.remaining().as_bytes().first() {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek_char(&mut self) -> Option<char> {
        self.skip_ws();
        self.remaining().chars().next()
    }

    fn expect_char(&mut self, expected: char) -> Result<(), I18nPluralRuleDeltaBridgeError> {
        self.skip_ws();
        match self.remaining().chars().next() {
            Some(c) if c == expected => {
                self.pos += c.len_utf8();
                Ok(())
            }
            Some(c) => Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                "expected '{expected}', found '{c}' at byte {}",
                self.pos
            ))),
            None => Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                "expected '{expected}', found EOF"
            ))),
        }
    }

    fn expect_eof(&mut self) -> Result<(), I18nPluralRuleDeltaBridgeError> {
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                "unexpected trailing tokens at byte {}",
                self.pos
            )));
        }
        Ok(())
    }

    fn parse_ident(&mut self) -> Result<String, I18nPluralRuleDeltaBridgeError> {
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
            return Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                "expected identifier at byte {}",
                self.pos
            )));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_string(&mut self) -> Result<String, I18nPluralRuleDeltaBridgeError> {
        self.expect_char('"')?;
        let mut out = String::new();
        let mut chars = self.remaining().chars();
        while let Some(ch) = chars.next() {
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let Some(esc) = chars.next() else {
                        return Err(I18nPluralRuleDeltaBridgeError::CodecError(String::from(
                            "unterminated string escape",
                        )));
                    };
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let mut hex = String::with_capacity(4);
                            for _ in 0..4 {
                                let Some(h) = chars.next() else {
                                    return Err(I18nPluralRuleDeltaBridgeError::CodecError(
                                        String::from("incomplete unicode escape"),
                                    ));
                                };
                                self.pos += h.len_utf8();
                                hex.push(h);
                            }
                            let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                                I18nPluralRuleDeltaBridgeError::CodecError(format!(
                                    "invalid unicode escape \\u{hex}"
                                ))
                            })?;
                            let decoded = char::from_u32(code).ok_or_else(|| {
                                I18nPluralRuleDeltaBridgeError::CodecError(format!(
                                    "invalid unicode scalar {code}"
                                ))
                            })?;
                            out.push(decoded);
                        }
                        other => {
                            return Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                                "unsupported escape \\{other}"
                            )));
                        }
                    }
                }
                c => out.push(c),
            }
        }
        Err(I18nPluralRuleDeltaBridgeError::CodecError(String::from(
            "unterminated string literal",
        )))
    }

    fn parse_u64(&mut self) -> Result<u64, I18nPluralRuleDeltaBridgeError> {
        self.skip_ws();
        let start = self.pos;
        for ch in self.remaining().chars() {
            if ch.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                "expected unsigned integer at byte {}",
                self.pos
            )));
        }
        self.src[start..self.pos].parse::<u64>().map_err(|err| {
            I18nPluralRuleDeltaBridgeError::CodecError(format!("invalid u64: {err}"))
        })
    }

    fn parse_bool(&mut self) -> Result<bool, I18nPluralRuleDeltaBridgeError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                "expected boolean, found {other:?}"
            ))),
        }
    }

    fn parse_opt_u64(
        &mut self,
        is_json: bool,
    ) -> Result<Option<u64>, I18nPluralRuleDeltaBridgeError> {
        self.skip_ws();
        if is_json {
            if self.remaining().starts_with("null") {
                self.pos += 4;
                Ok(None)
            } else {
                Ok(Some(self.parse_u64()?))
            }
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
                other => Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                    "expected Some/None, found {other:?}"
                ))),
            }
        }
    }

    fn parse_opt_str(
        &mut self,
        is_json: bool,
    ) -> Result<Option<String>, I18nPluralRuleDeltaBridgeError> {
        self.skip_ws();
        if is_json {
            if self.remaining().starts_with("null") {
                self.pos += 4;
                Ok(None)
            } else {
                Ok(Some(self.parse_string()?))
            }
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
                other => Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                    "expected Some/None, found {other:?}"
                ))),
            }
        }
    }

    fn parse_str_set(
        &mut self,
        is_json: bool,
    ) -> Result<BTreeSet<String>, I18nPluralRuleDeltaBridgeError> {
        self.expect_char('[')?;
        let mut set = BTreeSet::new();
        loop {
            if self.peek_char() == Some(']') {
                self.expect_char(']')?;
                return Ok(set);
            }
            let item = self.parse_string()?;
            set.insert(item);
            match self.peek_char() {
                Some(',') => {
                    self.expect_char(',')?;
                    if !is_json && self.peek_char() == Some(']') {
                        self.expect_char(']')?;
                        return Ok(set);
                    }
                }
                Some(']') => {
                    self.expect_char(']')?;
                    return Ok(set);
                }
                _ => {
                    return Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                        "expected ',' or ']' in string array at byte {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn parse_snapshot_fields(
        &mut self,
        is_json: bool,
    ) -> Result<I18nPluralRuleDeltaRuntimeSnapshot, I18nPluralRuleDeltaBridgeError> {
        let closing = if is_json { '}' } else { ')' };
        let mut seen = BTreeSet::new();

        let mut schema_version: Option<u32> = None;
        let mut workspace_id: Option<String> = None;
        let mut logical_tick: Option<u64> = None;
        let mut active_revision: Option<u64> = None;
        let mut base_locale: Option<String> = None;
        let mut active_digest_hex: Option<String> = None;
        let mut state_hash_hex: Option<String> = None;
        let mut pie_active: Option<bool> = None;
        let mut rollback_depth: Option<usize> = None;
        let mut last_persisted_sequence: Option<Option<u64>> = None;
        let mut last_audit_hash: Option<Option<String>> = None;
        let mut next_tx_id: Option<u64> = None;
        let mut next_event_id: Option<u64> = None;
        let mut locale_count: Option<usize> = None;
        let mut contract_count: Option<usize> = None;
        let mut protected_key_prefixes: Option<BTreeSet<String>> = None;
        let mut configured_locales: Option<BTreeSet<String>> = None;
        let mut history_len: Option<usize> = None;
        let mut diagnostic_count: Option<usize> = None;
        let mut event_count: Option<usize> = None;
        let mut self_digest_hex: Option<String> = None;

        while self.peek_char() != Some(closing) {
            let key = if is_json {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            if !seen.insert(key.clone()) {
                return Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                    "duplicate field {key:?}"
                )));
            }
            self.expect_char(':')?;
            match key.as_str() {
                "schema_version" => {
                    let v = self.parse_u64()?;
                    schema_version = Some(u32::try_from(v).map_err(|_| {
                        I18nPluralRuleDeltaBridgeError::CodecError(String::from(
                            "schema_version out of u32 range",
                        ))
                    })?);
                }
                "workspace_id" => workspace_id = Some(self.parse_string()?),
                "logical_tick" => logical_tick = Some(self.parse_u64()?),
                "active_revision" => active_revision = Some(self.parse_u64()?),
                "base_locale" => base_locale = Some(self.parse_string()?),
                "active_digest_hex" => active_digest_hex = Some(self.parse_string()?),
                "state_hash_hex" => state_hash_hex = Some(self.parse_string()?),
                "pie_active" => pie_active = Some(self.parse_bool()?),
                "rollback_depth" => rollback_depth = Some(self.parse_u64()? as usize),
                "last_persisted_sequence" => {
                    last_persisted_sequence = Some(self.parse_opt_u64(is_json)?);
                }
                "last_audit_hash" => {
                    last_audit_hash = Some(self.parse_opt_str(is_json)?);
                }
                "next_tx_id" => next_tx_id = Some(self.parse_u64()?),
                "next_event_id" => next_event_id = Some(self.parse_u64()?),
                "locale_count" => locale_count = Some(self.parse_u64()? as usize),
                "contract_count" => contract_count = Some(self.parse_u64()? as usize),
                "protected_key_prefixes" => {
                    protected_key_prefixes = Some(self.parse_str_set(is_json)?);
                }
                "configured_locales" => {
                    configured_locales = Some(self.parse_str_set(is_json)?);
                }
                "history_len" => history_len = Some(self.parse_u64()? as usize),
                "diagnostic_count" => diagnostic_count = Some(self.parse_u64()? as usize),
                "event_count" => event_count = Some(self.parse_u64()? as usize),
                "self_digest_hex" => self_digest_hex = Some(self.parse_string()?),
                unknown => {
                    return Err(I18nPluralRuleDeltaBridgeError::CodecError(format!(
                        "unknown field {unknown:?}"
                    )));
                }
            }

            if self.peek_char() == Some(',') {
                self.expect_char(',')?;
                if is_json && self.peek_char() == Some(closing) {
                    return Err(I18nPluralRuleDeltaBridgeError::CodecError(String::from(
                        "trailing comma not allowed in JSON",
                    )));
                }
            } else {
                break;
            }
        }

        let req = |name: &'static str| {
            I18nPluralRuleDeltaBridgeError::CodecError(format!("missing required field {name:?}"))
        };
        Ok(I18nPluralRuleDeltaRuntimeSnapshot {
            schema_version: schema_version.ok_or_else(|| req("schema_version"))?,
            workspace_id: workspace_id.ok_or_else(|| req("workspace_id"))?,
            logical_tick: logical_tick.ok_or_else(|| req("logical_tick"))?,
            active_revision: active_revision.ok_or_else(|| req("active_revision"))?,
            base_locale: base_locale.ok_or_else(|| req("base_locale"))?,
            active_digest_hex: active_digest_hex.ok_or_else(|| req("active_digest_hex"))?,
            state_hash_hex: state_hash_hex.ok_or_else(|| req("state_hash_hex"))?,
            pie_active: pie_active.ok_or_else(|| req("pie_active"))?,
            rollback_depth: rollback_depth.ok_or_else(|| req("rollback_depth"))?,
            last_persisted_sequence: last_persisted_sequence
                .ok_or_else(|| req("last_persisted_sequence"))?,
            last_audit_hash: last_audit_hash.ok_or_else(|| req("last_audit_hash"))?,
            next_tx_id: next_tx_id.ok_or_else(|| req("next_tx_id"))?,
            next_event_id: next_event_id.ok_or_else(|| req("next_event_id"))?,
            locale_count: locale_count.ok_or_else(|| req("locale_count"))?,
            contract_count: contract_count.ok_or_else(|| req("contract_count"))?,
            protected_key_prefixes: protected_key_prefixes
                .ok_or_else(|| req("protected_key_prefixes"))?,
            configured_locales: configured_locales.ok_or_else(|| req("configured_locales"))?,
            history_len: history_len.ok_or_else(|| req("history_len"))?,
            diagnostic_count: diagnostic_count.ok_or_else(|| req("diagnostic_count"))?,
            event_count: event_count.ok_or_else(|| req("event_count"))?,
            self_digest_hex: self_digest_hex.ok_or_else(|| req("self_digest_hex"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn en_us_rule(protected: bool) -> LocalePluralRuleSet {
        LocalePluralRuleSet {
            locale: String::from("en-US"),
            branches: vec![
                PluralRuleBranch::new(
                    PluralRuleCategory::One,
                    vec![PluralPredicateClause::all_of(vec![
                        PluralModuloCondition::exact(1),
                    ])],
                ),
                PluralRuleBranch::other_fallback(),
            ],
            protected,
            notes: Some(String::from("English cardinal")),
        }
    }

    fn zh_cn_rule(protected: bool) -> LocalePluralRuleSet {
        LocalePluralRuleSet {
            locale: String::from("zh-CN"),
            branches: vec![PluralRuleBranch::other_fallback()],
            protected,
            notes: Some(String::from("Chinese cardinal")),
        }
    }

    fn ru_ru_rule(protected: bool) -> LocalePluralRuleSet {
        LocalePluralRuleSet {
            locale: String::from("ru-RU"),
            branches: vec![
                PluralRuleBranch::new(
                    PluralRuleCategory::One,
                    vec![PluralPredicateClause::all_of(vec![
                        PluralModuloCondition::mod_in(10, vec![PluralIntRange::single(1)]),
                        PluralModuloCondition::mod_not_in(100, vec![PluralIntRange::single(11)]),
                    ])],
                ),
                PluralRuleBranch::new(
                    PluralRuleCategory::Few,
                    vec![PluralPredicateClause::all_of(vec![
                        PluralModuloCondition::mod_in(10, vec![PluralIntRange::inclusive(2, 4)]),
                        PluralModuloCondition::mod_not_in(
                            100,
                            vec![PluralIntRange::inclusive(12, 14)],
                        ),
                    ])],
                ),
                PluralRuleBranch::other_fallback(),
            ],
            protected,
            notes: Some(String::from("Russian cardinal")),
        }
    }

    fn item_count_contract(key: &str, protected: bool) -> PlaceholderFormatContract {
        let mut slots = BTreeMap::new();
        slots.insert(
            String::from("count"),
            PlaceholderSlotSpec {
                name: String::from("count"),
                value_type: PlaceholderValueType::Uint,
                required: true,
                plural_driver: true,
                format_hint: Some(String::from("decimal")),
            },
        );
        PlaceholderFormatContract {
            message_key: key.to_owned(),
            slots,
            plural_required: true,
            allow_extra_placeholders: false,
            protected,
            tags: BTreeSet::from([String::from("ui")]),
        }
    }

    fn build_snapshot(
        revision: u64,
        base_locale: &str,
        include_ru: bool,
        protected_prefix: Option<&str>,
    ) -> I18nPluralRuleSnapshot {
        let mut builder = I18nPluralRuleSnapshot::builder("ws-plural-unit", base_locale)
            .revision(revision)
            .with_plural_rule_set(en_us_rule(true))
            .with_plural_rule_set(zh_cn_rule(false))
            .with_placeholder_contract(item_count_contract("ui.inventory.items", false))
            .with_placeholder_contract(item_count_contract("sys.legal.notice", false));
        if include_ru {
            builder = builder.with_plural_rule_set(ru_ru_rule(false));
        }
        if let Some(prefix) = protected_prefix {
            builder = builder.with_protected_key_prefix(prefix);
        }
        builder.build().expect("valid plural rule snapshot")
    }

    #[test]
    fn unit_hot_swap_and_rollback_preserves_determinism() {
        let base = build_snapshot(1, "en-US", false, Some("sys."));
        let target = build_snapshot(2, "en-US", true, Some("sys."));
        let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
            base.clone(),
            I18nPluralRuleDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        assert_eq!(
            bridge.classify_plural("en-US", 1),
            Some(PluralRuleCategory::One)
        );
        assert_eq!(
            bridge.classify_plural("en-US", 2),
            Some(PluralRuleCategory::Other)
        );
        assert_eq!(
            bridge.classify_plural("ru-RU", 2),
            Some(PluralRuleCategory::Other)
        );

        let outcome = bridge
            .hot_swap_to_target_snapshot(&target, None, None, I18nPluralRuleDeltaHotSwapFault::None)
            .expect("hot swap succeeds");
        assert_eq!(outcome.status, I18nPluralRuleDeltaTxStatus::Committed);
        assert_eq!(outcome.active_revision, 2);
        assert_eq!(
            bridge.classify_plural("ru-RU", 2),
            Some(PluralRuleCategory::Few)
        );
        assert_eq!(bridge.rollback_depth(), 1);

        let rb = bridge
            .rollback_last_transaction()
            .expect("rollback succeeds");
        assert_eq!(rb.restored_revision, 1);
        assert_eq!(
            bridge.active_snapshot().snapshot_digest_blake3,
            base.snapshot_digest_blake3
        );
    }

    #[test]
    fn unit_double_blake3_tamper_rejected_with_zero_side_effects() {
        let base = build_snapshot(1, "en-US", false, Some("sys."));
        let target = build_snapshot(2, "en-US", true, Some("sys."));
        let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
            base.clone(),
            I18nPluralRuleDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");
        let pre_hash = bridge.state_hash();

        let mut tampered_payload = plan_i18n_plural_rule_delta(&base, &target).expect("plan");
        tampered_payload.payload_digest_blake3[0] ^= 0xFF;
        let err = bridge
            .apply_asset_patch(
                &tampered_payload,
                None,
                None,
                I18nPluralRuleDeltaHotSwapFault::None,
            )
            .expect_err("tampered payload digest must fail");
        assert!(matches!(
            err,
            I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                layer: "asset.payload_digest_blake3",
                ..
            }
        ));
        assert_eq!(bridge.active_snapshot().revision, 1);

        let mut tampered_patch = plan_i18n_plural_rule_delta(&base, &target).expect("plan");
        tampered_patch.patch_digest_blake3[0] ^= 0xAA;
        let err = bridge
            .apply_asset_patch(
                &tampered_patch,
                None,
                None,
                I18nPluralRuleDeltaHotSwapFault::None,
            )
            .expect_err("tampered patch digest must fail");
        assert!(matches!(
            err,
            I18nPluralRuleDeltaBridgeError::DoubleBlake3IntegrityMismatch {
                layer: "asset.patch_digest_blake3",
                ..
            }
        ));
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_ne!(bridge.state_hash(), pre_hash);
    }

    #[test]
    fn unit_protected_base_locale_and_prefix_gate() {
        let base = build_snapshot(1, "en-US", false, Some("sys."));
        let target_base_change = build_snapshot(2, "zh-CN", false, Some("sys."));
        let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
            base,
            I18nPluralRuleDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");

        let err = bridge
            .hot_swap_to_target_snapshot(
                &target_base_change,
                None,
                None,
                I18nPluralRuleDeltaHotSwapFault::None,
            )
            .expect_err("base_locale change without approval must fail");
        assert!(matches!(
            err,
            I18nPluralRuleDeltaBridgeError::GateApprovalRequired(_)
        ));
        assert_eq!(bridge.active_snapshot().base_locale, "en-US");

        let policy = I18nPluralRuleDeltaRuntimePolicy {
            allow_base_locale_mutation: true,
            required_approval_token: Some(String::from("approve-plural-297")),
            ..I18nPluralRuleDeltaRuntimePolicy::default()
        };
        bridge.set_policy(policy).expect("update policy");

        let patch = plan_i18n_plural_rule_delta(bridge.active_snapshot(), &target_base_change)
            .expect("plan");
        let preview = bridge
            .preview_asset_patch(&patch, Some("approve-plural-297"))
            .expect("preview");
        assert_eq!(preview.gate.verdict, I18nPluralRuleDeltaGateVerdict::Allow);
    }

    #[test]
    fn unit_four_stage_fault_injection_zero_mutation() {
        let base = build_snapshot(1, "en-US", false, Some("sys."));
        let target = build_snapshot(2, "en-US", true, Some("sys."));
        let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
            base.clone(),
            I18nPluralRuleDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");

        let faults = [
            I18nPluralRuleDeltaHotSwapFault::FailDuringValidation,
            I18nPluralRuleDeltaHotSwapFault::FailDuringStaging,
            I18nPluralRuleDeltaHotSwapFault::FailDuringAtomicSwap,
            I18nPluralRuleDeltaHotSwapFault::FailDuringPersist(
                I18nPluralRuleDeltaPatchFaultInjection::FailBeforeWrite,
            ),
        ];
        for fault in faults {
            let err = bridge
                .hot_swap_to_target_snapshot(&target, None, None, fault)
                .expect_err("fault must abort");
            assert!(matches!(
                err,
                I18nPluralRuleDeltaBridgeError::FaultInjected { .. }
            ));
            assert_eq!(bridge.active_snapshot().revision, 1);
            assert_eq!(
                bridge.active_snapshot().snapshot_digest_blake3,
                base.snapshot_digest_blake3
            );
            assert_eq!(bridge.rollback_depth(), 0);
        }
    }

    #[test]
    fn unit_pie_isolation_and_canonical_lf_codec_roundtrip() {
        let base = build_snapshot(1, "en-US", false, Some("sys."));
        let target = build_snapshot(2, "en-US", true, Some("sys."));
        let mut bridge = I18nPluralRuleDeltaPatchRuntimeBridge::new(
            base,
            I18nPluralRuleDeltaRuntimePolicy::default(),
        )
        .expect("init bridge");

        let pre_pie = bridge.enter_pie_session().expect("enter pie");
        bridge.advance_logical_tick(15);
        bridge
            .hot_swap_to_target_snapshot(&target, None, None, I18nPluralRuleDeltaHotSwapFault::None)
            .expect("in-pie memory swap");
        assert_eq!(bridge.active_snapshot().revision, 2);

        let snap = bridge.capture_runtime_snapshot();
        assert!(snap.verify_self_digest());
        let mut ron_buf = String::new();
        snap.to_canonical_ron_into(&mut ron_buf);
        assert!(!ron_buf.contains('\r'));
        let ron_decoded =
            I18nPluralRuleDeltaRuntimeSnapshot::from_ron_str(&ron_buf).expect("parse ron");
        assert_eq!(ron_decoded, snap);

        let mut json_buf = String::new();
        snap.to_canonical_json_into(&mut json_buf, true);
        assert!(!json_buf.contains('\r'));
        let json_decoded =
            I18nPluralRuleDeltaRuntimeSnapshot::from_json_str(&json_buf).expect("parse json");
        assert_eq!(json_decoded, snap);

        let post_pie = bridge.exit_pie_session().expect("exit pie");
        assert_eq!(post_pie, pre_pie);
        assert_eq!(bridge.active_snapshot().revision, 1);
        assert_eq!(bridge.logical_tick(), 0);
        assert!(!bridge.is_pie_active());
    }
}
