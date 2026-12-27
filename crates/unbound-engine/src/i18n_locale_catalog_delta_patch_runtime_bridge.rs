//! 多语言文案目录增量补丁运行时热切换与 PIE 隔离桥接器（Spec #297）。
//!
//! 本模块位于 `unbound-engine` Facade 层，桥接：
//! - `unbound_engine_assets::i18n_locale_catalog_delta_patch`（资产层多语言文案目录清单、增量补丁规划、预检、诊断、原子应用与逆补丁回滚）
//! - `unbound_engine_persist::i18n_locale_catalog_delta_patch_store`（持久化层双层 BLAKE3 校验、预检审计、原子写入、历史回滚与损坏隔离恢复）
//! - `unbound_engine_core::PieParticipant`（PIE 会话快照捕获、重置与位级一致还原）
//!
//! 核心能力：
//! 1. **Strict / SafeRecover 双加载策略**：从 `I18nLocaleCatalogDeltaPatchStore` 安全加载初始状态，坏档或不兼容时在
//!    `SafeRecover` 下自愈恢复或干净降级到基线并记录结构化诊断与审计事件；
//! 2. **双层 BLAKE3 摘要校验与审批门禁**：校验持久化快照 `payload_blake3_hex` / `content_blake3_hex` 与资产补丁基线/目标摘要，
//!    结合受保护语言区域/键域、锁定文案、高风险删除、占位符类型契约漂移与覆盖域白名单门禁返回放行、需审批或阻断结论；
//! 3. **热切换事务与原子回滚**：支持资产补丁、目标清单与持久化快照事务化应用与落盘；提供故障注入钩子
//!    （`FailBeforeCommit` / `FailDuringStorePersist`）验证失败时内存与持久层零污染；支持逆补丁回滚及按历史序号、`patch_id` 确定性回滚；
//! 4. **`PieParticipant` 会话隔离与退出位级还原**：进入 PIE 捕获宿主快照并默认阻断落盘，允许内存沙箱试运行与重置，
//!    退出 PIE 时位级还原编辑器主状态（零事件/诊断/事务泄露）；
//! 5. **确定性与缓冲复用**：全程仅使用 `BTreeMap` / `BTreeSet`，零墙钟时间；提供规范 LF RON/JSON 往返、`*_into` 缓冲复用与摘要篡改检测。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::i18n_locale_catalog_delta_patch::{
    LocaleCatalogDeltaDiagnosticReport, LocaleCatalogDeltaError, LocaleCatalogDeltaOpKind,
    LocaleCatalogDeltaPatch, LocaleCatalogDeltaPreflightOptions, LocaleCatalogDeltaRollbackPlan,
    LocaleCatalogDeltaVerificationReport, LocaleCatalogManifest, LocaleMessageEntry,
    LocaleMessageProtectionPolicy, LocaleMessageStatus, LocalePlaceholderType,
    LocalePluralCategory, apply_i18n_locale_catalog_delta_cloned_with_options,
    apply_i18n_locale_catalog_delta_rollback_cloned,
    diagnose_i18n_locale_catalog_delta_with_options, plan_i18n_locale_catalog_delta,
    verify_i18n_locale_catalog_delta_with_options,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex, hex_to_hash};
use unbound_engine_persist::i18n_locale_catalog_delta_patch_store::{
    I18nLocaleCatalogDeltaApprovalOptions, I18nLocaleCatalogDeltaAuditStatus,
    I18nLocaleCatalogDeltaOpKind as StoreDeltaOpKind, I18nLocaleCatalogDeltaPatchBuildParams,
    I18nLocaleCatalogDeltaPatchFaultInjection, I18nLocaleCatalogDeltaPatchRecoveryReport,
    I18nLocaleCatalogDeltaPatchRecoverySource, I18nLocaleCatalogDeltaPatchRollbackReport,
    I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStore,
    I18nLocaleCatalogDeltaPatchStoreError, I18nLocaleCatalogSnapshot,
    I18nLocaleMessageProtectionPolicy as StoreProtectionPolicy, I18nLocaleMessageRecord,
    I18nLocaleMessageStatus as StoreMessageStatus,
    I18nLocalePlaceholderType as StorePlaceholderType,
    I18nLocalePluralCategory as StorePluralCategory,
    apply_i18n_locale_catalog_delta_patch_to_catalog_with_options,
};

/// 多语言目录增量补丁运行时桥接快照 Schema 版本。
pub const I18N_LOCALE_CATALOG_DELTA_BRIDGE_SCHEMA_VERSION: u32 = 1;
/// PIE 参与者稳定名称。
pub const I18N_LOCALE_CATALOG_DELTA_BRIDGE_PARTICIPANT_NAME: &str =
    "i18n_locale_catalog_delta_patch_runtime_bridge";
/// 运行时状态 BLAKE3 摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-locale-catalog-delta-patch-runtime-state:v1\0";
/// 运行时快照 BLAKE3 摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-locale-catalog-delta-patch-runtime-snapshot:v1\0";
/// 事务记录 BLAKE3 摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_BRIDGE_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:i18n-locale-catalog-delta-patch-runtime-tx:v1\0";

/// 默认历史事务环形缓冲上限。
pub const DEFAULT_MAX_I18N_LOCALE_CATALOG_HISTORY_LEN: usize = 64;
/// 默认诊断日志环形缓冲上限。
pub const DEFAULT_MAX_I18N_LOCALE_CATALOG_DIAGNOSTICS_LEN: usize = 128;
/// 默认审计事件环形缓冲上限。
pub const DEFAULT_MAX_I18N_LOCALE_CATALOG_EVENTS_LEN: usize = 128;
/// 默认本地逆补丁回滚栈深度上限。
pub const DEFAULT_MAX_I18N_LOCALE_CATALOG_ROLLBACK_STACK_LEN: usize = 32;

const MAX_SERIALIZED_BYTES: usize = 8 * 1024 * 1024;
const MAX_PARSE_DEPTH: usize = 64;

/// 持久化快照预检审计门禁策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nLocaleCatalogAuditGatePolicy {
    /// 仅放行 `Clean` 审计状态（`Warning` 触发需审批，`Blocked` 触发阻断）。
    StrictCleanOnly,
    /// 放行 `Clean` 与 `Warning` 审计状态，阻断 `Blocked`（默认）。
    #[default]
    AllowWarning,
    /// 放行所有通过结构与双层摘要校验的审计状态（仍受独立阻断开关与保护门禁约束）。
    AllowAllValidated,
}

impl I18nLocaleCatalogAuditGatePolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictCleanOnly => "strict_clean_only",
            Self::AllowWarning => "allow_warning",
            Self::AllowAllValidated => "allow_all_validated",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "strict_clean_only" => Some(Self::StrictCleanOnly),
            "allow_warning" => Some(Self::AllowWarning),
            "allow_all_validated" => Some(Self::AllowAllValidated),
            _ => None,
        }
    }

    #[must_use]
    pub const fn allows_audit_status(self, status: I18nLocaleCatalogDeltaAuditStatus) -> bool {
        match self {
            Self::StrictCleanOnly => matches!(status, I18nLocaleCatalogDeltaAuditStatus::Clean),
            Self::AllowWarning => matches!(
                status,
                I18nLocaleCatalogDeltaAuditStatus::Clean
                    | I18nLocaleCatalogDeltaAuditStatus::Warning
            ),
            Self::AllowAllValidated => true,
        }
    }
}

/// 持久化存储加载策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nLocaleCatalogStoreLoadMode {
    /// 严格模式：主文件损坏、双层摘要失配、基底不兼容或门禁拒绝时直接报错。
    Strict,
    /// 安全自愈模式（默认）：尝试 `.bak` / 历史环自愈，若仍损坏或不兼容则干净降级到基线并记录结构化诊断与审计事件。
    #[default]
    SafeRecover,
}

impl I18nLocaleCatalogStoreLoadMode {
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
pub enum I18nLocaleCatalogHotSwapFault {
    #[default]
    None,
    /// 在提交内存状态前注入故障（验证内存与持久层零污染）。
    FailBeforeCommit,
    /// 在持久层写入阶段注入故障（验证持久层原子回滚与内存零污染）。
    FailDuringStorePersist(I18nLocaleCatalogDeltaPatchFaultInjection),
}

/// 持久化快照预检门禁裁决结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogGateVerdict {
    /// 双层摘要、结构与全部策略门禁通过，允许热切换。
    Allowed,
    /// 摘要与结构有效，但触发受保护语言区域/键域、锁定文案、高风险删除、占位符漂移、未授权覆盖域或 `Warning` 审计，需显式审批。
    ApprovalRequired,
    /// 双层摘要失配、结构非法、基底不匹配或存在 `Blocked` 审计发现，强制阻断。
    Blocked,
}

impl I18nLocaleCatalogGateVerdict {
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
pub struct I18nLocaleCatalogStorePreflightReport {
    pub patch_id: String,
    pub snapshot_seq: u64,
    pub verdict: I18nLocaleCatalogGateVerdict,
    pub payload_digest_valid: bool,
    pub content_digest_valid: bool,
    pub audit_status: I18nLocaleCatalogDeltaAuditStatus,
    pub unapproved_protected_locales: BTreeSet<String>,
    pub unapproved_protected_keys: BTreeSet<String>,
    pub unapproved_placeholder_drift_keys: BTreeSet<String>,
    pub unapproved_override_domains: BTreeSet<String>,
    pub high_risk_deletion_count: usize,
    pub reasons: Vec<String>,
}

/// 运行时热切换与审批门禁策略配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogRuntimePolicy {
    /// 是否全局放行对 `Locked` 或受保护文案的修改或删除（默认 `false`）。
    pub allow_locked_message_mutation: bool,
    /// 已获审批允许变更的锁定/受保护文案键白名单（确定性有序）。
    pub approved_locked_message_keys: BTreeSet<String>,
    /// 是否全局放行命名占位符类型契约漂移（默认 `false`）。
    pub allow_placeholder_type_drift: bool,
    /// 已获审批允许占位符类型漂移的文案键白名单（确定性有序）。
    pub approved_placeholder_drift_keys: BTreeSet<String>,
    /// 是否全局放行对受保护语言区域目录的变更（默认 `false`）。
    pub allow_protected_locale_mutation: bool,
    /// 受保护语言区域集合（如 `zh-Hans-CN`、`ja-JP`），修改其目录时需审批放行。
    pub protected_locales: BTreeSet<String>,
    /// 已获审批允许变更的受保护语言区域白名单。
    pub approved_protected_locales: BTreeSet<String>,
    /// 受保护文案键域前缀集合（如 `legal.`、`auth.`、`billing.`），命中且未在审批白名单中时需审批。
    pub protected_key_prefixes: BTreeSet<String>,
    /// 是否全局放行高风险删除（超出 `max_unapproved_deletions` 阈值）。
    pub allow_high_risk_deletions: bool,
    /// 未经审批允许的最大单次删除条数（`None` 表示不设数量阈值，仅受锁定/保护键域约束）。
    pub max_unapproved_deletions: Option<usize>,
    /// 是否强制校验覆盖域（`message_key` 首段命名空间，如 `ui.button` -> `ui`）白名单。
    pub enforce_override_domain_allowlist: bool,
    /// 已获审批允许覆盖的文案域白名单。
    pub approved_override_domains: BTreeSet<String>,
    /// 持久化快照预检审计门禁策略。
    pub audit_gate_policy: I18nLocaleCatalogAuditGatePolicy,
    /// 是否强制阻断 `Blocked` 审计状态快照（默认 `true`）。
    pub reject_blocked_audit: bool,
    /// 是否要求资产层增量补丁诊断零错误（默认 `true`）。
    pub enforce_patch_diagnostic_clean: bool,
    /// 应用持久化快照时是否强制要求其 `base_catalog_blake3_hex` 与当前生效目录摘要一致（默认 `false`）。
    pub require_store_base_catalog_match: bool,
    /// 是否允许无变更空补丁提交（默认 `false`）。
    pub allow_noop_commits: bool,
    /// PIE 会话期间是否阻断任何落盘操作（默认 `true`）。
    pub reject_store_writes_during_pie: bool,
    /// 持久化存储初始加载/重载容错策略。
    pub store_load_mode: I18nLocaleCatalogStoreLoadMode,
    /// 事务历史环形缓冲上限。
    pub max_history_len: usize,
    /// 诊断日志环形缓冲上限。
    pub max_diagnostics_len: usize,
    /// 审计事件环形缓冲上限。
    pub max_events_len: usize,
    /// 本地回滚栈最大深度。
    pub max_rollback_stack_len: usize,
}

impl Default for I18nLocaleCatalogRuntimePolicy {
    fn default() -> Self {
        Self {
            allow_locked_message_mutation: false,
            approved_locked_message_keys: BTreeSet::new(),
            allow_placeholder_type_drift: false,
            approved_placeholder_drift_keys: BTreeSet::new(),
            allow_protected_locale_mutation: false,
            protected_locales: BTreeSet::new(),
            approved_protected_locales: BTreeSet::new(),
            protected_key_prefixes: BTreeSet::new(),
            allow_high_risk_deletions: false,
            max_unapproved_deletions: None,
            enforce_override_domain_allowlist: false,
            approved_override_domains: BTreeSet::new(),
            audit_gate_policy: I18nLocaleCatalogAuditGatePolicy::AllowWarning,
            reject_blocked_audit: true,
            enforce_patch_diagnostic_clean: true,
            require_store_base_catalog_match: false,
            allow_noop_commits: false,
            reject_store_writes_during_pie: true,
            store_load_mode: I18nLocaleCatalogStoreLoadMode::SafeRecover,
            max_history_len: DEFAULT_MAX_I18N_LOCALE_CATALOG_HISTORY_LEN,
            max_diagnostics_len: DEFAULT_MAX_I18N_LOCALE_CATALOG_DIAGNOSTICS_LEN,
            max_events_len: DEFAULT_MAX_I18N_LOCALE_CATALOG_EVENTS_LEN,
            max_rollback_stack_len: DEFAULT_MAX_I18N_LOCALE_CATALOG_ROLLBACK_STACK_LEN,
        }
    }
}

impl I18nLocaleCatalogRuntimePolicy {
    #[must_use]
    pub fn with_store_load_mode(mut self, mode: I18nLocaleCatalogStoreLoadMode) -> Self {
        self.store_load_mode = mode;
        self
    }

    #[must_use]
    pub fn with_audit_gate_policy(mut self, policy: I18nLocaleCatalogAuditGatePolicy) -> Self {
        self.audit_gate_policy = policy;
        self
    }

    #[must_use]
    pub fn with_approved_locked_message_keys(
        mut self,
        keys: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.approved_locked_message_keys = keys.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_approved_placeholder_drift_keys(
        mut self,
        keys: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.approved_placeholder_drift_keys = keys.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_protected_locales(
        mut self,
        locales: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.protected_locales = locales.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_approved_protected_locales(
        mut self,
        locales: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.approved_protected_locales = locales.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_protected_key_prefixes(
        mut self,
        prefixes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.protected_key_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_approved_override_domains(
        mut self,
        domains: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.enforce_override_domain_allowlist = true;
        self.approved_override_domains = domains.into_iter().map(Into::into).collect();
        self
    }

    #[must_use]
    pub fn with_high_risk_deletion_policy(
        mut self,
        max_unapproved_deletions: Option<usize>,
        allow_high_risk_deletions: bool,
    ) -> Self {
        self.max_unapproved_deletions = max_unapproved_deletions;
        self.allow_high_risk_deletions = allow_high_risk_deletions;
        self
    }

    #[must_use]
    pub fn with_mutation_flags(
        mut self,
        allow_locked_message_mutation: bool,
        allow_placeholder_type_drift: bool,
        allow_protected_locale_mutation: bool,
    ) -> Self {
        self.allow_locked_message_mutation = allow_locked_message_mutation;
        self.allow_placeholder_type_drift = allow_placeholder_type_drift;
        self.allow_protected_locale_mutation = allow_protected_locale_mutation;
        self
    }

    #[must_use]
    pub fn with_reject_store_writes_during_pie(mut self, reject: bool) -> Self {
        self.reject_store_writes_during_pie = reject;
        self
    }

    #[must_use]
    pub fn with_require_store_base_catalog_match(mut self, require: bool) -> Self {
        self.require_store_base_catalog_match = require;
        self
    }

    #[must_use]
    pub fn to_preflight_options(&self) -> LocaleCatalogDeltaPreflightOptions {
        LocaleCatalogDeltaPreflightOptions {
            allow_locked_message_mutation: self.allow_locked_message_mutation,
            approved_locked_message_keys: self.approved_locked_message_keys.clone(),
            allow_placeholder_type_drift: self.allow_placeholder_type_drift,
            approved_placeholder_drift_keys: self.approved_placeholder_drift_keys.clone(),
        }
    }

    #[must_use]
    pub fn to_store_approval_options(&self) -> I18nLocaleCatalogDeltaApprovalOptions {
        I18nLocaleCatalogDeltaApprovalOptions {
            allow_locked_message_mutation: self.allow_locked_message_mutation,
            approved_locked_message_keys: self.approved_locked_message_keys.clone(),
            allow_placeholder_type_drift: self.allow_placeholder_type_drift,
            approved_placeholder_drift_keys: self.approved_placeholder_drift_keys.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), I18nLocaleCatalogRuntimeBridgeError> {
        if self.max_history_len == 0 {
            return Err(I18nLocaleCatalogRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_history_len must be >= 1"),
            });
        }
        if self.max_diagnostics_len == 0 {
            return Err(I18nLocaleCatalogRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_diagnostics_len must be >= 1"),
            });
        }
        if self.max_events_len == 0 {
            return Err(I18nLocaleCatalogRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_events_len must be >= 1"),
            });
        }
        if self.max_rollback_stack_len == 0 {
            return Err(I18nLocaleCatalogRuntimeBridgeError::InvalidPolicy {
                reason: String::from("max_rollback_stack_len must be >= 1"),
            });
        }
        Ok(())
    }

    fn is_key_in_protected_prefix(&self, key: &str) -> bool {
        self.protected_key_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && key.starts_with(prefix.as_str()))
    }

    fn is_locked_key_approved(&self, key: &str) -> bool {
        self.allow_locked_message_mutation || self.approved_locked_message_keys.contains(key)
    }

    fn is_placeholder_drift_approved(&self, key: &str) -> bool {
        self.allow_placeholder_type_drift || self.approved_placeholder_drift_keys.contains(key)
    }

    fn is_protected_locale_approved(&self, locale: &str) -> bool {
        self.allow_protected_locale_mutation || self.approved_protected_locales.contains(locale)
    }
}

/// 事务类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogTxKind {
    LoadFromStore,
    HotSwapDeltaPatch,
    HotSwapTargetManifest,
    HotSwapStoreSnapshot,
    RollbackLastTx,
    RollbackToStoreSequence,
    RollbackToStorePatchId,
    PolicyUpdated,
}

impl I18nLocaleCatalogTxKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoadFromStore => "load_from_store",
            Self::HotSwapDeltaPatch => "hot_swap_delta_patch",
            Self::HotSwapTargetManifest => "hot_swap_target_manifest",
            Self::HotSwapStoreSnapshot => "hot_swap_store_snapshot",
            Self::RollbackLastTx => "rollback_last_tx",
            Self::RollbackToStoreSequence => "rollback_to_store_sequence",
            Self::RollbackToStorePatchId => "rollback_to_store_patch_id",
            Self::PolicyUpdated => "policy_updated",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "load_from_store" => Some(Self::LoadFromStore),
            "hot_swap_delta_patch" => Some(Self::HotSwapDeltaPatch),
            "hot_swap_target_manifest" => Some(Self::HotSwapTargetManifest),
            "hot_swap_store_snapshot" => Some(Self::HotSwapStoreSnapshot),
            "rollback_last_tx" => Some(Self::RollbackLastTx),
            "rollback_to_store_sequence" => Some(Self::RollbackToStoreSequence),
            "rollback_to_store_patch_id" => Some(Self::RollbackToStorePatchId),
            "policy_updated" => Some(Self::PolicyUpdated),
            _ => None,
        }
    }
}

/// 事务最终状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogTxStatus {
    Committed,
    RolledBack,
    DegradedToBaseline,
    Rejected,
}

impl I18nLocaleCatalogTxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
            Self::DegradedToBaseline => "degraded_to_baseline",
            Self::Rejected => "rejected",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "committed" => Some(Self::Committed),
            "rolled_back" => Some(Self::RolledBack),
            "degraded_to_baseline" => Some(Self::DegradedToBaseline),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// 运行时审计事件类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogEventKind {
    StoreLoaded,
    StoreRecovered,
    DegradedToBaseline,
    HotSwapCommitted,
    HotSwapRejected,
    RollbackCommitted,
    PolicyUpdated,
    PieEntered,
    PieReset,
}

impl I18nLocaleCatalogEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoaded => "store_loaded",
            Self::StoreRecovered => "store_recovered",
            Self::DegradedToBaseline => "degraded_to_baseline",
            Self::HotSwapCommitted => "hot_swap_committed",
            Self::HotSwapRejected => "hot_swap_rejected",
            Self::RollbackCommitted => "rollback_committed",
            Self::PolicyUpdated => "policy_updated",
            Self::PieEntered => "pie_entered",
            Self::PieReset => "pie_reset",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "store_loaded" => Some(Self::StoreLoaded),
            "store_recovered" => Some(Self::StoreRecovered),
            "degraded_to_baseline" => Some(Self::DegradedToBaseline),
            "hot_swap_committed" => Some(Self::HotSwapCommitted),
            "hot_swap_rejected" => Some(Self::HotSwapRejected),
            "rollback_committed" => Some(Self::RollbackCommitted),
            "policy_updated" => Some(Self::PolicyUpdated),
            "pie_entered" => Some(Self::PieEntered),
            "pie_reset" => Some(Self::PieReset),
            _ => None,
        }
    }
}

/// 诊断严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nLocaleCatalogDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl I18nLocaleCatalogDiagnosticSeverity {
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
pub enum I18nLocaleCatalogDiagnosticCode {
    StoreLoadRecovered,
    StoreLoadDegradedToBaseline,
    DualDigestMismatch,
    StorePreflightApprovalRequired,
    StorePreflightBlocked,
    PatchDiagnosticError,
    BaseCatalogMismatch,
    FaultInjected,
    PieStoreWriteBlocked,
    RollbackStackEmpty,
    NoopCommitRejected,
    PolicyRejected,
    StoreError,
    AssetError,
}

impl I18nLocaleCatalogDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreLoadRecovered => "store_load_recovered",
            Self::StoreLoadDegradedToBaseline => "store_load_degraded_to_baseline",
            Self::DualDigestMismatch => "dual_digest_mismatch",
            Self::StorePreflightApprovalRequired => "store_preflight_approval_required",
            Self::StorePreflightBlocked => "store_preflight_blocked",
            Self::PatchDiagnosticError => "patch_diagnostic_error",
            Self::BaseCatalogMismatch => "base_catalog_mismatch",
            Self::FaultInjected => "fault_injected",
            Self::PieStoreWriteBlocked => "pie_store_write_blocked",
            Self::RollbackStackEmpty => "rollback_stack_empty",
            Self::NoopCommitRejected => "noop_commit_rejected",
            Self::PolicyRejected => "policy_rejected",
            Self::StoreError => "store_error",
            Self::AssetError => "asset_error",
        }
    }

    fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "store_load_recovered" => Some(Self::StoreLoadRecovered),
            "store_load_degraded_to_baseline" => Some(Self::StoreLoadDegradedToBaseline),
            "dual_digest_mismatch" => Some(Self::DualDigestMismatch),
            "store_preflight_approval_required" => Some(Self::StorePreflightApprovalRequired),
            "store_preflight_blocked" => Some(Self::StorePreflightBlocked),
            "patch_diagnostic_error" => Some(Self::PatchDiagnosticError),
            "base_catalog_mismatch" => Some(Self::BaseCatalogMismatch),
            "fault_injected" => Some(Self::FaultInjected),
            "pie_store_write_blocked" => Some(Self::PieStoreWriteBlocked),
            "rollback_stack_empty" => Some(Self::RollbackStackEmpty),
            "noop_commit_rejected" => Some(Self::NoopCommitRejected),
            "policy_rejected" => Some(Self::PolicyRejected),
            "store_error" => Some(Self::StoreError),
            "asset_error" => Some(Self::AssetError),
            _ => None,
        }
    }
}

/// 运行时审计事件记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogRuntimeEvent {
    pub event_seq: u64,
    pub tx_seq: u64,
    pub kind: I18nLocaleCatalogEventKind,
    pub patch_id: Option<String>,
    pub detail: String,
}

/// 运行时结构化诊断记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogRuntimeDiagnostic {
    pub diagnostic_seq: u64,
    pub tx_seq: u64,
    pub severity: I18nLocaleCatalogDiagnosticSeverity,
    pub code: I18nLocaleCatalogDiagnosticCode,
    pub subject: Option<String>,
    pub detail: String,
}

/// 事务历史记录条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogTxHistoryEntry {
    pub tx_seq: u64,
    pub kind: I18nLocaleCatalogTxKind,
    pub status: I18nLocaleCatalogTxStatus,
    pub patch_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub previous_manifest_digest_hex: String,
    pub new_manifest_digest_hex: String,
    pub detail: String,
    pub tx_digest_blake3: [u8; 32],
}

impl I18nLocaleCatalogTxHistoryEntry {
    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

/// 单次桥接事务执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogTxOutcome {
    pub tx_seq: u64,
    pub runtime_generation: u64,
    pub kind: I18nLocaleCatalogTxKind,
    pub status: I18nLocaleCatalogTxStatus,
    pub patch_id: Option<String>,
    pub store_snapshot_seq: Option<u64>,
    pub previous_manifest_digest_hex: String,
    pub new_manifest_digest_hex: String,
    pub active_locale: String,
    pub active_message_count: usize,
    pub state_digest_blake3: [u8; 32],
    pub tx_digest_blake3: [u8; 32],
    pub store_rollback_report: Option<I18nLocaleCatalogDeltaPatchRollbackReport>,
    pub recovery_report: Option<I18nLocaleCatalogDeltaPatchRecoveryReport>,
}

impl I18nLocaleCatalogTxOutcome {
    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }
}

/// 运行时统计计数器。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct I18nLocaleCatalogRuntimeStats {
    pub total_transactions: u64,
    pub committed_transactions: u64,
    pub rejected_transactions: u64,
    pub rolled_back_transactions: u64,
    pub degraded_to_baseline_count: u64,
    pub store_recoveries: u64,
    pub fault_injections_triggered: u64,
    pub pie_sessions_entered: u64,
    pub pie_resets: u64,
}

/// 运行时快照中的活跃文案条目摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogActiveMessageSummary {
    pub message_key: String,
    pub default_text: String,
    pub plural_form_count: usize,
    pub placeholder_count: usize,
    pub status: String,
    pub protection_policy: String,
}

/// 可确定性序列化、带域分离 BLAKE3 自摘要的运行时桥接快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogRuntimeSnapshot {
    pub schema_version: u32,
    pub runtime_generation: u64,
    pub tx_sequence: u64,
    pub pie_session_active: bool,
    pub catalog_id: String,
    pub locale: String,
    pub fallback_locale: String,
    pub active_manifest_digest_hex: String,
    pub baseline_manifest_digest_hex: String,
    pub active_store_patch_id: Option<String>,
    pub active_store_snapshot_seq: Option<u64>,
    pub active_store_payload_blake3_hex: Option<String>,
    pub active_store_content_blake3_hex: Option<String>,
    pub rollback_stack_depth: usize,
    pub store_load_mode: I18nLocaleCatalogStoreLoadMode,
    pub audit_gate_policy: I18nLocaleCatalogAuditGatePolicy,
    pub active_messages: BTreeMap<String, I18nLocaleCatalogActiveMessageSummary>,
    pub stats: I18nLocaleCatalogRuntimeStats,
    pub history: Vec<I18nLocaleCatalogTxHistoryEntry>,
    pub events: Vec<I18nLocaleCatalogRuntimeEvent>,
    pub diagnostics: Vec<I18nLocaleCatalogRuntimeDiagnostic>,
    pub state_digest_blake3: [u8; 32],
    pub snapshot_digest_blake3: [u8; 32],
}

impl I18nLocaleCatalogRuntimeSnapshot {
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        compute_runtime_snapshot_digest(self) == self.snapshot_digest_blake3
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        hash_to_hex(&self.snapshot_digest_blake3)
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest_blake3)
    }

    /// 复用调用方 `String` 缓冲区序列化为规范 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let mut writer = RonWriter::new(out);
        writer.write_snapshot(self);
    }

    /// 序列化为规范 LF RON 文本。
    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(2048);
        self.to_canonical_ron_into(&mut out);
        out
    }

    /// 从 RON 文本解析快照并校验 Schema 版本、未知字段、重复键与自摘要防篡改。
    pub fn from_ron_str(raw: &str) -> Result<Self, I18nLocaleCatalogRuntimeBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format: "ron",
                detail: format!("payload exceeds {} bytes", MAX_SERIALIZED_BYTES),
            });
        }
        let mut parser = RonParser::new(raw);
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format: "ron",
                detail: String::from("unexpected trailing tokens after RON snapshot"),
            });
        }
        let snapshot = decode_snapshot_from_parsed("ron", &value)?;
        verify_decoded_snapshot("ron", snapshot)
    }

    /// 复用调用方 `String` 缓冲区序列化为确定性 LF JSON 文本。
    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        writer.write_snapshot(self);
        if pretty {
            out.push('\n');
        }
    }

    /// 序列化为确定性 LF JSON 文本。
    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(2048);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    /// 从 JSON 文本解析快照并校验 Schema 版本、未知字段、重复键与自摘要防篡改。
    pub fn from_json_str(raw: &str) -> Result<Self, I18nLocaleCatalogRuntimeBridgeError> {
        if raw.len() > MAX_SERIALIZED_BYTES {
            return Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format: "json",
                detail: format!("payload exceeds {} bytes", MAX_SERIALIZED_BYTES),
            });
        }
        let mut parser = JsonParser::new(raw);
        let value = parser.parse_value(0)?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format: "json",
                detail: String::from("unexpected trailing tokens after JSON snapshot"),
            });
        }
        let snapshot = decode_snapshot_from_parsed("json", &value)?;
        verify_decoded_snapshot("json", snapshot)
    }
}

/// 桥接器错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nLocaleCatalogRuntimeBridgeError {
    InvalidPolicy {
        reason: String,
    },
    AssetDeltaError(LocaleCatalogDeltaError),
    StoreError(I18nLocaleCatalogDeltaPatchStoreError),
    DualDigestMismatch {
        patch_id: String,
        payload_valid: bool,
        content_valid: bool,
    },
    ApprovalRequired {
        patch_id: String,
        reasons: Vec<String>,
    },
    GateBlocked {
        patch_id: String,
        reasons: Vec<String>,
    },
    PatchDiagnosticBlocked {
        error_count: usize,
        summary: String,
    },
    BaseCatalogMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    NoopCommitRejected,
    FaultInjected {
        stage: &'static str,
    },
    PieStoreWriteBlocked,
    RollbackStackEmpty,
    StoreHistoryResolutionFailed {
        patch_id: String,
        expected_base_hex: String,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SnapshotDigestMismatch {
        expected_hex: String,
        computed_hex: String,
    },
    ParseError {
        format: &'static str,
        detail: String,
    },
}

impl I18nLocaleCatalogRuntimeBridgeError {
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidPolicy { .. } => "invalid_policy",
            Self::AssetDeltaError(_) => "asset_delta_error",
            Self::StoreError(_) => "store_error",
            Self::DualDigestMismatch { .. } => "dual_digest_mismatch",
            Self::ApprovalRequired { .. } => "approval_required",
            Self::GateBlocked { .. } => "gate_blocked",
            Self::PatchDiagnosticBlocked { .. } => "patch_diagnostic_blocked",
            Self::BaseCatalogMismatch { .. } => "base_catalog_mismatch",
            Self::NoopCommitRejected => "noop_commit_rejected",
            Self::FaultInjected { .. } => "fault_injected",
            Self::PieStoreWriteBlocked => "pie_store_write_blocked",
            Self::RollbackStackEmpty => "rollback_stack_empty",
            Self::StoreHistoryResolutionFailed { .. } => "store_history_resolution_failed",
            Self::UnsupportedSchemaVersion { .. } => "unsupported_schema_version",
            Self::SnapshotDigestMismatch { .. } => "snapshot_digest_mismatch",
            Self::ParseError { .. } => "parse_error",
        }
    }
}

impl fmt::Display for I18nLocaleCatalogRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid i18n locale catalog runtime policy: {reason}")
            }
            Self::AssetDeltaError(err) => {
                write!(f, "i18n locale catalog asset delta error: {err}")
            }
            Self::StoreError(err) => {
                write!(f, "i18n locale catalog store error: {err}")
            }
            Self::DualDigestMismatch {
                patch_id,
                payload_valid,
                content_valid,
            } => write!(
                f,
                "dual BLAKE3 digest mismatch for patch `{patch_id}` (payload_valid={payload_valid}, content_valid={content_valid})"
            ),
            Self::ApprovalRequired { patch_id, reasons } => write!(
                f,
                "approval required for patch `{patch_id}`: {}",
                reasons.join("; ")
            ),
            Self::GateBlocked { patch_id, reasons } => {
                write!(f, "gate blocked patch `{patch_id}`: {}", reasons.join("; "))
            }
            Self::PatchDiagnosticBlocked {
                error_count,
                summary,
            } => write!(
                f,
                "patch diagnostic reported {error_count} error(s): {summary}"
            ),
            Self::BaseCatalogMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base catalog digest mismatch (expected {expected_hex}, actual {actual_hex})"
            ),
            Self::NoopCommitRejected => {
                write!(
                    f,
                    "no-op locale catalog delta patch commit rejected by policy"
                )
            }
            Self::FaultInjected { stage } => {
                write!(f, "injected hot-swap fault at stage `{stage}`")
            }
            Self::PieStoreWriteBlocked => {
                write!(
                    f,
                    "persistent store writes are blocked during an active PIE session"
                )
            }
            Self::RollbackStackEmpty => {
                write!(f, "local inverse-patch rollback stack is empty")
            }
            Self::StoreHistoryResolutionFailed {
                patch_id,
                expected_base_hex,
            } => write!(
                f,
                "cannot resolve base catalog `{expected_base_hex}` for store patch `{patch_id}`"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported runtime snapshot schema version: expected {expected}, got {actual}"
            ),
            Self::SnapshotDigestMismatch {
                expected_hex,
                computed_hex,
            } => write!(
                f,
                "runtime snapshot self-digest mismatch (expected {expected_hex}, computed {computed_hex})"
            ),
            Self::ParseError { format, detail } => {
                write!(f, "failed to parse runtime snapshot ({format}): {detail}")
            }
        }
    }
}

impl std::error::Error for I18nLocaleCatalogRuntimeBridgeError {}

impl From<LocaleCatalogDeltaError> for I18nLocaleCatalogRuntimeBridgeError {
    fn from(value: LocaleCatalogDeltaError) -> Self {
        Self::AssetDeltaError(value)
    }
}

impl From<I18nLocaleCatalogDeltaPatchStoreError> for I18nLocaleCatalogRuntimeBridgeError {
    fn from(value: I18nLocaleCatalogDeltaPatchStoreError) -> Self {
        Self::StoreError(value)
    }
}

#[derive(Debug, Clone)]
struct LocalRollbackRecord {
    tx_seq: u64,
    patch_id: Option<String>,
    rollback_plan: LocaleCatalogDeltaRollbackPlan,
    previous_store_snapshot: Option<I18nLocaleCatalogDeltaPatchSnapshot>,
}

#[derive(Debug, Clone)]
struct I18nLocaleCatalogPieSnapshot {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: I18nLocaleCatalogRuntimePolicy,
    active_manifest: LocaleCatalogManifest,
    active_store_snapshot: Option<I18nLocaleCatalogDeltaPatchSnapshot>,
    known_manifests_by_catalog_digest: BTreeMap<String, LocaleCatalogManifest>,
    rollback_stack: Vec<LocalRollbackRecord>,
    stats: I18nLocaleCatalogRuntimeStats,
    history: Vec<I18nLocaleCatalogTxHistoryEntry>,
    events: Vec<I18nLocaleCatalogRuntimeEvent>,
    diagnostics: Vec<I18nLocaleCatalogRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
}

enum StoreRollbackTarget<'a> {
    Sequence(u64),
    PatchId(&'a str),
}

struct HistoryRecordInput<'a> {
    tx_seq: u64,
    kind: I18nLocaleCatalogTxKind,
    status: I18nLocaleCatalogTxStatus,
    patch_id: Option<String>,
    store_snapshot_seq: Option<u64>,
    previous_manifest_digest_hex: &'a str,
    new_manifest_digest_hex: &'a str,
    detail: String,
}

/// 多语言文案目录增量补丁运行时热切换与 PIE 隔离桥接器。
#[derive(Debug, Clone)]
pub struct I18nLocaleCatalogDeltaPatchRuntimeBridge {
    runtime_generation: u64,
    tx_sequence: u64,
    event_sequence: u64,
    diagnostic_sequence: u64,
    policy: I18nLocaleCatalogRuntimePolicy,
    baseline_manifest: LocaleCatalogManifest,
    active_manifest: LocaleCatalogManifest,
    active_store_snapshot: Option<I18nLocaleCatalogDeltaPatchSnapshot>,
    known_manifests_by_catalog_digest: BTreeMap<String, LocaleCatalogManifest>,
    rollback_stack: Vec<LocalRollbackRecord>,
    stats: I18nLocaleCatalogRuntimeStats,
    history: Vec<I18nLocaleCatalogTxHistoryEntry>,
    events: Vec<I18nLocaleCatalogRuntimeEvent>,
    diagnostics: Vec<I18nLocaleCatalogRuntimeDiagnostic>,
    state_digest_blake3: [u8; 32],
    pie_snapshot: Option<I18nLocaleCatalogPieSnapshot>,
}

impl I18nLocaleCatalogDeltaPatchRuntimeBridge {
    /// 基于给定基线清单与策略构造新的运行时桥接器。
    pub fn new(
        baseline_manifest: LocaleCatalogManifest,
        policy: I18nLocaleCatalogRuntimePolicy,
    ) -> Result<Self, I18nLocaleCatalogRuntimeBridgeError> {
        policy.validate()?;
        baseline_manifest.validate_integrity()?;

        let mut known = BTreeMap::new();
        let baseline_catalog_hex = manifest_catalog_blake3_hex(&baseline_manifest)?;
        known.insert(baseline_catalog_hex, baseline_manifest.clone());

        let mut bridge = Self {
            runtime_generation: 0,
            tx_sequence: 0,
            event_sequence: 0,
            diagnostic_sequence: 0,
            policy,
            active_manifest: baseline_manifest.clone(),
            baseline_manifest,
            active_store_snapshot: None,
            known_manifests_by_catalog_digest: known,
            rollback_stack: Vec::new(),
            stats: I18nLocaleCatalogRuntimeStats::default(),
            history: Vec::new(),
            events: Vec::new(),
            diagnostics: Vec::new(),
            state_digest_blake3: [0_u8; 32],
            pie_snapshot: None,
        };
        bridge.recompute_state_digest();
        Ok(bridge)
    }

    /// 构造空文案条目基线的运行时桥接器。
    pub fn empty(
        catalog_id: impl Into<String>,
        locale: impl Into<String>,
        fallback_locale: impl Into<String>,
        policy: I18nLocaleCatalogRuntimePolicy,
    ) -> Result<Self, I18nLocaleCatalogRuntimeBridgeError> {
        let baseline = LocaleCatalogManifest::builder()
            .with_catalog_id(catalog_id)
            .with_locale(locale)
            .with_fallback_locale(fallback_locale)
            .build()?;
        Self::new(baseline, policy)
    }

    /// 以空目录为基线从持久化存储初始化运行时桥接器。
    pub fn from_store(
        store: &I18nLocaleCatalogDeltaPatchStore,
        catalog_id: impl Into<String>,
        locale: impl Into<String>,
        fallback_locale: impl Into<String>,
        policy: I18nLocaleCatalogRuntimePolicy,
    ) -> Result<(Self, I18nLocaleCatalogTxOutcome), I18nLocaleCatalogRuntimeBridgeError> {
        let mut bridge = Self::empty(catalog_id, locale, fallback_locale, policy)?;
        let outcome = bridge.load_from_store(store)?;
        Ok((bridge, outcome))
    }

    /// 以指定基线清单从持久化存储初始化运行时桥接器。
    pub fn from_store_with_baseline(
        store: &I18nLocaleCatalogDeltaPatchStore,
        baseline_manifest: LocaleCatalogManifest,
        policy: I18nLocaleCatalogRuntimePolicy,
    ) -> Result<(Self, I18nLocaleCatalogTxOutcome), I18nLocaleCatalogRuntimeBridgeError> {
        let mut bridge = Self::new(baseline_manifest, policy)?;
        let outcome = bridge.load_from_store(store)?;
        Ok((bridge, outcome))
    }

    /// 按 `Strict` / `SafeRecover` 策略从持久化存储加载当前生效快照。
    pub fn load_from_store(
        &mut self,
        store: &I18nLocaleCatalogDeltaPatchStore,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let mode = self.policy.store_load_mode;

        let (loaded_snapshot, recovery_report) = match mode {
            I18nLocaleCatalogStoreLoadMode::Strict => match store.load_active() {
                Ok(snap) => (snap, None),
                Err(err) => {
                    let bridge_err = I18nLocaleCatalogRuntimeBridgeError::StoreError(err);
                    self.record_rejected_tx(
                        I18nLocaleCatalogTxKind::LoadFromStore,
                        None,
                        None,
                        &prev_digest_hex,
                        I18nLocaleCatalogDiagnosticCode::StoreError,
                        None,
                        &bridge_err,
                    );
                    return Err(bridge_err);
                }
            },
            I18nLocaleCatalogStoreLoadMode::SafeRecover => match store.load_active_safe() {
                Ok(safe_outcome) => (safe_outcome.snapshot, safe_outcome.recovery),
                Err(err) => {
                    return Ok(self.degrade_to_baseline_on_load(
                        &prev_digest_hex,
                        None,
                        None,
                        format!("store safe load failed, degraded to baseline: {err}"),
                        None,
                    ));
                }
            },
        };

        if let Some(rec) = recovery_report.as_ref()
            && !matches!(
                rec.source,
                I18nLocaleCatalogDeltaPatchRecoverySource::ActiveIntact
            )
        {
            self.stats.store_recoveries = self.stats.store_recoveries.saturating_add(1);
        }

        let Some(snapshot) = loaded_snapshot else {
            if let Some(rec) = recovery_report.as_ref()
                && matches!(
                    rec.source,
                    I18nLocaleCatalogDeltaPatchRecoverySource::DegradedToEmpty
                )
            {
                return Ok(self.degrade_to_baseline_on_load(
                    &prev_digest_hex,
                    None,
                    None,
                    format!(
                        "store degraded to empty after quarantining {} file(s); fell back to baseline",
                        rec.quarantined_files.len()
                    ),
                    recovery_report,
                ));
            }

            let tx_seq = self.next_tx_seq();
            self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
            self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
            self.runtime_generation = self.runtime_generation.saturating_add(1);
            self.active_manifest = self.baseline_manifest.clone();
            self.active_store_snapshot = None;
            let new_digest_hex = self.active_manifest.manifest_digest_hex();
            let detail = String::from("store empty; activated clean baseline manifest");
            let tx_digest_blake3 = self.record_history(HistoryRecordInput {
                tx_seq,
                kind: I18nLocaleCatalogTxKind::LoadFromStore,
                status: I18nLocaleCatalogTxStatus::Committed,
                patch_id: None,
                store_snapshot_seq: None,
                previous_manifest_digest_hex: &prev_digest_hex,
                new_manifest_digest_hex: &new_digest_hex,
                detail: detail.clone(),
            });
            self.record_event(
                tx_seq,
                I18nLocaleCatalogEventKind::StoreLoaded,
                None,
                detail,
            );
            self.recompute_state_digest();
            return Ok(self.build_tx_outcome(
                tx_seq,
                I18nLocaleCatalogTxKind::LoadFromStore,
                I18nLocaleCatalogTxStatus::Committed,
                None,
                None,
                prev_digest_hex,
                new_digest_hex,
                tx_digest_blake3,
                None,
                recovery_report,
            ));
        };

        let preflight = self.preflight_store_snapshot_with_base_check(&snapshot, false);
        if preflight.verdict != I18nLocaleCatalogGateVerdict::Allowed {
            let err = preflight_to_error(&preflight);
            if mode == I18nLocaleCatalogStoreLoadMode::Strict {
                let code = preflight_diagnostic_code(&preflight);
                self.record_rejected_tx(
                    I18nLocaleCatalogTxKind::LoadFromStore,
                    Some(snapshot.patch_id.clone()),
                    Some(snapshot.snapshot_seq),
                    &prev_digest_hex,
                    code,
                    Some(snapshot.patch_id.clone()),
                    &err,
                );
                return Err(err);
            }
            return Ok(self.degrade_to_baseline_on_load(
                &prev_digest_hex,
                Some(snapshot.patch_id.clone()),
                Some(snapshot.snapshot_seq),
                format!(
                    "store snapshot rejected by gate under SafeRecover, degraded to baseline: {err}"
                ),
                recovery_report,
            ));
        }

        let resolved_manifest = match self
            .resolve_manifest_for_store_snapshot(Some(store), &snapshot)
        {
            Ok(manifest) => manifest,
            Err(err) => {
                if mode == I18nLocaleCatalogStoreLoadMode::Strict {
                    self.record_rejected_tx(
                        I18nLocaleCatalogTxKind::LoadFromStore,
                        Some(snapshot.patch_id.clone()),
                        Some(snapshot.snapshot_seq),
                        &prev_digest_hex,
                        I18nLocaleCatalogDiagnosticCode::BaseCatalogMismatch,
                        Some(snapshot.patch_id.clone()),
                        &err,
                    );
                    return Err(err);
                }
                return Ok(self.degrade_to_baseline_on_load(
                    &prev_digest_hex,
                    Some(snapshot.patch_id.clone()),
                    Some(snapshot.snapshot_seq),
                    format!("store snapshot incompatible with baseline under SafeRecover, degraded to baseline: {err}"),
                    recovery_report,
                ));
            }
        };

        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = resolved_manifest;
        self.remember_active_manifest();
        self.active_store_snapshot = Some(snapshot.clone());

        let new_digest_hex = self.active_manifest.manifest_digest_hex();
        let recovered = recovery_report.as_ref().is_some_and(|r| {
            !matches!(
                r.source,
                I18nLocaleCatalogDeltaPatchRecoverySource::ActiveIntact
            )
        });
        if recovered {
            self.record_diagnostic(
                tx_seq,
                I18nLocaleCatalogDiagnosticSeverity::Warning,
                I18nLocaleCatalogDiagnosticCode::StoreLoadRecovered,
                Some(snapshot.patch_id.clone()),
                format!(
                    "recovered store snapshot seq={} patch_id={} from backup/history",
                    snapshot.snapshot_seq, snapshot.patch_id
                ),
            );
        }

        let detail = if recovered {
            format!(
                "loaded recovered store snapshot seq={} patch_id={}",
                snapshot.snapshot_seq, snapshot.patch_id
            )
        } else {
            format!(
                "loaded store snapshot seq={} patch_id={}",
                snapshot.snapshot_seq, snapshot.patch_id
            )
        };
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nLocaleCatalogTxKind::LoadFromStore,
            status: I18nLocaleCatalogTxStatus::Committed,
            patch_id: Some(snapshot.patch_id.clone()),
            store_snapshot_seq: Some(snapshot.snapshot_seq),
            previous_manifest_digest_hex: &prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: detail.clone(),
        });
        self.record_event(
            tx_seq,
            if recovered {
                I18nLocaleCatalogEventKind::StoreRecovered
            } else {
                I18nLocaleCatalogEventKind::StoreLoaded
            },
            Some(snapshot.patch_id.clone()),
            detail,
        );
        self.recompute_state_digest();

        Ok(self.build_tx_outcome(
            tx_seq,
            I18nLocaleCatalogTxKind::LoadFromStore,
            I18nLocaleCatalogTxStatus::Committed,
            Some(snapshot.patch_id),
            Some(snapshot.snapshot_seq),
            prev_digest_hex,
            new_digest_hex,
            tx_digest_blake3,
            None,
            recovery_report,
        ))
    }

    /// 原子更新运行时热切换策略。
    pub fn update_policy(
        &mut self,
        policy: I18nLocaleCatalogRuntimePolicy,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        if let Err(err) = policy.validate() {
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::PolicyUpdated,
                None,
                None,
                &prev_digest_hex,
                I18nLocaleCatalogDiagnosticCode::PolicyRejected,
                None,
                &err,
            );
            return Err(err);
        }

        let tx_seq = self.next_tx_seq();
        self.policy = policy;
        self.trim_buffers();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);

        let detail = format!(
            "updated runtime policy (load_mode={}, audit_gate={})",
            self.policy.store_load_mode.as_str(),
            self.policy.audit_gate_policy.as_str()
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nLocaleCatalogTxKind::PolicyUpdated,
            status: I18nLocaleCatalogTxStatus::Committed,
            patch_id: None,
            store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
            previous_manifest_digest_hex: &prev_digest_hex,
            new_manifest_digest_hex: &prev_digest_hex,
            detail: detail.clone(),
        });
        self.record_event(
            tx_seq,
            I18nLocaleCatalogEventKind::PolicyUpdated,
            None,
            detail,
        );
        self.recompute_state_digest();

        Ok(self.build_tx_outcome(
            tx_seq,
            I18nLocaleCatalogTxKind::PolicyUpdated,
            I18nLocaleCatalogTxStatus::Committed,
            None,
            self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
            prev_digest_hex.clone(),
            prev_digest_hex,
            tx_digest_blake3,
            None,
            None,
        ))
    }

    /// 对资产层增量补丁执行离线诊断（只读）。
    #[must_use]
    pub fn diagnose_delta_patch(
        &self,
        patch: &LocaleCatalogDeltaPatch,
    ) -> LocaleCatalogDeltaDiagnosticReport {
        let options = self.policy.to_preflight_options();
        diagnose_i18n_locale_catalog_delta_with_options(&self.active_manifest, patch, &options)
    }

    /// 对资产层增量补丁执行预检验证（只读）。
    pub fn verify_delta_patch(
        &self,
        patch: &LocaleCatalogDeltaPatch,
    ) -> Result<LocaleCatalogDeltaVerificationReport, I18nLocaleCatalogRuntimeBridgeError> {
        let options = self.policy.to_preflight_options();
        Ok(verify_i18n_locale_catalog_delta_with_options(
            &self.active_manifest,
            patch,
            &options,
        )?)
    }

    /// 对持久化快照执行只读双层 BLAKE3 摘要校验与审批门禁评估（返回放行 / 需审批 / 阻断）。
    #[must_use]
    pub fn preflight_store_snapshot(
        &self,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
    ) -> I18nLocaleCatalogStorePreflightReport {
        self.preflight_store_snapshot_with_base_check(
            snapshot,
            self.policy.require_store_base_catalog_match,
        )
    }

    /// 事务化应用资产层增量补丁。
    pub fn apply_delta_patch(
        &mut self,
        patch: &LocaleCatalogDeltaPatch,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.apply_delta_patch_with_fault(patch, I18nLocaleCatalogHotSwapFault::None)
    }

    /// 带故障注入钩子事务化应用资产层增量补丁（失败时内存零污染）。
    pub fn apply_delta_patch_with_fault(
        &mut self,
        patch: &LocaleCatalogDeltaPatch,
        fault: I18nLocaleCatalogHotSwapFault,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();

        if !self.policy.allow_noop_commits && patch.is_no_op() {
            let err = I18nLocaleCatalogRuntimeBridgeError::NoopCommitRejected;
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::HotSwapDeltaPatch,
                None,
                None,
                &prev_digest_hex,
                I18nLocaleCatalogDiagnosticCode::NoopCommitRejected,
                None,
                &err,
            );
            return Err(err);
        }

        if let Err(err) = self.evaluate_asset_patch_policy_gates(patch) {
            let code = match &err {
                I18nLocaleCatalogRuntimeBridgeError::ApprovalRequired { .. } => {
                    I18nLocaleCatalogDiagnosticCode::StorePreflightApprovalRequired
                }
                _ => I18nLocaleCatalogDiagnosticCode::StorePreflightBlocked,
            };
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::HotSwapDeltaPatch,
                None,
                None,
                &prev_digest_hex,
                code,
                None,
                &err,
            );
            return Err(err);
        }

        let options = self.policy.to_preflight_options();
        if self.policy.enforce_patch_diagnostic_clean {
            let report = diagnose_i18n_locale_catalog_delta_with_options(
                &self.active_manifest,
                patch,
                &options,
            );
            if report.has_errors() {
                let summary = report
                    .diagnostics
                    .iter()
                    .take(3)
                    .map(|d| format!("{}:{}", d.code.as_str(), d.subject))
                    .collect::<Vec<_>>()
                    .join(", ");
                let err = I18nLocaleCatalogRuntimeBridgeError::PatchDiagnosticBlocked {
                    error_count: report.summary.error_count,
                    summary,
                };
                self.record_rejected_tx(
                    I18nLocaleCatalogTxKind::HotSwapDeltaPatch,
                    None,
                    None,
                    &prev_digest_hex,
                    I18nLocaleCatalogDiagnosticCode::PatchDiagnosticError,
                    None,
                    &err,
                );
                return Err(err);
            }
        }

        let (next_manifest, apply_outcome) =
            match apply_i18n_locale_catalog_delta_cloned_with_options(
                &self.active_manifest,
                patch,
                &options,
            ) {
                Ok(res) => res,
                Err(err) => {
                    let bridge_err = I18nLocaleCatalogRuntimeBridgeError::AssetDeltaError(err);
                    self.record_rejected_tx(
                        I18nLocaleCatalogTxKind::HotSwapDeltaPatch,
                        None,
                        None,
                        &prev_digest_hex,
                        I18nLocaleCatalogDiagnosticCode::AssetError,
                        None,
                        &bridge_err,
                    );
                    return Err(bridge_err);
                }
            };

        if matches!(fault, I18nLocaleCatalogHotSwapFault::FailBeforeCommit) {
            self.stats.fault_injections_triggered =
                self.stats.fault_injections_triggered.saturating_add(1);
            return Err(I18nLocaleCatalogRuntimeBridgeError::FaultInjected {
                stage: "before_commit",
            });
        }

        Ok(self.commit_manifest_transition(
            I18nLocaleCatalogTxKind::HotSwapDeltaPatch,
            None,
            None,
            prev_digest_hex,
            next_manifest,
            apply_outcome.rollback,
            None,
            format!(
                "applied locale catalog delta patch v{} (+{} ~{} -{})",
                patch.logical_patch_version,
                patch.stats.messages_added,
                patch.stats.messages_modified,
                patch.stats.messages_removed
            ),
        ))
    }

    /// 规划并事务化热切换至目标多语言目录清单。
    pub fn apply_target_manifest(
        &mut self,
        target_manifest: &LocaleCatalogManifest,
        logical_patch_version: u64,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.apply_target_manifest_with_fault(
            target_manifest,
            logical_patch_version,
            I18nLocaleCatalogHotSwapFault::None,
        )
    }

    /// 带故障注入钩子规划并事务化热切换至目标多语言目录清单。
    pub fn apply_target_manifest_with_fault(
        &mut self,
        target_manifest: &LocaleCatalogManifest,
        logical_patch_version: u64,
        fault: I18nLocaleCatalogHotSwapFault,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let patch = match plan_i18n_locale_catalog_delta(
            &self.active_manifest,
            target_manifest,
            logical_patch_version,
        ) {
            Ok(p) => p,
            Err(err) => {
                let bridge_err = I18nLocaleCatalogRuntimeBridgeError::AssetDeltaError(err);
                self.record_rejected_tx(
                    I18nLocaleCatalogTxKind::HotSwapTargetManifest,
                    None,
                    None,
                    &prev_digest_hex,
                    I18nLocaleCatalogDiagnosticCode::AssetError,
                    None,
                    &bridge_err,
                );
                return Err(bridge_err);
            }
        };

        if !self.policy.allow_noop_commits && patch.is_no_op() {
            let err = I18nLocaleCatalogRuntimeBridgeError::NoopCommitRejected;
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::HotSwapTargetManifest,
                None,
                None,
                &prev_digest_hex,
                I18nLocaleCatalogDiagnosticCode::NoopCommitRejected,
                None,
                &err,
            );
            return Err(err);
        }

        if let Err(err) = self.evaluate_asset_patch_policy_gates(&patch) {
            let code = match &err {
                I18nLocaleCatalogRuntimeBridgeError::ApprovalRequired { .. } => {
                    I18nLocaleCatalogDiagnosticCode::StorePreflightApprovalRequired
                }
                _ => I18nLocaleCatalogDiagnosticCode::StorePreflightBlocked,
            };
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::HotSwapTargetManifest,
                None,
                None,
                &prev_digest_hex,
                code,
                None,
                &err,
            );
            return Err(err);
        }

        let options = self.policy.to_preflight_options();
        let (next_manifest, apply_outcome) =
            match apply_i18n_locale_catalog_delta_cloned_with_options(
                &self.active_manifest,
                &patch,
                &options,
            ) {
                Ok(res) => res,
                Err(err) => {
                    let bridge_err = I18nLocaleCatalogRuntimeBridgeError::AssetDeltaError(err);
                    self.record_rejected_tx(
                        I18nLocaleCatalogTxKind::HotSwapTargetManifest,
                        None,
                        None,
                        &prev_digest_hex,
                        I18nLocaleCatalogDiagnosticCode::AssetError,
                        None,
                        &bridge_err,
                    );
                    return Err(bridge_err);
                }
            };

        if matches!(fault, I18nLocaleCatalogHotSwapFault::FailBeforeCommit) {
            self.stats.fault_injections_triggered =
                self.stats.fault_injections_triggered.saturating_add(1);
            return Err(I18nLocaleCatalogRuntimeBridgeError::FaultInjected {
                stage: "before_commit",
            });
        }

        Ok(self.commit_manifest_transition(
            I18nLocaleCatalogTxKind::HotSwapTargetManifest,
            None,
            None,
            prev_digest_hex,
            next_manifest,
            apply_outcome.rollback,
            None,
            format!(
                "applied target manifest v{} locale={}",
                logical_patch_version, target_manifest.locale
            ),
        ))
    }

    /// 仅在内存中验证并应用持久化层快照（不写盘，PIE 会话中安全可用）。
    pub fn apply_store_snapshot(
        &mut self,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.apply_store_snapshot_with_fault(snapshot, I18nLocaleCatalogHotSwapFault::None)
    }

    /// 带故障注入钩子仅在内存中应用持久化层快照。
    pub fn apply_store_snapshot_with_fault(
        &mut self,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
        fault: I18nLocaleCatalogHotSwapFault,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.apply_store_snapshot_inner(None, snapshot, fault)
    }

    /// 先通过双层 BLAKE3 摘要与审批门禁校验，再原子落盘到 `I18nLocaleCatalogDeltaPatchStore` 并提交至运行时内存。
    pub fn persist_and_apply_store_snapshot(
        &mut self,
        store: &I18nLocaleCatalogDeltaPatchStore,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.persist_and_apply_store_snapshot_with_fault(
            store,
            snapshot,
            I18nLocaleCatalogHotSwapFault::None,
        )
    }

    /// 带故障注入钩子执行「双层校验 -> 原子落盘 -> 内存提交」全流程，任何阶段失败均保证内存与持久层零污染。
    pub fn persist_and_apply_store_snapshot_with_fault(
        &mut self,
        store: &I18nLocaleCatalogDeltaPatchStore,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
        fault: I18nLocaleCatalogHotSwapFault,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let prev_digest_hex = self.active_manifest.manifest_digest_hex();
            let err = I18nLocaleCatalogRuntimeBridgeError::PieStoreWriteBlocked;
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::HotSwapStoreSnapshot,
                Some(snapshot.patch_id.clone()),
                Some(snapshot.snapshot_seq),
                &prev_digest_hex,
                I18nLocaleCatalogDiagnosticCode::PieStoreWriteBlocked,
                Some(snapshot.patch_id.clone()),
                &err,
            );
            return Err(err);
        }
        self.apply_store_snapshot_inner(Some(store), snapshot, fault)
    }

    /// 通过逆向补丁（`LocaleCatalogDeltaRollbackPlan`）原子回滚最近一次本地热切换事务。
    pub fn rollback_last_transaction(
        &mut self,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();
        let Some(record) = self.rollback_stack.last().cloned() else {
            let err = I18nLocaleCatalogRuntimeBridgeError::RollbackStackEmpty;
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::RollbackLastTx,
                None,
                None,
                &prev_digest_hex,
                I18nLocaleCatalogDiagnosticCode::RollbackStackEmpty,
                None,
                &err,
            );
            return Err(err);
        };

        let (restored_manifest, _verification) = apply_i18n_locale_catalog_delta_rollback_cloned(
            &self.active_manifest,
            &record.rollback_plan,
        )?;

        self.rollback_stack.pop();
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.rolled_back_transactions = self.stats.rolled_back_transactions.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = restored_manifest;
        self.remember_active_manifest();
        self.active_store_snapshot = record.previous_store_snapshot;

        let new_digest_hex = self.active_manifest.manifest_digest_hex();
        let store_seq = self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq);
        let detail = format!("rolled back local tx_seq={}", record.tx_seq);
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nLocaleCatalogTxKind::RollbackLastTx,
            status: I18nLocaleCatalogTxStatus::RolledBack,
            patch_id: record.patch_id.clone(),
            store_snapshot_seq: store_seq,
            previous_manifest_digest_hex: &prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: detail.clone(),
        });
        self.record_event(
            tx_seq,
            I18nLocaleCatalogEventKind::RollbackCommitted,
            record.patch_id.clone(),
            detail,
        );
        self.recompute_state_digest();

        Ok(self.build_tx_outcome(
            tx_seq,
            I18nLocaleCatalogTxKind::RollbackLastTx,
            I18nLocaleCatalogTxStatus::RolledBack,
            record.patch_id,
            store_seq,
            prev_digest_hex,
            new_digest_hex,
            tx_digest_blake3,
            None,
            None,
        ))
    }

    /// 按持久化历史序号确定性回滚存储与运行时状态。
    pub fn rollback_to_store_sequence(
        &mut self,
        store: &I18nLocaleCatalogDeltaPatchStore,
        target_seq: u64,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.rollback_to_store_sequence_with_fault(
            store,
            target_seq,
            I18nLocaleCatalogHotSwapFault::None,
        )
    }

    /// 带故障注入钩子按持久化历史序号确定性回滚存储与运行时状态。
    pub fn rollback_to_store_sequence_with_fault(
        &mut self,
        store: &I18nLocaleCatalogDeltaPatchStore,
        target_seq: u64,
        fault: I18nLocaleCatalogHotSwapFault,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.rollback_store_inner(
            store,
            StoreRollbackTarget::Sequence(target_seq),
            I18nLocaleCatalogTxKind::RollbackToStoreSequence,
            fault,
        )
    }

    /// 按 `patch_id` 确定性回滚存储与运行时状态。
    pub fn rollback_to_store_patch_id(
        &mut self,
        store: &I18nLocaleCatalogDeltaPatchStore,
        patch_id: &str,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.rollback_to_store_patch_id_with_fault(
            store,
            patch_id,
            I18nLocaleCatalogHotSwapFault::None,
        )
    }

    /// 带故障注入钩子按 `patch_id` 确定性回滚存储与运行时状态。
    pub fn rollback_to_store_patch_id_with_fault(
        &mut self,
        store: &I18nLocaleCatalogDeltaPatchStore,
        patch_id: &str,
        fault: I18nLocaleCatalogHotSwapFault,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        self.rollback_store_inner(
            store,
            StoreRollbackTarget::PatchId(patch_id),
            I18nLocaleCatalogTxKind::RollbackToStorePatchId,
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
            I18nLocaleCatalogEventKind::PieEntered,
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

    /// 捕获带域分离 BLAKE3 自摘要的完整运行时快照。
    #[must_use]
    pub fn capture_snapshot(&self) -> I18nLocaleCatalogRuntimeSnapshot {
        let mut active_messages = BTreeMap::new();
        for (key, entry) in &self.active_manifest.entries {
            active_messages.insert(
                key.clone(),
                I18nLocaleCatalogActiveMessageSummary {
                    message_key: entry.message_key.clone(),
                    default_text: entry.default_text.clone(),
                    plural_form_count: entry.plural_forms.len(),
                    placeholder_count: entry.placeholders.len(),
                    status: entry.status.as_str().to_owned(),
                    protection_policy: entry.protection_policy.as_str().to_owned(),
                },
            );
        }

        let mut snapshot = I18nLocaleCatalogRuntimeSnapshot {
            schema_version: I18N_LOCALE_CATALOG_DELTA_BRIDGE_SCHEMA_VERSION,
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            pie_session_active: self.is_pie_session_active(),
            catalog_id: self.active_manifest.catalog_id.clone(),
            locale: self.active_manifest.locale.clone(),
            fallback_locale: self.active_manifest.fallback_locale.clone(),
            active_manifest_digest_hex: self.active_manifest.manifest_digest_hex(),
            baseline_manifest_digest_hex: self.baseline_manifest.manifest_digest_hex(),
            active_store_patch_id: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.clone()),
            active_store_snapshot_seq: self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
            active_store_payload_blake3_hex: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.payload_blake3_hex.clone()),
            active_store_content_blake3_hex: self
                .active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.clone()),
            rollback_stack_depth: self.rollback_stack.len(),
            store_load_mode: self.policy.store_load_mode,
            audit_gate_policy: self.policy.audit_gate_policy,
            active_messages,
            stats: self.stats,
            history: self.history.clone(),
            events: self.events.clone(),
            diagnostics: self.diagnostics.clone(),
            state_digest_blake3: self.state_digest_blake3,
            snapshot_digest_blake3: [0_u8; 32],
        };
        snapshot.snapshot_digest_blake3 = compute_runtime_snapshot_digest(&snapshot);
        snapshot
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
    pub const fn is_pie_session_active(&self) -> bool {
        self.pie_snapshot.is_some()
    }

    #[must_use]
    pub const fn policy(&self) -> &I18nLocaleCatalogRuntimePolicy {
        &self.policy
    }

    #[must_use]
    pub const fn active_manifest(&self) -> &LocaleCatalogManifest {
        &self.active_manifest
    }

    #[must_use]
    pub const fn baseline_manifest(&self) -> &LocaleCatalogManifest {
        &self.baseline_manifest
    }

    #[must_use]
    pub const fn active_store_snapshot(&self) -> Option<&I18nLocaleCatalogDeltaPatchSnapshot> {
        self.active_store_snapshot.as_ref()
    }

    #[must_use]
    pub fn active_message_entry(&self, message_key: &str) -> Option<&LocaleMessageEntry> {
        self.active_manifest.entries.get(message_key)
    }

    #[must_use]
    pub fn active_message_keys(&self) -> Vec<String> {
        self.active_manifest.entries.keys().cloned().collect()
    }

    #[must_use]
    pub const fn rollback_stack_depth(&self) -> usize {
        self.rollback_stack.len()
    }

    #[must_use]
    pub const fn stats(&self) -> &I18nLocaleCatalogRuntimeStats {
        &self.stats
    }

    #[must_use]
    pub fn history(&self) -> &[I18nLocaleCatalogTxHistoryEntry] {
        &self.history
    }

    #[must_use]
    pub fn events(&self) -> &[I18nLocaleCatalogRuntimeEvent] {
        &self.events
    }

    #[must_use]
    pub fn diagnostics(&self) -> &[I18nLocaleCatalogRuntimeDiagnostic] {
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

    // =========================================================================
    // 内部实现细节
    // =========================================================================

    fn preflight_store_snapshot_with_base_check(
        &self,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
        enforce_base_match: bool,
    ) -> I18nLocaleCatalogStorePreflightReport {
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

        if enforce_base_match
            && let Ok(active_catalog_hex) = manifest_catalog_blake3_hex(&self.active_manifest)
            && snapshot.base_catalog_blake3_hex != active_catalog_hex
        {
            blocked = true;
            reasons.push(format!(
                "base_catalog_blake3_hex mismatch (expected {}, got {})",
                active_catalog_hex, snapshot.base_catalog_blake3_hex
            ));
        }

        let audit_status = snapshot.preflight_audit.status;
        if self.policy.reject_blocked_audit
            && audit_status == I18nLocaleCatalogDeltaAuditStatus::Blocked
        {
            blocked = true;
            reasons.push(String::from("preflight audit status is Blocked"));
        } else if !self
            .policy
            .audit_gate_policy
            .allows_audit_status(audit_status)
        {
            match audit_status {
                I18nLocaleCatalogDeltaAuditStatus::Blocked => blocked = true,
                I18nLocaleCatalogDeltaAuditStatus::Warning
                | I18nLocaleCatalogDeltaAuditStatus::Clean => approval_required = true,
            }
            reasons.push(format!(
                "audit status '{}' not permitted by gate '{}'",
                audit_status.as_str(),
                self.policy.audit_gate_policy.as_str()
            ));
        }

        let mut unapproved_protected_locales = BTreeSet::new();
        for loc in [&snapshot.base_locale, &snapshot.target_locale] {
            if self.policy.protected_locales.contains(loc.as_str())
                && !self.policy.is_protected_locale_approved(loc.as_str())
            {
                unapproved_protected_locales.insert(loc.clone());
            }
        }
        if !unapproved_protected_locales.is_empty() {
            approval_required = true;
            reasons.push(format!(
                "protected locale mutation requires approval: {}",
                unapproved_protected_locales
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        let mut unapproved_protected_keys = BTreeSet::new();
        let mut unapproved_placeholder_drift_keys = BTreeSet::new();
        let mut unapproved_override_domains = BTreeSet::new();
        let mut deletion_count = 0usize;

        for delta in &snapshot.message_deltas {
            if self.policy.enforce_override_domain_allowlist {
                let domain = extract_message_domain(&delta.message_key);
                if !self.policy.approved_override_domains.contains(domain) {
                    unapproved_override_domains.insert(domain.to_owned());
                }
            }

            let is_protected_entry = delta
                .base_entry
                .as_ref()
                .is_some_and(I18nLocaleMessageRecord::is_protected)
                || self.policy.is_key_in_protected_prefix(&delta.message_key);
            if is_protected_entry && !self.policy.is_locked_key_approved(&delta.message_key) {
                unapproved_protected_keys.insert(delta.message_key.clone());
            }

            if delta.op == StoreDeltaOpKind::Remove {
                deletion_count = deletion_count.saturating_add(1);
            }

            if let (Some(base), Some(target)) = (&delta.base_entry, &delta.target_entry)
                && has_store_placeholder_drift(base, target)
                && !self
                    .policy
                    .is_placeholder_drift_approved(&delta.message_key)
            {
                unapproved_placeholder_drift_keys.insert(delta.message_key.clone());
            }
        }

        if !unapproved_protected_keys.is_empty() {
            approval_required = true;
            reasons.push(format!(
                "protected/locked message keys require approval: {}",
                unapproved_protected_keys
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

        if !unapproved_placeholder_drift_keys.is_empty() {
            approval_required = true;
            reasons.push(format!(
                "placeholder type drift requires approval: {}",
                unapproved_placeholder_drift_keys
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }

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

        let high_risk_deletion_count = if let Some(limit) = self.policy.max_unapproved_deletions
            && deletion_count > limit
            && !self.policy.allow_high_risk_deletions
        {
            approval_required = true;
            reasons.push(format!(
                "high-risk deletion count {deletion_count} exceeds unapproved limit {limit}"
            ));
            deletion_count
        } else {
            0
        };

        let verdict = if blocked {
            I18nLocaleCatalogGateVerdict::Blocked
        } else if approval_required {
            I18nLocaleCatalogGateVerdict::ApprovalRequired
        } else {
            I18nLocaleCatalogGateVerdict::Allowed
        };

        I18nLocaleCatalogStorePreflightReport {
            patch_id: snapshot.patch_id.clone(),
            snapshot_seq: snapshot.snapshot_seq,
            verdict,
            payload_digest_valid,
            content_digest_valid,
            audit_status,
            unapproved_protected_locales,
            unapproved_protected_keys,
            unapproved_placeholder_drift_keys,
            unapproved_override_domains,
            high_risk_deletion_count,
            reasons,
        }
    }

    fn evaluate_asset_patch_policy_gates(
        &self,
        patch: &LocaleCatalogDeltaPatch,
    ) -> Result<(), I18nLocaleCatalogRuntimeBridgeError> {
        let mut approval_reasons = Vec::new();

        for loc in [&patch.base_locale, &patch.target_locale] {
            if self.policy.protected_locales.contains(loc.as_str())
                && !self.policy.is_protected_locale_approved(loc.as_str())
            {
                approval_reasons.push(format!(
                    "protected locale `{loc}` mutation requires approval"
                ));
            }
        }

        let mut unapproved_prefix_keys = BTreeSet::new();
        let mut unapproved_domains = BTreeSet::new();
        let mut deletion_count = 0usize;

        for delta in &patch.message_deltas {
            if self.policy.enforce_override_domain_allowlist {
                let domain = extract_message_domain(&delta.message_key);
                if !self.policy.approved_override_domains.contains(domain) {
                    unapproved_domains.insert(domain.to_owned());
                }
            }
            if self.policy.is_key_in_protected_prefix(&delta.message_key)
                && !self.policy.is_locked_key_approved(&delta.message_key)
            {
                unapproved_prefix_keys.insert(delta.message_key.clone());
            }
            if delta.op == LocaleCatalogDeltaOpKind::Remove {
                deletion_count = deletion_count.saturating_add(1);
            }
        }

        if !unapproved_prefix_keys.is_empty() {
            approval_reasons.push(format!(
                "protected key prefix requires approval: {}",
                unapproved_prefix_keys
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !unapproved_domains.is_empty() {
            approval_reasons.push(format!(
                "override domains not in allowlist: {}",
                unapproved_domains
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if let Some(limit) = self.policy.max_unapproved_deletions
            && deletion_count > limit
            && !self.policy.allow_high_risk_deletions
        {
            approval_reasons.push(format!(
                "high-risk deletion count {deletion_count} exceeds unapproved limit {limit}"
            ));
        }

        if !approval_reasons.is_empty() {
            return Err(I18nLocaleCatalogRuntimeBridgeError::ApprovalRequired {
                patch_id: format!("delta-v{}", patch.logical_patch_version),
                reasons: approval_reasons,
            });
        }
        Ok(())
    }

    fn apply_store_snapshot_inner(
        &mut self,
        store: Option<&I18nLocaleCatalogDeltaPatchStore>,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
        fault: I18nLocaleCatalogHotSwapFault,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();

        let preflight = self.preflight_store_snapshot(snapshot);
        if preflight.verdict != I18nLocaleCatalogGateVerdict::Allowed {
            let err = preflight_to_error(&preflight);
            let code = preflight_diagnostic_code(&preflight);
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::HotSwapStoreSnapshot,
                Some(snapshot.patch_id.clone()),
                Some(snapshot.snapshot_seq),
                &prev_digest_hex,
                code,
                Some(snapshot.patch_id.clone()),
                &err,
            );
            return Err(err);
        }

        if !self.policy.allow_noop_commits
            && snapshot.message_deltas.is_empty()
            && !snapshot.stats.catalog_id_changed
            && !snapshot.stats.locale_changed
            && !snapshot.stats.fallback_locale_changed
        {
            let err = I18nLocaleCatalogRuntimeBridgeError::NoopCommitRejected;
            self.record_rejected_tx(
                I18nLocaleCatalogTxKind::HotSwapStoreSnapshot,
                Some(snapshot.patch_id.clone()),
                Some(snapshot.snapshot_seq),
                &prev_digest_hex,
                I18nLocaleCatalogDiagnosticCode::NoopCommitRejected,
                Some(snapshot.patch_id.clone()),
                &err,
            );
            return Err(err);
        }

        let next_manifest = match self.resolve_manifest_for_store_snapshot(store, snapshot) {
            Ok(m) => m,
            Err(err) => {
                self.record_rejected_tx(
                    I18nLocaleCatalogTxKind::HotSwapStoreSnapshot,
                    Some(snapshot.patch_id.clone()),
                    Some(snapshot.snapshot_seq),
                    &prev_digest_hex,
                    I18nLocaleCatalogDiagnosticCode::BaseCatalogMismatch,
                    Some(snapshot.patch_id.clone()),
                    &err,
                );
                return Err(err);
            }
        };

        let forward_patch = plan_i18n_locale_catalog_delta(
            &self.active_manifest,
            &next_manifest,
            snapshot.logical_patch_version.max(1),
        )?;
        let (_, apply_outcome) = apply_i18n_locale_catalog_delta_cloned_with_options(
            &self.active_manifest,
            &forward_patch,
            &LocaleCatalogDeltaPreflightOptions::for_rollback(),
        )?;

        if matches!(fault, I18nLocaleCatalogHotSwapFault::FailBeforeCommit) {
            self.stats.fault_injections_triggered =
                self.stats.fault_injections_triggered.saturating_add(1);
            return Err(I18nLocaleCatalogRuntimeBridgeError::FaultInjected {
                stage: "before_commit",
            });
        }

        if let Some(store_ref) = store {
            let store_fault = match fault {
                I18nLocaleCatalogHotSwapFault::FailDuringStorePersist(inj) => inj,
                I18nLocaleCatalogHotSwapFault::None
                | I18nLocaleCatalogHotSwapFault::FailBeforeCommit => {
                    I18nLocaleCatalogDeltaPatchFaultInjection::None
                }
            };
            if let Err(err) = store_ref.save_snapshot_with_fault(snapshot, store_fault) {
                if !matches!(store_fault, I18nLocaleCatalogDeltaPatchFaultInjection::None) {
                    self.stats.fault_injections_triggered =
                        self.stats.fault_injections_triggered.saturating_add(1);
                }
                return Err(I18nLocaleCatalogRuntimeBridgeError::StoreError(err));
            }
        }

        Ok(self.commit_manifest_transition(
            I18nLocaleCatalogTxKind::HotSwapStoreSnapshot,
            Some(snapshot.patch_id.clone()),
            Some(snapshot.snapshot_seq),
            prev_digest_hex,
            next_manifest,
            apply_outcome.rollback,
            Some(snapshot.clone()),
            format!(
                "applied store snapshot seq={} patch_id={}",
                snapshot.snapshot_seq, snapshot.patch_id
            ),
        ))
    }

    fn rollback_store_inner(
        &mut self,
        store: &I18nLocaleCatalogDeltaPatchStore,
        target: StoreRollbackTarget<'_>,
        kind: I18nLocaleCatalogTxKind,
        fault: I18nLocaleCatalogHotSwapFault,
    ) -> Result<I18nLocaleCatalogTxOutcome, I18nLocaleCatalogRuntimeBridgeError> {
        let prev_digest_hex = self.active_manifest.manifest_digest_hex();

        if self.is_pie_session_active() && self.policy.reject_store_writes_during_pie {
            let err = I18nLocaleCatalogRuntimeBridgeError::PieStoreWriteBlocked;
            self.record_rejected_tx(
                kind,
                None,
                None,
                &prev_digest_hex,
                I18nLocaleCatalogDiagnosticCode::PieStoreWriteBlocked,
                None,
                &err,
            );
            return Err(err);
        }

        let target_snapshot = match target {
            StoreRollbackTarget::Sequence(seq) => store.load_history_sequence(seq),
            StoreRollbackTarget::PatchId(pid) => store.load_by_patch_id(pid),
        }?;

        let preflight = self.preflight_store_snapshot_with_base_check(&target_snapshot, false);
        if preflight.verdict != I18nLocaleCatalogGateVerdict::Allowed {
            let err = preflight_to_error(&preflight);
            let code = preflight_diagnostic_code(&preflight);
            self.record_rejected_tx(
                kind,
                Some(target_snapshot.patch_id.clone()),
                Some(target_snapshot.snapshot_seq),
                &prev_digest_hex,
                code,
                Some(target_snapshot.patch_id.clone()),
                &err,
            );
            return Err(err);
        }

        let restored_manifest =
            self.resolve_manifest_for_store_snapshot(Some(store), &target_snapshot)?;

        if matches!(fault, I18nLocaleCatalogHotSwapFault::FailBeforeCommit) {
            self.stats.fault_injections_triggered =
                self.stats.fault_injections_triggered.saturating_add(1);
            return Err(I18nLocaleCatalogRuntimeBridgeError::FaultInjected {
                stage: "before_commit",
            });
        }

        let next_seq = compute_next_store_sequence(store)?;
        let rollback_patch_id = format!("rb-seq-{}-to-{}", target_snapshot.snapshot_seq, next_seq);

        if let I18nLocaleCatalogHotSwapFault::FailDuringStorePersist(inj) = fault
            && !matches!(inj, I18nLocaleCatalogDeltaPatchFaultInjection::None)
        {
            let synthetic = I18nLocaleCatalogDeltaPatchSnapshot::build(
                I18nLocaleCatalogDeltaPatchBuildParams {
                    snapshot_seq: next_seq,
                    logical_patch_version: target_snapshot.logical_patch_version,
                    patch_id: rollback_patch_id,
                    base_catalog_id: target_snapshot.base_catalog_id.clone(),
                    target_catalog_id: target_snapshot.target_catalog_id.clone(),
                    base_locale: target_snapshot.base_locale.clone(),
                    target_locale: target_snapshot.target_locale.clone(),
                    base_fallback_locale: target_snapshot.base_fallback_locale.clone(),
                    target_fallback_locale: target_snapshot.target_fallback_locale.clone(),
                    base_catalog_blake3_hex: target_snapshot.base_catalog_blake3_hex.clone(),
                    target_catalog_blake3_hex: target_snapshot.target_catalog_blake3_hex.clone(),
                    message_deltas: target_snapshot.message_deltas.clone(),
                    extra_audit_findings: Vec::new(),
                    tags: target_snapshot.tags.clone(),
                    metadata: target_snapshot.metadata.clone(),
                },
            )?;
            self.stats.fault_injections_triggered =
                self.stats.fault_injections_triggered.saturating_add(1);
            store.save_snapshot_with_fault(&synthetic, inj)?;
            return Err(I18nLocaleCatalogRuntimeBridgeError::FaultInjected {
                stage: "store_persist",
            });
        }

        let rollback_report = match target {
            StoreRollbackTarget::Sequence(seq) => {
                store.rollback_to_sequence(seq, next_seq, &rollback_patch_id)?
            }
            StoreRollbackTarget::PatchId(pid) => {
                store.rollback_to_patch_id(pid, next_seq, &rollback_patch_id)?
            }
        };
        let new_active_store_snap = store.load_active()?;

        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.rolled_back_transactions = self.stats.rolled_back_transactions.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = restored_manifest;
        self.remember_active_manifest();
        self.active_store_snapshot = new_active_store_snap;

        let new_digest_hex = self.active_manifest.manifest_digest_hex();
        let detail = format!(
            "rolled back store to source seq={} patch_id={} -> new seq={} patch_id={}",
            rollback_report.source_sequence,
            rollback_report.source_patch_id,
            rollback_report.new_sequence,
            rollback_report.new_patch_id
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: I18nLocaleCatalogTxStatus::RolledBack,
            patch_id: Some(rollback_report.new_patch_id.clone()),
            store_snapshot_seq: Some(rollback_report.new_sequence),
            previous_manifest_digest_hex: &prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: detail.clone(),
        });
        self.record_event(
            tx_seq,
            I18nLocaleCatalogEventKind::RollbackCommitted,
            Some(rollback_report.new_patch_id.clone()),
            detail,
        );
        self.recompute_state_digest();

        Ok(self.build_tx_outcome(
            tx_seq,
            kind,
            I18nLocaleCatalogTxStatus::RolledBack,
            Some(rollback_report.new_patch_id.clone()),
            Some(rollback_report.new_sequence),
            prev_digest_hex,
            new_digest_hex,
            tx_digest_blake3,
            Some(rollback_report),
            None,
        ))
    }

    fn resolve_manifest_for_store_snapshot(
        &self,
        store: Option<&I18nLocaleCatalogDeltaPatchStore>,
        snapshot: &I18nLocaleCatalogDeltaPatchSnapshot,
    ) -> Result<LocaleCatalogManifest, I18nLocaleCatalogRuntimeBridgeError> {
        let approval_options = self.policy.to_store_approval_options();

        // 1. 优先尝试直接基于当前活跃清单应用
        let active_catalog = manifest_to_store_catalog_snapshot(&self.active_manifest)?;
        if active_catalog.catalog_blake3_hex == snapshot.base_catalog_blake3_hex {
            let next_catalog = apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
                &active_catalog,
                snapshot,
                1,
                &approval_options,
            )?;
            return store_catalog_snapshot_to_manifest(&next_catalog);
        }

        // 2. 检查已知历史清单缓存（含基线清单及过往已提交状态）
        if let Some(known_base) = self
            .known_manifests_by_catalog_digest
            .get(&snapshot.base_catalog_blake3_hex)
        {
            let base_catalog = manifest_to_store_catalog_snapshot(known_base)?;
            let next_catalog = apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
                &base_catalog,
                snapshot,
                1,
                &approval_options,
            )?;
            return store_catalog_snapshot_to_manifest(&next_catalog);
        }

        // 3. 若提供了 store，从基线出发按历史环有序重放以推导基底目录
        if let Some(store_ref) = store
            && let Ok(summaries) = store_ref.list_history()
        {
            let mut derived_catalogs: BTreeMap<String, I18nLocaleCatalogSnapshot> = BTreeMap::new();
            let baseline_catalog = manifest_to_store_catalog_snapshot(&self.baseline_manifest)?;
            derived_catalogs.insert(
                baseline_catalog.catalog_blake3_hex.clone(),
                baseline_catalog,
            );

            let replay_approval = I18nLocaleCatalogDeltaApprovalOptions {
                allow_locked_message_mutation: true,
                approved_locked_message_keys: BTreeSet::new(),
                allow_placeholder_type_drift: true,
                approved_placeholder_drift_keys: BTreeSet::new(),
            };

            for summary in summaries {
                if let Ok(hist_snap) = store_ref.load_history_sequence(summary.snapshot_seq)
                    && let Some(base_cat) = derived_catalogs
                        .get(&hist_snap.base_catalog_blake3_hex)
                        .cloned()
                    && let Ok(next_cat) =
                        apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
                            &base_cat,
                            &hist_snap,
                            1,
                            &replay_approval,
                        )
                {
                    derived_catalogs.insert(next_cat.catalog_blake3_hex.clone(), next_cat);
                }
            }

            if let Some(base_cat) = derived_catalogs.get(&snapshot.base_catalog_blake3_hex) {
                let next_catalog = apply_i18n_locale_catalog_delta_patch_to_catalog_with_options(
                    base_cat,
                    snapshot,
                    1,
                    &approval_options,
                )?;
                return store_catalog_snapshot_to_manifest(&next_catalog);
            }
        }

        Err(
            I18nLocaleCatalogRuntimeBridgeError::StoreHistoryResolutionFailed {
                patch_id: snapshot.patch_id.clone(),
                expected_base_hex: snapshot.base_catalog_blake3_hex.clone(),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_manifest_transition(
        &mut self,
        kind: I18nLocaleCatalogTxKind,
        patch_id: Option<String>,
        store_snapshot_seq: Option<u64>,
        prev_digest_hex: String,
        next_manifest: LocaleCatalogManifest,
        rollback_plan: LocaleCatalogDeltaRollbackPlan,
        next_store_snapshot: Option<I18nLocaleCatalogDeltaPatchSnapshot>,
        detail: String,
    ) -> I18nLocaleCatalogTxOutcome {
        let tx_seq = self.next_tx_seq();
        let prev_store_snapshot = self.active_store_snapshot.clone();

        self.rollback_stack.push(LocalRollbackRecord {
            tx_seq,
            patch_id: patch_id.clone(),
            rollback_plan,
            previous_store_snapshot: prev_store_snapshot,
        });
        self.trim_rollback_stack();

        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.committed_transactions = self.stats.committed_transactions.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = next_manifest;
        self.remember_active_manifest();
        if let Some(snap) = next_store_snapshot {
            self.active_store_snapshot = Some(snap);
        }

        let new_digest_hex = self.active_manifest.manifest_digest_hex();
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: I18nLocaleCatalogTxStatus::Committed,
            patch_id: patch_id.clone(),
            store_snapshot_seq,
            previous_manifest_digest_hex: &prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: detail.clone(),
        });
        self.record_event(
            tx_seq,
            I18nLocaleCatalogEventKind::HotSwapCommitted,
            patch_id.clone(),
            detail,
        );
        self.recompute_state_digest();

        self.build_tx_outcome(
            tx_seq,
            kind,
            I18nLocaleCatalogTxStatus::Committed,
            patch_id,
            store_snapshot_seq,
            prev_digest_hex,
            new_digest_hex,
            tx_digest_blake3,
            None,
            None,
        )
    }

    fn degrade_to_baseline_on_load(
        &mut self,
        prev_digest_hex: &str,
        patch_id: Option<String>,
        store_snapshot_seq: Option<u64>,
        reason: String,
        recovery_report: Option<I18nLocaleCatalogDeltaPatchRecoveryReport>,
    ) -> I18nLocaleCatalogTxOutcome {
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.degraded_to_baseline_count =
            self.stats.degraded_to_baseline_count.saturating_add(1);
        self.runtime_generation = self.runtime_generation.saturating_add(1);
        self.active_manifest = self.baseline_manifest.clone();
        self.active_store_snapshot = None;
        let new_digest_hex = self.active_manifest.manifest_digest_hex();

        self.record_diagnostic(
            tx_seq,
            I18nLocaleCatalogDiagnosticSeverity::Warning,
            I18nLocaleCatalogDiagnosticCode::StoreLoadDegradedToBaseline,
            patch_id.clone(),
            reason.clone(),
        );
        let tx_digest_blake3 = self.record_history(HistoryRecordInput {
            tx_seq,
            kind: I18nLocaleCatalogTxKind::LoadFromStore,
            status: I18nLocaleCatalogTxStatus::DegradedToBaseline,
            patch_id: patch_id.clone(),
            store_snapshot_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: &new_digest_hex,
            detail: reason.clone(),
        });
        self.record_event(
            tx_seq,
            I18nLocaleCatalogEventKind::DegradedToBaseline,
            patch_id.clone(),
            reason,
        );
        self.recompute_state_digest();

        self.build_tx_outcome(
            tx_seq,
            I18nLocaleCatalogTxKind::LoadFromStore,
            I18nLocaleCatalogTxStatus::DegradedToBaseline,
            patch_id,
            store_snapshot_seq,
            prev_digest_hex.to_owned(),
            new_digest_hex,
            tx_digest_blake3,
            None,
            recovery_report,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn record_rejected_tx(
        &mut self,
        kind: I18nLocaleCatalogTxKind,
        patch_id: Option<String>,
        store_snapshot_seq: Option<u64>,
        prev_digest_hex: &str,
        diag_code: I18nLocaleCatalogDiagnosticCode,
        subject: Option<String>,
        err: &I18nLocaleCatalogRuntimeBridgeError,
    ) {
        let tx_seq = self.next_tx_seq();
        self.stats.total_transactions = self.stats.total_transactions.saturating_add(1);
        self.stats.rejected_transactions = self.stats.rejected_transactions.saturating_add(1);
        let detail = err.to_string();
        self.record_diagnostic(
            tx_seq,
            I18nLocaleCatalogDiagnosticSeverity::Error,
            diag_code,
            subject,
            detail.clone(),
        );
        let _ = self.record_history(HistoryRecordInput {
            tx_seq,
            kind,
            status: I18nLocaleCatalogTxStatus::Rejected,
            patch_id: patch_id.clone(),
            store_snapshot_seq,
            previous_manifest_digest_hex: prev_digest_hex,
            new_manifest_digest_hex: prev_digest_hex,
            detail: detail.clone(),
        });
        self.record_event(
            tx_seq,
            I18nLocaleCatalogEventKind::HotSwapRejected,
            patch_id,
            detail,
        );
        self.recompute_state_digest();
    }

    #[allow(clippy::too_many_arguments)]
    fn build_tx_outcome(
        &self,
        tx_seq: u64,
        kind: I18nLocaleCatalogTxKind,
        status: I18nLocaleCatalogTxStatus,
        patch_id: Option<String>,
        store_snapshot_seq: Option<u64>,
        previous_manifest_digest_hex: String,
        new_manifest_digest_hex: String,
        tx_digest_blake3: [u8; 32],
        store_rollback_report: Option<I18nLocaleCatalogDeltaPatchRollbackReport>,
        recovery_report: Option<I18nLocaleCatalogDeltaPatchRecoveryReport>,
    ) -> I18nLocaleCatalogTxOutcome {
        I18nLocaleCatalogTxOutcome {
            tx_seq,
            runtime_generation: self.runtime_generation,
            kind,
            status,
            patch_id,
            store_snapshot_seq,
            previous_manifest_digest_hex,
            new_manifest_digest_hex,
            active_locale: self.active_manifest.locale.clone(),
            active_message_count: self.active_manifest.entries.len(),
            state_digest_blake3: self.state_digest_blake3,
            tx_digest_blake3,
            store_rollback_report,
            recovery_report,
        }
    }

    fn remember_active_manifest(&mut self) {
        if let Ok(cat_hex) = manifest_catalog_blake3_hex(&self.active_manifest) {
            self.known_manifests_by_catalog_digest
                .insert(cat_hex, self.active_manifest.clone());
        }
    }

    fn next_tx_seq(&mut self) -> u64 {
        self.tx_sequence = self.tx_sequence.saturating_add(1);
        self.tx_sequence
    }

    fn record_history(&mut self, input: HistoryRecordInput<'_>) -> [u8; 32] {
        let tx_digest_blake3 = compute_tx_digest(&input);
        self.history.push(I18nLocaleCatalogTxHistoryEntry {
            tx_seq: input.tx_seq,
            kind: input.kind,
            status: input.status,
            patch_id: input.patch_id,
            store_snapshot_seq: input.store_snapshot_seq,
            previous_manifest_digest_hex: input.previous_manifest_digest_hex.to_owned(),
            new_manifest_digest_hex: input.new_manifest_digest_hex.to_owned(),
            detail: input.detail,
            tx_digest_blake3,
        });
        self.trim_history();
        tx_digest_blake3
    }

    fn record_event(
        &mut self,
        tx_seq: u64,
        kind: I18nLocaleCatalogEventKind,
        patch_id: Option<String>,
        detail: String,
    ) {
        self.event_sequence = self.event_sequence.saturating_add(1);
        self.events.push(I18nLocaleCatalogRuntimeEvent {
            event_seq: self.event_sequence,
            tx_seq,
            kind,
            patch_id,
            detail,
        });
        self.trim_events();
    }

    fn record_diagnostic(
        &mut self,
        tx_seq: u64,
        severity: I18nLocaleCatalogDiagnosticSeverity,
        code: I18nLocaleCatalogDiagnosticCode,
        subject: Option<String>,
        detail: String,
    ) {
        self.diagnostic_sequence = self.diagnostic_sequence.saturating_add(1);
        self.diagnostics.push(I18nLocaleCatalogRuntimeDiagnostic {
            diagnostic_seq: self.diagnostic_sequence,
            tx_seq,
            severity,
            code,
            subject,
            detail,
        });
        self.trim_diagnostics();
    }

    fn trim_buffers(&mut self) {
        self.trim_history();
        self.trim_events();
        self.trim_diagnostics();
        self.trim_rollback_stack();
    }

    fn trim_history(&mut self) {
        if self.history.len() > self.policy.max_history_len {
            let excess = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..excess);
        }
    }

    fn trim_events(&mut self) {
        if self.events.len() > self.policy.max_events_len {
            let excess = self.events.len() - self.policy.max_events_len;
            self.events.drain(0..excess);
        }
    }

    fn trim_diagnostics(&mut self) {
        if self.diagnostics.len() > self.policy.max_diagnostics_len {
            let excess = self.diagnostics.len() - self.policy.max_diagnostics_len;
            self.diagnostics.drain(0..excess);
        }
    }

    fn trim_rollback_stack(&mut self) {
        if self.rollback_stack.len() > self.policy.max_rollback_stack_len {
            let excess = self.rollback_stack.len() - self.policy.max_rollback_stack_len;
            self.rollback_stack.drain(0..excess);
        }
    }

    fn recompute_state_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_LOCALE_CATALOG_DELTA_BRIDGE_STATE_DIGEST_DOMAIN);
        hash_u32(&mut hasher, I18N_LOCALE_CATALOG_DELTA_BRIDGE_SCHEMA_VERSION);
        hash_u64(&mut hasher, self.runtime_generation);
        hash_u64(&mut hasher, self.tx_sequence);
        hash_u64(&mut hasher, self.event_sequence);
        hash_u64(&mut hasher, self.diagnostic_sequence);
        hash_bool(&mut hasher, self.is_pie_session_active());
        hasher.write_bytes(&self.active_manifest.manifest_digest_blake3);
        hasher.write_bytes(&self.baseline_manifest.manifest_digest_blake3);
        hash_opt_str(
            &mut hasher,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.patch_id.as_str()),
        );
        hash_opt_u64(
            &mut hasher,
            self.active_store_snapshot.as_ref().map(|s| s.snapshot_seq),
        );
        hash_opt_str(
            &mut hasher,
            self.active_store_snapshot
                .as_ref()
                .map(|s| s.content_blake3_hex.as_str()),
        );
        hash_usize(&mut hasher, self.rollback_stack.len());
        hash_str(&mut hasher, self.policy.store_load_mode.as_str());
        hash_str(&mut hasher, self.policy.audit_gate_policy.as_str());
        hash_stats(&mut hasher, &self.stats);
        hash_usize(&mut hasher, self.history.len());
        for entry in &self.history {
            hash_history_entry(&mut hasher, entry);
        }
        hash_usize(&mut hasher, self.events.len());
        for event in &self.events {
            hash_event(&mut hasher, event);
        }
        hash_usize(&mut hasher, self.diagnostics.len());
        for diag in &self.diagnostics {
            hash_diagnostic(&mut hasher, diag);
        }
        self.state_digest_blake3 = hasher.finalize();
    }
}

impl PieParticipant for I18nLocaleCatalogDeltaPatchRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        I18N_LOCALE_CATALOG_DELTA_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(I18nLocaleCatalogPieSnapshot {
            runtime_generation: self.runtime_generation,
            tx_sequence: self.tx_sequence,
            event_sequence: self.event_sequence,
            diagnostic_sequence: self.diagnostic_sequence,
            policy: self.policy.clone(),
            active_manifest: self.active_manifest.clone(),
            active_store_snapshot: self.active_store_snapshot.clone(),
            known_manifests_by_catalog_digest: self.known_manifests_by_catalog_digest.clone(),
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
            self.known_manifests_by_catalog_digest =
                saved.known_manifests_by_catalog_digest.clone();
            self.rollback_stack = saved.rollback_stack.clone();
            self.stats = saved.stats;
            self.history = saved.history.clone();
            self.events = saved.events.clone();
            self.diagnostics = saved.diagnostics.clone();
            self.stats.pie_resets = self.stats.pie_resets.saturating_add(1);
            let tx_seq = self.tx_sequence;
            self.record_event(
                tx_seq,
                I18nLocaleCatalogEventKind::PieReset,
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
            self.known_manifests_by_catalog_digest = saved.known_manifests_by_catalog_digest;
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

// =============================================================================
// 资产层 <-> 持久化层转换与辅助函数
// =============================================================================

fn extract_message_domain(message_key: &str) -> &str {
    message_key
        .split('.')
        .next()
        .filter(|seg| !seg.is_empty())
        .unwrap_or(message_key)
}

fn has_store_placeholder_drift(
    base: &I18nLocaleMessageRecord,
    target: &I18nLocaleMessageRecord,
) -> bool {
    for (name, base_ty) in &base.placeholders {
        if let Some(target_ty) = target.placeholders.get(name)
            && target_ty != base_ty
        {
            return true;
        }
    }
    false
}

fn preflight_to_error(
    report: &I18nLocaleCatalogStorePreflightReport,
) -> I18nLocaleCatalogRuntimeBridgeError {
    if !report.payload_digest_valid || !report.content_digest_valid {
        return I18nLocaleCatalogRuntimeBridgeError::DualDigestMismatch {
            patch_id: report.patch_id.clone(),
            payload_valid: report.payload_digest_valid,
            content_valid: report.content_digest_valid,
        };
    }
    match report.verdict {
        I18nLocaleCatalogGateVerdict::ApprovalRequired => {
            I18nLocaleCatalogRuntimeBridgeError::ApprovalRequired {
                patch_id: report.patch_id.clone(),
                reasons: report.reasons.clone(),
            }
        }
        I18nLocaleCatalogGateVerdict::Blocked | I18nLocaleCatalogGateVerdict::Allowed => {
            I18nLocaleCatalogRuntimeBridgeError::GateBlocked {
                patch_id: report.patch_id.clone(),
                reasons: report.reasons.clone(),
            }
        }
    }
}

fn preflight_diagnostic_code(
    report: &I18nLocaleCatalogStorePreflightReport,
) -> I18nLocaleCatalogDiagnosticCode {
    if !report.payload_digest_valid || !report.content_digest_valid {
        return I18nLocaleCatalogDiagnosticCode::DualDigestMismatch;
    }
    match report.verdict {
        I18nLocaleCatalogGateVerdict::ApprovalRequired => {
            I18nLocaleCatalogDiagnosticCode::StorePreflightApprovalRequired
        }
        I18nLocaleCatalogGateVerdict::Blocked | I18nLocaleCatalogGateVerdict::Allowed => {
            I18nLocaleCatalogDiagnosticCode::StorePreflightBlocked
        }
    }
}

fn compute_next_store_sequence(
    store: &I18nLocaleCatalogDeltaPatchStore,
) -> Result<u64, I18nLocaleCatalogRuntimeBridgeError> {
    let mut max_seq = store.load_active()?.map_or(0, |s| s.snapshot_seq);
    for summary in store.list_history()? {
        if summary.snapshot_seq > max_seq {
            max_seq = summary.snapshot_seq;
        }
    }
    Ok(max_seq.saturating_add(1))
}

fn asset_plural_to_store(cat: LocalePluralCategory) -> StorePluralCategory {
    match cat {
        LocalePluralCategory::Zero => StorePluralCategory::Zero,
        LocalePluralCategory::One => StorePluralCategory::One,
        LocalePluralCategory::Two => StorePluralCategory::Two,
        LocalePluralCategory::Few => StorePluralCategory::Few,
        LocalePluralCategory::Many => StorePluralCategory::Many,
        LocalePluralCategory::Other => StorePluralCategory::Other,
    }
}

fn store_plural_to_asset(cat: StorePluralCategory) -> LocalePluralCategory {
    match cat {
        StorePluralCategory::Zero => LocalePluralCategory::Zero,
        StorePluralCategory::One => LocalePluralCategory::One,
        StorePluralCategory::Two => LocalePluralCategory::Two,
        StorePluralCategory::Few => LocalePluralCategory::Few,
        StorePluralCategory::Many => LocalePluralCategory::Many,
        StorePluralCategory::Other => LocalePluralCategory::Other,
    }
}

fn asset_placeholder_to_store(ty: LocalePlaceholderType) -> StorePlaceholderType {
    match ty {
        LocalePlaceholderType::String => StorePlaceholderType::String,
        LocalePlaceholderType::Integer => StorePlaceholderType::Integer,
        LocalePlaceholderType::FixedDecimal => StorePlaceholderType::FixedDecimal,
        LocalePlaceholderType::Identifier => StorePlaceholderType::Identifier,
    }
}

fn store_placeholder_to_asset(ty: StorePlaceholderType) -> LocalePlaceholderType {
    match ty {
        StorePlaceholderType::String => LocalePlaceholderType::String,
        StorePlaceholderType::Integer => LocalePlaceholderType::Integer,
        StorePlaceholderType::FixedDecimal => LocalePlaceholderType::FixedDecimal,
        StorePlaceholderType::Identifier => LocalePlaceholderType::Identifier,
    }
}

fn asset_status_to_store(status: LocaleMessageStatus) -> StoreMessageStatus {
    match status {
        LocaleMessageStatus::Draft => StoreMessageStatus::Draft,
        LocaleMessageStatus::Reviewed => StoreMessageStatus::Reviewed,
        LocaleMessageStatus::Locked => StoreMessageStatus::Locked,
        LocaleMessageStatus::Deprecated => StoreMessageStatus::Deprecated,
    }
}

fn store_status_to_asset(status: StoreMessageStatus) -> LocaleMessageStatus {
    match status {
        StoreMessageStatus::Draft => LocaleMessageStatus::Draft,
        StoreMessageStatus::Reviewed => LocaleMessageStatus::Reviewed,
        StoreMessageStatus::Locked => LocaleMessageStatus::Locked,
        StoreMessageStatus::Deprecated => LocaleMessageStatus::Deprecated,
    }
}

fn asset_protection_to_store(policy: LocaleMessageProtectionPolicy) -> StoreProtectionPolicy {
    match policy {
        LocaleMessageProtectionPolicy::Standard => StoreProtectionPolicy::Standard,
        LocaleMessageProtectionPolicy::LockContent => StoreProtectionPolicy::LockContent,
        LocaleMessageProtectionPolicy::LockContract => StoreProtectionPolicy::LockContract,
        LocaleMessageProtectionPolicy::Immutable => StoreProtectionPolicy::Immutable,
    }
}

fn store_protection_to_asset(policy: StoreProtectionPolicy) -> LocaleMessageProtectionPolicy {
    match policy {
        StoreProtectionPolicy::Standard => LocaleMessageProtectionPolicy::Standard,
        StoreProtectionPolicy::LockContent => LocaleMessageProtectionPolicy::LockContent,
        StoreProtectionPolicy::LockContract => LocaleMessageProtectionPolicy::LockContract,
        StoreProtectionPolicy::Immutable => LocaleMessageProtectionPolicy::Immutable,
    }
}

fn manifest_to_store_catalog_snapshot(
    manifest: &LocaleCatalogManifest,
) -> Result<I18nLocaleCatalogSnapshot, I18nLocaleCatalogRuntimeBridgeError> {
    let mut records = Vec::with_capacity(manifest.entries.len());
    for entry in manifest.entries.values() {
        let plural_forms = entry
            .plural_forms
            .iter()
            .map(|(cat, text)| (asset_plural_to_store(*cat), text.clone()))
            .collect();
        let placeholders = entry
            .placeholders
            .iter()
            .map(|(name, ty)| (name.clone(), asset_placeholder_to_store(*ty)))
            .collect();
        records.push(I18nLocaleMessageRecord::new(
            entry.message_key.clone(),
            entry.default_text.clone(),
            plural_forms,
            placeholders,
            entry.max_char_width,
            asset_status_to_store(entry.status),
            asset_protection_to_store(entry.protection_policy),
            entry.notes.clone(),
        )?);
    }
    Ok(I18nLocaleCatalogSnapshot::new(
        1,
        manifest.catalog_id.clone(),
        &manifest.locale,
        &manifest.fallback_locale,
        records,
    )?)
}

fn manifest_catalog_blake3_hex(
    manifest: &LocaleCatalogManifest,
) -> Result<String, I18nLocaleCatalogRuntimeBridgeError> {
    Ok(manifest_to_store_catalog_snapshot(manifest)?.catalog_blake3_hex)
}

fn store_catalog_snapshot_to_manifest(
    catalog: &I18nLocaleCatalogSnapshot,
) -> Result<LocaleCatalogManifest, I18nLocaleCatalogRuntimeBridgeError> {
    let mut builder = LocaleCatalogManifest::builder()
        .with_catalog_id(catalog.catalog_id.clone())
        .with_locale(catalog.locale.clone())
        .with_fallback_locale(catalog.fallback_locale.clone());
    for record in catalog.entries.values() {
        let plural_forms = record
            .plural_forms
            .iter()
            .map(|(cat, text)| (store_plural_to_asset(*cat), text.clone()))
            .collect();
        let placeholders = record
            .placeholders
            .iter()
            .map(|(name, ty)| (name.clone(), store_placeholder_to_asset(*ty)))
            .collect();
        let entry = LocaleMessageEntry::new(
            record.message_key.clone(),
            record.default_text.clone(),
            plural_forms,
            placeholders,
            record.max_char_width,
            store_status_to_asset(record.status),
            store_protection_to_asset(record.protection_policy),
            record.notes.clone(),
        )?;
        builder = builder.add_entry(entry);
    }
    Ok(builder.build()?)
}

// =============================================================================
// 域分离 BLAKE3 摘要计算
// =============================================================================

fn hash_u32(hasher: &mut Blake3Hasher, v: u32) {
    hasher.write_u32(v);
}

fn hash_u64(hasher: &mut Blake3Hasher, v: u64) {
    hasher.write_u64(v);
}

fn hash_usize(hasher: &mut Blake3Hasher, v: usize) {
    hasher.write_u64(v as u64);
}

fn hash_bool(hasher: &mut Blake3Hasher, v: bool) {
    hasher.write_bool(v);
}

fn hash_str(hasher: &mut Blake3Hasher, s: &str) {
    hasher.write_str(s);
}

fn hash_opt_str(hasher: &mut Blake3Hasher, opt: Option<&str>) {
    match opt {
        Some(s) => {
            hash_bool(hasher, true);
            hash_str(hasher, s);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, opt: Option<u64>) {
    match opt {
        Some(v) => {
            hash_bool(hasher, true);
            hash_u64(hasher, v);
        }
        None => hash_bool(hasher, false),
    }
}

fn hash_stats(hasher: &mut Blake3Hasher, stats: &I18nLocaleCatalogRuntimeStats) {
    hash_u64(hasher, stats.total_transactions);
    hash_u64(hasher, stats.committed_transactions);
    hash_u64(hasher, stats.rejected_transactions);
    hash_u64(hasher, stats.rolled_back_transactions);
    hash_u64(hasher, stats.degraded_to_baseline_count);
    hash_u64(hasher, stats.store_recoveries);
    hash_u64(hasher, stats.fault_injections_triggered);
    hash_u64(hasher, stats.pie_sessions_entered);
    hash_u64(hasher, stats.pie_resets);
}

fn hash_history_entry(hasher: &mut Blake3Hasher, entry: &I18nLocaleCatalogTxHistoryEntry) {
    hash_u64(hasher, entry.tx_seq);
    hash_str(hasher, entry.kind.as_str());
    hash_str(hasher, entry.status.as_str());
    hash_opt_str(hasher, entry.patch_id.as_deref());
    hash_opt_u64(hasher, entry.store_snapshot_seq);
    hash_str(hasher, &entry.previous_manifest_digest_hex);
    hash_str(hasher, &entry.new_manifest_digest_hex);
    hash_str(hasher, &entry.detail);
    hasher.write_bytes(&entry.tx_digest_blake3);
}

fn hash_event(hasher: &mut Blake3Hasher, event: &I18nLocaleCatalogRuntimeEvent) {
    hash_u64(hasher, event.event_seq);
    hash_u64(hasher, event.tx_seq);
    hash_str(hasher, event.kind.as_str());
    hash_opt_str(hasher, event.patch_id.as_deref());
    hash_str(hasher, &event.detail);
}

fn hash_diagnostic(hasher: &mut Blake3Hasher, diag: &I18nLocaleCatalogRuntimeDiagnostic) {
    hash_u64(hasher, diag.diagnostic_seq);
    hash_u64(hasher, diag.tx_seq);
    hash_str(hasher, diag.severity.as_str());
    hash_str(hasher, diag.code.as_str());
    hash_opt_str(hasher, diag.subject.as_deref());
    hash_str(hasher, &diag.detail);
}

fn compute_tx_digest(input: &HistoryRecordInput<'_>) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_LOCALE_CATALOG_DELTA_BRIDGE_TX_DIGEST_DOMAIN);
    hash_u64(&mut hasher, input.tx_seq);
    hash_str(&mut hasher, input.kind.as_str());
    hash_str(&mut hasher, input.status.as_str());
    hash_opt_str(&mut hasher, input.patch_id.as_deref());
    hash_opt_u64(&mut hasher, input.store_snapshot_seq);
    hash_str(&mut hasher, input.previous_manifest_digest_hex);
    hash_str(&mut hasher, input.new_manifest_digest_hex);
    hash_str(&mut hasher, &input.detail);
    hasher.finalize()
}

fn compute_runtime_snapshot_digest(snapshot: &I18nLocaleCatalogRuntimeSnapshot) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_LOCALE_CATALOG_DELTA_BRIDGE_SNAPSHOT_DIGEST_DOMAIN);
    hash_u32(&mut hasher, snapshot.schema_version);
    hash_u64(&mut hasher, snapshot.runtime_generation);
    hash_u64(&mut hasher, snapshot.tx_sequence);
    hash_bool(&mut hasher, snapshot.pie_session_active);
    hash_str(&mut hasher, &snapshot.catalog_id);
    hash_str(&mut hasher, &snapshot.locale);
    hash_str(&mut hasher, &snapshot.fallback_locale);
    hash_str(&mut hasher, &snapshot.active_manifest_digest_hex);
    hash_str(&mut hasher, &snapshot.baseline_manifest_digest_hex);
    hash_opt_str(&mut hasher, snapshot.active_store_patch_id.as_deref());
    hash_opt_u64(&mut hasher, snapshot.active_store_snapshot_seq);
    hash_opt_str(
        &mut hasher,
        snapshot.active_store_payload_blake3_hex.as_deref(),
    );
    hash_opt_str(
        &mut hasher,
        snapshot.active_store_content_blake3_hex.as_deref(),
    );
    hash_usize(&mut hasher, snapshot.rollback_stack_depth);
    hash_str(&mut hasher, snapshot.store_load_mode.as_str());
    hash_str(&mut hasher, snapshot.audit_gate_policy.as_str());
    hash_usize(&mut hasher, snapshot.active_messages.len());
    for (k, msg) in &snapshot.active_messages {
        hash_str(&mut hasher, k);
        hash_str(&mut hasher, &msg.message_key);
        hash_str(&mut hasher, &msg.default_text);
        hash_usize(&mut hasher, msg.plural_form_count);
        hash_usize(&mut hasher, msg.placeholder_count);
        hash_str(&mut hasher, &msg.status);
        hash_str(&mut hasher, &msg.protection_policy);
    }
    hash_stats(&mut hasher, &snapshot.stats);
    hash_usize(&mut hasher, snapshot.history.len());
    for entry in &snapshot.history {
        hash_history_entry(&mut hasher, entry);
    }
    hash_usize(&mut hasher, snapshot.events.len());
    for event in &snapshot.events {
        hash_event(&mut hasher, event);
    }
    hash_usize(&mut hasher, snapshot.diagnostics.len());
    for diag in &snapshot.diagnostics {
        hash_diagnostic(&mut hasher, diag);
    }
    hasher.write_bytes(&snapshot.state_digest_blake3);
    hasher.finalize()
}

fn verify_decoded_snapshot(
    format: &'static str,
    snapshot: I18nLocaleCatalogRuntimeSnapshot,
) -> Result<I18nLocaleCatalogRuntimeSnapshot, I18nLocaleCatalogRuntimeBridgeError> {
    if snapshot.schema_version != I18N_LOCALE_CATALOG_DELTA_BRIDGE_SCHEMA_VERSION {
        return Err(
            I18nLocaleCatalogRuntimeBridgeError::UnsupportedSchemaVersion {
                expected: I18N_LOCALE_CATALOG_DELTA_BRIDGE_SCHEMA_VERSION,
                actual: snapshot.schema_version,
            },
        );
    }
    let computed = compute_runtime_snapshot_digest(&snapshot);
    if computed != snapshot.snapshot_digest_blake3 {
        let _ = format;
        return Err(
            I18nLocaleCatalogRuntimeBridgeError::SnapshotDigestMismatch {
                expected_hex: hash_to_hex(&snapshot.snapshot_digest_blake3),
                computed_hex: hash_to_hex(&computed),
            },
        );
    }
    Ok(snapshot)
}

// =============================================================================
// 规范 LF RON 序列化器
// =============================================================================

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

    fn write_escaped_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => self.out.push_str("\\\\"),
                '"' => self.out.push_str("\\\""),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if c.is_control() => {
                    let _ = write!(self.out, "\\u{{{:x}}}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(s) => {
                self.out.push_str("Some(");
                self.write_escaped_str(s);
                self.out.push(')');
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_opt_u64(&mut self, opt: Option<u64>) {
        match opt {
            Some(v) => {
                let _ = write!(self.out, "Some({v})");
            }
            None => self.out.push_str("None"),
        }
    }

    fn write_snapshot(&mut self, s: &I18nLocaleCatalogRuntimeSnapshot) {
        self.out.push_str("(\n");
        let _ = writeln!(self.out, "    schema_version: {},", s.schema_version);
        let _ = writeln!(
            self.out,
            "    runtime_generation: {},",
            s.runtime_generation
        );
        let _ = writeln!(self.out, "    tx_sequence: {},", s.tx_sequence);
        let _ = writeln!(
            self.out,
            "    pie_session_active: {},",
            s.pie_session_active
        );
        self.out.push_str("    catalog_id: ");
        self.write_escaped_str(&s.catalog_id);
        self.out.push_str(",\n");
        self.out.push_str("    locale: ");
        self.write_escaped_str(&s.locale);
        self.out.push_str(",\n");
        self.out.push_str("    fallback_locale: ");
        self.write_escaped_str(&s.fallback_locale);
        self.out.push_str(",\n");
        self.out.push_str("    active_manifest_digest_hex: ");
        self.write_escaped_str(&s.active_manifest_digest_hex);
        self.out.push_str(",\n");
        self.out.push_str("    baseline_manifest_digest_hex: ");
        self.write_escaped_str(&s.baseline_manifest_digest_hex);
        self.out.push_str(",\n");
        self.out.push_str("    active_store_patch_id: ");
        self.write_opt_str(s.active_store_patch_id.as_deref());
        self.out.push_str(",\n");
        self.out.push_str("    active_store_snapshot_seq: ");
        self.write_opt_u64(s.active_store_snapshot_seq);
        self.out.push_str(",\n");
        self.out.push_str("    active_store_payload_blake3_hex: ");
        self.write_opt_str(s.active_store_payload_blake3_hex.as_deref());
        self.out.push_str(",\n");
        self.out.push_str("    active_store_content_blake3_hex: ");
        self.write_opt_str(s.active_store_content_blake3_hex.as_deref());
        self.out.push_str(",\n");
        let _ = writeln!(
            self.out,
            "    rollback_stack_depth: {},",
            s.rollback_stack_depth
        );
        self.out.push_str("    store_load_mode: ");
        self.write_escaped_str(s.store_load_mode.as_str());
        self.out.push_str(",\n");
        self.out.push_str("    audit_gate_policy: ");
        self.write_escaped_str(s.audit_gate_policy.as_str());
        self.out.push_str(",\n");

        // active_messages
        self.out.push_str("    active_messages: {\n");
        for (k, msg) in &s.active_messages {
            self.write_indent(2);
            self.write_escaped_str(k);
            self.out.push_str(": (\n");
            self.write_indent(3);
            self.out.push_str("message_key: ");
            self.write_escaped_str(&msg.message_key);
            self.out.push_str(",\n");
            self.write_indent(3);
            self.out.push_str("default_text: ");
            self.write_escaped_str(&msg.default_text);
            self.out.push_str(",\n");
            self.write_indent(3);
            let _ = writeln!(self.out, "plural_form_count: {},", msg.plural_form_count);
            self.write_indent(3);
            let _ = writeln!(self.out, "placeholder_count: {},", msg.placeholder_count);
            self.write_indent(3);
            self.out.push_str("status: ");
            self.write_escaped_str(&msg.status);
            self.out.push_str(",\n");
            self.write_indent(3);
            self.out.push_str("protection_policy: ");
            self.write_escaped_str(&msg.protection_policy);
            self.out.push_str(",\n");
            self.write_indent(2);
            self.out.push_str("),\n");
        }
        self.out.push_str("    },\n");

        // stats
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
            "        rejected_transactions: {},",
            s.stats.rejected_transactions
        );
        let _ = writeln!(
            self.out,
            "        rolled_back_transactions: {},",
            s.stats.rolled_back_transactions
        );
        let _ = writeln!(
            self.out,
            "        degraded_to_baseline_count: {},",
            s.stats.degraded_to_baseline_count
        );
        let _ = writeln!(
            self.out,
            "        store_recoveries: {},",
            s.stats.store_recoveries
        );
        let _ = writeln!(
            self.out,
            "        fault_injections_triggered: {},",
            s.stats.fault_injections_triggered
        );
        let _ = writeln!(
            self.out,
            "        pie_sessions_entered: {},",
            s.stats.pie_sessions_entered
        );
        let _ = writeln!(self.out, "        pie_resets: {},", s.stats.pie_resets);
        self.out.push_str("    ),\n");

        // history
        self.out.push_str("    history: [\n");
        for h in &s.history {
            self.out.push_str("        (\n");
            let _ = writeln!(self.out, "            tx_seq: {},", h.tx_seq);
            self.out.push_str("            kind: ");
            self.write_escaped_str(h.kind.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            status: ");
            self.write_escaped_str(h.status.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            patch_id: ");
            self.write_opt_str(h.patch_id.as_deref());
            self.out.push_str(",\n");
            self.out.push_str("            store_snapshot_seq: ");
            self.write_opt_u64(h.store_snapshot_seq);
            self.out.push_str(",\n");
            self.out
                .push_str("            previous_manifest_digest_hex: ");
            self.write_escaped_str(&h.previous_manifest_digest_hex);
            self.out.push_str(",\n");
            self.out.push_str("            new_manifest_digest_hex: ");
            self.write_escaped_str(&h.new_manifest_digest_hex);
            self.out.push_str(",\n");
            self.out.push_str("            detail: ");
            self.write_escaped_str(&h.detail);
            self.out.push_str(",\n");
            self.out.push_str("            tx_digest_hex: ");
            self.write_escaped_str(&h.tx_digest_hex());
            self.out.push_str(",\n");
            self.out.push_str("        ),\n");
        }
        self.out.push_str("    ],\n");

        // events
        self.out.push_str("    events: [\n");
        for e in &s.events {
            self.out.push_str("        (\n");
            let _ = writeln!(self.out, "            event_seq: {},", e.event_seq);
            let _ = writeln!(self.out, "            tx_seq: {},", e.tx_seq);
            self.out.push_str("            kind: ");
            self.write_escaped_str(e.kind.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            patch_id: ");
            self.write_opt_str(e.patch_id.as_deref());
            self.out.push_str(",\n");
            self.out.push_str("            detail: ");
            self.write_escaped_str(&e.detail);
            self.out.push_str(",\n");
            self.out.push_str("        ),\n");
        }
        self.out.push_str("    ],\n");

        // diagnostics
        self.out.push_str("    diagnostics: [\n");
        for d in &s.diagnostics {
            self.out.push_str("        (\n");
            let _ = writeln!(
                self.out,
                "            diagnostic_seq: {},",
                d.diagnostic_seq
            );
            let _ = writeln!(self.out, "            tx_seq: {},", d.tx_seq);
            self.out.push_str("            severity: ");
            self.write_escaped_str(d.severity.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            code: ");
            self.write_escaped_str(d.code.as_str());
            self.out.push_str(",\n");
            self.out.push_str("            subject: ");
            self.write_opt_str(d.subject.as_deref());
            self.out.push_str(",\n");
            self.out.push_str("            detail: ");
            self.write_escaped_str(&d.detail);
            self.out.push_str(",\n");
            self.out.push_str("        ),\n");
        }
        self.out.push_str("    ],\n");

        self.out.push_str("    state_digest_hex: ");
        self.write_escaped_str(&s.state_digest_hex());
        self.out.push_str(",\n");
        self.out.push_str("    snapshot_digest_hex: ");
        self.write_escaped_str(&s.snapshot_digest_hex());
        self.out.push_str(",\n");
        self.out.push_str(")\n");
    }
}

// =============================================================================
// 确定性 LF JSON 序列化器
// =============================================================================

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

    fn colon(&mut self) {
        if self.pretty {
            self.out.push_str(": ");
        } else {
            self.out.push(':');
        }
    }

    fn write_str(&mut self, s: &str) {
        self.out.push('"');
        for ch in s.chars() {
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

    fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(s) => self.write_str(s),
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

    fn write_key(&mut self, indent: usize, first: &mut bool, key: &str) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        self.nl(indent);
        self.write_str(key);
        self.colon();
    }

    fn write_snapshot(&mut self, s: &I18nLocaleCatalogRuntimeSnapshot) {
        self.out.push('{');
        let mut first = true;

        self.write_key(1, &mut first, "schema_version");
        let _ = write!(self.out, "{}", s.schema_version);
        self.write_key(1, &mut first, "runtime_generation");
        let _ = write!(self.out, "{}", s.runtime_generation);
        self.write_key(1, &mut first, "tx_sequence");
        let _ = write!(self.out, "{}", s.tx_sequence);
        self.write_key(1, &mut first, "pie_session_active");
        let _ = write!(self.out, "{}", s.pie_session_active);
        self.write_key(1, &mut first, "catalog_id");
        self.write_str(&s.catalog_id);
        self.write_key(1, &mut first, "locale");
        self.write_str(&s.locale);
        self.write_key(1, &mut first, "fallback_locale");
        self.write_str(&s.fallback_locale);
        self.write_key(1, &mut first, "active_manifest_digest_hex");
        self.write_str(&s.active_manifest_digest_hex);
        self.write_key(1, &mut first, "baseline_manifest_digest_hex");
        self.write_str(&s.baseline_manifest_digest_hex);
        self.write_key(1, &mut first, "active_store_patch_id");
        self.write_opt_str(s.active_store_patch_id.as_deref());
        self.write_key(1, &mut first, "active_store_snapshot_seq");
        self.write_opt_u64(s.active_store_snapshot_seq);
        self.write_key(1, &mut first, "active_store_payload_blake3_hex");
        self.write_opt_str(s.active_store_payload_blake3_hex.as_deref());
        self.write_key(1, &mut first, "active_store_content_blake3_hex");
        self.write_opt_str(s.active_store_content_blake3_hex.as_deref());
        self.write_key(1, &mut first, "rollback_stack_depth");
        let _ = write!(self.out, "{}", s.rollback_stack_depth);
        self.write_key(1, &mut first, "store_load_mode");
        self.write_str(s.store_load_mode.as_str());
        self.write_key(1, &mut first, "audit_gate_policy");
        self.write_str(s.audit_gate_policy.as_str());

        self.write_key(1, &mut first, "active_messages");
        self.out.push('{');
        let mut msg_first = true;
        for (k, msg) in &s.active_messages {
            self.write_key(2, &mut msg_first, k);
            self.out.push('{');
            let mut f2 = true;
            self.write_key(3, &mut f2, "message_key");
            self.write_str(&msg.message_key);
            self.write_key(3, &mut f2, "default_text");
            self.write_str(&msg.default_text);
            self.write_key(3, &mut f2, "plural_form_count");
            let _ = write!(self.out, "{}", msg.plural_form_count);
            self.write_key(3, &mut f2, "placeholder_count");
            let _ = write!(self.out, "{}", msg.placeholder_count);
            self.write_key(3, &mut f2, "status");
            self.write_str(&msg.status);
            self.write_key(3, &mut f2, "protection_policy");
            self.write_str(&msg.protection_policy);
            self.nl(2);
            self.out.push('}');
        }
        if !s.active_messages.is_empty() {
            self.nl(1);
        }
        self.out.push('}');

        self.write_key(1, &mut first, "stats");
        self.out.push('{');
        let mut sf = true;
        self.write_key(2, &mut sf, "total_transactions");
        let _ = write!(self.out, "{}", s.stats.total_transactions);
        self.write_key(2, &mut sf, "committed_transactions");
        let _ = write!(self.out, "{}", s.stats.committed_transactions);
        self.write_key(2, &mut sf, "rejected_transactions");
        let _ = write!(self.out, "{}", s.stats.rejected_transactions);
        self.write_key(2, &mut sf, "rolled_back_transactions");
        let _ = write!(self.out, "{}", s.stats.rolled_back_transactions);
        self.write_key(2, &mut sf, "degraded_to_baseline_count");
        let _ = write!(self.out, "{}", s.stats.degraded_to_baseline_count);
        self.write_key(2, &mut sf, "store_recoveries");
        let _ = write!(self.out, "{}", s.stats.store_recoveries);
        self.write_key(2, &mut sf, "fault_injections_triggered");
        let _ = write!(self.out, "{}", s.stats.fault_injections_triggered);
        self.write_key(2, &mut sf, "pie_sessions_entered");
        let _ = write!(self.out, "{}", s.stats.pie_sessions_entered);
        self.write_key(2, &mut sf, "pie_resets");
        let _ = write!(self.out, "{}", s.stats.pie_resets);
        self.nl(1);
        self.out.push('}');

        self.write_key(1, &mut first, "history");
        self.out.push('[');
        for (idx, h) in s.history.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.nl(2);
            self.out.push('{');
            let mut hf = true;
            self.write_key(3, &mut hf, "tx_seq");
            let _ = write!(self.out, "{}", h.tx_seq);
            self.write_key(3, &mut hf, "kind");
            self.write_str(h.kind.as_str());
            self.write_key(3, &mut hf, "status");
            self.write_str(h.status.as_str());
            self.write_key(3, &mut hf, "patch_id");
            self.write_opt_str(h.patch_id.as_deref());
            self.write_key(3, &mut hf, "store_snapshot_seq");
            self.write_opt_u64(h.store_snapshot_seq);
            self.write_key(3, &mut hf, "previous_manifest_digest_hex");
            self.write_str(&h.previous_manifest_digest_hex);
            self.write_key(3, &mut hf, "new_manifest_digest_hex");
            self.write_str(&h.new_manifest_digest_hex);
            self.write_key(3, &mut hf, "detail");
            self.write_str(&h.detail);
            self.write_key(3, &mut hf, "tx_digest_hex");
            self.write_str(&h.tx_digest_hex());
            self.nl(2);
            self.out.push('}');
        }
        if !s.history.is_empty() {
            self.nl(1);
        }
        self.out.push(']');

        self.write_key(1, &mut first, "events");
        self.out.push('[');
        for (idx, e) in s.events.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.nl(2);
            self.out.push('{');
            let mut ef = true;
            self.write_key(3, &mut ef, "event_seq");
            let _ = write!(self.out, "{}", e.event_seq);
            self.write_key(3, &mut ef, "tx_seq");
            let _ = write!(self.out, "{}", e.tx_seq);
            self.write_key(3, &mut ef, "kind");
            self.write_str(e.kind.as_str());
            self.write_key(3, &mut ef, "patch_id");
            self.write_opt_str(e.patch_id.as_deref());
            self.write_key(3, &mut ef, "detail");
            self.write_str(&e.detail);
            self.nl(2);
            self.out.push('}');
        }
        if !s.events.is_empty() {
            self.nl(1);
        }
        self.out.push(']');

        self.write_key(1, &mut first, "diagnostics");
        self.out.push('[');
        for (idx, d) in s.diagnostics.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.nl(2);
            self.out.push('{');
            let mut df = true;
            self.write_key(3, &mut df, "diagnostic_seq");
            let _ = write!(self.out, "{}", d.diagnostic_seq);
            self.write_key(3, &mut df, "tx_seq");
            let _ = write!(self.out, "{}", d.tx_seq);
            self.write_key(3, &mut df, "severity");
            self.write_str(d.severity.as_str());
            self.write_key(3, &mut df, "code");
            self.write_str(d.code.as_str());
            self.write_key(3, &mut df, "subject");
            self.write_opt_str(d.subject.as_deref());
            self.write_key(3, &mut df, "detail");
            self.write_str(&d.detail);
            self.nl(2);
            self.out.push('}');
        }
        if !s.diagnostics.is_empty() {
            self.nl(1);
        }
        self.out.push(']');

        self.write_key(1, &mut first, "state_digest_hex");
        self.write_str(&s.state_digest_hex());
        self.write_key(1, &mut first, "snapshot_digest_hex");
        self.write_str(&s.snapshot_digest_hex());
        self.nl(0);
        self.out.push('}');
    }
}

// =============================================================================
// 严格 RON / JSON 解析器与解码器（拒绝未知字段与重复键）
// =============================================================================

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
        format: &'static str,
        ctx: &str,
    ) -> Result<&BTreeMap<String, ParsedValue>, I18nLocaleCatalogRuntimeBridgeError> {
        match self {
            Self::Map(m) => Ok(m),
            _ => Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("expected object/struct for `{ctx}`"),
            }),
        }
    }

    fn as_array(
        &self,
        format: &'static str,
        ctx: &str,
    ) -> Result<&[ParsedValue], I18nLocaleCatalogRuntimeBridgeError> {
        match self {
            Self::Array(arr) => Ok(arr),
            _ => Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("expected array for `{ctx}`"),
            }),
        }
    }

    fn as_str(
        &self,
        format: &'static str,
        ctx: &str,
    ) -> Result<&str, I18nLocaleCatalogRuntimeBridgeError> {
        match self {
            Self::Str(s) => Ok(s.as_str()),
            _ => Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("expected string for `{ctx}`"),
            }),
        }
    }

    fn as_opt_str(
        &self,
        format: &'static str,
        ctx: &str,
    ) -> Result<Option<String>, I18nLocaleCatalogRuntimeBridgeError> {
        match self {
            Self::Null => Ok(None),
            Self::Str(s) => Ok(Some(s.clone())),
            _ => Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("expected optional string for `{ctx}`"),
            }),
        }
    }

    fn as_u64(
        &self,
        format: &'static str,
        ctx: &str,
    ) -> Result<u64, I18nLocaleCatalogRuntimeBridgeError> {
        match self {
            Self::U64(v) => Ok(*v),
            _ => Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("expected unsigned integer for `{ctx}`"),
            }),
        }
    }

    fn as_opt_u64(
        &self,
        format: &'static str,
        ctx: &str,
    ) -> Result<Option<u64>, I18nLocaleCatalogRuntimeBridgeError> {
        match self {
            Self::Null => Ok(None),
            Self::U64(v) => Ok(Some(*v)),
            _ => Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("expected optional u64 for `{ctx}`"),
            }),
        }
    }

    fn as_bool(
        &self,
        format: &'static str,
        ctx: &str,
    ) -> Result<bool, I18nLocaleCatalogRuntimeBridgeError> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("expected bool for `{ctx}`"),
            }),
        }
    }
}

fn require_field<'a>(
    map: &'a BTreeMap<String, ParsedValue>,
    format: &'static str,
    field: &str,
) -> Result<&'a ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
    map.get(field)
        .ok_or_else(|| I18nLocaleCatalogRuntimeBridgeError::ParseError {
            format,
            detail: format!("missing required field `{field}`"),
        })
}

fn ensure_known_fields(
    map: &BTreeMap<String, ParsedValue>,
    format: &'static str,
    ctx: &str,
    allowed: &[&str],
) -> Result<(), I18nLocaleCatalogRuntimeBridgeError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("unknown field `{key}` in `{ctx}`"),
            });
        }
    }
    Ok(())
}

fn decode_hex32(
    format: &'static str,
    field: &str,
    hex_str: &str,
) -> Result<[u8; 32], I18nLocaleCatalogRuntimeBridgeError> {
    hex_to_hash(hex_str).ok_or_else(|| I18nLocaleCatalogRuntimeBridgeError::ParseError {
        format,
        detail: format!("invalid 64-char hex digest for `{field}`"),
    })
}

fn decode_snapshot_from_parsed(
    format: &'static str,
    root: &ParsedValue,
) -> Result<I18nLocaleCatalogRuntimeSnapshot, I18nLocaleCatalogRuntimeBridgeError> {
    let map = root.as_map(format, "snapshot")?;
    ensure_known_fields(
        map,
        format,
        "snapshot",
        &[
            "schema_version",
            "runtime_generation",
            "tx_sequence",
            "pie_session_active",
            "catalog_id",
            "locale",
            "fallback_locale",
            "active_manifest_digest_hex",
            "baseline_manifest_digest_hex",
            "active_store_patch_id",
            "active_store_snapshot_seq",
            "active_store_payload_blake3_hex",
            "active_store_content_blake3_hex",
            "rollback_stack_depth",
            "store_load_mode",
            "audit_gate_policy",
            "active_messages",
            "stats",
            "history",
            "events",
            "diagnostics",
            "state_digest_hex",
            "snapshot_digest_hex",
        ],
    )?;

    let schema_version_u64 =
        require_field(map, format, "schema_version")?.as_u64(format, "schema_version")?;
    let schema_version = u32::try_from(schema_version_u64).map_err(|_| {
        I18nLocaleCatalogRuntimeBridgeError::ParseError {
            format,
            detail: String::from("schema_version exceeds u32"),
        }
    })?;
    let runtime_generation =
        require_field(map, format, "runtime_generation")?.as_u64(format, "runtime_generation")?;
    let tx_sequence = require_field(map, format, "tx_sequence")?.as_u64(format, "tx_sequence")?;
    let pie_session_active =
        require_field(map, format, "pie_session_active")?.as_bool(format, "pie_session_active")?;
    let catalog_id = require_field(map, format, "catalog_id")?
        .as_str(format, "catalog_id")?
        .to_owned();
    let locale = require_field(map, format, "locale")?
        .as_str(format, "locale")?
        .to_owned();
    let fallback_locale = require_field(map, format, "fallback_locale")?
        .as_str(format, "fallback_locale")?
        .to_owned();
    let active_manifest_digest_hex = require_field(map, format, "active_manifest_digest_hex")?
        .as_str(format, "active_manifest_digest_hex")?
        .to_owned();
    let baseline_manifest_digest_hex = require_field(map, format, "baseline_manifest_digest_hex")?
        .as_str(format, "baseline_manifest_digest_hex")?
        .to_owned();
    let active_store_patch_id = require_field(map, format, "active_store_patch_id")?
        .as_opt_str(format, "active_store_patch_id")?;
    let active_store_snapshot_seq = require_field(map, format, "active_store_snapshot_seq")?
        .as_opt_u64(format, "active_store_snapshot_seq")?;
    let active_store_payload_blake3_hex =
        require_field(map, format, "active_store_payload_blake3_hex")?
            .as_opt_str(format, "active_store_payload_blake3_hex")?;
    let active_store_content_blake3_hex =
        require_field(map, format, "active_store_content_blake3_hex")?
            .as_opt_str(format, "active_store_content_blake3_hex")?;
    let rollback_stack_depth = usize::try_from(
        require_field(map, format, "rollback_stack_depth")?
            .as_u64(format, "rollback_stack_depth")?,
    )
    .map_err(|_| I18nLocaleCatalogRuntimeBridgeError::ParseError {
        format,
        detail: String::from("rollback_stack_depth overflow"),
    })?;

    let load_mode_str =
        require_field(map, format, "store_load_mode")?.as_str(format, "store_load_mode")?;
    let store_load_mode =
        I18nLocaleCatalogStoreLoadMode::parse_str(load_mode_str).ok_or_else(|| {
            I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("invalid store_load_mode `{load_mode_str}`"),
            }
        })?;

    let gate_policy_str =
        require_field(map, format, "audit_gate_policy")?.as_str(format, "audit_gate_policy")?;
    let audit_gate_policy = I18nLocaleCatalogAuditGatePolicy::parse_str(gate_policy_str)
        .ok_or_else(|| I18nLocaleCatalogRuntimeBridgeError::ParseError {
            format,
            detail: format!("invalid audit_gate_policy `{gate_policy_str}`"),
        })?;

    let active_messages_map =
        require_field(map, format, "active_messages")?.as_map(format, "active_messages")?;
    let mut active_messages = BTreeMap::new();
    for (k, v) in active_messages_map {
        let m = v.as_map(format, "active_message_summary")?;
        ensure_known_fields(
            m,
            format,
            "active_message_summary",
            &[
                "message_key",
                "default_text",
                "plural_form_count",
                "placeholder_count",
                "status",
                "protection_policy",
            ],
        )?;
        let summary = I18nLocaleCatalogActiveMessageSummary {
            message_key: require_field(m, format, "message_key")?
                .as_str(format, "message_key")?
                .to_owned(),
            default_text: require_field(m, format, "default_text")?
                .as_str(format, "default_text")?
                .to_owned(),
            plural_form_count: require_field(m, format, "plural_form_count")?
                .as_u64(format, "plural_form_count")? as usize,
            placeholder_count: require_field(m, format, "placeholder_count")?
                .as_u64(format, "placeholder_count")? as usize,
            status: require_field(m, format, "status")?
                .as_str(format, "status")?
                .to_owned(),
            protection_policy: require_field(m, format, "protection_policy")?
                .as_str(format, "protection_policy")?
                .to_owned(),
        };
        active_messages.insert(k.clone(), summary);
    }

    let sm = require_field(map, format, "stats")?.as_map(format, "stats")?;
    ensure_known_fields(
        sm,
        format,
        "stats",
        &[
            "total_transactions",
            "committed_transactions",
            "rejected_transactions",
            "rolled_back_transactions",
            "degraded_to_baseline_count",
            "store_recoveries",
            "fault_injections_triggered",
            "pie_sessions_entered",
            "pie_resets",
        ],
    )?;
    let stats = I18nLocaleCatalogRuntimeStats {
        total_transactions: require_field(sm, format, "total_transactions")?
            .as_u64(format, "total_transactions")?,
        committed_transactions: require_field(sm, format, "committed_transactions")?
            .as_u64(format, "committed_transactions")?,
        rejected_transactions: require_field(sm, format, "rejected_transactions")?
            .as_u64(format, "rejected_transactions")?,
        rolled_back_transactions: require_field(sm, format, "rolled_back_transactions")?
            .as_u64(format, "rolled_back_transactions")?,
        degraded_to_baseline_count: require_field(sm, format, "degraded_to_baseline_count")?
            .as_u64(format, "degraded_to_baseline_count")?,
        store_recoveries: require_field(sm, format, "store_recoveries")?
            .as_u64(format, "store_recoveries")?,
        fault_injections_triggered: require_field(sm, format, "fault_injections_triggered")?
            .as_u64(format, "fault_injections_triggered")?,
        pie_sessions_entered: require_field(sm, format, "pie_sessions_entered")?
            .as_u64(format, "pie_sessions_entered")?,
        pie_resets: require_field(sm, format, "pie_resets")?.as_u64(format, "pie_resets")?,
    };

    let history_arr = require_field(map, format, "history")?.as_array(format, "history")?;
    let mut history = Vec::with_capacity(history_arr.len());
    for item in history_arr {
        let hm = item.as_map(format, "history_entry")?;
        ensure_known_fields(
            hm,
            format,
            "history_entry",
            &[
                "tx_seq",
                "kind",
                "status",
                "patch_id",
                "store_snapshot_seq",
                "previous_manifest_digest_hex",
                "new_manifest_digest_hex",
                "detail",
                "tx_digest_hex",
            ],
        )?;
        let kind_s = require_field(hm, format, "kind")?.as_str(format, "kind")?;
        let kind = I18nLocaleCatalogTxKind::parse_str(kind_s).ok_or_else(|| {
            I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("invalid tx kind `{kind_s}`"),
            }
        })?;
        let status_s = require_field(hm, format, "status")?.as_str(format, "status")?;
        let status = I18nLocaleCatalogTxStatus::parse_str(status_s).ok_or_else(|| {
            I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("invalid tx status `{status_s}`"),
            }
        })?;
        history.push(I18nLocaleCatalogTxHistoryEntry {
            tx_seq: require_field(hm, format, "tx_seq")?.as_u64(format, "tx_seq")?,
            kind,
            status,
            patch_id: require_field(hm, format, "patch_id")?.as_opt_str(format, "patch_id")?,
            store_snapshot_seq: require_field(hm, format, "store_snapshot_seq")?
                .as_opt_u64(format, "store_snapshot_seq")?,
            previous_manifest_digest_hex: require_field(
                hm,
                format,
                "previous_manifest_digest_hex",
            )?
            .as_str(format, "previous_manifest_digest_hex")?
            .to_owned(),
            new_manifest_digest_hex: require_field(hm, format, "new_manifest_digest_hex")?
                .as_str(format, "new_manifest_digest_hex")?
                .to_owned(),
            detail: require_field(hm, format, "detail")?
                .as_str(format, "detail")?
                .to_owned(),
            tx_digest_blake3: decode_hex32(
                format,
                "tx_digest_hex",
                require_field(hm, format, "tx_digest_hex")?.as_str(format, "tx_digest_hex")?,
            )?,
        });
    }

    let events_arr = require_field(map, format, "events")?.as_array(format, "events")?;
    let mut events = Vec::with_capacity(events_arr.len());
    for item in events_arr {
        let em = item.as_map(format, "event")?;
        ensure_known_fields(
            em,
            format,
            "event",
            &["event_seq", "tx_seq", "kind", "patch_id", "detail"],
        )?;
        let kind_s = require_field(em, format, "kind")?.as_str(format, "kind")?;
        let kind = I18nLocaleCatalogEventKind::parse_str(kind_s).ok_or_else(|| {
            I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("invalid event kind `{kind_s}`"),
            }
        })?;
        events.push(I18nLocaleCatalogRuntimeEvent {
            event_seq: require_field(em, format, "event_seq")?.as_u64(format, "event_seq")?,
            tx_seq: require_field(em, format, "tx_seq")?.as_u64(format, "tx_seq")?,
            kind,
            patch_id: require_field(em, format, "patch_id")?.as_opt_str(format, "patch_id")?,
            detail: require_field(em, format, "detail")?
                .as_str(format, "detail")?
                .to_owned(),
        });
    }

    let diags_arr = require_field(map, format, "diagnostics")?.as_array(format, "diagnostics")?;
    let mut diagnostics = Vec::with_capacity(diags_arr.len());
    for item in diags_arr {
        let dm = item.as_map(format, "diagnostic")?;
        ensure_known_fields(
            dm,
            format,
            "diagnostic",
            &[
                "diagnostic_seq",
                "tx_seq",
                "severity",
                "code",
                "subject",
                "detail",
            ],
        )?;
        let sev_s = require_field(dm, format, "severity")?.as_str(format, "severity")?;
        let severity = I18nLocaleCatalogDiagnosticSeverity::parse_str(sev_s).ok_or_else(|| {
            I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("invalid diagnostic severity `{sev_s}`"),
            }
        })?;
        let code_s = require_field(dm, format, "code")?.as_str(format, "code")?;
        let code = I18nLocaleCatalogDiagnosticCode::parse_str(code_s).ok_or_else(|| {
            I18nLocaleCatalogRuntimeBridgeError::ParseError {
                format,
                detail: format!("invalid diagnostic code `{code_s}`"),
            }
        })?;
        diagnostics.push(I18nLocaleCatalogRuntimeDiagnostic {
            diagnostic_seq: require_field(dm, format, "diagnostic_seq")?
                .as_u64(format, "diagnostic_seq")?,
            tx_seq: require_field(dm, format, "tx_seq")?.as_u64(format, "tx_seq")?,
            severity,
            code,
            subject: require_field(dm, format, "subject")?.as_opt_str(format, "subject")?,
            detail: require_field(dm, format, "detail")?
                .as_str(format, "detail")?
                .to_owned(),
        });
    }

    let state_digest_blake3 = decode_hex32(
        format,
        "state_digest_hex",
        require_field(map, format, "state_digest_hex")?.as_str(format, "state_digest_hex")?,
    )?;
    let snapshot_digest_blake3 = decode_hex32(
        format,
        "snapshot_digest_hex",
        require_field(map, format, "snapshot_digest_hex")?.as_str(format, "snapshot_digest_hex")?,
    )?;

    Ok(I18nLocaleCatalogRuntimeSnapshot {
        schema_version,
        runtime_generation,
        tx_sequence,
        pie_session_active,
        catalog_id,
        locale,
        fallback_locale,
        active_manifest_digest_hex,
        baseline_manifest_digest_hex,
        active_store_patch_id,
        active_store_snapshot_seq,
        active_store_payload_blake3_hex,
        active_store_content_blake3_hex,
        rollback_stack_depth,
        store_load_mode,
        audit_gate_policy,
        active_messages,
        stats,
        history,
        events,
        diagnostics,
        state_digest_blake3,
        snapshot_digest_blake3,
    })
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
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
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn err(&self, detail: impl Into<String>) -> I18nLocaleCatalogRuntimeBridgeError {
        I18nLocaleCatalogRuntimeBridgeError::ParseError {
            format: "ron",
            detail: detail.into(),
        }
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        if depth > MAX_PARSE_DEPTH {
            return Err(self.err("maximum nesting depth exceeded"));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected EOF"));
        };
        match b {
            b'(' => self.parse_struct(depth + 1),
            b'{' => self.parse_map(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => Ok(ParsedValue::Str(self.parse_string()?)),
            b'0'..=b'9' => Ok(ParsedValue::U64(self.parse_u64()?)),
            _ => self.parse_ident_value(depth + 1),
        }
    }

    fn parse_struct(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        self.pos += 1; // '('
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(ParsedValue::Map(map));
            }
            let key = self.parse_ident()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err(format!("expected ':' after field `{key}`")));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate field `{key}`")));
            }
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b')') {
                return Err(self.err("expected ',' or ')' in RON struct"));
            }
        }
    }

    fn parse_map(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(ParsedValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err(format!("expected ':' after map key `{key}`")));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate map key `{key}`")));
            }
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b'}') {
                return Err(self.err("expected ',' or '}' in RON map"));
            }
        }
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(ParsedValue::Array(items));
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() != Some(b']') {
                return Err(self.err("expected ',' or ']' in RON list"));
            }
        }
    }

    fn parse_ident_value(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => Ok(ParsedValue::Bool(true)),
            "false" => Ok(ParsedValue::Bool(false)),
            "None" => Ok(ParsedValue::Null),
            "Some" => {
                self.skip_ws();
                if self.peek() != Some(b'(') {
                    return Err(self.err("expected '(' after Some"));
                }
                self.pos += 1;
                let inner = self.parse_value(depth)?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(self.err("expected ')' after Some(...)"));
                }
                self.pos += 1;
                Ok(inner)
            }
            other => Err(self.err(format!("unexpected identifier `{other}`"))),
        }
    }

    fn parse_ident(&mut self) -> Result<String, I18nLocaleCatalogRuntimeBridgeError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("expected identifier"));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|_| self.err("invalid UTF-8 in identifier"))
    }

    fn parse_u64(&mut self) -> Result<u64, I18nLocaleCatalogRuntimeBridgeError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number bytes"))?;
        s.parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 `{s}`")))
    }

    fn parse_string(&mut self) -> Result<String, I18nLocaleCatalogRuntimeBridgeError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(self.err("unterminated escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(self.err("expected '{' in \\u{...}"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while let Some(hb) = self.peek() {
                            if hb == b'}' {
                                break;
                            }
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(self.err("unterminated \\u{...}"));
                        }
                        let hex_s = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                            .map_err(|_| self.err("invalid unicode escape"))?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex_s, 16)
                            .map_err(|_| self.err("invalid hex in \\u{...}"))?;
                        let ch =
                            char::from_u32(code).ok_or_else(|| self.err("invalid scalar value"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("unsupported escape sequence")),
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| self.err("invalid UTF-8 in string"))?;
                let ch = s.chars().next().ok_or_else(|| self.err("unexpected EOF"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated string literal"))
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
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

    fn err(&self, detail: impl Into<String>) -> I18nLocaleCatalogRuntimeBridgeError {
        I18nLocaleCatalogRuntimeBridgeError::ParseError {
            format: "json",
            detail: detail.into(),
        }
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        if depth > MAX_PARSE_DEPTH {
            return Err(self.err("maximum nesting depth exceeded"));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected EOF"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => Ok(ParsedValue::Str(self.parse_string()?)),
            b'0'..=b'9' => Ok(ParsedValue::U64(self.parse_u64()?)),
            b't' => self.expect_literal(b"true", ParsedValue::Bool(true)),
            b'f' => self.expect_literal(b"false", ParsedValue::Bool(false)),
            b'n' => self.expect_literal(b"null", ParsedValue::Null),
            _ => Err(self.err(format!("unexpected byte 0x{b:02x}"))),
        }
    }

    fn expect_literal(
        &mut self,
        lit: &[u8],
        val: ParsedValue,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("unexpected JSON literal"))
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err(format!("expected ':' after key `{key}`")));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate JSON key `{key}`")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(ParsedValue::Map(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<ParsedValue, I18nLocaleCatalogRuntimeBridgeError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(ParsedValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(ParsedValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_u64(&mut self) -> Result<u64, I18nLocaleCatalogRuntimeBridgeError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating point numbers are forbidden in deterministic JSON"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number bytes"))?;
        s.parse::<u64>()
            .map_err(|_| self.err(format!("invalid u64 `{s}`")))
    }

    fn parse_string(&mut self) -> Result<String, I18nLocaleCatalogRuntimeBridgeError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(self.err("unterminated escape sequence"));
                };
                self.pos += 1;
                match esc {
                    b'\\' => out.push('\\'),
                    b'"' => out.push('"'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(self.err("truncated \\uXXXX escape"));
                        }
                        let hex_s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| self.err("invalid \\uXXXX escape"))?;
                        self.pos += 4;
                        let code = u32::from_str_radix(hex_s, 16)
                            .map_err(|_| self.err("invalid hex in \\uXXXX"))?;
                        let ch =
                            char::from_u32(code).ok_or_else(|| self.err("invalid scalar value"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("unsupported JSON escape sequence")),
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                let ch = s.chars().next().ok_or_else(|| self.err("unexpected EOF"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated JSON string"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(
        key: &str,
        text: &str,
        status: LocaleMessageStatus,
        protection: LocaleMessageProtectionPolicy,
    ) -> LocaleMessageEntry {
        LocaleMessageEntry::new(
            key,
            text,
            BTreeMap::new(),
            BTreeMap::new(),
            None,
            status,
            protection,
            "",
        )
        .expect("valid sample entry")
    }

    fn sample_baseline_manifest() -> LocaleCatalogManifest {
        LocaleCatalogManifest::builder()
            .with_catalog_id("core-ui")
            .with_locale("en-US")
            .with_fallback_locale("en")
            .add_entry(sample_entry(
                "ui.play",
                "Play",
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .add_entry(sample_entry(
                "legal.eula",
                "End User License Agreement",
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContent,
            ))
            .build()
            .expect("baseline manifest")
    }

    #[test]
    fn hot_swap_target_manifest_and_inverse_rollback_restores_exact_digest() {
        let baseline = sample_baseline_manifest();
        let baseline_digest = baseline.manifest_digest_hex();
        let mut bridge = I18nLocaleCatalogDeltaPatchRuntimeBridge::new(
            baseline.clone(),
            I18nLocaleCatalogRuntimePolicy::default(),
        )
        .expect("bridge");

        let target = LocaleCatalogManifest::builder()
            .with_catalog_id("core-ui")
            .with_locale("en-US")
            .with_fallback_locale("en")
            .add_entry(sample_entry(
                "ui.play",
                "Start Game",
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .add_entry(sample_entry(
                "ui.quit",
                "Quit",
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .add_entry(sample_entry(
                "legal.eula",
                "End User License Agreement",
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContent,
            ))
            .build()
            .expect("target manifest");

        let outcome = bridge
            .apply_target_manifest(&target, 1)
            .expect("hot-swap should commit");
        assert_eq!(outcome.status, I18nLocaleCatalogTxStatus::Committed);
        assert_eq!(
            bridge.active_message_entry("ui.play").unwrap().default_text,
            "Start Game"
        );
        assert_eq!(bridge.rollback_stack_depth(), 1);

        let rb = bridge
            .rollback_last_transaction()
            .expect("inverse rollback should succeed");
        assert_eq!(rb.status, I18nLocaleCatalogTxStatus::RolledBack);
        assert_eq!(
            bridge.active_manifest().manifest_digest_hex(),
            baseline_digest
        );
        assert_eq!(bridge.rollback_stack_depth(), 0);
    }

    #[test]
    fn fault_before_commit_keeps_runtime_state_unpolluted() {
        let baseline = sample_baseline_manifest();
        let mut bridge = I18nLocaleCatalogDeltaPatchRuntimeBridge::new(
            baseline.clone(),
            I18nLocaleCatalogRuntimePolicy::default(),
        )
        .expect("bridge");
        let before_manifest = bridge.active_manifest().manifest_digest_hex();
        let before_gen = bridge.runtime_generation();

        let target = LocaleCatalogManifest::builder()
            .with_catalog_id("core-ui")
            .with_locale("en-US")
            .with_fallback_locale("en")
            .add_entry(sample_entry(
                "ui.play",
                "Mutated",
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .add_entry(sample_entry(
                "legal.eula",
                "End User License Agreement",
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContent,
            ))
            .build()
            .expect("target");

        let err = bridge
            .apply_target_manifest_with_fault(
                &target,
                1,
                I18nLocaleCatalogHotSwapFault::FailBeforeCommit,
            )
            .expect_err("fault should abort before commit");
        assert_eq!(err.error_code(), "fault_injected");
        assert_eq!(
            bridge.active_manifest().manifest_digest_hex(),
            before_manifest
        );
        assert_eq!(bridge.runtime_generation(), before_gen);
        assert_eq!(bridge.stats().fault_injections_triggered, 1);
    }

    #[test]
    fn pie_session_isolates_mutations_and_restores_bitwise_state_on_exit() {
        let baseline = sample_baseline_manifest();
        let mut bridge = I18nLocaleCatalogDeltaPatchRuntimeBridge::new(
            baseline.clone(),
            I18nLocaleCatalogRuntimePolicy::default(),
        )
        .expect("bridge");
        let host_hash = bridge.state_hash();
        let host_events = bridge.events().len();

        bridge.enter_pie_session();
        assert!(bridge.is_pie_session_active());

        let pie_target = LocaleCatalogManifest::builder()
            .with_catalog_id("core-ui")
            .with_locale("en-US")
            .with_fallback_locale("en")
            .add_entry(sample_entry(
                "ui.play",
                "PIE Play",
                LocaleMessageStatus::Reviewed,
                LocaleMessageProtectionPolicy::Standard,
            ))
            .add_entry(sample_entry(
                "legal.eula",
                "End User License Agreement",
                LocaleMessageStatus::Locked,
                LocaleMessageProtectionPolicy::LockContent,
            ))
            .build()
            .expect("pie target");

        bridge
            .apply_target_manifest(&pie_target, 1)
            .expect("in-memory PIE hot-swap allowed");
        assert_eq!(
            bridge.active_message_entry("ui.play").unwrap().default_text,
            "PIE Play"
        );

        bridge.reset_pie_state();
        assert_eq!(
            bridge.active_message_entry("ui.play").unwrap().default_text,
            "Play"
        );
        assert_eq!(bridge.stats().pie_resets, 1);

        bridge.exit_pie_session();
        assert!(!bridge.is_pie_session_active());
        assert_eq!(bridge.state_hash(), host_hash);
        assert_eq!(bridge.events().len(), host_events);
        assert_eq!(bridge.stats().pie_resets, 0);
    }

    #[test]
    fn snapshot_ron_and_json_roundtrip_and_tamper_detection() {
        let baseline = sample_baseline_manifest();
        let bridge = I18nLocaleCatalogDeltaPatchRuntimeBridge::new(
            baseline,
            I18nLocaleCatalogRuntimePolicy::default(),
        )
        .expect("bridge");
        let snap = bridge.capture_snapshot();
        assert!(snap.verify_self_digest());

        let mut ron_buf = String::from("stale");
        snap.to_canonical_ron_into(&mut ron_buf);
        assert_eq!(ron_buf, snap.to_canonical_ron());
        assert!(!ron_buf.contains('\r'));
        let ron_decoded =
            I18nLocaleCatalogRuntimeSnapshot::from_ron_str(&ron_buf).expect("RON decode");
        assert_eq!(ron_decoded, snap);

        let mut json_buf = String::from("stale");
        snap.to_deterministic_json_into(&mut json_buf, true);
        assert_eq!(json_buf, snap.to_deterministic_json(true));
        let json_decoded =
            I18nLocaleCatalogRuntimeSnapshot::from_json_str(&json_buf).expect("JSON decode");
        assert_eq!(json_decoded, snap);

        let tampered_ron = ron_buf.replace("core-ui", "tampered-ui");
        let err = I18nLocaleCatalogRuntimeSnapshot::from_ron_str(&tampered_ron)
            .expect_err("tampered RON must fail digest check");
        assert_eq!(err.error_code(), "snapshot_digest_mismatch");

        let tampered_json = json_buf.replace("core-ui", "tampered-ui");
        let err = I18nLocaleCatalogRuntimeSnapshot::from_json_str(&tampered_json)
            .expect_err("tampered JSON must fail digest check");
        assert_eq!(err.error_code(), "snapshot_digest_mismatch");
    }
}
