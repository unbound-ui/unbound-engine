use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use unbound_engine_assets::{
    ActiveModRecord, BaseI18nCatalog, I18nAuditDiagnostic, I18nDiagnosticKind,
    I18nDiagnosticSeverity, I18nLayerOrigin, I18nMergeOptions, I18nOverlayError, ModI18nOverlay,
    ModI18nOverlaySnapshot, ResolvedI18nLookup, build_locale_fallback_chain,
    merge_mod_i18n_overlays, merge_mod_i18n_overlays_for_active_mods, normalize_locale_tag,
    validate_i18n_key,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

pub const I18N_HOT_RELOAD_BRIDGE_SCHEMA_VERSION: u32 = 1;
pub const I18N_HOT_RELOAD_STATE_DIGEST_DOMAIN: &[u8] = b"unbound-engine:i18n-hot-reload-state:v1\0";
pub const I18N_HOT_RELOAD_TX_DIGEST_DOMAIN: &[u8] = b"unbound-engine:i18n-hot-reload-tx:v1\0";
pub const I18N_HOT_RELOAD_DIAGNOSTIC_SNAPSHOT_DOMAIN: &[u8] =
    b"unbound-engine:i18n-hot-reload-diagnostic-snapshot:v1\0";

const DEFAULT_MAX_HISTORY_LEN: usize = 64;

/// 多 Mod 本地化覆写冲突拦截策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum I18nOverrideConflictPolicy {
    /// 允许高优先级 Mod 覆写低优先级 Mod（同优先级按 ModId 字典序决定），冲突写入诊断。
    #[default]
    AllowHighestPriority,
    /// 拒绝任何同优先级 Mod 对同一 `(locale, key)` 的覆写竞争并触发事务回滚。
    RejectSamePriorityConflicts,
    /// 拒绝任何多 Mod 对同一 `(locale, key)` 的覆写竞争并触发事务回滚。
    RejectAllModConflicts,
}

impl I18nOverrideConflictPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowHighestPriority => "allow_highest_priority",
            Self::RejectSamePriorityConflicts => "reject_same_priority_conflicts",
            Self::RejectAllModConflicts => "reject_all_mod_conflicts",
        }
    }
}

/// 运行时本地化热重载与多 Mod 覆写事务策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nHotReloadPolicy {
    pub merge_options: I18nMergeOptions,
    pub conflict_policy: I18nOverrideConflictPolicy,
    /// 若为 `true`，要求目标语言包（规范化后的精确 BCP-47 标签）在合并快照中直接存在，
    /// 否则视为目标包缺失并回滚；若为 `false`，只要回退链中至少命中一个可用语言包即可。
    pub require_exact_target_locale_pack: bool,
    /// 若为 `true`，资产层合并审计存在任意 `Error` 级诊断时原子回滚。
    pub reject_on_audit_errors: bool,
    /// 诊断历史最多保留的事务条目数（0 表示不记录历史，默认 64）。
    pub max_history_len: usize,
}

impl Default for I18nHotReloadPolicy {
    fn default() -> Self {
        Self {
            merge_options: I18nMergeOptions::default(),
            conflict_policy: I18nOverrideConflictPolicy::AllowHighestPriority,
            require_exact_target_locale_pack: false,
            reject_on_audit_errors: true,
            max_history_len: DEFAULT_MAX_HISTORY_LEN,
        }
    }
}

impl I18nHotReloadPolicy {
    #[must_use]
    pub fn with_merge_options(mut self, merge_options: I18nMergeOptions) -> Self {
        self.merge_options = merge_options;
        self
    }

    #[must_use]
    pub const fn with_conflict_policy(
        mut self,
        conflict_policy: I18nOverrideConflictPolicy,
    ) -> Self {
        self.conflict_policy = conflict_policy;
        self
    }

    #[must_use]
    pub const fn with_require_exact_target_locale_pack(mut self, require_exact: bool) -> Self {
        self.require_exact_target_locale_pack = require_exact;
        self
    }

    #[must_use]
    pub const fn with_reject_on_audit_errors(mut self, reject: bool) -> Self {
        self.reject_on_audit_errors = reject;
        self
    }

    #[must_use]
    pub const fn with_max_history_len(mut self, max_history_len: usize) -> Self {
        self.max_history_len = max_history_len;
        self
    }
}

/// 运行时本地化热重载协调器启动规范。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nHotReloadBootstrapSpec {
    pub active_locale: String,
    pub base_catalog: BaseI18nCatalog,
    pub active_mods: Option<Vec<ActiveModRecord>>,
    pub mod_overlays: Vec<ModI18nOverlay>,
    pub policy: I18nHotReloadPolicy,
}

impl I18nHotReloadBootstrapSpec {
    #[must_use]
    pub fn new(active_locale: impl Into<String>, base_catalog: BaseI18nCatalog) -> Self {
        Self {
            active_locale: active_locale.into(),
            base_catalog,
            active_mods: None,
            mod_overlays: Vec::new(),
            policy: I18nHotReloadPolicy::default(),
        }
    }

    #[must_use]
    pub fn from_active_mods(
        active_locale: impl Into<String>,
        base_catalog: BaseI18nCatalog,
        active_mods: Vec<ActiveModRecord>,
        mod_overlays: Vec<ModI18nOverlay>,
    ) -> Self {
        Self {
            active_locale: active_locale.into(),
            base_catalog,
            active_mods: Some(active_mods),
            mod_overlays,
            policy: I18nHotReloadPolicy::default(),
        }
    }

    #[must_use]
    pub fn with_active_mods(mut self, active_mods: Vec<ActiveModRecord>) -> Self {
        self.active_mods = Some(active_mods);
        self
    }

    #[must_use]
    pub fn with_mod_overlays(mut self, mod_overlays: Vec<ModI18nOverlay>) -> Self {
        self.mod_overlays = mod_overlays;
        self
    }

    #[must_use]
    pub fn with_policy(mut self, policy: I18nHotReloadPolicy) -> Self {
        self.policy = policy;
        self
    }
}

/// 一次运行时本地化热重载事务请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nHotReloadTxRequest {
    pub tick: u64,
    pub reason: String,
    pub next_active_locale: Option<String>,
    pub next_base_catalog: Option<BaseI18nCatalog>,
    pub next_active_mods: Option<Vec<ActiveModRecord>>,
    pub next_mod_overlays: Option<Vec<ModI18nOverlay>>,
    pub override_policy: Option<I18nHotReloadPolicy>,
    pub require_target_locale_pack: bool,
}

impl I18nHotReloadTxRequest {
    #[must_use]
    pub fn new(tick: u64, reason: impl Into<String>) -> Self {
        Self {
            tick,
            reason: reason.into(),
            next_active_locale: None,
            next_base_catalog: None,
            next_active_mods: None,
            next_mod_overlays: None,
            override_policy: None,
            require_target_locale_pack: false,
        }
    }

    #[must_use]
    pub fn with_next_active_locale(mut self, locale: impl Into<String>) -> Self {
        self.next_active_locale = Some(locale.into());
        self
    }

    #[must_use]
    pub fn with_next_base_catalog(mut self, base_catalog: BaseI18nCatalog) -> Self {
        self.next_base_catalog = Some(base_catalog);
        self
    }

    #[must_use]
    pub fn with_next_active_mods(mut self, active_mods: Vec<ActiveModRecord>) -> Self {
        self.next_active_mods = Some(active_mods);
        self
    }

    #[must_use]
    pub fn with_next_mod_overlays(mut self, mod_overlays: Vec<ModI18nOverlay>) -> Self {
        self.next_mod_overlays = Some(mod_overlays);
        self
    }

    #[must_use]
    pub fn with_override_policy(mut self, policy: I18nHotReloadPolicy) -> Self {
        self.override_policy = Some(policy);
        self
    }

    #[must_use]
    pub const fn with_require_target_locale_pack(mut self, require: bool) -> Self {
        self.require_target_locale_pack = require;
        self
    }
}

/// 热重载或语言热切换事务状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nHotReloadTxStatus {
    Committed,
    RolledBack,
}

impl I18nHotReloadTxStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }

    fn from_str_tag(value: &str) -> Result<Self, I18nHotReloadBridgeError> {
        match value {
            "committed" => Ok(Self::Committed),
            "rolled_back" => Ok(Self::RolledBack),
            other => Err(I18nHotReloadBridgeError::SerializationFormatError {
                format: String::from("enum"),
                message: format!("unknown I18nHotReloadTxStatus `{other}`"),
            }),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::RolledBack => 1,
        }
    }
}

/// 事务原子回滚的具体分类原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nHotReloadRollbackReason {
    None,
    InvalidLocaleTag,
    OverlayMergeError,
    PlaceholderValidationFailed,
    OverrideConflictBlocked,
    TargetLocalePackMissing,
    RequiredKeyMissing,
    EmptyTranslationRejected,
}

impl I18nHotReloadRollbackReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::InvalidLocaleTag => "invalid_locale_tag",
            Self::OverlayMergeError => "overlay_merge_error",
            Self::PlaceholderValidationFailed => "placeholder_validation_failed",
            Self::OverrideConflictBlocked => "override_conflict_blocked",
            Self::TargetLocalePackMissing => "target_locale_pack_missing",
            Self::RequiredKeyMissing => "required_key_missing",
            Self::EmptyTranslationRejected => "empty_translation_rejected",
        }
    }

    fn from_str_tag(value: &str) -> Result<Self, I18nHotReloadBridgeError> {
        match value {
            "none" => Ok(Self::None),
            "invalid_locale_tag" => Ok(Self::InvalidLocaleTag),
            "overlay_merge_error" => Ok(Self::OverlayMergeError),
            "placeholder_validation_failed" => Ok(Self::PlaceholderValidationFailed),
            "override_conflict_blocked" => Ok(Self::OverrideConflictBlocked),
            "target_locale_pack_missing" => Ok(Self::TargetLocalePackMissing),
            "required_key_missing" => Ok(Self::RequiredKeyMissing),
            "empty_translation_rejected" => Ok(Self::EmptyTranslationRejected),
            other => Err(I18nHotReloadBridgeError::SerializationFormatError {
                format: String::from("enum"),
                message: format!("unknown I18nHotReloadRollbackReason `{other}`"),
            }),
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::InvalidLocaleTag => 1,
            Self::OverlayMergeError => 2,
            Self::PlaceholderValidationFailed => 3,
            Self::OverrideConflictBlocked => 4,
            Self::TargetLocalePackMissing => 5,
            Self::RequiredKeyMissing => 6,
            Self::EmptyTranslationRejected => 7,
        }
    }
}

/// 运行时本地化热重载结构化诊断条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct I18nHotReloadDiagnostic {
    pub severity: String,
    pub code: String,
    pub locale: String,
    pub key: String,
    pub source: String,
    pub message: String,
}

impl I18nHotReloadDiagnostic {
    #[must_use]
    pub fn new(
        severity: impl Into<String>,
        code: impl Into<String>,
        locale: impl Into<String>,
        key: impl Into<String>,
        source: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity: severity.into(),
            code: code.into(),
            locale: locale.into(),
            key: key.into(),
            source: source.into(),
            message: message.into(),
        }
    }
}

/// 协调器初始化或快照反序列化错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nHotReloadBridgeError {
    OverlayError {
        error: I18nOverlayError,
    },
    BootstrapRejected {
        reason: I18nHotReloadRollbackReason,
        diagnostics: Vec<I18nHotReloadDiagnostic>,
    },
    SerializationFormatError {
        format: String,
        message: String,
    },
}

impl fmt::Display for I18nHotReloadBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OverlayError { error } => write!(f, "i18n overlay error: {error}"),
            Self::BootstrapRejected {
                reason,
                diagnostics,
            } => write!(
                f,
                "i18n hot-reload bridge bootstrap rejected ({}, {} diagnostics)",
                reason.as_str(),
                diagnostics.len()
            ),
            Self::SerializationFormatError { format, message } => {
                write!(f, "i18n diagnostic {format} parse error: {message}")
            }
        }
    }
}

impl std::error::Error for I18nHotReloadBridgeError {}

impl From<I18nOverlayError> for I18nHotReloadBridgeError {
    fn from(error: I18nOverlayError) -> Self {
        Self::OverlayError { error }
    }
}

/// 运行时语言热切换事务结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleSwitchOutcome {
    pub sequence: u64,
    pub tick: u64,
    pub status: I18nHotReloadTxStatus,
    pub rollback_reason: I18nHotReloadRollbackReason,
    pub previous_locale: String,
    pub requested_locale: String,
    pub active_locale: String,
    pub fallback_chain: Vec<String>,
    pub generation: u64,
    pub state_digest_hex: String,
    pub diagnostics: Vec<I18nHotReloadDiagnostic>,
}

impl I18nLocaleSwitchOutcome {
    #[must_use]
    pub const fn is_committed(&self) -> bool {
        matches!(self.status, I18nHotReloadTxStatus::Committed)
    }

    #[must_use]
    pub const fn is_rolled_back(&self) -> bool {
        matches!(self.status, I18nHotReloadTxStatus::RolledBack)
    }
}

/// 一次运行时本地化热重载事务的确定性审计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nHotReloadTxOutcome {
    pub schema_version: u32,
    pub sequence: u64,
    pub tick: u64,
    pub reason: String,
    pub status: I18nHotReloadTxStatus,
    pub rollback_reason: I18nHotReloadRollbackReason,
    pub rolled_back: bool,
    pub generation_before: u64,
    pub generation_after: u64,
    pub active_locale_before: String,
    pub active_locale_after: String,
    pub fallback_chain_after: Vec<String>,
    pub state_digest_before: [u8; 32],
    pub state_digest_after: [u8; 32],
    pub overlay_snapshot_digest_after: [u8; 32],
    pub applied_layer_count: usize,
    pub conflict_count: usize,
    pub diagnostic_count: usize,
    pub diagnostics: Vec<I18nHotReloadDiagnostic>,
    pub tx_digest_blake3: [u8; 32],
}

impl I18nHotReloadTxOutcome {
    #[must_use]
    pub const fn is_committed(&self) -> bool {
        matches!(self.status, I18nHotReloadTxStatus::Committed)
    }

    #[must_use]
    pub const fn is_rolled_back(&self) -> bool {
        self.rolled_back
    }

    #[must_use]
    pub fn tx_digest_hex(&self) -> String {
        hash_to_hex(&self.tx_digest_blake3)
    }

    #[must_use]
    pub fn state_digest_before_hex(&self) -> String {
        hash_to_hex(&self.state_digest_before)
    }

    #[must_use]
    pub fn state_digest_after_hex(&self) -> String {
        hash_to_hex(&self.state_digest_after)
    }

    #[must_use]
    pub fn overlay_snapshot_digest_after_hex(&self) -> String {
        hash_to_hex(&self.overlay_snapshot_digest_after)
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_tx_outcome_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_tx_outcome_ron(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }
}

/// 诊断快照中的单条确定性事务历史记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nHotReloadHistoryEntry {
    pub sequence: u64,
    pub tick: u64,
    pub reason: String,
    pub status: I18nHotReloadTxStatus,
    pub rollback_reason: I18nHotReloadRollbackReason,
    pub generation_before: u64,
    pub generation_after: u64,
    pub active_locale_before: String,
    pub active_locale_after: String,
    pub state_digest_before_hex: String,
    pub state_digest_after_hex: String,
    pub tx_digest_hex: String,
    pub diagnostics: Vec<I18nHotReloadDiagnostic>,
}

/// 确定性运行时本地化诊断快照，支持规范 LF JSON / RON 往返与复用缓冲导出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nHotReloadDiagnosticSnapshot {
    pub schema_version: u32,
    pub generation: u64,
    pub active_locale: String,
    pub default_locale: String,
    pub fallback_chain: Vec<String>,
    pub available_locales: Vec<String>,
    pub applied_layers: Vec<String>,
    pub total_entries: usize,
    pub conflict_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub blocked_override_count: usize,
    pub committed_tx_count: u64,
    pub rolled_back_tx_count: u64,
    pub overlay_snapshot_digest_hex: String,
    pub state_digest_hex: String,
    pub snapshot_digest_hex: String,
    pub history: Vec<I18nHotReloadHistoryEntry>,
}

impl I18nHotReloadDiagnosticSnapshot {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(I18N_HOT_RELOAD_DIAGNOSTIC_SNAPSHOT_DOMAIN);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        write_len_prefixed_str(out, &self.active_locale);
        write_len_prefixed_str(out, &self.default_locale);
        write_str_slice(out, &self.fallback_chain);
        write_str_slice(out, &self.available_locales);
        write_str_slice(out, &self.applied_layers);
        out.extend_from_slice(&(self.total_entries as u64).to_le_bytes());
        out.extend_from_slice(&(self.conflict_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.error_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.warning_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.blocked_override_count as u64).to_le_bytes());
        out.extend_from_slice(&self.committed_tx_count.to_le_bytes());
        out.extend_from_slice(&self.rolled_back_tx_count.to_le_bytes());
        write_len_prefixed_str(out, &self.overlay_snapshot_digest_hex);
        write_len_prefixed_str(out, &self.state_digest_hex);

        out.extend_from_slice(&(self.history.len() as u64).to_le_bytes());
        for entry in &self.history {
            out.extend_from_slice(&entry.sequence.to_le_bytes());
            out.extend_from_slice(&entry.tick.to_le_bytes());
            write_len_prefixed_str(out, &entry.reason);
            out.push(entry.status.tag());
            out.push(entry.rollback_reason.tag());
            out.extend_from_slice(&entry.generation_before.to_le_bytes());
            out.extend_from_slice(&entry.generation_after.to_le_bytes());
            write_len_prefixed_str(out, &entry.active_locale_before);
            write_len_prefixed_str(out, &entry.active_locale_after);
            write_len_prefixed_str(out, &entry.state_digest_before_hex);
            write_len_prefixed_str(out, &entry.state_digest_after_hex);
            write_len_prefixed_str(out, &entry.tx_digest_hex);
            encode_diagnostics_bytes(out, &entry.diagnostics);
        }
    }

    pub fn compute_snapshot_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(scratch);
        hasher.finalize()
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_diagnostic_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    pub fn from_canonical_json(input: &str) -> Result<Self, I18nHotReloadBridgeError> {
        let mut parser = JsonParser::new(input);
        let value = parser.parse_value()?;
        parser.expect_eof()?;
        parse_diagnostic_snapshot_from_json(&value)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = RonWriter::new(out, pretty);
        write_diagnostic_snapshot_ron(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_ron(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out, pretty);
        out
    }

    pub fn from_canonical_ron(input: &str) -> Result<Self, I18nHotReloadBridgeError> {
        let mut parser = RonParser::new(input);
        let value = parser.parse_value()?;
        parser.expect_eof()?;
        parse_diagnostic_snapshot_from_ron(&value)
    }
}

/// 引擎运行时本地化热重载与多 Mod 覆写协调器。
///
/// 桥接 `unbound_engine_assets::mod_i18n_overlay` 与引擎运行期状态：
/// 1. 维护规范化 BCP-47 活动语言与回退链，支持运行期热切换；
/// 2. 编排多 Mod 本地化覆写层事务性重算与校验；
/// 3. 在占位符校验失败、覆盖冲突策略拦截或目标包缺失时原子回滚到上一已提交快照，并记录结构化诊断历史；
/// 4. 导出确定性诊断快照，支持规范 LF JSON / RON 往返与 `*_into` 复用缓冲零脏数据导出。
#[derive(Debug, Clone)]
pub struct I18nHotReloadBridge {
    generation: u64,
    tx_sequence: u64,
    committed_tx_count: u64,
    rolled_back_tx_count: u64,
    active_locale: String,
    fallback_chain: Vec<String>,
    base_catalog: BaseI18nCatalog,
    active_mods: Option<Vec<ActiveModRecord>>,
    mod_overlays: Vec<ModI18nOverlay>,
    policy: I18nHotReloadPolicy,
    snapshot: ModI18nOverlaySnapshot,
    state_digest_blake3: [u8; 32],
    history: Vec<I18nHotReloadHistoryEntry>,
}

impl I18nHotReloadBridge {
    /// 根据启动规范初始化运行时本地化热重载协调器。
    pub fn initialize(spec: I18nHotReloadBootstrapSpec) -> Result<Self, I18nHotReloadBridgeError> {
        let normalized_active = normalize_locale_tag(&spec.active_locale)?;
        let active_mods = spec.active_mods.map(canonicalize_active_mods);
        let mod_overlays = canonicalize_mod_overlays(spec.mod_overlays);

        let snapshot = compute_merged_snapshot(
            &spec.base_catalog,
            active_mods.as_deref(),
            &mod_overlays,
            &spec.policy.merge_options,
        )?;

        let fallback_chain =
            build_locale_fallback_chain(&normalized_active, &snapshot.default_locale)?;

        let eval = evaluate_staged_snapshot(
            &normalized_active,
            &fallback_chain,
            &snapshot,
            &spec.policy,
            spec.policy.require_exact_target_locale_pack,
        );
        if let Some(reason) = eval.rollback_reason {
            return Err(I18nHotReloadBridgeError::BootstrapRejected {
                reason,
                diagnostics: eval.diagnostics,
            });
        }

        let generation = 1;
        let state_digest_blake3 = compute_runtime_state_digest(
            generation,
            &normalized_active,
            &fallback_chain,
            &snapshot.snapshot_digest_blake3,
        );

        Ok(Self {
            generation,
            tx_sequence: 0,
            committed_tx_count: 0,
            rolled_back_tx_count: 0,
            active_locale: normalized_active,
            fallback_chain,
            base_catalog: spec.base_catalog,
            active_mods,
            mod_overlays,
            policy: spec.policy,
            snapshot,
            state_digest_blake3,
            history: Vec::new(),
        })
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn active_locale(&self) -> &str {
        &self.active_locale
    }

    #[must_use]
    pub fn default_locale(&self) -> &str {
        &self.snapshot.default_locale
    }

    #[must_use]
    pub fn fallback_chain(&self) -> &[String] {
        &self.fallback_chain
    }

    #[must_use]
    pub fn available_locales(&self) -> Vec<String> {
        self.snapshot.entries.keys().cloned().collect()
    }

    #[must_use]
    pub const fn snapshot(&self) -> &ModI18nOverlaySnapshot {
        &self.snapshot
    }

    #[must_use]
    pub const fn policy(&self) -> &I18nHotReloadPolicy {
        &self.policy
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
    pub const fn committed_tx_count(&self) -> u64 {
        self.committed_tx_count
    }

    #[must_use]
    pub const fn rolled_back_tx_count(&self) -> u64 {
        self.rolled_back_tx_count
    }

    #[must_use]
    pub fn history(&self) -> &[I18nHotReloadHistoryEntry] {
        &self.history
    }

    /// 按当前活动语言及 BCP-47 回退链解析本地化词条。
    pub fn resolve(&self, key: &str) -> Result<Option<ResolvedI18nLookup>, I18nOverlayError> {
        validate_i18n_key(key)?;
        self.snapshot.resolve(&self.active_locale, key)
    }

    /// 按指定语言标签（自动 BCP-47 规范化与回退链解析）查询本地化词条。
    pub fn resolve_for_locale(
        &self,
        locale: &str,
        key: &str,
    ) -> Result<Option<ResolvedI18nLookup>, I18nOverlayError> {
        self.snapshot.resolve(locale, key)
    }

    /// 按当前活动语言及回退链解析词条文本值。
    pub fn resolve_value(&self, key: &str) -> Result<Option<String>, I18nOverlayError> {
        Ok(self.resolve(key)?.map(|resolved| resolved.value))
    }

    /// 运行时热切换活动语言（遵循当前策略中的 `require_exact_target_locale_pack` 约束）。
    pub fn switch_locale(&mut self, tick: u64, requested_locale: &str) -> I18nLocaleSwitchOutcome {
        self.switch_locale_with_pack_requirement(
            tick,
            requested_locale,
            self.policy.require_exact_target_locale_pack,
        )
    }

    /// 运行时热切换活动语言，可显式指定是否要求精确目标语言包存在。
    pub fn switch_locale_with_pack_requirement(
        &mut self,
        tick: u64,
        requested_locale: &str,
        require_exact_pack: bool,
    ) -> I18nLocaleSwitchOutcome {
        let previous_locale = self.active_locale.clone();
        let request = I18nHotReloadTxRequest::new(tick, "locale_switch")
            .with_next_active_locale(requested_locale)
            .with_require_target_locale_pack(require_exact_pack);
        let outcome = self.apply_hot_reload(request);

        I18nLocaleSwitchOutcome {
            sequence: outcome.sequence,
            tick: outcome.tick,
            status: outcome.status,
            rollback_reason: outcome.rollback_reason,
            previous_locale,
            requested_locale: requested_locale.to_owned(),
            active_locale: outcome.active_locale_after,
            fallback_chain: outcome.fallback_chain_after,
            generation: outcome.generation_after,
            state_digest_hex: hash_to_hex(&outcome.state_digest_after),
            diagnostics: outcome.diagnostics,
        }
    }

    /// 执行一次事务性运行时本地化热重载（支持同时更新语言、基础词库、活跃 Mod 列表、Mod 覆写层与策略）。
    ///
    /// 若任一校验或策略拦截失败，保持上一已提交快照与代次完全不变，并记录结构化回滚诊断。
    pub fn apply_hot_reload(&mut self, request: I18nHotReloadTxRequest) -> I18nHotReloadTxOutcome {
        self.tx_sequence = self.tx_sequence.saturating_add(1);
        let sequence = self.tx_sequence;
        let generation_before = self.generation;
        let active_locale_before = self.active_locale.clone();
        let state_digest_before = self.state_digest_blake3;

        let effective_policy = request
            .override_policy
            .clone()
            .unwrap_or_else(|| self.policy.clone());
        let require_exact_pack =
            request.require_target_locale_pack || effective_policy.require_exact_target_locale_pack;

        let candidate_locale_raw = request
            .next_active_locale
            .as_deref()
            .unwrap_or(&self.active_locale);
        let normalized_locale = match normalize_locale_tag(candidate_locale_raw) {
            Ok(locale) => locale,
            Err(err) => {
                let diag = I18nHotReloadDiagnostic::new(
                    "error",
                    "I18N_INVALID_LOCALE",
                    candidate_locale_raw,
                    "",
                    "runtime",
                    err.to_string(),
                );
                return self.finalize_rollback(
                    sequence,
                    request.tick,
                    request.reason,
                    I18nHotReloadRollbackReason::InvalidLocaleTag,
                    vec![diag],
                );
            }
        };

        let needs_remerge = request.next_base_catalog.is_some()
            || request.next_active_mods.is_some()
            || request.next_mod_overlays.is_some()
            || request.override_policy.is_some();

        let staged_base = request
            .next_base_catalog
            .unwrap_or_else(|| self.base_catalog.clone());
        let staged_active_mods = match request.next_active_mods {
            Some(mods) => Some(canonicalize_active_mods(mods)),
            None => self.active_mods.clone(),
        };
        let staged_overlays = match request.next_mod_overlays {
            Some(overlays) => canonicalize_mod_overlays(overlays),
            None => self.mod_overlays.clone(),
        };

        let staged_snapshot = if needs_remerge {
            match compute_merged_snapshot(
                &staged_base,
                staged_active_mods.as_deref(),
                &staged_overlays,
                &effective_policy.merge_options,
            ) {
                Ok(snapshot) => snapshot,
                Err(err) => {
                    let diag = I18nHotReloadDiagnostic::new(
                        "error",
                        "I18N_OVERLAY_ERROR",
                        &normalized_locale,
                        "",
                        "runtime",
                        err.to_string(),
                    );
                    return self.finalize_rollback(
                        sequence,
                        request.tick,
                        request.reason,
                        I18nHotReloadRollbackReason::OverlayMergeError,
                        vec![diag],
                    );
                }
            }
        } else {
            self.snapshot.clone()
        };

        let staged_fallback_chain = match build_locale_fallback_chain(
            &normalized_locale,
            &staged_snapshot.default_locale,
        ) {
            Ok(chain) => chain,
            Err(err) => {
                let diag = I18nHotReloadDiagnostic::new(
                    "error",
                    "I18N_INVALID_LOCALE",
                    &normalized_locale,
                    "",
                    "runtime",
                    err.to_string(),
                );
                return self.finalize_rollback(
                    sequence,
                    request.tick,
                    request.reason,
                    I18nHotReloadRollbackReason::InvalidLocaleTag,
                    vec![diag],
                );
            }
        };

        let eval = evaluate_staged_snapshot(
            &normalized_locale,
            &staged_fallback_chain,
            &staged_snapshot,
            &effective_policy,
            require_exact_pack,
        );

        if let Some(reason) = eval.rollback_reason {
            return self.finalize_rollback(
                sequence,
                request.tick,
                request.reason,
                reason,
                eval.diagnostics,
            );
        }

        // Atomic commit: all validations passed.
        let generation_after = generation_before.saturating_add(1);
        let state_digest_after = compute_runtime_state_digest(
            generation_after,
            &normalized_locale,
            &staged_fallback_chain,
            &staged_snapshot.snapshot_digest_blake3,
        );

        self.generation = generation_after;
        self.committed_tx_count = self.committed_tx_count.saturating_add(1);
        self.active_locale = normalized_locale.clone();
        self.fallback_chain = staged_fallback_chain.clone();
        self.base_catalog = staged_base;
        self.active_mods = staged_active_mods;
        self.mod_overlays = staged_overlays;
        self.policy = effective_policy;
        self.snapshot = staged_snapshot;
        self.state_digest_blake3 = state_digest_after;

        let tx_digest_blake3 = compute_tx_digest(
            sequence,
            request.tick,
            &request.reason,
            I18nHotReloadTxStatus::Committed,
            I18nHotReloadRollbackReason::None,
            generation_before,
            generation_after,
            &active_locale_before,
            &normalized_locale,
            &state_digest_before,
            &state_digest_after,
            &self.snapshot.snapshot_digest_blake3,
            &eval.diagnostics,
        );

        let outcome = I18nHotReloadTxOutcome {
            schema_version: I18N_HOT_RELOAD_BRIDGE_SCHEMA_VERSION,
            sequence,
            tick: request.tick,
            reason: request.reason,
            status: I18nHotReloadTxStatus::Committed,
            rollback_reason: I18nHotReloadRollbackReason::None,
            rolled_back: false,
            generation_before,
            generation_after,
            active_locale_before,
            active_locale_after: normalized_locale,
            fallback_chain_after: staged_fallback_chain,
            state_digest_before,
            state_digest_after,
            overlay_snapshot_digest_after: self.snapshot.snapshot_digest_blake3,
            applied_layer_count: self.snapshot.applied_layers.len(),
            conflict_count: self.snapshot.conflicts.len(),
            diagnostic_count: eval.diagnostics.len(),
            diagnostics: eval.diagnostics,
            tx_digest_blake3,
        };

        self.record_history(&outcome);
        outcome
    }

    /// 构造确定性运行时诊断快照。
    #[must_use]
    pub fn diagnostic_snapshot(&self) -> I18nHotReloadDiagnosticSnapshot {
        let total_entries: usize = self.snapshot.entries.values().map(BTreeMap::len).sum();
        let applied_layers = self
            .snapshot
            .applied_layers
            .iter()
            .map(format_layer_origin)
            .collect();

        let mut snap = I18nHotReloadDiagnosticSnapshot {
            schema_version: I18N_HOT_RELOAD_BRIDGE_SCHEMA_VERSION,
            generation: self.generation,
            active_locale: self.active_locale.clone(),
            default_locale: self.snapshot.default_locale.clone(),
            fallback_chain: self.fallback_chain.clone(),
            available_locales: self.available_locales(),
            applied_layers,
            total_entries,
            conflict_count: self.snapshot.conflicts.len(),
            error_count: self.snapshot.error_count,
            warning_count: self.snapshot.warning_count,
            blocked_override_count: self.snapshot.blocked_override_count,
            committed_tx_count: self.committed_tx_count,
            rolled_back_tx_count: self.rolled_back_tx_count,
            overlay_snapshot_digest_hex: self.snapshot.snapshot_digest_hex(),
            state_digest_hex: self.state_digest_hex(),
            snapshot_digest_hex: String::new(),
            history: self.history.clone(),
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = snap.compute_snapshot_digest_blake3_into(&mut scratch);
        snap.snapshot_digest_hex = hash_to_hex(&digest);
        snap
    }

    /// 使用复用缓冲导出规范 LF JSON 诊断快照。
    pub fn export_diagnostic_json_into(&self, out: &mut String, pretty: bool) {
        let snapshot = self.diagnostic_snapshot();
        snapshot.to_canonical_json_into(out, pretty);
    }

    /// 使用复用缓冲导出规范 LF RON 诊断快照。
    pub fn export_diagnostic_ron_into(&self, out: &mut String, pretty: bool) {
        let snapshot = self.diagnostic_snapshot();
        snapshot.to_canonical_ron_into(out, pretty);
    }

    fn finalize_rollback(
        &mut self,
        sequence: u64,
        tick: u64,
        reason: String,
        rollback_reason: I18nHotReloadRollbackReason,
        mut diagnostics: Vec<I18nHotReloadDiagnostic>,
    ) -> I18nHotReloadTxOutcome {
        diagnostics.sort();
        self.rolled_back_tx_count = self.rolled_back_tx_count.saturating_add(1);

        let generation = self.generation;
        let active_locale = self.active_locale.clone();
        let state_digest = self.state_digest_blake3;
        let overlay_digest = self.snapshot.snapshot_digest_blake3;

        let tx_digest_blake3 = compute_tx_digest(
            sequence,
            tick,
            &reason,
            I18nHotReloadTxStatus::RolledBack,
            rollback_reason,
            generation,
            generation,
            &active_locale,
            &active_locale,
            &state_digest,
            &state_digest,
            &overlay_digest,
            &diagnostics,
        );

        let outcome = I18nHotReloadTxOutcome {
            schema_version: I18N_HOT_RELOAD_BRIDGE_SCHEMA_VERSION,
            sequence,
            tick,
            reason,
            status: I18nHotReloadTxStatus::RolledBack,
            rollback_reason,
            rolled_back: true,
            generation_before: generation,
            generation_after: generation,
            active_locale_before: active_locale.clone(),
            active_locale_after: active_locale,
            fallback_chain_after: self.fallback_chain.clone(),
            state_digest_before: state_digest,
            state_digest_after: state_digest,
            overlay_snapshot_digest_after: overlay_digest,
            applied_layer_count: self.snapshot.applied_layers.len(),
            conflict_count: self.snapshot.conflicts.len(),
            diagnostic_count: diagnostics.len(),
            diagnostics,
            tx_digest_blake3,
        };

        self.record_history(&outcome);
        outcome
    }

    fn record_history(&mut self, outcome: &I18nHotReloadTxOutcome) {
        if self.policy.max_history_len == 0 {
            self.history.clear();
            return;
        }
        let entry = I18nHotReloadHistoryEntry {
            sequence: outcome.sequence,
            tick: outcome.tick,
            reason: outcome.reason.clone(),
            status: outcome.status,
            rollback_reason: outcome.rollback_reason,
            generation_before: outcome.generation_before,
            generation_after: outcome.generation_after,
            active_locale_before: outcome.active_locale_before.clone(),
            active_locale_after: outcome.active_locale_after.clone(),
            state_digest_before_hex: outcome.state_digest_before_hex(),
            state_digest_after_hex: outcome.state_digest_after_hex(),
            tx_digest_hex: outcome.tx_digest_hex(),
            diagnostics: outcome.diagnostics.clone(),
        };
        self.history.push(entry);
        if self.history.len() > self.policy.max_history_len {
            let excess = self.history.len() - self.policy.max_history_len;
            self.history.drain(0..excess);
        }
    }
}

struct StagedEvaluation {
    rollback_reason: Option<I18nHotReloadRollbackReason>,
    diagnostics: Vec<I18nHotReloadDiagnostic>,
}

fn evaluate_staged_snapshot(
    target_locale: &str,
    fallback_chain: &[String],
    snapshot: &ModI18nOverlaySnapshot,
    policy: &I18nHotReloadPolicy,
    require_exact_target_locale_pack: bool,
) -> StagedEvaluation {
    let mut diagnostics: Vec<I18nHotReloadDiagnostic> = snapshot
        .diagnostics
        .iter()
        .map(map_asset_diagnostic)
        .collect();

    let mut rollback_reason: Option<I18nHotReloadRollbackReason> = None;

    // 1. Check placeholder / empty / required-key audit errors from asset overlay merge.
    if policy.reject_on_audit_errors && snapshot.has_errors() {
        rollback_reason = Some(classify_audit_error_reason(&snapshot.diagnostics));
    }

    // 2. Check override conflict policy interception.
    match policy.conflict_policy {
        I18nOverrideConflictPolicy::AllowHighestPriority => {}
        I18nOverrideConflictPolicy::RejectSamePriorityConflicts => {
            let mut blocked = false;
            for conflict in &snapshot.conflicts {
                if !conflict.same_priority_contenders.is_empty() {
                    blocked = true;
                    diagnostics.push(I18nHotReloadDiagnostic::new(
                        "error",
                        "I18N_SAME_PRIORITY_CONFLICT_BLOCKED",
                        &conflict.locale,
                        &conflict.key,
                        conflict.winner.as_label(),
                        format!(
                            "same-priority mod conflict blocked by policy for `{}` / `{}` (winner={})",
                            conflict.locale,
                            conflict.key,
                            conflict.winner.as_label()
                        ),
                    ));
                }
            }
            if blocked && rollback_reason.is_none() {
                rollback_reason = Some(I18nHotReloadRollbackReason::OverrideConflictBlocked);
            }
        }
        I18nOverrideConflictPolicy::RejectAllModConflicts => {
            if !snapshot.conflicts.is_empty() {
                for conflict in &snapshot.conflicts {
                    diagnostics.push(I18nHotReloadDiagnostic::new(
                        "error",
                        "I18N_OVERRIDE_CONFLICT_BLOCKED",
                        &conflict.locale,
                        &conflict.key,
                        conflict.winner.as_label(),
                        format!(
                            "mod override conflict blocked by policy for `{}` / `{}` (winner={})",
                            conflict.locale,
                            conflict.key,
                            conflict.winner.as_label()
                        ),
                    ));
                }
                if rollback_reason.is_none() {
                    rollback_reason = Some(I18nHotReloadRollbackReason::OverrideConflictBlocked);
                }
            }
        }
    }

    // 3. Check target locale pack availability.
    let has_exact_pack = snapshot
        .entries
        .get(target_locale)
        .is_some_and(|entries| !entries.is_empty());
    let has_any_chain_pack = fallback_chain.iter().any(|locale| {
        snapshot
            .entries
            .get(locale)
            .is_some_and(|entries| !entries.is_empty())
    });

    if (require_exact_target_locale_pack && !has_exact_pack) || !has_any_chain_pack {
        diagnostics.push(I18nHotReloadDiagnostic::new(
            "error",
            "I18N_TARGET_LOCALE_PACK_MISSING",
            target_locale,
            "",
            "runtime",
            if require_exact_target_locale_pack {
                format!("exact locale pack `{target_locale}` is missing from merged i18n snapshot")
            } else {
                format!(
                    "no locale pack available in fallback chain [{}] for target `{target_locale}`",
                    fallback_chain.join(", ")
                )
            },
        ));
        if rollback_reason.is_none() {
            rollback_reason = Some(I18nHotReloadRollbackReason::TargetLocalePackMissing);
        }
    }

    diagnostics.sort();
    StagedEvaluation {
        rollback_reason,
        diagnostics,
    }
}

fn classify_audit_error_reason(diagnostics: &[I18nAuditDiagnostic]) -> I18nHotReloadRollbackReason {
    let mut has_placeholder = false;
    let mut has_empty = false;
    let mut has_missing_required = false;

    for diag in diagnostics {
        if diag.severity != I18nDiagnosticSeverity::Error {
            continue;
        }
        match diag.kind {
            I18nDiagnosticKind::PlaceholderMismatch | I18nDiagnosticKind::MalformedPlaceholder => {
                has_placeholder = true;
            }
            I18nDiagnosticKind::EmptyTranslation => {
                has_empty = true;
            }
            I18nDiagnosticKind::MissingRequiredKey => {
                has_missing_required = true;
            }
            I18nDiagnosticKind::ModOverrideConflict
            | I18nDiagnosticKind::SamePriorityModConflict => {}
        }
    }

    if has_placeholder {
        I18nHotReloadRollbackReason::PlaceholderValidationFailed
    } else if has_missing_required {
        I18nHotReloadRollbackReason::RequiredKeyMissing
    } else if has_empty {
        I18nHotReloadRollbackReason::EmptyTranslationRejected
    } else {
        I18nHotReloadRollbackReason::OverlayMergeError
    }
}

fn map_asset_diagnostic(diag: &I18nAuditDiagnostic) -> I18nHotReloadDiagnostic {
    let code = match diag.kind {
        I18nDiagnosticKind::ModOverrideConflict => "I18N_MOD_OVERRIDE_CONFLICT",
        I18nDiagnosticKind::SamePriorityModConflict => "I18N_SAME_PRIORITY_MOD_CONFLICT",
        I18nDiagnosticKind::PlaceholderMismatch => "I18N_PLACEHOLDER_MISMATCH",
        I18nDiagnosticKind::MalformedPlaceholder => "I18N_MALFORMED_PLACEHOLDER",
        I18nDiagnosticKind::EmptyTranslation => "I18N_EMPTY_TRANSLATION",
        I18nDiagnosticKind::MissingRequiredKey => "I18N_MISSING_REQUIRED_KEY",
    };
    let source = diag
        .source
        .as_ref()
        .map_or_else(|| String::from("runtime"), I18nLayerOrigin::as_label);

    I18nHotReloadDiagnostic {
        severity: diag.severity.as_str().to_owned(),
        code: code.to_owned(),
        locale: diag.locale.clone(),
        key: diag.key.clone(),
        source,
        message: diag.message.clone(),
    }
}

fn format_layer_origin(origin: &I18nLayerOrigin) -> String {
    match origin {
        I18nLayerOrigin::Base => String::from("base"),
        I18nLayerOrigin::Mod { mod_id, priority } => format!("mod:{mod_id}@{priority}"),
    }
}

fn canonicalize_active_mods(mut mods: Vec<ActiveModRecord>) -> Vec<ActiveModRecord> {
    mods.sort_by(|a, b| (a.priority, &a.id).cmp(&(b.priority, &b.id)));
    mods
}

fn canonicalize_mod_overlays(mut overlays: Vec<ModI18nOverlay>) -> Vec<ModI18nOverlay> {
    overlays.sort_by(|a, b| (a.priority, &a.mod_id).cmp(&(b.priority, &b.mod_id)));
    overlays
}

fn compute_merged_snapshot(
    base_catalog: &BaseI18nCatalog,
    active_mods: Option<&[ActiveModRecord]>,
    mod_overlays: &[ModI18nOverlay],
    merge_options: &I18nMergeOptions,
) -> Result<ModI18nOverlaySnapshot, I18nOverlayError> {
    match active_mods {
        Some(mods) => {
            merge_mod_i18n_overlays_for_active_mods(base_catalog, mods, mod_overlays, merge_options)
        }
        None => merge_mod_i18n_overlays(base_catalog, mod_overlays, merge_options),
    }
}

fn compute_runtime_state_digest(
    generation: u64,
    active_locale: &str,
    fallback_chain: &[String],
    overlay_snapshot_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_HOT_RELOAD_STATE_DIGEST_DOMAIN);
    hasher.write_u32(I18N_HOT_RELOAD_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(generation);
    write_str_hash(&mut hasher, active_locale);
    hasher.write_u64(fallback_chain.len() as u64);
    for locale in fallback_chain {
        write_str_hash(&mut hasher, locale);
    }
    hasher.write_bytes(overlay_snapshot_digest);
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_tx_digest(
    sequence: u64,
    tick: u64,
    reason: &str,
    status: I18nHotReloadTxStatus,
    rollback_reason: I18nHotReloadRollbackReason,
    generation_before: u64,
    generation_after: u64,
    active_locale_before: &str,
    active_locale_after: &str,
    state_digest_before: &[u8; 32],
    state_digest_after: &[u8; 32],
    overlay_snapshot_digest_after: &[u8; 32],
    diagnostics: &[I18nHotReloadDiagnostic],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_HOT_RELOAD_TX_DIGEST_DOMAIN);
    hasher.write_u32(I18N_HOT_RELOAD_BRIDGE_SCHEMA_VERSION);
    hasher.write_u64(sequence);
    hasher.write_u64(tick);
    write_str_hash(&mut hasher, reason);
    hasher.write_bytes(&[status.tag(), rollback_reason.tag()]);
    hasher.write_u64(generation_before);
    hasher.write_u64(generation_after);
    write_str_hash(&mut hasher, active_locale_before);
    write_str_hash(&mut hasher, active_locale_after);
    hasher.write_bytes(state_digest_before);
    hasher.write_bytes(state_digest_after);
    hasher.write_bytes(overlay_snapshot_digest_after);
    hasher.write_u64(diagnostics.len() as u64);
    for diag in diagnostics {
        write_str_hash(&mut hasher, &diag.severity);
        write_str_hash(&mut hasher, &diag.code);
        write_str_hash(&mut hasher, &diag.locale);
        write_str_hash(&mut hasher, &diag.key);
        write_str_hash(&mut hasher, &diag.source);
        write_str_hash(&mut hasher, &diag.message);
    }
    hasher.finalize()
}

fn write_str_hash(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn write_len_prefixed_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn write_str_slice(out: &mut Vec<u8>, values: &[String]) {
    out.extend_from_slice(&(values.len() as u64).to_le_bytes());
    for value in values {
        write_len_prefixed_str(out, value);
    }
}

fn encode_diagnostics_bytes(out: &mut Vec<u8>, diagnostics: &[I18nHotReloadDiagnostic]) {
    out.extend_from_slice(&(diagnostics.len() as u64).to_le_bytes());
    for diag in diagnostics {
        write_len_prefixed_str(out, &diag.severity);
        write_len_prefixed_str(out, &diag.code);
        write_len_prefixed_str(out, &diag.locale);
        write_len_prefixed_str(out, &diag.key);
        write_len_prefixed_str(out, &diag.source);
        write_len_prefixed_str(out, &diag.message);
    }
}

// ============================================================================
// Canonical LF JSON Writer & Parser (zero external dependencies)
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

    fn finish_lf(self) {
        self.out.push('\n');
    }

    fn push_indent(&mut self) {
        if self.pretty {
            for _ in 0..self.indent {
                self.out.push_str("  ");
            }
        }
    }

    fn begin_object(&mut self) {
        self.out.push('{');
        self.indent += 1;
    }

    fn end_object(&mut self, empty: bool) {
        self.indent -= 1;
        if !empty && self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push('}');
    }

    fn begin_array(&mut self) {
        self.out.push('[');
        self.indent += 1;
    }

    fn end_array(&mut self, empty: bool) {
        self.indent -= 1;
        if !empty && self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push(']');
    }

    fn field_prefix(&mut self, first: &mut bool, key: &str) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.write_str(key);
        self.out.push(':');
        if self.pretty {
            self.out.push(' ');
        }
    }

    fn item_prefix(&mut self, first: &mut bool) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
    }

    fn write_str(&mut self, value: &str) {
        write_escaped_quoted_str(self.out, value);
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_str_array(&mut self, values: &[String]) {
        self.begin_array();
        let mut first = true;
        for item in values {
            self.item_prefix(&mut first);
            self.write_str(item);
        }
        self.end_array(values.is_empty());
    }
}

fn write_escaped_quoted_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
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

fn write_diagnostic_json(writer: &mut JsonWriter<'_>, diag: &I18nHotReloadDiagnostic) {
    writer.begin_object();
    let mut first = true;
    writer.field_prefix(&mut first, "severity");
    writer.write_str(&diag.severity);
    writer.field_prefix(&mut first, "code");
    writer.write_str(&diag.code);
    writer.field_prefix(&mut first, "locale");
    writer.write_str(&diag.locale);
    writer.field_prefix(&mut first, "key");
    writer.write_str(&diag.key);
    writer.field_prefix(&mut first, "source");
    writer.write_str(&diag.source);
    writer.field_prefix(&mut first, "message");
    writer.write_str(&diag.message);
    writer.end_object(false);
}

fn write_history_entry_json(writer: &mut JsonWriter<'_>, entry: &I18nHotReloadHistoryEntry) {
    writer.begin_object();
    let mut first = true;
    writer.field_prefix(&mut first, "sequence");
    writer.write_u64(entry.sequence);
    writer.field_prefix(&mut first, "tick");
    writer.write_u64(entry.tick);
    writer.field_prefix(&mut first, "reason");
    writer.write_str(&entry.reason);
    writer.field_prefix(&mut first, "status");
    writer.write_str(entry.status.as_str());
    writer.field_prefix(&mut first, "rollback_reason");
    writer.write_str(entry.rollback_reason.as_str());
    writer.field_prefix(&mut first, "generation_before");
    writer.write_u64(entry.generation_before);
    writer.field_prefix(&mut first, "generation_after");
    writer.write_u64(entry.generation_after);
    writer.field_prefix(&mut first, "active_locale_before");
    writer.write_str(&entry.active_locale_before);
    writer.field_prefix(&mut first, "active_locale_after");
    writer.write_str(&entry.active_locale_after);
    writer.field_prefix(&mut first, "state_digest_before_hex");
    writer.write_str(&entry.state_digest_before_hex);
    writer.field_prefix(&mut first, "state_digest_after_hex");
    writer.write_str(&entry.state_digest_after_hex);
    writer.field_prefix(&mut first, "tx_digest_hex");
    writer.write_str(&entry.tx_digest_hex);
    writer.field_prefix(&mut first, "diagnostics");
    writer.begin_array();
    let mut diag_first = true;
    for diag in &entry.diagnostics {
        writer.item_prefix(&mut diag_first);
        write_diagnostic_json(writer, diag);
    }
    writer.end_array(entry.diagnostics.is_empty());
    writer.end_object(false);
}

fn write_tx_outcome_json(writer: &mut JsonWriter<'_>, outcome: &I18nHotReloadTxOutcome) {
    writer.begin_object();
    let mut first = true;
    writer.field_prefix(&mut first, "schema_version");
    writer.write_u64(u64::from(outcome.schema_version));
    writer.field_prefix(&mut first, "sequence");
    writer.write_u64(outcome.sequence);
    writer.field_prefix(&mut first, "tick");
    writer.write_u64(outcome.tick);
    writer.field_prefix(&mut first, "reason");
    writer.write_str(&outcome.reason);
    writer.field_prefix(&mut first, "status");
    writer.write_str(outcome.status.as_str());
    writer.field_prefix(&mut first, "rollback_reason");
    writer.write_str(outcome.rollback_reason.as_str());
    writer.field_prefix(&mut first, "rolled_back");
    writer.write_bool(outcome.rolled_back);
    writer.field_prefix(&mut first, "generation_before");
    writer.write_u64(outcome.generation_before);
    writer.field_prefix(&mut first, "generation_after");
    writer.write_u64(outcome.generation_after);
    writer.field_prefix(&mut first, "active_locale_before");
    writer.write_str(&outcome.active_locale_before);
    writer.field_prefix(&mut first, "active_locale_after");
    writer.write_str(&outcome.active_locale_after);
    writer.field_prefix(&mut first, "fallback_chain_after");
    writer.write_str_array(&outcome.fallback_chain_after);
    writer.field_prefix(&mut first, "state_digest_before_hex");
    writer.write_str(&outcome.state_digest_before_hex());
    writer.field_prefix(&mut first, "state_digest_after_hex");
    writer.write_str(&outcome.state_digest_after_hex());
    writer.field_prefix(&mut first, "overlay_snapshot_digest_after_hex");
    writer.write_str(&outcome.overlay_snapshot_digest_after_hex());
    writer.field_prefix(&mut first, "applied_layer_count");
    writer.write_u64(outcome.applied_layer_count as u64);
    writer.field_prefix(&mut first, "conflict_count");
    writer.write_u64(outcome.conflict_count as u64);
    writer.field_prefix(&mut first, "diagnostic_count");
    writer.write_u64(outcome.diagnostic_count as u64);
    writer.field_prefix(&mut first, "tx_digest_hex");
    writer.write_str(&outcome.tx_digest_hex());
    writer.field_prefix(&mut first, "diagnostics");
    writer.begin_array();
    let mut diag_first = true;
    for diag in &outcome.diagnostics {
        writer.item_prefix(&mut diag_first);
        write_diagnostic_json(writer, diag);
    }
    writer.end_array(outcome.diagnostics.is_empty());
    writer.end_object(false);
}

fn write_diagnostic_snapshot_json(
    writer: &mut JsonWriter<'_>,
    snapshot: &I18nHotReloadDiagnosticSnapshot,
) {
    writer.begin_object();
    let mut first = true;
    writer.field_prefix(&mut first, "schema_version");
    writer.write_u64(u64::from(snapshot.schema_version));
    writer.field_prefix(&mut first, "generation");
    writer.write_u64(snapshot.generation);
    writer.field_prefix(&mut first, "active_locale");
    writer.write_str(&snapshot.active_locale);
    writer.field_prefix(&mut first, "default_locale");
    writer.write_str(&snapshot.default_locale);
    writer.field_prefix(&mut first, "fallback_chain");
    writer.write_str_array(&snapshot.fallback_chain);
    writer.field_prefix(&mut first, "available_locales");
    writer.write_str_array(&snapshot.available_locales);
    writer.field_prefix(&mut first, "applied_layers");
    writer.write_str_array(&snapshot.applied_layers);
    writer.field_prefix(&mut first, "total_entries");
    writer.write_u64(snapshot.total_entries as u64);
    writer.field_prefix(&mut first, "conflict_count");
    writer.write_u64(snapshot.conflict_count as u64);
    writer.field_prefix(&mut first, "error_count");
    writer.write_u64(snapshot.error_count as u64);
    writer.field_prefix(&mut first, "warning_count");
    writer.write_u64(snapshot.warning_count as u64);
    writer.field_prefix(&mut first, "blocked_override_count");
    writer.write_u64(snapshot.blocked_override_count as u64);
    writer.field_prefix(&mut first, "committed_tx_count");
    writer.write_u64(snapshot.committed_tx_count);
    writer.field_prefix(&mut first, "rolled_back_tx_count");
    writer.write_u64(snapshot.rolled_back_tx_count);
    writer.field_prefix(&mut first, "overlay_snapshot_digest_hex");
    writer.write_str(&snapshot.overlay_snapshot_digest_hex);
    writer.field_prefix(&mut first, "state_digest_hex");
    writer.write_str(&snapshot.state_digest_hex);
    writer.field_prefix(&mut first, "snapshot_digest_hex");
    writer.write_str(&snapshot.snapshot_digest_hex);
    writer.field_prefix(&mut first, "history");
    writer.begin_array();
    let mut history_first = true;
    for entry in &snapshot.history {
        writer.item_prefix(&mut history_first);
        write_history_entry_json(writer, entry);
    }
    writer.end_array(snapshot.history.is_empty());
    writer.end_object(false);
}

// ============================================================================
// Canonical LF RON Writer (zero external dependencies)
// ============================================================================

struct RonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
    indent: usize,
}

impl<'a> RonWriter<'a> {
    fn new(out: &'a mut String, pretty: bool) -> Self {
        Self {
            out,
            pretty,
            indent: 0,
        }
    }

    fn finish_lf(self) {
        self.out.push('\n');
    }

    fn push_indent(&mut self) {
        if self.pretty {
            for _ in 0..self.indent {
                self.out.push_str("  ");
            }
        }
    }

    fn begin_struct(&mut self) {
        self.out.push('(');
        self.indent += 1;
    }

    fn end_struct(&mut self, empty: bool) {
        self.indent -= 1;
        if !empty && self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push(')');
    }

    fn begin_list(&mut self) {
        self.out.push('[');
        self.indent += 1;
    }

    fn end_list(&mut self, empty: bool) {
        self.indent -= 1;
        if !empty && self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push(']');
    }

    fn field_prefix(&mut self, first: &mut bool, key: &str) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push_str(key);
        self.out.push(':');
        if self.pretty {
            self.out.push(' ');
        }
    }

    fn item_prefix(&mut self, first: &mut bool) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        if self.pretty {
            self.out.push('\n');
            self.push_indent();
        }
    }

    fn write_str(&mut self, value: &str) {
        write_escaped_quoted_str(self.out, value);
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_str_list(&mut self, values: &[String]) {
        self.begin_list();
        let mut first = true;
        for item in values {
            self.item_prefix(&mut first);
            self.write_str(item);
        }
        self.end_list(values.is_empty());
    }
}

fn write_diagnostic_ron(writer: &mut RonWriter<'_>, diag: &I18nHotReloadDiagnostic) {
    writer.begin_struct();
    let mut first = true;
    writer.field_prefix(&mut first, "severity");
    writer.write_str(&diag.severity);
    writer.field_prefix(&mut first, "code");
    writer.write_str(&diag.code);
    writer.field_prefix(&mut first, "locale");
    writer.write_str(&diag.locale);
    writer.field_prefix(&mut first, "key");
    writer.write_str(&diag.key);
    writer.field_prefix(&mut first, "source");
    writer.write_str(&diag.source);
    writer.field_prefix(&mut first, "message");
    writer.write_str(&diag.message);
    writer.end_struct(false);
}

fn write_history_entry_ron(writer: &mut RonWriter<'_>, entry: &I18nHotReloadHistoryEntry) {
    writer.begin_struct();
    let mut first = true;
    writer.field_prefix(&mut first, "sequence");
    writer.write_u64(entry.sequence);
    writer.field_prefix(&mut first, "tick");
    writer.write_u64(entry.tick);
    writer.field_prefix(&mut first, "reason");
    writer.write_str(&entry.reason);
    writer.field_prefix(&mut first, "status");
    writer.write_str(entry.status.as_str());
    writer.field_prefix(&mut first, "rollback_reason");
    writer.write_str(entry.rollback_reason.as_str());
    writer.field_prefix(&mut first, "generation_before");
    writer.write_u64(entry.generation_before);
    writer.field_prefix(&mut first, "generation_after");
    writer.write_u64(entry.generation_after);
    writer.field_prefix(&mut first, "active_locale_before");
    writer.write_str(&entry.active_locale_before);
    writer.field_prefix(&mut first, "active_locale_after");
    writer.write_str(&entry.active_locale_after);
    writer.field_prefix(&mut first, "state_digest_before_hex");
    writer.write_str(&entry.state_digest_before_hex);
    writer.field_prefix(&mut first, "state_digest_after_hex");
    writer.write_str(&entry.state_digest_after_hex);
    writer.field_prefix(&mut first, "tx_digest_hex");
    writer.write_str(&entry.tx_digest_hex);
    writer.field_prefix(&mut first, "diagnostics");
    writer.begin_list();
    let mut diag_first = true;
    for diag in &entry.diagnostics {
        writer.item_prefix(&mut diag_first);
        write_diagnostic_ron(writer, diag);
    }
    writer.end_list(entry.diagnostics.is_empty());
    writer.end_struct(false);
}

fn write_tx_outcome_ron(writer: &mut RonWriter<'_>, outcome: &I18nHotReloadTxOutcome) {
    writer.begin_struct();
    let mut first = true;
    writer.field_prefix(&mut first, "schema_version");
    writer.write_u64(u64::from(outcome.schema_version));
    writer.field_prefix(&mut first, "sequence");
    writer.write_u64(outcome.sequence);
    writer.field_prefix(&mut first, "tick");
    writer.write_u64(outcome.tick);
    writer.field_prefix(&mut first, "reason");
    writer.write_str(&outcome.reason);
    writer.field_prefix(&mut first, "status");
    writer.write_str(outcome.status.as_str());
    writer.field_prefix(&mut first, "rollback_reason");
    writer.write_str(outcome.rollback_reason.as_str());
    writer.field_prefix(&mut first, "rolled_back");
    writer.write_bool(outcome.rolled_back);
    writer.field_prefix(&mut first, "generation_before");
    writer.write_u64(outcome.generation_before);
    writer.field_prefix(&mut first, "generation_after");
    writer.write_u64(outcome.generation_after);
    writer.field_prefix(&mut first, "active_locale_before");
    writer.write_str(&outcome.active_locale_before);
    writer.field_prefix(&mut first, "active_locale_after");
    writer.write_str(&outcome.active_locale_after);
    writer.field_prefix(&mut first, "fallback_chain_after");
    writer.write_str_list(&outcome.fallback_chain_after);
    writer.field_prefix(&mut first, "state_digest_before_hex");
    writer.write_str(&outcome.state_digest_before_hex());
    writer.field_prefix(&mut first, "state_digest_after_hex");
    writer.write_str(&outcome.state_digest_after_hex());
    writer.field_prefix(&mut first, "overlay_snapshot_digest_after_hex");
    writer.write_str(&outcome.overlay_snapshot_digest_after_hex());
    writer.field_prefix(&mut first, "applied_layer_count");
    writer.write_u64(outcome.applied_layer_count as u64);
    writer.field_prefix(&mut first, "conflict_count");
    writer.write_u64(outcome.conflict_count as u64);
    writer.field_prefix(&mut first, "diagnostic_count");
    writer.write_u64(outcome.diagnostic_count as u64);
    writer.field_prefix(&mut first, "tx_digest_hex");
    writer.write_str(&outcome.tx_digest_hex());
    writer.field_prefix(&mut first, "diagnostics");
    writer.begin_list();
    let mut diag_first = true;
    for diag in &outcome.diagnostics {
        writer.item_prefix(&mut diag_first);
        write_diagnostic_ron(writer, diag);
    }
    writer.end_list(outcome.diagnostics.is_empty());
    writer.end_struct(false);
}

fn write_diagnostic_snapshot_ron(
    writer: &mut RonWriter<'_>,
    snapshot: &I18nHotReloadDiagnosticSnapshot,
) {
    writer.begin_struct();
    let mut first = true;
    writer.field_prefix(&mut first, "schema_version");
    writer.write_u64(u64::from(snapshot.schema_version));
    writer.field_prefix(&mut first, "generation");
    writer.write_u64(snapshot.generation);
    writer.field_prefix(&mut first, "active_locale");
    writer.write_str(&snapshot.active_locale);
    writer.field_prefix(&mut first, "default_locale");
    writer.write_str(&snapshot.default_locale);
    writer.field_prefix(&mut first, "fallback_chain");
    writer.write_str_list(&snapshot.fallback_chain);
    writer.field_prefix(&mut first, "available_locales");
    writer.write_str_list(&snapshot.available_locales);
    writer.field_prefix(&mut first, "applied_layers");
    writer.write_str_list(&snapshot.applied_layers);
    writer.field_prefix(&mut first, "total_entries");
    writer.write_u64(snapshot.total_entries as u64);
    writer.field_prefix(&mut first, "conflict_count");
    writer.write_u64(snapshot.conflict_count as u64);
    writer.field_prefix(&mut first, "error_count");
    writer.write_u64(snapshot.error_count as u64);
    writer.field_prefix(&mut first, "warning_count");
    writer.write_u64(snapshot.warning_count as u64);
    writer.field_prefix(&mut first, "blocked_override_count");
    writer.write_u64(snapshot.blocked_override_count as u64);
    writer.field_prefix(&mut first, "committed_tx_count");
    writer.write_u64(snapshot.committed_tx_count);
    writer.field_prefix(&mut first, "rolled_back_tx_count");
    writer.write_u64(snapshot.rolled_back_tx_count);
    writer.field_prefix(&mut first, "overlay_snapshot_digest_hex");
    writer.write_str(&snapshot.overlay_snapshot_digest_hex);
    writer.field_prefix(&mut first, "state_digest_hex");
    writer.write_str(&snapshot.state_digest_hex);
    writer.field_prefix(&mut first, "snapshot_digest_hex");
    writer.write_str(&snapshot.snapshot_digest_hex);
    writer.field_prefix(&mut first, "history");
    writer.begin_list();
    let mut history_first = true;
    for entry in &snapshot.history {
        writer.item_prefix(&mut history_first);
        write_history_entry_ron(writer, entry);
    }
    writer.end_list(snapshot.history.is_empty());
    writer.end_struct(false);
}

// ============================================================================
// Shared Minimal AST & Deterministic JSON/RON Parsers for Round-trip
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedValue {
    Str(String),
    U64(u64),
    List(Vec<ParsedValue>),
    Map(BTreeMap<String, ParsedValue>),
}

fn parse_err(format: &str, message: impl Into<String>) -> I18nHotReloadBridgeError {
    I18nHotReloadBridgeError::SerializationFormatError {
        format: format.to_owned(),
        message: message.into(),
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), I18nHotReloadBridgeError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(parse_err(
                "json",
                format!("unexpected trailing bytes at offset {}", self.pos),
            ))
        }
    }

    fn parse_value(&mut self) -> Result<ParsedValue, I18nHotReloadBridgeError> {
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(ParsedValue::Str(self.parse_string()?)),
            Some(b'0'..=b'9') => Ok(ParsedValue::U64(self.parse_u64()?)),
            Some(other) => Err(parse_err(
                "json",
                format!(
                    "unexpected token `{}` at offset {}",
                    other as char, self.pos
                ),
            )),
            None => Err(parse_err("json", "unexpected end of input")),
        }
    }

    fn parse_object(&mut self) -> Result<ParsedValue, I18nHotReloadBridgeError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "json",
                        format!("expected `,` or `}}` at offset {}", self.pos),
                    ));
                }
            }
        }
        Ok(ParsedValue::Map(map))
    }

    fn parse_array(&mut self) -> Result<ParsedValue, I18nHotReloadBridgeError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(ParsedValue::List(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "json",
                        format!("expected `,` or `]` at offset {}", self.pos),
                    ));
                }
            }
        }
        Ok(ParsedValue::List(items))
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nHotReloadBridgeError> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(parse_err(
                "json",
                format!("expected `{}` at offset {}", expected as char, self.pos),
            ))
        }
    }

    fn parse_string(&mut self) -> Result<String, I18nHotReloadBridgeError> {
        parse_quoted_string("json", self.bytes, &mut self.pos)
    }

    fn parse_u64(&mut self) -> Result<u64, I18nHotReloadBridgeError> {
        parse_unsigned_int("json", self.bytes, &mut self.pos)
    }
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_eof(&mut self) -> Result<(), I18nHotReloadBridgeError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(parse_err(
                "ron",
                format!("unexpected trailing bytes at offset {}", self.pos),
            ))
        }
    }

    fn parse_value(&mut self) -> Result<ParsedValue, I18nHotReloadBridgeError> {
        match self.peek() {
            Some(b'(') => self.parse_struct(),
            Some(b'[') => self.parse_list(),
            Some(b'"') => Ok(ParsedValue::Str(self.parse_string()?)),
            Some(b'0'..=b'9') => Ok(ParsedValue::U64(self.parse_u64()?)),
            Some(other) => Err(parse_err(
                "ron",
                format!(
                    "unexpected token `{}` at offset {}",
                    other as char, self.pos
                ),
            )),
            None => Err(parse_err("ron", "unexpected end of input")),
        }
    }

    fn parse_struct(&mut self) -> Result<ParsedValue, I18nHotReloadBridgeError> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(ParsedValue::Map(map));
        }
        loop {
            let key = self.parse_ident()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.peek() == Some(b')') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b')') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "ron",
                        format!("expected `,` or `)` at offset {}", self.pos),
                    ));
                }
            }
        }
        Ok(ParsedValue::Map(map))
    }

    fn parse_list(&mut self) -> Result<ParsedValue, I18nHotReloadBridgeError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(ParsedValue::List(items));
        }
        loop {
            items.push(self.parse_value()?);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    if self.peek() == Some(b']') {
                        self.pos += 1;
                        break;
                    }
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(parse_err(
                        "ron",
                        format!("expected `,` or `]` at offset {}", self.pos),
                    ));
                }
            }
        }
        Ok(ParsedValue::List(items))
    }

    fn parse_ident(&mut self) -> Result<String, I18nHotReloadBridgeError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(parse_err(
                "ron",
                format!("expected field identifier at offset {}", self.pos),
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| parse_err("ron", err.to_string()))?;
        Ok(slice.to_owned())
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), I18nHotReloadBridgeError> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(parse_err(
                "ron",
                format!("expected `{}` at offset {}", expected as char, self.pos),
            ))
        }
    }

    fn parse_string(&mut self) -> Result<String, I18nHotReloadBridgeError> {
        parse_quoted_string("ron", self.bytes, &mut self.pos)
    }

    fn parse_u64(&mut self) -> Result<u64, I18nHotReloadBridgeError> {
        parse_unsigned_int("ron", self.bytes, &mut self.pos)
    }
}

fn parse_quoted_string(
    format: &str,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<String, I18nHotReloadBridgeError> {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    if bytes.get(*pos) != Some(&b'"') {
        return Err(parse_err(
            format,
            format!("expected `\"` at offset {}", *pos),
        ));
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if b == b'\\' {
            *pos += 1;
            let Some(&esc) = bytes.get(*pos) else {
                return Err(parse_err(format, "unterminated escape sequence"));
            };
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    if *pos + 4 > bytes.len() {
                        return Err(parse_err(format, "truncated unicode escape"));
                    }
                    let hex = std::str::from_utf8(&bytes[*pos..*pos + 4])
                        .map_err(|err| parse_err(format, err.to_string()))?;
                    let code = u32::from_str_radix(hex, 16)
                        .map_err(|err| parse_err(format, err.to_string()))?;
                    let ch = char::from_u32(code)
                        .ok_or_else(|| parse_err(format, "invalid unicode scalar"))?;
                    out.push(ch);
                    *pos += 4;
                }
                other => {
                    return Err(parse_err(
                        format,
                        format!("unsupported escape `\\{}`", other as char),
                    ));
                }
            }
            continue;
        }
        let rest = std::str::from_utf8(&bytes[*pos..])
            .map_err(|err| parse_err(format, err.to_string()))?;
        let ch = rest
            .chars()
            .next()
            .ok_or_else(|| parse_err(format, "unexpected end of string"))?;
        out.push(ch);
        *pos += ch.len_utf8();
    }
    Err(parse_err(format, "unterminated string literal"))
}

fn parse_unsigned_int(
    format: &str,
    bytes: &[u8],
    pos: &mut usize,
) -> Result<u64, I18nHotReloadBridgeError> {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
    let start = *pos;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Err(parse_err(
            format,
            format!("expected integer at offset {}", *pos),
        ));
    }
    let raw = std::str::from_utf8(&bytes[start..*pos])
        .map_err(|err| parse_err(format, err.to_string()))?;
    raw.parse::<u64>()
        .map_err(|err| parse_err(format, format!("invalid u64 `{raw}`: {err}")))
}

fn parse_diagnostic_snapshot_from_json(
    value: &ParsedValue,
) -> Result<I18nHotReloadDiagnosticSnapshot, I18nHotReloadBridgeError> {
    parse_diagnostic_snapshot_from_map("json", value)
}

fn parse_diagnostic_snapshot_from_ron(
    value: &ParsedValue,
) -> Result<I18nHotReloadDiagnosticSnapshot, I18nHotReloadBridgeError> {
    parse_diagnostic_snapshot_from_map("ron", value)
}

fn parse_diagnostic_snapshot_from_map(
    format: &str,
    value: &ParsedValue,
) -> Result<I18nHotReloadDiagnosticSnapshot, I18nHotReloadBridgeError> {
    let map = expect_map(format, value)?;
    let schema_version = u32::try_from(expect_u64_field(format, map, "schema_version")?)
        .map_err(|_| parse_err(format, "schema_version exceeds u32::MAX"))?;
    let generation = expect_u64_field(format, map, "generation")?;
    let active_locale = expect_str_field(format, map, "active_locale")?;
    let default_locale = expect_str_field(format, map, "default_locale")?;
    let fallback_chain = expect_str_list_field(format, map, "fallback_chain")?;
    let available_locales = expect_str_list_field(format, map, "available_locales")?;
    let applied_layers = expect_str_list_field(format, map, "applied_layers")?;
    let total_entries = usize::try_from(expect_u64_field(format, map, "total_entries")?)
        .map_err(|_| parse_err(format, "total_entries exceeds usize::MAX"))?;
    let conflict_count = usize::try_from(expect_u64_field(format, map, "conflict_count")?)
        .map_err(|_| parse_err(format, "conflict_count exceeds usize::MAX"))?;
    let error_count = usize::try_from(expect_u64_field(format, map, "error_count")?)
        .map_err(|_| parse_err(format, "error_count exceeds usize::MAX"))?;
    let warning_count = usize::try_from(expect_u64_field(format, map, "warning_count")?)
        .map_err(|_| parse_err(format, "warning_count exceeds usize::MAX"))?;
    let blocked_override_count =
        usize::try_from(expect_u64_field(format, map, "blocked_override_count")?)
            .map_err(|_| parse_err(format, "blocked_override_count exceeds usize::MAX"))?;
    let committed_tx_count = expect_u64_field(format, map, "committed_tx_count")?;
    let rolled_back_tx_count = expect_u64_field(format, map, "rolled_back_tx_count")?;
    let overlay_snapshot_digest_hex = expect_str_field(format, map, "overlay_snapshot_digest_hex")?;
    let state_digest_hex = expect_str_field(format, map, "state_digest_hex")?;
    let snapshot_digest_hex = expect_str_field(format, map, "snapshot_digest_hex")?;

    let history_list = expect_list_field(format, map, "history")?;
    let mut history = Vec::with_capacity(history_list.len());
    for item in history_list {
        history.push(parse_history_entry_from_map(format, item)?);
    }

    Ok(I18nHotReloadDiagnosticSnapshot {
        schema_version,
        generation,
        active_locale,
        default_locale,
        fallback_chain,
        available_locales,
        applied_layers,
        total_entries,
        conflict_count,
        error_count,
        warning_count,
        blocked_override_count,
        committed_tx_count,
        rolled_back_tx_count,
        overlay_snapshot_digest_hex,
        state_digest_hex,
        snapshot_digest_hex,
        history,
    })
}

fn parse_history_entry_from_map(
    format: &str,
    value: &ParsedValue,
) -> Result<I18nHotReloadHistoryEntry, I18nHotReloadBridgeError> {
    let map = expect_map(format, value)?;
    let status = I18nHotReloadTxStatus::from_str_tag(&expect_str_field(format, map, "status")?)?;
    let rollback_reason = I18nHotReloadRollbackReason::from_str_tag(&expect_str_field(
        format,
        map,
        "rollback_reason",
    )?)?;
    let diag_list = expect_list_field(format, map, "diagnostics")?;
    let mut diagnostics = Vec::with_capacity(diag_list.len());
    for item in diag_list {
        diagnostics.push(parse_diagnostic_from_map(format, item)?);
    }
    Ok(I18nHotReloadHistoryEntry {
        sequence: expect_u64_field(format, map, "sequence")?,
        tick: expect_u64_field(format, map, "tick")?,
        reason: expect_str_field(format, map, "reason")?,
        status,
        rollback_reason,
        generation_before: expect_u64_field(format, map, "generation_before")?,
        generation_after: expect_u64_field(format, map, "generation_after")?,
        active_locale_before: expect_str_field(format, map, "active_locale_before")?,
        active_locale_after: expect_str_field(format, map, "active_locale_after")?,
        state_digest_before_hex: expect_str_field(format, map, "state_digest_before_hex")?,
        state_digest_after_hex: expect_str_field(format, map, "state_digest_after_hex")?,
        tx_digest_hex: expect_str_field(format, map, "tx_digest_hex")?,
        diagnostics,
    })
}

fn parse_diagnostic_from_map(
    format: &str,
    value: &ParsedValue,
) -> Result<I18nHotReloadDiagnostic, I18nHotReloadBridgeError> {
    let map = expect_map(format, value)?;
    Ok(I18nHotReloadDiagnostic {
        severity: expect_str_field(format, map, "severity")?,
        code: expect_str_field(format, map, "code")?,
        locale: expect_str_field(format, map, "locale")?,
        key: expect_str_field(format, map, "key")?,
        source: expect_str_field(format, map, "source")?,
        message: expect_str_field(format, map, "message")?,
    })
}

fn expect_map<'a>(
    format: &str,
    value: &'a ParsedValue,
) -> Result<&'a BTreeMap<String, ParsedValue>, I18nHotReloadBridgeError> {
    match value {
        ParsedValue::Map(map) => Ok(map),
        _ => Err(parse_err(format, "expected object/struct value")),
    }
}

fn expect_str_field(
    format: &str,
    map: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<String, I18nHotReloadBridgeError> {
    match map.get(field) {
        Some(ParsedValue::Str(s)) => Ok(s.clone()),
        Some(_) => Err(parse_err(
            format,
            format!("field `{field}` must be a string"),
        )),
        None => Err(parse_err(
            format,
            format!("missing required field `{field}`"),
        )),
    }
}

fn expect_u64_field(
    format: &str,
    map: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<u64, I18nHotReloadBridgeError> {
    match map.get(field) {
        Some(ParsedValue::U64(n)) => Ok(*n),
        Some(_) => Err(parse_err(format, format!("field `{field}` must be a u64"))),
        None => Err(parse_err(
            format,
            format!("missing required field `{field}`"),
        )),
    }
}

fn expect_list_field<'a>(
    format: &str,
    map: &'a BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<&'a [ParsedValue], I18nHotReloadBridgeError> {
    match map.get(field) {
        Some(ParsedValue::List(items)) => Ok(items.as_slice()),
        Some(_) => Err(parse_err(format, format!("field `{field}` must be a list"))),
        None => Err(parse_err(
            format,
            format!("missing required field `{field}`"),
        )),
    }
}

fn expect_str_list_field(
    format: &str,
    map: &BTreeMap<String, ParsedValue>,
    field: &str,
) -> Result<Vec<String>, I18nHotReloadBridgeError> {
    let list = expect_list_field(format, map, field)?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        match item {
            ParsedValue::Str(s) => out.push(s.clone()),
            _ => {
                return Err(parse_err(
                    format,
                    format!("field `{field}` must contain only strings"),
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use unbound_engine_assets::{ModCapability, ModId, ModSemVer};

    fn sample_base_catalog() -> BaseI18nCatalog {
        let mut base = BaseI18nCatalog::new("en");
        base.add_required_key("ui.title");
        base.insert_entry("en", "ui.title", "Unbound Engine");
        base.insert_entry("en", "hud.hp", "HP {current}/{max}");
        base.insert_entry("en", "menu.play", "Play");
        base.insert_entry("zh-Hans", "ui.title", "无界引擎");
        base.insert_entry("zh-Hans", "hud.hp", "生命 {current}/{max}");
        base.insert_entry("zh-Hans-CN", "menu.play", "开始游戏");
        base
    }

    fn make_active_mod(id: &str, priority: i32) -> ActiveModRecord {
        ActiveModRecord {
            id: ModId::parse(id).expect("valid mod id"),
            version: ModSemVer::new(1, 0, 0),
            priority,
            mount_id: format!("mod:{id}"),
            manifest_sha256: "a".repeat(64),
            capabilities: BTreeSet::from([ModCapability::AssetsOverlay]),
        }
    }

    fn make_overlay(id: &str, priority: i32, entries: &[(&str, &str, &str)]) -> ModI18nOverlay {
        let mut overlay = ModI18nOverlay::new(ModId::parse(id).expect("valid mod id"), priority);
        for &(locale, key, val) in entries {
            overlay.insert_entry(locale, key, val);
        }
        overlay
    }

    #[test]
    fn bcp47_normalization_and_fallback_chain_hot_switch() {
        let spec = I18nHotReloadBootstrapSpec::new("zh_hans_cn", sample_base_catalog());
        let mut bridge = I18nHotReloadBridge::initialize(spec).expect("bootstrap");

        assert_eq!(bridge.active_locale(), "zh-Hans-CN");
        assert_eq!(
            bridge.fallback_chain(),
            &["zh-Hans-CN", "zh-Hans", "zh", "en"]
        );
        assert_eq!(
            bridge.resolve_value("menu.play").expect("resolve"),
            Some(String::from("开始游戏"))
        );
        assert_eq!(
            bridge.resolve_value("hud.hp").expect("resolve"),
            Some(String::from("生命 {current}/{max}"))
        );

        let switch = bridge.switch_locale(12, "EN_us");
        assert!(switch.is_committed());
        assert_eq!(bridge.active_locale(), "en-US");
        assert_eq!(bridge.fallback_chain(), &["en-US", "en"]);
        assert_eq!(
            bridge.resolve_value("menu.play").expect("resolve"),
            Some(String::from("Play"))
        );
        assert_eq!(bridge.generation(), 2);
    }

    #[test]
    fn rollback_on_missing_exact_locale_pack_preserves_state() {
        let spec = I18nHotReloadBootstrapSpec::new("en", sample_base_catalog());
        let mut bridge = I18nHotReloadBridge::initialize(spec).expect("bootstrap");
        let digest_before = bridge.state_digest_blake3();
        let gen_before = bridge.generation();

        let switch = bridge.switch_locale_with_pack_requirement(5, "ja_jp", true);
        assert!(switch.is_rolled_back());
        assert_eq!(
            switch.rollback_reason,
            I18nHotReloadRollbackReason::TargetLocalePackMissing
        );
        assert_eq!(bridge.active_locale(), "en");
        assert_eq!(bridge.generation(), gen_before);
        assert_eq!(bridge.state_digest_blake3(), digest_before);
        assert_eq!(bridge.rolled_back_tx_count(), 1);
    }

    #[test]
    fn rollback_on_placeholder_mismatch_and_conflict_policy() {
        let active_mods = vec![
            make_active_mod("mod-alpha", 10),
            make_active_mod("mod-beta", 10),
        ];
        let good_overlay = make_overlay(
            "mod-alpha",
            10,
            &[("en", "hud.hp", "Health {current}/{max}")],
        );
        let spec = I18nHotReloadBootstrapSpec::from_active_mods(
            "en",
            sample_base_catalog(),
            active_mods.clone(),
            vec![good_overlay.clone()],
        );
        let mut bridge = I18nHotReloadBridge::initialize(spec).expect("bootstrap");
        let committed_digest = bridge.state_digest_blake3();

        // 1. Placeholder mismatch -> atomic rollback.
        let bad_placeholder_overlay = make_overlay(
            "mod-alpha",
            10,
            &[("en", "hud.hp", "Health {current}/{missing_var}")],
        );
        let outcome = bridge.apply_hot_reload(
            I18nHotReloadTxRequest::new(10, "bad_placeholder")
                .with_next_mod_overlays(vec![bad_placeholder_overlay]),
        );
        assert!(outcome.is_rolled_back());
        assert_eq!(
            outcome.rollback_reason,
            I18nHotReloadRollbackReason::PlaceholderValidationFailed
        );
        assert_eq!(bridge.state_digest_blake3(), committed_digest);
        assert_eq!(
            bridge.resolve_value("hud.hp").expect("resolve"),
            Some(String::from("Health {current}/{max}"))
        );

        // 2. Same-priority conflict blocked by policy -> atomic rollback.
        let competing_overlay = make_overlay(
            "mod-beta",
            10,
            &[("en", "hud.hp", "Vitality {current}/{max}")],
        );
        let strict_policy = I18nHotReloadPolicy::default()
            .with_conflict_policy(I18nOverrideConflictPolicy::RejectSamePriorityConflicts);
        let conflict_outcome = bridge.apply_hot_reload(
            I18nHotReloadTxRequest::new(11, "same_priority_conflict")
                .with_next_mod_overlays(vec![good_overlay, competing_overlay])
                .with_override_policy(strict_policy),
        );
        assert!(conflict_outcome.is_rolled_back());
        assert_eq!(
            conflict_outcome.rollback_reason,
            I18nHotReloadRollbackReason::OverrideConflictBlocked
        );
        assert_eq!(bridge.state_digest_blake3(), committed_digest);
        assert_eq!(bridge.rolled_back_tx_count(), 2);
    }

    #[test]
    fn canonical_json_and_ron_roundtrip_and_buffer_reuse_determinism() {
        let mod_a = make_overlay("mod-a", 10, &[("en", "menu.play", "Launch A")]);
        let mod_b = make_overlay("mod-b", 20, &[("en", "menu.play", "Launch B")]);

        let mut bridge_ab = I18nHotReloadBridge::initialize(
            I18nHotReloadBootstrapSpec::new("zh_hans_cn", sample_base_catalog())
                .with_mod_overlays(vec![mod_a.clone(), mod_b.clone()]),
        )
        .expect("bootstrap ab");

        let mut bridge_ba = I18nHotReloadBridge::initialize(
            I18nHotReloadBootstrapSpec::new("zh-Hans-CN", sample_base_catalog())
                .with_mod_overlays(vec![mod_b, mod_a]),
        )
        .expect("bootstrap ba");

        let _ = bridge_ab.switch_locale(3, "en");
        let _ = bridge_ba.switch_locale(3, "EN");

        let snap_ab = bridge_ab.diagnostic_snapshot();
        let snap_ba = bridge_ba.diagnostic_snapshot();
        assert_eq!(snap_ab, snap_ba);

        // Buffer reuse with dirty prefill.
        let mut json_buf = String::from("DIRTY\r\nPREFIX\0");
        let mut ron_buf = String::from("DIRTY\r\nPREFIX\0");
        bridge_ab.export_diagnostic_json_into(&mut json_buf, true);
        bridge_ab.export_diagnostic_ron_into(&mut ron_buf, true);

        assert!(!json_buf.contains('\r'));
        assert!(!ron_buf.contains('\r'));
        assert!(json_buf.ends_with('\n'));
        assert!(ron_buf.ends_with('\n'));
        assert_eq!(json_buf, snap_ba.to_canonical_json(true));
        assert_eq!(ron_buf, snap_ba.to_canonical_ron(true));

        let roundtrip_json =
            I18nHotReloadDiagnosticSnapshot::from_canonical_json(&json_buf).expect("json parse");
        let roundtrip_ron =
            I18nHotReloadDiagnosticSnapshot::from_canonical_ron(&ron_buf).expect("ron parse");
        assert_eq!(roundtrip_json, snap_ab);
        assert_eq!(roundtrip_ron, snap_ab);
    }
}
