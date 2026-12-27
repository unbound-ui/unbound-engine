use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{
    Blake3Hasher, HashLayer, PieParticipant, TimeMachineError, TimeMachineParticipant, hash_to_hex,
};
use unbound_engine_ui::{
    FormatIntoOutcome, I18nAuditReport, I18nCsvFormat, I18nImportAction, I18nImportDiagnostic,
    I18nImportDiagnosticKind, I18nImportEntryOutcome, I18nImportOptions, I18nImportPolicy,
    I18nImportReport, I18nImportScratch, LocArg, LocEntry, LocalePreference, LocalizationTable,
    LocalizedResolution, PluralForms, TableMissingKeyPolicy, export_i18n_template_csv_into,
    hot_reload_i18n_csv_batch_with_scratch, parse_rfc4180_csv_into, resolve_strict_locale_tag,
};
use unbound_i18n::Locale;

pub const I18N_BRIDGE_STATE_DIGEST_DOMAIN: &[u8] = b"unbound-engine:i18n-runtime-bridge-state:v1\0";
pub const I18N_BRIDGE_SWITCH_EVENT_DOMAIN: &[u8] = b"unbound-engine:i18n-locale-switch-event:v1\0";
pub const I18N_BRIDGE_RELOAD_EVENT_DOMAIN: &[u8] = b"unbound-engine:i18n-hot-reload-event:v1\0";
pub const I18N_BRIDGE_SNAPSHOT_MAGIC: [u8; 4] = *b"UBI8";
pub const I18N_BRIDGE_SNAPSHOT_VERSION: u16 = 1;
pub const I18N_BRIDGE_PARTICIPANT_NAME: &str = "i18n_runtime_bridge";

const MAX_SNAPSHOT_RECORDS: usize = 65_536;

/// 引擎仿真安全点状态，确保 CSV 译文热重载仅在帧边界安全点提交。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I18nSafepointPhase {
    AtSafepoint { last_tick: u64 },
    InStep { tick: u64 },
}

/// 运行时语言偏好或回退链切换时产出的确定性事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleSwitchEvent {
    pub sequence: u64,
    pub tick: u64,
    pub previous_preference: LocalePreference,
    pub new_preference: LocalePreference,
    pub previous_active: Locale,
    pub new_active: Locale,
    pub fallback_locale: Locale,
    pub base_locale: Locale,
    pub table_digest_blake3: [u8; 32],
    pub event_digest_blake3: [u8; 32],
}

impl LocaleSwitchEvent {
    #[must_use]
    pub fn event_digest_hex(&self) -> String {
        hash_to_hex(&self.event_digest_blake3)
    }
}

/// 待在帧边界安全点提交的单份 CSV 译文热重载请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nCsvReloadRequest {
    pub source_id: String,
    pub csv_content: String,
}

impl I18nCsvReloadRequest {
    #[must_use]
    pub fn new(source_id: impl Into<String>, csv_content: impl Into<String>) -> Self {
        Self {
            source_id: source_id.into(),
            csv_content: csv_content.into(),
        }
    }
}

/// 一次帧边界安全点批量 CSV 热重载事务载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nCsvReloadBatch {
    pub requests: Vec<I18nCsvReloadRequest>,
    pub options: I18nImportOptions,
}

impl I18nCsvReloadBatch {
    #[must_use]
    pub fn new(requests: Vec<I18nCsvReloadRequest>, options: I18nImportOptions) -> Self {
        Self { requests, options }
    }

    #[must_use]
    pub fn strict(requests: Vec<I18nCsvReloadRequest>) -> Self {
        Self {
            requests,
            options: I18nImportOptions::strict(),
        }
    }

    #[must_use]
    pub const fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.options.dry_run = dry_run;
        self
    }

    #[must_use]
    pub fn with_options(mut self, options: I18nImportOptions) -> Self {
        self.options = options;
        self
    }
}

/// 每次安全点 CSV 热重载提交成功后产出的确定性审计事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nHotReloadAuditEvent {
    pub generation_before: u64,
    pub generation_after: u64,
    pub applied_at_tick: u64,
    pub source_ids: Vec<String>,
    pub table_digest_before: [u8; 32],
    pub table_digest_after: [u8; 32],
    pub report: I18nImportReport,
    pub event_digest_blake3: [u8; 32],
}

impl I18nHotReloadAuditEvent {
    #[must_use]
    pub fn event_digest_hex(&self) -> String {
        hash_to_hex(&self.event_digest_blake3)
    }

    #[must_use]
    pub fn table_digest_before_hex(&self) -> String {
        hash_to_hex(&self.table_digest_before)
    }

    #[must_use]
    pub fn table_digest_after_hex(&self) -> String {
        hash_to_hex(&self.table_digest_after)
    }
}

/// L3 本地化运行时桥接器与帧边界安全点热重载错误类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum I18nBridgeError {
    AlreadyInStep {
        active_tick: u64,
    },
    NotInStep,
    StepTickMismatch {
        expected_tick: u64,
        found_tick: u64,
    },
    NotAtSafepoint {
        active_tick: u64,
    },
    NoPendingReloads,
    EmptyReloadBatch,
    ImportRollback {
        source_ids: Vec<String>,
        report: Box<I18nImportReport>,
    },
}

impl I18nBridgeError {
    #[must_use]
    pub fn rollback_report(&self) -> Option<&I18nImportReport> {
        match self {
            Self::ImportRollback { report, .. } => Some(report),
            _ => None,
        }
    }
}

impl fmt::Display for I18nBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInStep { active_tick } => {
                write!(
                    f,
                    "i18n runtime bridge is already inside simulation step at tick {active_tick}"
                )
            }
            Self::NotInStep => {
                write!(f, "i18n runtime bridge is not currently inside a step")
            }
            Self::StepTickMismatch {
                expected_tick,
                found_tick,
            } => write!(
                f,
                "i18n runtime bridge step tick mismatch: expected {expected_tick}, found {found_tick}"
            ),
            Self::NotAtSafepoint { active_tick } => write!(
                f,
                "i18n csv hot-reload must execute at frame-boundary safepoint (active step tick {active_tick})"
            ),
            Self::NoPendingReloads => {
                write!(f, "no pending i18n csv hot-reload requests in queue")
            }
            Self::EmptyReloadBatch => {
                write!(
                    f,
                    "i18n csv hot-reload batch must contain at least one source"
                )
            }
            Self::ImportRollback { source_ids, report } => write!(
                f,
                "i18n csv hot-reload rolled back for [{}] ({} diagnostics, {} rejected)",
                source_ids.join(", "),
                report.diagnostics.len(),
                report.rejected_count
            ),
        }
    }
}

impl std::error::Error for I18nBridgeError {}

/// 用于 PIE 会话边界或时光机快照回滚的完整本地化运行时检查点。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nRuntimeCheckpoint {
    table: LocalizationTable,
    preference: LocalePreference,
    generation: u64,
    current_tick: u64,
    event_sequence: u64,
    locale_switch_events: Vec<LocaleSwitchEvent>,
    audit_log: Vec<I18nHotReloadAuditEvent>,
    state_hash_blake3: [u8; 32],
}

impl I18nRuntimeCheckpoint {
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn preference(&self) -> LocalePreference {
        self.preference
    }

    #[must_use]
    pub const fn active_locale(&self) -> Locale {
        self.table.active_locale()
    }

    #[must_use]
    pub const fn fallback_locale(&self) -> Locale {
        self.table.fallback_locale()
    }

    #[must_use]
    pub const fn base_locale(&self) -> Locale {
        self.table.base_locale()
    }

    #[must_use]
    pub const fn state_hash_blake3(&self) -> [u8; 32] {
        self.state_hash_blake3
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash_blake3)
    }
}

/// L3 运行时本地化桥接器。
///
/// 1. 统一托管 `LocalizationTable` 与 `LocalePreference`，维护 `active -> fallback -> base` 确定性回退链与语言切换事件；
/// 2. 提供插入顺序无关、零 `HashMap`/`HashSet`/墙钟的 `BLAKE3` 状态摘要 `state_hash()`；
/// 3. 以帧边界安全点事务模式调度 CSV 译文热重载，支持显式 `dry_run` 预检、复用 `I18nImportScratch` 零稳态重分配与故障全量零污染回滚；
/// 4. 实现 `PieParticipant` 与 `TimeMachineParticipant`，保证 PIE 退出与时光机回退时语言偏好、译文表与待提交队列 100% 还原零泄漏。
#[derive(Debug, Clone)]
pub struct I18nRuntimeBridge {
    table: LocalizationTable,
    preference: LocalePreference,
    generation: u64,
    current_tick: u64,
    in_step_tick: Option<u64>,
    event_sequence: u64,
    locale_switch_events: Vec<LocaleSwitchEvent>,
    audit_log: Vec<I18nHotReloadAuditEvent>,
    pending_reloads: Vec<I18nCsvReloadRequest>,
    default_import_options: I18nImportOptions,
    import_scratch: I18nImportScratch,
    pie_snapshot: Option<I18nRuntimeCheckpoint>,
}

impl Default for I18nRuntimeBridge {
    fn default() -> Self {
        Self::new(
            LocalizationTable::new(),
            LocalePreference::Fixed(Locale::EnUs),
        )
    }
}

impl I18nRuntimeBridge {
    /// 使用给定译文表与语言偏好构造 L3 本地化运行时桥接器。
    ///
    /// 当 `preference` 为 `LocalePreference::Fixed(locale)` 时同步生效语言为 `locale`；
    /// 当 `preference` 为 `LocalePreference::Auto` 时保持 `table.active_locale()` 以确保无宿主环境依赖的确定性。
    #[must_use]
    pub fn new(mut table: LocalizationTable, preference: LocalePreference) -> Self {
        if let LocalePreference::Fixed(locale) = preference {
            table.set_active_locale(locale);
        }
        Self {
            table,
            preference,
            generation: 0,
            current_tick: 0,
            in_step_tick: None,
            event_sequence: 0,
            locale_switch_events: Vec::new(),
            audit_log: Vec::new(),
            pending_reloads: Vec::new(),
            default_import_options: I18nImportOptions::strict(),
            import_scratch: I18nImportScratch::new(),
            pie_snapshot: None,
        }
    }

    /// 基于现有 `LocalizationTable` 构造桥接器（以表当前 `active_locale` 作为固定偏好）。
    #[must_use]
    pub fn from_table(table: LocalizationTable) -> Self {
        let active = table.active_locale();
        Self::new(table, LocalePreference::Fixed(active))
    }

    /// 构造带有显式 `active -> fallback -> base` 确定性回退链的空桥接器。
    #[must_use]
    pub fn with_locale_chain(active: Locale, fallback: Locale, base: Locale) -> Self {
        let table = LocalizationTable::with_locale_chain(active, fallback, base);
        Self::new(table, LocalePreference::Fixed(active))
    }

    #[must_use]
    pub const fn table(&self) -> &LocalizationTable {
        &self.table
    }

    #[must_use]
    pub fn table_mut(&mut self) -> &mut LocalizationTable {
        &mut self.table
    }

    #[must_use]
    pub const fn preference(&self) -> LocalePreference {
        self.preference
    }

    #[must_use]
    pub const fn active_locale(&self) -> Locale {
        self.table.active_locale()
    }

    #[must_use]
    pub const fn fallback_locale(&self) -> Locale {
        self.table.fallback_locale()
    }

    #[must_use]
    pub const fn base_locale(&self) -> Locale {
        self.table.base_locale()
    }

    #[must_use]
    pub const fn missing_key_policy(&self) -> TableMissingKeyPolicy {
        self.table.missing_key_policy()
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn safepoint_phase(&self) -> I18nSafepointPhase {
        match self.in_step_tick {
            Some(tick) => I18nSafepointPhase::InStep { tick },
            None => I18nSafepointPhase::AtSafepoint {
                last_tick: self.current_tick,
            },
        }
    }

    #[must_use]
    pub const fn is_at_safepoint(&self) -> bool {
        self.in_step_tick.is_none()
    }

    #[must_use]
    pub fn pending_reload_count(&self) -> usize {
        self.pending_reloads.len()
    }

    #[must_use]
    pub fn pending_reloads(&self) -> &[I18nCsvReloadRequest] {
        &self.pending_reloads
    }

    #[must_use]
    pub const fn default_import_options(&self) -> &I18nImportOptions {
        &self.default_import_options
    }

    pub fn set_default_import_options(&mut self, options: I18nImportOptions) {
        self.default_import_options = options;
    }

    #[must_use]
    pub fn locale_switch_events(&self) -> &[LocaleSwitchEvent] {
        &self.locale_switch_events
    }

    pub fn drain_locale_switch_events(&mut self) -> Vec<LocaleSwitchEvent> {
        std::mem::take(&mut self.locale_switch_events)
    }

    #[must_use]
    pub fn audit_log(&self) -> &[I18nHotReloadAuditEvent] {
        &self.audit_log
    }

    #[must_use]
    pub fn import_scratch_capacities(&self) -> (usize, usize, usize) {
        self.import_scratch.buffer_capacities()
    }

    #[must_use]
    pub fn import_scratch_ptrs(&self) -> (*const u8, *const (usize, usize), *const (usize, usize)) {
        self.import_scratch.buffer_ptrs()
    }

    /// 预热内部 CSV 解析暂存缓冲区容量，便于稳态多次热重载复用零重分配。
    pub fn reserve_import_scratch(&mut self, text_bytes: usize, fields: usize, rows: usize) {
        self.import_scratch = I18nImportScratch::with_capacity(text_bytes, fields, rows);
    }

    #[must_use]
    pub fn lookup(&self, key: &str) -> LocalizedResolution {
        self.table.lookup_active(key)
    }

    #[must_use]
    pub fn format(&self, key: &str, args: &[(&str, &str)]) -> LocalizedResolution {
        self.table.format_active(key, args)
    }

    #[must_use]
    pub fn format_values(&self, key: &str, args: &[(&str, LocArg<'_>)]) -> LocalizedResolution {
        self.table.format_active_values(key, args)
    }

    #[must_use]
    pub fn format_plural(
        &self,
        key: &str,
        count: i64,
        args: &[(&str, LocArg<'_>)],
    ) -> LocalizedResolution {
        self.table.format_plural_active(key, count, args)
    }

    pub fn format_into(
        &self,
        key: &str,
        args: &[(&str, LocArg<'_>)],
        out: &mut String,
    ) -> FormatIntoOutcome {
        self.table
            .format_into(self.table.active_locale(), key, args, out)
    }

    #[must_use]
    pub fn audit_i18n(&self) -> I18nAuditReport {
        self.table.audit_i18n()
    }

    /// 切换语言偏好并产出确定性 `LocaleSwitchEvent`。
    ///
    /// 当 `preference == LocalePreference::Auto` 时确定性地回退至当前 `base_locale()`，
    /// 避免依赖宿主操作系统环境变量。
    pub fn set_locale_preference(&mut self, preference: LocalePreference) -> LocaleSwitchEvent {
        let auto_locale = self.table.base_locale();
        self.set_locale_preference_with_auto_locale(preference, auto_locale)
    }

    /// 切换语言偏好，并为 `LocalePreference::Auto` 指定显式确定性目标语言。
    pub fn set_locale_preference_with_auto_locale(
        &mut self,
        preference: LocalePreference,
        auto_locale: Locale,
    ) -> LocaleSwitchEvent {
        let previous_preference = self.preference;
        let previous_active = self.table.active_locale();
        let next_active = match preference {
            LocalePreference::Fixed(locale) => locale,
            LocalePreference::Auto => auto_locale,
        };
        self.preference = preference;
        self.table.set_active_locale(next_active);
        self.record_locale_switch_event(previous_preference, previous_active)
    }

    /// 直接切换生效语言（等价于设置 `LocalePreference::Fixed(locale)`）。
    pub fn set_active_locale(&mut self, locale: Locale) -> LocaleSwitchEvent {
        self.set_locale_preference(LocalePreference::Fixed(locale))
    }

    /// 一次性更新 `active -> fallback -> base` 回退链并记录确定性切换事件。
    pub fn set_locale_chain(
        &mut self,
        active: Locale,
        fallback: Locale,
        base: Locale,
    ) -> LocaleSwitchEvent {
        let previous_preference = self.preference;
        let previous_active = self.table.active_locale();
        self.preference = LocalePreference::Fixed(active);
        self.table.set_active_locale(active);
        self.table.set_fallback_locale(fallback);
        self.table.set_base_locale(base);
        self.record_locale_switch_event(previous_preference, previous_active)
    }

    /// 更新回退语言并记录切换事件。
    pub fn set_fallback_locale(&mut self, fallback: Locale) -> LocaleSwitchEvent {
        let previous_preference = self.preference;
        let previous_active = self.table.active_locale();
        self.table.set_fallback_locale(fallback);
        self.record_locale_switch_event(previous_preference, previous_active)
    }

    /// 更新基准语言并记录切换事件。
    pub fn set_base_locale(&mut self, base: Locale) -> LocaleSwitchEvent {
        let previous_preference = self.preference;
        let previous_active = self.table.active_locale();
        self.table.set_base_locale(base);
        self.record_locale_switch_event(previous_preference, previous_active)
    }

    pub fn set_missing_key_policy(&mut self, policy: TableMissingKeyPolicy) {
        self.table.set_missing_key_policy(policy);
    }

    /// 标记仿真步进开始（步进期间禁止直接提交 CSV 热重载事务）。
    pub fn begin_step(&mut self, tick: u64) -> Result<(), I18nBridgeError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(I18nBridgeError::AlreadyInStep { active_tick });
        }
        self.in_step_tick = Some(tick);
        Ok(())
    }

    /// 标记仿真步进结束并进入帧边界安全点。
    pub fn end_step(&mut self, tick: u64) -> Result<(), I18nBridgeError> {
        let Some(active_tick) = self.in_step_tick else {
            return Err(I18nBridgeError::NotInStep);
        };
        if active_tick != tick {
            return Err(I18nBridgeError::StepTickMismatch {
                expected_tick: active_tick,
                found_tick: tick,
            });
        }
        self.in_step_tick = None;
        self.current_tick = tick;
        Ok(())
    }

    /// 将外部 CSV 译文变更入队，等待下一帧边界安全点原子提交。
    pub fn enqueue_csv_reload(
        &mut self,
        source_id: impl Into<String>,
        csv_content: impl Into<String>,
    ) {
        self.pending_reloads
            .push(I18nCsvReloadRequest::new(source_id, csv_content));
    }

    /// 入队已构造的 CSV 热重载请求。
    pub fn enqueue_csv_request(&mut self, request: I18nCsvReloadRequest) {
        self.pending_reloads.push(request);
    }

    /// 清空待提交热重载队列并返回清除数量。
    pub fn clear_pending_reloads(&mut self) -> usize {
        let count = self.pending_reloads.len();
        self.pending_reloads.clear();
        count
    }

    /// 对当前待提交队列执行显式 `dry_run` 预检，不修改 `LocalizationTable`、队列、世代号或 `state_hash()`。
    pub fn preview_pending_reloads(
        &mut self,
        options: Option<&I18nImportOptions>,
    ) -> Result<I18nImportReport, I18nBridgeError> {
        if self.pending_reloads.is_empty() {
            return Err(I18nBridgeError::NoPendingReloads);
        }
        let mut dry_options = options
            .cloned()
            .unwrap_or_else(|| self.default_import_options.clone());
        dry_options.dry_run = true;

        let source_ids: Vec<String> = self
            .pending_reloads
            .iter()
            .map(|req| req.source_id.clone())
            .collect();
        let csv_slices: Vec<&str> = self
            .pending_reloads
            .iter()
            .map(|req| req.csv_content.as_str())
            .collect();

        hot_reload_i18n_csv_batch_with_scratch(
            &mut self.table,
            &csv_slices,
            &dry_options,
            &mut self.import_scratch,
        )
        .map_err(|err| I18nBridgeError::ImportRollback {
            source_ids,
            report: Box::new(err.report),
        })
    }

    /// 对显式传入的 CSV 批次执行 `dry_run` 预检，不修改任何运行时状态。
    pub fn preview_csv_batch(
        &mut self,
        batch: &I18nCsvReloadBatch,
    ) -> Result<I18nImportReport, I18nBridgeError> {
        if batch.requests.is_empty() {
            return Err(I18nBridgeError::EmptyReloadBatch);
        }
        let mut dry_options = batch.options.clone();
        dry_options.dry_run = true;

        let source_ids: Vec<String> = batch
            .requests
            .iter()
            .map(|req| req.source_id.clone())
            .collect();
        let csv_slices: Vec<&str> = batch
            .requests
            .iter()
            .map(|req| req.csv_content.as_str())
            .collect();

        hot_reload_i18n_csv_batch_with_scratch(
            &mut self.table,
            &csv_slices,
            &dry_options,
            &mut self.import_scratch,
        )
        .map_err(|err| I18nBridgeError::ImportRollback {
            source_ids,
            report: Box::new(err.report),
        })
    }

    /// 在帧边界安全点使用默认选项原子提交待处理 CSV 热重载队列。
    pub fn commit_pending_at_safepoint(
        &mut self,
    ) -> Result<I18nHotReloadAuditEvent, I18nBridgeError> {
        let options = self.default_import_options.clone();
        self.commit_pending_at_safepoint_with_options(&options)
    }

    /// 在帧边界安全点使用显式选项原子提交待处理 CSV 热重载队列。
    ///
    /// - 若当前处于步进中途（非安全点），返回 `NotAtSafepoint` 且保留待提交队列；
    /// - 若 `options.dry_run == true`，执行预检且不消耗队列、不修改译文表与世代号；
    /// - 若任意 CSV 校验失败，全量回滚保持原 `LocalizationTable` 与 `state_hash()` 零污染，并清空本次失败队列。
    pub fn commit_pending_at_safepoint_with_options(
        &mut self,
        options: &I18nImportOptions,
    ) -> Result<I18nHotReloadAuditEvent, I18nBridgeError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(I18nBridgeError::NotAtSafepoint { active_tick });
        }
        if self.pending_reloads.is_empty() {
            return Err(I18nBridgeError::NoPendingReloads);
        }
        if options.dry_run {
            let batch = I18nCsvReloadBatch::new(self.pending_reloads.clone(), options.clone());
            return self.commit_batch_at_safepoint(&batch);
        }
        let queued = std::mem::take(&mut self.pending_reloads);
        let batch = I18nCsvReloadBatch::new(queued, options.clone());
        self.commit_batch_at_safepoint(&batch)
    }

    /// 在帧边界安全点以原子事务执行指定 CSV 热重载批次。
    ///
    /// - 当 `batch.options.dry_run == true` 时仅执行完整校验并返回审计预览事件（世代号不变、不写入审计日志）；
    /// - 当 `batch.options.dry_run == false` 且全部校验通过时原子切换 `LocalizationTable`、递增世代号并追加审计日志；
    /// - 任意格式错误、占位符失配或校验违规均 100% 保持原 `LocalizationTable` 与 `state_hash()` 零半写、零污染。
    pub fn commit_batch_at_safepoint(
        &mut self,
        batch: &I18nCsvReloadBatch,
    ) -> Result<I18nHotReloadAuditEvent, I18nBridgeError> {
        if let Some(active_tick) = self.in_step_tick {
            return Err(I18nBridgeError::NotAtSafepoint { active_tick });
        }
        if batch.requests.is_empty() {
            return Err(I18nBridgeError::EmptyReloadBatch);
        }

        let source_ids: Vec<String> = batch
            .requests
            .iter()
            .map(|req| req.source_id.clone())
            .collect();
        let csv_slices: Vec<&str> = batch
            .requests
            .iter()
            .map(|req| req.csv_content.as_str())
            .collect();

        let report = hot_reload_i18n_csv_batch_with_scratch(
            &mut self.table,
            &csv_slices,
            &batch.options,
            &mut self.import_scratch,
        )
        .map_err(|err| I18nBridgeError::ImportRollback {
            source_ids: source_ids.clone(),
            report: Box::new(err.report),
        })?;

        let generation_before = self.generation;
        let generation_after = if report.committed {
            generation_before.saturating_add(1)
        } else {
            generation_before
        };
        let applied_at_tick = self.current_tick;
        let table_digest_before = report.table_digest_before;
        let table_digest_after = report.table_digest_after;

        let event_digest_blake3 = compute_reload_event_digest(
            generation_before,
            generation_after,
            applied_at_tick,
            &source_ids,
            &table_digest_before,
            &table_digest_after,
            &report.digest_blake3,
            report.dry_run,
            report.committed,
        );

        let event = I18nHotReloadAuditEvent {
            generation_before,
            generation_after,
            applied_at_tick,
            source_ids,
            table_digest_before,
            table_digest_after,
            report,
            event_digest_blake3,
        };

        if event.report.committed {
            self.generation = generation_after;
            self.audit_log.push(event.clone());
        }

        Ok(event)
    }

    /// 捕获完整确定性检查点（供 PIE 会话边界或显式回滚使用）。
    #[must_use]
    pub fn capture_checkpoint(&self) -> I18nRuntimeCheckpoint {
        I18nRuntimeCheckpoint {
            table: self.table.clone(),
            preference: self.preference,
            generation: self.generation,
            current_tick: self.current_tick,
            event_sequence: self.event_sequence,
            locale_switch_events: self.locale_switch_events.clone(),
            audit_log: self.audit_log.clone(),
            state_hash_blake3: self.state_hash(),
        }
    }

    /// 从检查点全量还原运行时本地化状态，并清空待提交热重载队列与步进标记。
    pub fn restore_checkpoint(&mut self, checkpoint: &I18nRuntimeCheckpoint) {
        self.pending_reloads.clear();
        self.in_step_tick = None;
        self.table = checkpoint.table.clone();
        self.preference = checkpoint.preference;
        self.generation = checkpoint.generation;
        self.current_tick = checkpoint.current_tick;
        self.event_sequence = checkpoint.event_sequence;
        self.locale_switch_events = checkpoint.locale_switch_events.clone();
        self.audit_log = checkpoint.audit_log.clone();
    }

    /// 计算覆盖生效语言、偏好、回退链、完整 `LocalizationTable` 摘要与热重载状态的确定性 `BLAKE3` 哈希。
    ///
    /// 插入顺序无关、零 `HashMap`/`HashSet`、零墙钟依赖。
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(I18N_BRIDGE_STATE_DIGEST_DOMAIN);
        write_preference_hash(&mut hasher, self.preference);
        hasher.write_u64(self.table.active_locale().index() as u64);
        hasher.write_u64(self.table.fallback_locale().index() as u64);
        hasher.write_u64(self.table.base_locale().index() as u64);
        hasher.write_u64(self.table.missing_key_policy().discriminant());
        hasher.write_bytes(&self.table.content_digest());
        hasher.write_u64(self.generation);
        hasher.write_u64(self.current_tick);
        hasher.write_bool(self.in_step_tick.is_some());
        if let Some(tick) = self.in_step_tick {
            hasher.write_u64(tick);
        }
        hasher.write_u64(self.event_sequence);
        hasher.write_u64(self.pending_reloads.len() as u64);
        for req in &self.pending_reloads {
            hasher.write_str(&req.source_id);
            hasher.write_str(&req.csv_content);
        }
        hasher.write_u64(self.locale_switch_events.len() as u64);
        for evt in &self.locale_switch_events {
            hasher.write_bytes(&evt.event_digest_blake3);
        }
        hasher.write_u64(self.audit_log.len() as u64);
        for evt in &self.audit_log {
            hasher.write_bytes(&evt.event_digest_blake3);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn record_locale_switch_event(
        &mut self,
        previous_preference: LocalePreference,
        previous_active: Locale,
    ) -> LocaleSwitchEvent {
        self.event_sequence = self.event_sequence.saturating_add(1);
        let sequence = self.event_sequence;
        let tick = self.in_step_tick.unwrap_or(self.current_tick);
        let new_preference = self.preference;
        let new_active = self.table.active_locale();
        let fallback_locale = self.table.fallback_locale();
        let base_locale = self.table.base_locale();
        let table_digest_blake3 = self.table.content_digest();

        let event_digest_blake3 = compute_switch_event_digest(
            sequence,
            tick,
            previous_preference,
            new_preference,
            previous_active,
            new_active,
            fallback_locale,
            base_locale,
            &table_digest_blake3,
        );

        let event = LocaleSwitchEvent {
            sequence,
            tick,
            previous_preference,
            new_preference,
            previous_active,
            new_active,
            fallback_locale,
            base_locale,
            table_digest_blake3,
            event_digest_blake3,
        };
        self.locale_switch_events.push(event.clone());
        event
    }
}

impl PieParticipant for I18nRuntimeBridge {
    fn participant_name(&self) -> &'static str {
        I18N_BRIDGE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.capture_checkpoint());
    }

    fn reset_pie_state(&mut self) {
        self.pending_reloads.clear();
        self.in_step_tick = None;
    }

    fn restore_pie_snapshot(&mut self) {
        self.pending_reloads.clear();
        self.in_step_tick = None;
        if let Some(saved) = self.pie_snapshot.take() {
            self.table = saved.table;
            self.preference = saved.preference;
            self.generation = saved.generation;
            self.current_tick = saved.current_tick;
            self.event_sequence = saved.event_sequence;
            self.locale_switch_events = saved.locale_switch_events;
            self.audit_log = saved.audit_log;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

impl TimeMachineParticipant for I18nRuntimeBridge {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Input
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut w = BinWriter::new();
        w.write_raw(&I18N_BRIDGE_SNAPSHOT_MAGIC);
        w.write_u16(I18N_BRIDGE_SNAPSHOT_VERSION);
        write_preference_bin(&mut w, self.preference);
        w.write_u32(self.table.active_locale().index() as u32);
        w.write_u32(self.table.fallback_locale().index() as u32);
        w.write_u32(self.table.base_locale().index() as u32);
        w.write_u64(self.table.missing_key_policy().discriminant());
        w.write_u64(self.generation);
        w.write_u64(self.current_tick);
        w.write_bool(self.in_step_tick.is_some());
        if let Some(tick) = self.in_step_tick {
            w.write_u64(tick);
        }
        w.write_u64(self.event_sequence);

        let table_digest = self.table.content_digest();
        w.write_raw(&table_digest);
        let mut csv_buf = String::new();
        export_i18n_template_csv_into(&self.table, &mut csv_buf);
        w.write_str(&csv_buf);

        w.write_u32(self.pending_reloads.len() as u32);
        for req in &self.pending_reloads {
            w.write_str(&req.source_id);
            w.write_str(&req.csv_content);
        }

        w.write_u32(self.locale_switch_events.len() as u32);
        for evt in &self.locale_switch_events {
            w.write_u64(evt.sequence);
            w.write_u64(evt.tick);
            write_preference_bin(&mut w, evt.previous_preference);
            write_preference_bin(&mut w, evt.new_preference);
            w.write_u32(evt.previous_active.index() as u32);
            w.write_u32(evt.new_active.index() as u32);
            w.write_u32(evt.fallback_locale.index() as u32);
            w.write_u32(evt.base_locale.index() as u32);
            w.write_raw(&evt.table_digest_blake3);
            w.write_raw(&evt.event_digest_blake3);
        }

        w.write_u32(self.audit_log.len() as u32);
        for evt in &self.audit_log {
            w.write_u64(evt.generation_before);
            w.write_u64(evt.generation_after);
            w.write_u64(evt.applied_at_tick);
            w.write_u32(evt.source_ids.len() as u32);
            for src in &evt.source_ids {
                w.write_str(src);
            }
            w.write_raw(&evt.table_digest_before);
            w.write_raw(&evt.table_digest_after);
            write_import_report_bin(&mut w, &evt.report);
            w.write_raw(&evt.event_digest_blake3);
        }

        w.write_raw(&self.state_hash());
        w.into_bytes()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut r = BinReader::new(bytes);
        let magic = r.read_fixed::<4>()?;
        if magic != I18N_BRIDGE_SNAPSHOT_MAGIC {
            return Err(decode_err("invalid snapshot magic"));
        }
        let version = r.read_u16()?;
        if version != I18N_BRIDGE_SNAPSHOT_VERSION {
            return Err(decode_err(format!(
                "unsupported snapshot version {version} (expected {I18N_BRIDGE_SNAPSHOT_VERSION})"
            )));
        }

        let preference = read_preference_bin(&mut r)?;
        let active_locale = read_locale_bin(&mut r)?;
        let fallback_locale = read_locale_bin(&mut r)?;
        let base_locale = read_locale_bin(&mut r)?;
        let missing_key_policy = read_missing_key_policy_bin(&mut r)?;
        let generation = r.read_u64()?;
        let current_tick = r.read_u64()?;
        let has_in_step = r.read_bool()?;
        let in_step_tick = if has_in_step {
            Some(r.read_u64()?)
        } else {
            None
        };
        let event_sequence = r.read_u64()?;

        let expected_table_digest = r.read_fixed::<32>()?;
        let csv_str = r.read_str()?;

        let mut decoded_table =
            LocalizationTable::with_locale_chain(active_locale, fallback_locale, base_locale);
        decoded_table.set_missing_key_policy(missing_key_policy);
        reconstruct_table_from_template_csv(
            &csv_str,
            &mut decoded_table,
            &mut self.import_scratch,
        )?;
        if decoded_table.content_digest() != expected_table_digest {
            return Err(decode_err(
                "decoded LocalizationTable content digest mismatch",
            ));
        }

        let pending_len = r.read_bounded_len()?;
        let mut pending_reloads = Vec::with_capacity(pending_len);
        for _ in 0..pending_len {
            let source_id = r.read_str()?;
            let csv_content = r.read_str()?;
            pending_reloads.push(I18nCsvReloadRequest {
                source_id,
                csv_content,
            });
        }

        let switch_len = r.read_bounded_len()?;
        let mut locale_switch_events = Vec::with_capacity(switch_len);
        for _ in 0..switch_len {
            let sequence = r.read_u64()?;
            let tick = r.read_u64()?;
            let previous_preference = read_preference_bin(&mut r)?;
            let new_preference = read_preference_bin(&mut r)?;
            let previous_active = read_locale_bin(&mut r)?;
            let new_active = read_locale_bin(&mut r)?;
            let evt_fallback = read_locale_bin(&mut r)?;
            let evt_base = read_locale_bin(&mut r)?;
            let table_digest_blake3 = r.read_fixed::<32>()?;
            let event_digest_blake3 = r.read_fixed::<32>()?;
            locale_switch_events.push(LocaleSwitchEvent {
                sequence,
                tick,
                previous_preference,
                new_preference,
                previous_active,
                new_active,
                fallback_locale: evt_fallback,
                base_locale: evt_base,
                table_digest_blake3,
                event_digest_blake3,
            });
        }

        let audit_len = r.read_bounded_len()?;
        let mut audit_log = Vec::with_capacity(audit_len);
        for _ in 0..audit_len {
            let generation_before = r.read_u64()?;
            let generation_after = r.read_u64()?;
            let applied_at_tick = r.read_u64()?;
            let src_len = r.read_bounded_len()?;
            let mut source_ids = Vec::with_capacity(src_len);
            for _ in 0..src_len {
                source_ids.push(r.read_str()?);
            }
            let table_digest_before = r.read_fixed::<32>()?;
            let table_digest_after = r.read_fixed::<32>()?;
            let report = read_import_report_bin(&mut r)?;
            let event_digest_blake3 = r.read_fixed::<32>()?;
            audit_log.push(I18nHotReloadAuditEvent {
                generation_before,
                generation_after,
                applied_at_tick,
                source_ids,
                table_digest_before,
                table_digest_after,
                report,
                event_digest_blake3,
            });
        }

        let expected_state_hash = r.read_fixed::<32>()?;
        if !r.is_eof() {
            return Err(decode_err("unexpected trailing bytes in snapshot blob"));
        }

        let candidate = Self {
            table: decoded_table,
            preference,
            generation,
            current_tick,
            in_step_tick,
            event_sequence,
            locale_switch_events,
            audit_log,
            pending_reloads,
            default_import_options: self.default_import_options.clone(),
            import_scratch: I18nImportScratch::new(),
            pie_snapshot: self.pie_snapshot.clone(),
        };
        if candidate.state_hash() != expected_state_hash {
            return Err(decode_err(
                "decoded I18nRuntimeBridge state_hash integrity mismatch",
            ));
        }

        self.table = candidate.table;
        self.preference = candidate.preference;
        self.generation = candidate.generation;
        self.current_tick = candidate.current_tick;
        self.in_step_tick = candidate.in_step_tick;
        self.event_sequence = candidate.event_sequence;
        self.locale_switch_events = candidate.locale_switch_events;
        self.audit_log = candidate.audit_log;
        self.pending_reloads = candidate.pending_reloads;
        Ok(())
    }
}

fn write_preference_hash(hasher: &mut Blake3Hasher, preference: LocalePreference) {
    match preference {
        LocalePreference::Auto => {
            hasher.write_u32(0);
        }
        LocalePreference::Fixed(locale) => {
            hasher.write_u32(1);
            hasher.write_u64(locale.index() as u64);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_switch_event_digest(
    sequence: u64,
    tick: u64,
    previous_preference: LocalePreference,
    new_preference: LocalePreference,
    previous_active: Locale,
    new_active: Locale,
    fallback_locale: Locale,
    base_locale: Locale,
    table_digest_blake3: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_BRIDGE_SWITCH_EVENT_DOMAIN);
    hasher.write_u64(sequence);
    hasher.write_u64(tick);
    write_preference_hash(&mut hasher, previous_preference);
    write_preference_hash(&mut hasher, new_preference);
    hasher.write_u64(previous_active.index() as u64);
    hasher.write_u64(new_active.index() as u64);
    hasher.write_u64(fallback_locale.index() as u64);
    hasher.write_u64(base_locale.index() as u64);
    hasher.write_bytes(table_digest_blake3);
    hasher.finalize()
}

#[allow(clippy::too_many_arguments)]
fn compute_reload_event_digest(
    generation_before: u64,
    generation_after: u64,
    applied_at_tick: u64,
    source_ids: &[String],
    table_digest_before: &[u8; 32],
    table_digest_after: &[u8; 32],
    report_digest: &[u8; 32],
    dry_run: bool,
    committed: bool,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(I18N_BRIDGE_RELOAD_EVENT_DOMAIN);
    hasher.write_u64(generation_before);
    hasher.write_u64(generation_after);
    hasher.write_u64(applied_at_tick);
    hasher.write_u64(source_ids.len() as u64);
    for src in source_ids {
        hasher.write_str(src);
    }
    hasher.write_bytes(table_digest_before);
    hasher.write_bytes(table_digest_after);
    hasher.write_bytes(report_digest);
    hasher.write_bool(dry_run);
    hasher.write_bool(committed);
    hasher.finalize()
}

fn decode_err(detail: impl Into<String>) -> TimeMachineError {
    TimeMachineError::ParticipantDecodeFailed {
        participant_name: I18N_BRIDGE_PARTICIPANT_NAME.to_owned(),
        detail: detail.into(),
    }
}

#[derive(Default)]
struct DecodedForms {
    text: Option<String>,
    zero: Option<String>,
    one: Option<String>,
    other: Option<String>,
}

fn reconstruct_table_from_template_csv(
    csv: &str,
    table: &mut LocalizationTable,
    scratch: &mut I18nImportScratch,
) -> Result<(), TimeMachineError> {
    parse_rfc4180_csv_into(csv, scratch).map_err(|err| decode_err(err.to_string()))?;
    if scratch.row_count() == 0 {
        return Err(decode_err("template csv missing header row"));
    }
    let header_cols = scratch.row_len(0);
    if header_cols < 3 {
        return Err(decode_err("template csv header has fewer than 3 columns"));
    }

    let mut locale_cols: Vec<(usize, Locale)> = Vec::with_capacity(header_cols.saturating_sub(3));
    for col in 3..header_cols {
        let tag = scratch.field(0, col).unwrap_or("");
        let locale = resolve_strict_locale_tag(tag)
            .map_err(|err| decode_err(format!("invalid locale header '{tag}': {err}")))?;
        locale_cols.push((col, locale));
    }

    let mut staged: BTreeMap<(Locale, String), DecodedForms> = BTreeMap::new();
    for row_idx in 1..scratch.row_count() {
        let key = scratch.field(row_idx, 0).unwrap_or("");
        let form = scratch.field(row_idx, 1).unwrap_or("");
        for &(col_idx, locale) in &locale_cols {
            let value = scratch.field(row_idx, col_idx).unwrap_or("");
            if value.is_empty() {
                continue;
            }
            let forms = staged.entry((locale, key.to_owned())).or_default();
            match form {
                "text" => forms.text = Some(value.to_owned()),
                "zero" => forms.zero = Some(value.to_owned()),
                "one" => forms.one = Some(value.to_owned()),
                "other" => forms.other = Some(value.to_owned()),
                other_form => {
                    return Err(decode_err(format!(
                        "unexpected localization form '{other_form}' in snapshot"
                    )));
                }
            }
        }
    }

    for ((locale, key), forms) in staged {
        if let Some(text) = forms.text {
            table.insert_entry(locale, key, LocEntry::Text(text));
        } else if let (Some(one), Some(other)) = (forms.one, forms.other) {
            let plural = match forms.zero {
                Some(zero) => PluralForms::with_zero(zero, one, other),
                None => PluralForms::new(one, other),
            };
            table.insert_entry(locale, key, LocEntry::Plural(plural));
        } else {
            return Err(decode_err(format!(
                "incomplete plural forms for key '{key}' in snapshot"
            )));
        }
    }

    Ok(())
}

struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(512),
        }
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_str(&mut self, s: &str) {
        self.write_u32(s.len() as u32);
        self.write_raw(s.as_bytes());
    }
}

struct BinReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], TimeMachineError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| decode_err("snapshot cursor overflow"))?;
        if end > self.bytes.len() {
            return Err(decode_err("unexpected end of snapshot blob"));
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], TimeMachineError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, TimeMachineError> {
        Ok(self.read_fixed::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, TimeMachineError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(decode_err(format!("invalid bool tag {other}"))),
        }
    }

    fn read_u16(&mut self) -> Result<u16, TimeMachineError> {
        Ok(u16::from_le_bytes(self.read_fixed::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, TimeMachineError> {
        Ok(u32::from_le_bytes(self.read_fixed::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, TimeMachineError> {
        Ok(u64::from_le_bytes(self.read_fixed::<8>()?))
    }

    fn read_bounded_len(&mut self) -> Result<usize, TimeMachineError> {
        let len = self.read_u32()? as usize;
        if len > MAX_SNAPSHOT_RECORDS {
            return Err(decode_err(format!(
                "snapshot record count {len} exceeds maximum {MAX_SNAPSHOT_RECORDS}"
            )));
        }
        Ok(len)
    }

    fn read_str(&mut self) -> Result<String, TimeMachineError> {
        let len = self.read_u32()? as usize;
        let slice = self.read_slice(len)?;
        std::str::from_utf8(slice)
            .map(ToOwned::to_owned)
            .map_err(|_| decode_err("invalid utf-8 string in snapshot"))
    }
}

fn write_preference_bin(w: &mut BinWriter, pref: LocalePreference) {
    match pref {
        LocalePreference::Auto => w.write_u8(0),
        LocalePreference::Fixed(locale) => {
            w.write_u8(1);
            w.write_u32(locale.index() as u32);
        }
    }
}

fn read_preference_bin(r: &mut BinReader<'_>) -> Result<LocalePreference, TimeMachineError> {
    match r.read_u8()? {
        0 => Ok(LocalePreference::Auto),
        1 => Ok(LocalePreference::Fixed(read_locale_bin(r)?)),
        other => Err(decode_err(format!("invalid LocalePreference tag {other}"))),
    }
}

fn read_locale_bin(r: &mut BinReader<'_>) -> Result<Locale, TimeMachineError> {
    let idx = r.read_u32()? as usize;
    Locale::ALL
        .get(idx)
        .copied()
        .ok_or_else(|| decode_err(format!("invalid Locale index {idx}")))
}

fn read_missing_key_policy_bin(
    r: &mut BinReader<'_>,
) -> Result<TableMissingKeyPolicy, TimeMachineError> {
    match r.read_u64()? {
        1 => Ok(TableMissingKeyPolicy::Marker),
        2 => Ok(TableMissingKeyPolicy::Placeholder),
        3 => Ok(TableMissingKeyPolicy::ReturnKey),
        4 => Ok(TableMissingKeyPolicy::StrictError),
        other => Err(decode_err(format!(
            "invalid TableMissingKeyPolicy discriminant {other}"
        ))),
    }
}

fn write_import_report_bin(w: &mut BinWriter, report: &I18nImportReport) {
    w.write_u32(report.schema_version);
    w.write_u32(report.format.discriminant());
    w.write_u32(report.policy.discriminant());
    w.write_bool(report.dry_run);
    w.write_bool(report.committed);
    w.write_bool(report.rolled_back);
    w.write_u64(report.parsed_rows as u64);
    w.write_u64(report.added_count as u64);
    w.write_u64(report.updated_count as u64);
    w.write_u64(report.unchanged_count as u64);
    w.write_u64(report.rejected_count as u64);

    w.write_u32(report.entries.len() as u32);
    for entry in &report.entries {
        w.write_str(&entry.key);
        w.write_str(&entry.form);
        w.write_u32(entry.locale.index() as u32);
        w.write_u32(entry.action.discriminant());
    }

    w.write_u32(report.diagnostics.len() as u32);
    for diag in &report.diagnostics {
        w.write_u32(diag.kind.discriminant());
        w.write_str(&diag.key);
        w.write_str(&diag.form);
        match diag.locale {
            Some(loc) => {
                w.write_bool(true);
                w.write_u32(loc.index() as u32);
            }
            None => w.write_bool(false),
        }
        w.write_str(&diag.detail);
    }

    w.write_raw(&report.table_digest_before);
    w.write_raw(&report.table_digest_after);
    w.write_raw(&report.digest_blake3);
}

fn read_import_report_bin(r: &mut BinReader<'_>) -> Result<I18nImportReport, TimeMachineError> {
    let schema_version = r.read_u32()?;
    let format = match r.read_u32()? {
        1 => I18nCsvFormat::Template,
        2 => I18nCsvFormat::Diff,
        other => return Err(decode_err(format!("invalid I18nCsvFormat tag {other}"))),
    };
    let policy = match r.read_u32()? {
        1 => I18nImportPolicy::Strict,
        2 => I18nImportPolicy::AllowPartial,
        other => return Err(decode_err(format!("invalid I18nImportPolicy tag {other}"))),
    };
    let dry_run = r.read_bool()?;
    let committed = r.read_bool()?;
    let rolled_back = r.read_bool()?;
    let parsed_rows = r.read_u64()? as usize;
    let added_count = r.read_u64()? as usize;
    let updated_count = r.read_u64()? as usize;
    let unchanged_count = r.read_u64()? as usize;
    let rejected_count = r.read_u64()? as usize;

    let entries_len = r.read_bounded_len()?;
    let mut entries = Vec::with_capacity(entries_len);
    for _ in 0..entries_len {
        let key = r.read_str()?;
        let form = r.read_str()?;
        let locale = read_locale_bin(r)?;
        let action = match r.read_u32()? {
            1 => I18nImportAction::Added,
            2 => I18nImportAction::Updated,
            3 => I18nImportAction::Unchanged,
            4 => I18nImportAction::Rejected,
            other => {
                return Err(decode_err(format!(
                    "invalid I18nImportAction discriminant {other}"
                )));
            }
        };
        entries.push(I18nImportEntryOutcome {
            key,
            form,
            locale,
            action,
        });
    }

    let diags_len = r.read_bounded_len()?;
    let mut diagnostics = Vec::with_capacity(diags_len);
    for _ in 0..diags_len {
        let kind = read_diagnostic_kind_bin(r)?;
        let key = r.read_str()?;
        let form = r.read_str()?;
        let locale = if r.read_bool()? {
            Some(read_locale_bin(r)?)
        } else {
            None
        };
        let detail = r.read_str()?;
        diagnostics.push(I18nImportDiagnostic {
            kind,
            key,
            form,
            locale,
            detail,
        });
    }

    let table_digest_before = r.read_fixed::<32>()?;
    let table_digest_after = r.read_fixed::<32>()?;
    let digest_blake3 = r.read_fixed::<32>()?;

    Ok(I18nImportReport {
        schema_version,
        format,
        policy,
        dry_run,
        committed,
        rolled_back,
        parsed_rows,
        added_count,
        updated_count,
        unchanged_count,
        rejected_count,
        entries,
        diagnostics,
        table_digest_before,
        table_digest_after,
        digest_blake3,
    })
}

fn read_diagnostic_kind_bin(
    r: &mut BinReader<'_>,
) -> Result<I18nImportDiagnosticKind, TimeMachineError> {
    match r.read_u32()? {
        1 => Ok(I18nImportDiagnosticKind::EmptyCsv),
        2 => Ok(I18nImportDiagnosticKind::MalformedQuote),
        3 => Ok(I18nImportDiagnosticKind::UnclosedQuote),
        4 => Ok(I18nImportDiagnosticKind::ColumnCountMismatch),
        5 => Ok(I18nImportDiagnosticKind::MissingRequiredColumn),
        6 => Ok(I18nImportDiagnosticKind::DuplicateColumn),
        7 => Ok(I18nImportDiagnosticKind::InvalidLocaleTag),
        8 => Ok(I18nImportDiagnosticKind::EmptyKey),
        9 => Ok(I18nImportDiagnosticKind::InvalidForm),
        10 => Ok(I18nImportDiagnosticKind::DuplicateKey),
        11 => Ok(I18nImportDiagnosticKind::UnknownKey),
        12 => Ok(I18nImportDiagnosticKind::PlaceholderMismatch),
        13 => Ok(I18nImportDiagnosticKind::InvalidPlaceholderSyntax),
        14 => Ok(I18nImportDiagnosticKind::EmptyTranslation),
        15 => Ok(I18nImportDiagnosticKind::FieldTooLong),
        16 => Ok(I18nImportDiagnosticKind::ConflictingEntryKind),
        17 => Ok(I18nImportDiagnosticKind::IncompletePluralForms),
        18 => Ok(I18nImportDiagnosticKind::RawKeyLeak),
        other => Err(decode_err(format!(
            "invalid I18nImportDiagnosticKind discriminant {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_table() -> LocalizationTable {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::EnUs, Locale::EnUs, Locale::EnUs);
        table.insert(Locale::EnUs, "hud.hp", "HP: {cur}/{max}");
        table.insert(Locale::ZhCn, "hud.hp", "生命: {cur}/{max}");
        table.insert_plural(
            Locale::EnUs,
            "bag.items",
            PluralForms::with_zero("No items", "{count} item", "{count} items"),
        );
        table.insert_plural(
            Locale::ZhCn,
            "bag.items",
            PluralForms::with_zero("无物品", "{count} 件物品", "{count} 件物品"),
        );
        table
    }

    #[test]
    fn state_hash_is_insertion_order_independent() {
        let mut t1 = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
        t1.insert(Locale::EnUs, "ui.a", "Alpha");
        t1.insert(Locale::EnUs, "ui.b", "Beta");
        t1.insert(Locale::ZhCn, "ui.a", "甲");
        t1.insert(Locale::ZhCn, "ui.b", "乙");

        let mut t2 = LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
        t2.insert(Locale::ZhCn, "ui.b", "乙");
        t2.insert(Locale::EnUs, "ui.b", "Beta");
        t2.insert(Locale::ZhCn, "ui.a", "甲");
        t2.insert(Locale::EnUs, "ui.a", "Alpha");

        let b1 = I18nRuntimeBridge::from_table(t1);
        let b2 = I18nRuntimeBridge::from_table(t2);
        assert_eq!(b1.state_hash(), b2.state_hash());
        assert_eq!(b1.state_hash_hex(), b2.state_hash_hex());
    }

    #[test]
    fn locale_switch_and_time_machine_blob_roundtrip_bit_exact() {
        let mut bridge = I18nRuntimeBridge::from_table(sample_table());
        let evt = bridge.set_active_locale(Locale::ZhCn);
        assert_eq!(evt.previous_active, Locale::EnUs);
        assert_eq!(evt.new_active, Locale::ZhCn);
        assert_eq!(bridge.lookup("hud.hp").text, "生命: {cur}/{max}");

        let hash_before = bridge.state_hash();
        let blob = bridge.encode_snapshot_blob();

        let _ = bridge.set_active_locale(Locale::JaJp);
        bridge.enqueue_csv_reload("pending.csv", "key,form,placeholders,en-US\n");
        assert_ne!(bridge.state_hash(), hash_before);

        bridge
            .decode_snapshot_blob(&blob)
            .expect("decode snapshot blob");
        assert_eq!(bridge.state_hash(), hash_before);
        assert_eq!(bridge.active_locale(), Locale::ZhCn);
        assert_eq!(bridge.pending_reload_count(), 0);
    }

    #[test]
    fn safepoint_rejects_in_step_and_commits_on_frame_boundary() {
        let mut bridge = I18nRuntimeBridge::from_table(sample_table());
        bridge.begin_step(1).expect("begin step 1");
        bridge.enqueue_csv_reload(
            "zh_patch.csv",
            "key,form,placeholders,zh-CN\nhud.hp,text,{cur}|{max},血量: {cur}/{max}\n",
        );

        let err = bridge
            .commit_pending_at_safepoint()
            .expect_err("must reject commit during step");
        assert_eq!(err, I18nBridgeError::NotAtSafepoint { active_tick: 1 });
        assert_eq!(bridge.pending_reload_count(), 1);

        bridge.end_step(1).expect("end step 1");
        let audit = bridge
            .commit_pending_at_safepoint()
            .expect("commit at safepoint");
        assert_eq!(audit.generation_before, 0);
        assert_eq!(audit.generation_after, 1);
        assert_eq!(audit.applied_at_tick, 1);
        assert_eq!(bridge.pending_reload_count(), 0);

        let _ = bridge.set_active_locale(Locale::ZhCn);
        assert_eq!(bridge.lookup("hud.hp").text, "血量: {cur}/{max}");
    }
}
