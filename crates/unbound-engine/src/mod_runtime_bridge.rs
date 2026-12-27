use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_assets::{
    ActiveModRecord, AssetInvalidationReason, BaseI18nCatalog, I18nMergeOptions, I18nOverlayError,
    ModChangeEvent, ModHotReloadPlan, ModHotReloadPlanOptions, ModI18nOverlay,
    ModI18nOverlaySnapshot, ModId, ModLoadPlan, ModOverlaySnapshot, ModResolveDiagnostic,
    ModResolveInput, ModResolveOptions, ModResolveReport, ModStackSnapshot, is_valid_hex_digest,
    merge_mod_i18n_overlays_for_active_mods, plan_mod_hot_reload_with_options, resolve_mod_plan,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_persist::{
    BatchModSavePolicyReport, ModFingerprintEntry as PersistModFingerprintEntry,
    ModSaveOpenDecision, ModSavePolicyConfig, ModSavePolicyMode,
    ModStackFingerprint as PersistModStackFingerprint, PersistError, SlotModPolicyEvaluation,
    evaluate_slot_mod_policy, evaluate_slots_mod_policy, parse_digest_hex_32,
};

pub const MOD_RUNTIME_BRIDGE_SCHEMA_VERSION: u32 = 1;
pub const MOD_RUNTIME_STACK_FINGERPRINT_DOMAIN: &[u8] =
    b"unbound-engine:mod-runtime-stack-fingerprint:v1\0";
pub const MOD_RUNTIME_RELOAD_TX_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-runtime-reload-tx:v1\0";
pub const MOD_RUNTIME_SAVE_GATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:mod-runtime-save-gate:v1\0";

/// 单个 Mod 注册到引擎运行时桥接层的输入描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeEntryInput {
    pub resolve_input: ModResolveInput,
    pub manifest_sha256: String,
    pub mount_id: String,
    pub i18n_overlay: Option<ModI18nOverlay>,
}

impl ModRuntimeEntryInput {
    #[must_use]
    pub fn new(resolve_input: ModResolveInput, manifest_sha256: impl Into<String>) -> Self {
        let mount_id = format!("mod:{}", resolve_input.manifest.id.as_str());
        Self {
            resolve_input,
            manifest_sha256: manifest_sha256.into(),
            mount_id,
            i18n_overlay: None,
        }
    }

    #[must_use]
    pub fn with_mount_id(mut self, mount_id: impl Into<String>) -> Self {
        self.mount_id = mount_id.into();
        self
    }

    #[must_use]
    pub fn with_i18n_overlay(mut self, overlay: ModI18nOverlay) -> Self {
        self.i18n_overlay = Some(overlay);
        self
    }
}

/// 引擎运行时 Mod 栈初始化配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeBootstrapSpec {
    pub mods: Vec<ModRuntimeEntryInput>,
    pub vfs_snapshot_blake3: [u8; 32],
    pub overlay_snapshot: ModOverlaySnapshot,
    pub base_i18n: BaseI18nCatalog,
    pub resolve_options: ModResolveOptions,
    pub i18n_options: I18nMergeOptions,
    pub hot_reload_options: ModHotReloadPlanOptions,
    pub save_policy: ModSavePolicyConfig,
}

impl ModRuntimeBootstrapSpec {
    #[must_use]
    pub fn new(
        vfs_snapshot_blake3: [u8; 32],
        overlay_snapshot: ModOverlaySnapshot,
        base_i18n: BaseI18nCatalog,
    ) -> Self {
        Self {
            mods: Vec::new(),
            vfs_snapshot_blake3,
            overlay_snapshot,
            base_i18n,
            resolve_options: ModResolveOptions::default(),
            i18n_options: I18nMergeOptions::default(),
            hot_reload_options: ModHotReloadPlanOptions::default(),
            save_policy: ModSavePolicyConfig::strict(),
        }
    }

    #[must_use]
    pub fn with_mods(mut self, mods: Vec<ModRuntimeEntryInput>) -> Self {
        self.mods = mods;
        self
    }

    #[must_use]
    pub fn with_resolve_options(mut self, options: ModResolveOptions) -> Self {
        self.resolve_options = options;
        self
    }

    #[must_use]
    pub fn with_i18n_options(mut self, options: I18nMergeOptions) -> Self {
        self.i18n_options = options;
        self
    }

    #[must_use]
    pub fn with_hot_reload_options(mut self, options: ModHotReloadPlanOptions) -> Self {
        self.hot_reload_options = options;
        self
    }

    #[must_use]
    pub fn with_save_policy(mut self, policy: ModSavePolicyConfig) -> Self {
        self.save_policy = policy;
        self
    }
}

/// 运行时 Mod 栈桥接层错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModRuntimeBridgeError {
    DependencyResolutionFailed {
        report: Box<ModResolveReport>,
    },
    InvalidManifestDigest {
        mod_id: String,
        digest: String,
    },
    EmptyMountId {
        mod_id: String,
    },
    I18nOverlayFailed {
        error: I18nOverlayError,
    },
    I18nOverlayAuditErrors {
        error_count: usize,
        snapshot_digest_hex: String,
    },
    PersistPolicyError {
        message: String,
    },
}

impl fmt::Display for ModRuntimeBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DependencyResolutionFailed { report } => write!(
                f,
                "mod dependency resolution failed with {} error(s) (digest={})",
                report.error_count(),
                report.report_digest_hex()
            ),
            Self::InvalidManifestDigest { mod_id, digest } => write!(
                f,
                "mod '{mod_id}' has invalid manifest_sha256 digest '{digest}' (expected 64 lowercase hex chars)"
            ),
            Self::EmptyMountId { mod_id } => {
                write!(f, "mod '{mod_id}' has an empty mount_id")
            }
            Self::I18nOverlayFailed { error } => {
                write!(f, "mod i18n overlay merge failed: {error}")
            }
            Self::I18nOverlayAuditErrors {
                error_count,
                snapshot_digest_hex,
            } => write!(
                f,
                "mod i18n overlay audit reported {error_count} error(s) (digest={snapshot_digest_hex})"
            ),
            Self::PersistPolicyError { message } => {
                write!(f, "mod save policy evaluation failed: {message}")
            }
        }
    }
}

impl std::error::Error for ModRuntimeBridgeError {}

impl From<I18nOverlayError> for ModRuntimeBridgeError {
    fn from(error: I18nOverlayError) -> Self {
        Self::I18nOverlayFailed { error }
    }
}

impl From<PersistError> for ModRuntimeBridgeError {
    fn from(error: PersistError) -> Self {
        Self::PersistPolicyError {
            message: error.to_string(),
        }
    }
}

/// 引擎运行期生效的确定性 Mod 栈状态快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeStackState {
    pub schema_version: u32,
    pub generation: u64,
    pub applied_at_tick: u64,
    pub load_plan: ModLoadPlan,
    pub resolve_diagnostics: Vec<ModResolveDiagnostic>,
    pub active_mods: Vec<ActiveModRecord>,
    pub stack_snapshot: ModStackSnapshot,
    pub overlay_snapshot: ModOverlaySnapshot,
    pub i18n_snapshot: ModI18nOverlaySnapshot,
    pub persist_fingerprint: PersistModStackFingerprint,
    pub runtime_stack_fingerprint_blake3: [u8; 32],
}

impl ModRuntimeStackState {
    #[must_use]
    pub fn runtime_stack_fingerprint_hex(&self) -> String {
        hash_to_hex(&self.runtime_stack_fingerprint_blake3)
    }

    #[must_use]
    pub fn persist_stack_digest_hex(&self) -> Option<String> {
        self.persist_fingerprint.compute_stack_digest_hex().ok()
    }

    #[must_use]
    pub fn active_mod_ids(&self) -> Vec<ModId> {
        self.active_mods.iter().map(|m| m.id.clone()).collect()
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_stack_state_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }
}

/// 热重载事务确定性故障注入点，用于演练与验证原子回滚语义。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ModRuntimeReloadFault {
    #[default]
    None,
    RejectDuringStaging {
        code: String,
        detail: String,
    },
    RejectI18nValidation {
        code: String,
        detail: String,
    },
    RejectDuringCommit {
        code: String,
        detail: String,
    },
}

/// 引擎运行时 Mod 热重载事务请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeReloadRequest {
    pub tick: u64,
    pub change_events: Vec<ModChangeEvent>,
    pub next_vfs_snapshot_blake3: [u8; 32],
    pub next_overlay_snapshot: ModOverlaySnapshot,
    pub next_i18n_overlays: Option<Vec<ModI18nOverlay>>,
    pub next_base_i18n: Option<BaseI18nCatalog>,
    pub plan_options: Option<ModHotReloadPlanOptions>,
    pub fault_injection: ModRuntimeReloadFault,
}

impl ModRuntimeReloadRequest {
    #[must_use]
    pub fn new(
        tick: u64,
        change_events: Vec<ModChangeEvent>,
        next_vfs_snapshot_blake3: [u8; 32],
        next_overlay_snapshot: ModOverlaySnapshot,
    ) -> Self {
        Self {
            tick,
            change_events,
            next_vfs_snapshot_blake3,
            next_overlay_snapshot,
            next_i18n_overlays: None,
            next_base_i18n: None,
            plan_options: None,
            fault_injection: ModRuntimeReloadFault::None,
        }
    }

    #[must_use]
    pub fn with_next_i18n_overlays(mut self, overlays: Vec<ModI18nOverlay>) -> Self {
        self.next_i18n_overlays = Some(overlays);
        self
    }

    #[must_use]
    pub fn with_next_base_i18n(mut self, base_i18n: BaseI18nCatalog) -> Self {
        self.next_base_i18n = Some(base_i18n);
        self
    }

    #[must_use]
    pub fn with_plan_options(mut self, options: ModHotReloadPlanOptions) -> Self {
        self.plan_options = Some(options);
        self
    }

    #[must_use]
    pub fn with_fault_injection(mut self, fault: ModRuntimeReloadFault) -> Self {
        self.fault_injection = fault;
        self
    }
}

/// 热重载事务最终执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModRuntimeReloadStatus {
    Committed,
    RolledBack,
    RejectedColdRestartRequired,
}

impl ModRuntimeReloadStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
            Self::RejectedColdRestartRequired => "rejected_cold_restart_required",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::RolledBack => 1,
            Self::RejectedColdRestartRequired => 2,
        }
    }
}

/// 面向引擎下游子系统的确定性资产失效事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeInvalidationEvent {
    pub path: String,
    pub owner_mod_id: Option<ModId>,
    pub owner_mount_id: Option<String>,
    pub reason: AssetInvalidationReason,
    pub dependency_depth: usize,
    pub previous_content_blake3: Option<String>,
}

/// 热重载事务结构化诊断记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeReloadDiagnostic {
    pub code: String,
    pub stage: String,
    pub message: String,
}

impl ModRuntimeReloadDiagnostic {
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        stage: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            stage: stage.into(),
            message: message.into(),
        }
    }
}

/// 热重载事务应用或回滚后的确定性审计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeReloadOutcome {
    pub schema_version: u32,
    pub status: ModRuntimeReloadStatus,
    pub tick: u64,
    pub generation_before: u64,
    pub generation_after: u64,
    pub stack_fingerprint_before: [u8; 32],
    pub stack_fingerprint_after: [u8; 32],
    pub rolled_back: bool,
    pub plan: ModHotReloadPlan,
    pub invalidation_events: Vec<ModRuntimeInvalidationEvent>,
    pub diagnostics: Vec<ModRuntimeReloadDiagnostic>,
    pub summary: String,
    pub tx_digest_blake3: [u8; 32],
}

impl ModRuntimeReloadOutcome {
    #[must_use]
    pub const fn is_committed(&self) -> bool {
        matches!(self.status, ModRuntimeReloadStatus::Committed)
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
    pub fn stack_fingerprint_before_hex(&self) -> String {
        hash_to_hex(&self.stack_fingerprint_before)
    }

    #[must_use]
    pub fn stack_fingerprint_after_hex(&self) -> String {
        hash_to_hex(&self.stack_fingerprint_after)
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_reload_outcome_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }
}

/// 存档加载前的引擎侧 Mod 兼容性门禁决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModSaveGateVerdict {
    Allow,
    AllowSoftDegraded,
    QuarantineReadOnly,
    BlockQuarantined,
}

impl ModSaveGateVerdict {
    #[must_use]
    pub const fn from_open_decision(decision: ModSaveOpenDecision) -> Self {
        match decision {
            ModSaveOpenDecision::AllowReadWrite => Self::Allow,
            ModSaveOpenDecision::AllowSoftDegraded => Self::AllowSoftDegraded,
            ModSaveOpenDecision::OpenQuarantineReadOnly => Self::QuarantineReadOnly,
            ModSaveOpenDecision::BlockAndQuarantine => Self::BlockQuarantined,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AllowSoftDegraded => "allow_soft_degraded",
            Self::QuarantineReadOnly => "quarantine_read_only",
            Self::BlockQuarantined => "block_quarantined",
        }
    }

    #[must_use]
    pub const fn is_openable(self) -> bool {
        !matches!(self, Self::BlockQuarantined)
    }

    #[must_use]
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::Allow | Self::AllowSoftDegraded)
    }

    #[must_use]
    pub const fn is_quarantined(self) -> bool {
        matches!(self, Self::QuarantineReadOnly | Self::BlockQuarantined)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::AllowSoftDegraded => 1,
            Self::QuarantineReadOnly => 2,
            Self::BlockQuarantined => 3,
        }
    }
}

/// 单个存档槽位的加载前 Mod 兼容性门禁报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeSaveGateReport {
    pub schema_version: u32,
    pub slot_name: String,
    pub verdict: ModSaveGateVerdict,
    pub policy_mode: ModSavePolicyMode,
    pub runtime_generation: u64,
    pub runtime_stack_fingerprint_blake3: [u8; 32],
    pub evaluation: SlotModPolicyEvaluation,
    pub gate_digest_blake3: [u8; 32],
}

impl ModRuntimeSaveGateReport {
    #[must_use]
    pub const fn is_openable(&self) -> bool {
        self.verdict.is_openable()
    }

    #[must_use]
    pub const fn is_writable(&self) -> bool {
        self.verdict.is_writable()
    }

    #[must_use]
    pub const fn is_quarantined(&self) -> bool {
        self.verdict.is_quarantined()
    }

    #[must_use]
    pub fn gate_digest_hex(&self) -> String {
        hash_to_hex(&self.gate_digest_blake3)
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_save_gate_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }
}

/// 批量存档槽位的加载前 Mod 兼容性门禁报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModRuntimeBatchSaveGateReport {
    pub schema_version: u32,
    pub policy_mode: ModSavePolicyMode,
    pub runtime_generation: u64,
    pub runtime_stack_fingerprint_blake3: [u8; 32],
    pub slot_verdicts: BTreeMap<String, ModSaveGateVerdict>,
    pub policy_report: BatchModSavePolicyReport,
    pub gate_digest_blake3: [u8; 32],
}

impl ModRuntimeBatchSaveGateReport {
    #[must_use]
    pub const fn has_blocked_slots(&self) -> bool {
        self.policy_report.has_blocked_slots()
    }

    #[must_use]
    pub const fn has_quarantined_slots(&self) -> bool {
        self.policy_report.has_quarantined_slots()
    }

    #[must_use]
    pub fn gate_digest_hex(&self) -> String {
        hash_to_hex(&self.gate_digest_blake3)
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_batch_save_gate_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_json_into(&mut out, pretty);
        out
    }
}

/// 引擎级确定性 Mod 运行时栈协调器。
///
/// 统一编排：
/// 1. 启动期依赖拓扑求解（`mod_resolver`）与活跃 Mod 清单/本地化覆盖层绑定（`mod_i18n_overlay`）；
/// 2. 事务性热重载规划、失效事件输出与失败原子回滚（`mod_hot_reload_plan`）；
/// 3. 存档加载前兼容性策略门禁（`mod_save_policy`）与规范 LF JSON 快照导出。
#[derive(Debug, Clone)]
pub struct ModRuntimeBridge {
    active: ModRuntimeStackState,
    base_i18n: BaseI18nCatalog,
    active_i18n_overlays: Vec<ModI18nOverlay>,
    resolve_options: ModResolveOptions,
    i18n_options: I18nMergeOptions,
    hot_reload_options: ModHotReloadPlanOptions,
    save_policy: ModSavePolicyConfig,
    reload_history: Vec<ModRuntimeReloadOutcome>,
}

impl ModRuntimeBridge {
    /// 根据初始化规范执行拓扑求解、绑定活跃 Mod 清单与本地化覆盖层，并计算领域分离运行时指纹。
    pub fn initialize(spec: ModRuntimeBootstrapSpec) -> Result<Self, ModRuntimeBridgeError> {
        spec.save_policy.validate()?;

        let resolve_inputs: Vec<ModResolveInput> = spec
            .mods
            .iter()
            .map(|entry| entry.resolve_input.clone())
            .collect();
        let resolve_report = resolve_mod_plan(&resolve_inputs, &spec.resolve_options);
        if !resolve_report.is_ok() {
            return Err(ModRuntimeBridgeError::DependencyResolutionFailed {
                report: Box::new(resolve_report),
            });
        }
        let load_plan = resolve_report
            .plan
            .clone()
            .ok_or_else(|| ModRuntimeBridgeError::DependencyResolutionFailed {
                report: Box::new(resolve_report.clone()),
            })?;

        let mut entries_by_id: BTreeMap<ModId, &ModRuntimeEntryInput> = BTreeMap::new();
        for entry in &spec.mods {
            entries_by_id.insert(entry.resolve_input.manifest.id.clone(), entry);
        }

        let mut active_mods = Vec::with_capacity(load_plan.entries.len());
        let mut overlays = Vec::new();
        for plan_entry in &load_plan.entries {
            let Some(raw) = entries_by_id.get(&plan_entry.id) else {
                continue;
            };
            let normalized_digest = raw.manifest_sha256.trim().to_ascii_lowercase();
            if !is_valid_hex_digest(&normalized_digest) {
                return Err(ModRuntimeBridgeError::InvalidManifestDigest {
                    mod_id: plan_entry.id.as_str().to_owned(),
                    digest: raw.manifest_sha256.clone(),
                });
            }
            let normalized_mount = raw.mount_id.trim();
            if normalized_mount.is_empty() {
                return Err(ModRuntimeBridgeError::EmptyMountId {
                    mod_id: plan_entry.id.as_str().to_owned(),
                });
            }
            let capabilities: BTreeSet<_> = raw
                .resolve_input
                .manifest
                .capabilities
                .iter()
                .copied()
                .collect();
            active_mods.push(ActiveModRecord {
                id: plan_entry.id.clone(),
                version: plan_entry.version.clone(),
                manifest_sha256: normalized_digest,
                mount_id: normalized_mount.to_owned(),
                priority: plan_entry.priority,
                capabilities,
            });
            if let Some(overlay) = &raw.i18n_overlay {
                let mut aligned = overlay.clone();
                aligned.priority = plan_entry.priority;
                overlays.push(aligned);
            }
        }

        overlays.sort_by(|lhs, rhs| {
            lhs.priority
                .cmp(&rhs.priority)
                .then_with(|| lhs.mod_id.cmp(&rhs.mod_id))
        });

        let i18n_snapshot = merge_mod_i18n_overlays_for_active_mods(
            &spec.base_i18n,
            &active_mods,
            &overlays,
            &spec.i18n_options,
        )?;
        if i18n_snapshot.has_errors() {
            return Err(ModRuntimeBridgeError::I18nOverlayAuditErrors {
                error_count: i18n_snapshot.error_count,
                snapshot_digest_hex: i18n_snapshot.snapshot_digest_hex(),
            });
        }

        let stack_snapshot = ModStackSnapshot {
            active_mods: active_mods.clone(),
            vfs_snapshot_blake3: spec.vfs_snapshot_blake3,
        };
        let persist_fingerprint =
            build_persist_fingerprint(&active_mods, spec.vfs_snapshot_blake3)?;

        let runtime_stack_fingerprint_blake3 = compute_runtime_stack_fingerprint(
            MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
            &load_plan,
            &active_mods,
            spec.vfs_snapshot_blake3,
            &spec.overlay_snapshot,
            &i18n_snapshot,
            &persist_fingerprint,
        )?;

        let active = ModRuntimeStackState {
            schema_version: MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
            generation: 0,
            applied_at_tick: 0,
            load_plan,
            resolve_diagnostics: resolve_report.diagnostics,
            active_mods,
            stack_snapshot,
            overlay_snapshot: spec.overlay_snapshot,
            i18n_snapshot,
            persist_fingerprint,
            runtime_stack_fingerprint_blake3,
        };

        Ok(Self {
            active,
            base_i18n: spec.base_i18n,
            active_i18n_overlays: overlays,
            resolve_options: spec.resolve_options,
            i18n_options: spec.i18n_options,
            hot_reload_options: spec.hot_reload_options,
            save_policy: spec.save_policy,
            reload_history: Vec::new(),
        })
    }

    #[must_use]
    pub const fn active_state(&self) -> &ModRuntimeStackState {
        &self.active
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.active.generation
    }

    #[must_use]
    pub const fn runtime_stack_fingerprint_blake3(&self) -> [u8; 32] {
        self.active.runtime_stack_fingerprint_blake3
    }

    #[must_use]
    pub fn runtime_stack_fingerprint_hex(&self) -> String {
        self.active.runtime_stack_fingerprint_hex()
    }

    #[must_use]
    pub const fn resolve_options(&self) -> &ModResolveOptions {
        &self.resolve_options
    }

    #[must_use]
    pub const fn save_policy(&self) -> &ModSavePolicyConfig {
        &self.save_policy
    }

    pub fn set_save_policy(
        &mut self,
        policy: ModSavePolicyConfig,
    ) -> Result<(), ModRuntimeBridgeError> {
        policy.validate()?;
        self.save_policy = policy;
        Ok(())
    }

    #[must_use]
    pub fn reload_history(&self) -> &[ModRuntimeReloadOutcome] {
        &self.reload_history
    }

    /// 预演热重载影响闭包规划（只读，不修改运行时状态）。
    #[must_use]
    pub fn preview_hot_reload(
        &self,
        events: &[ModChangeEvent],
        options_override: Option<&ModHotReloadPlanOptions>,
    ) -> ModHotReloadPlan {
        let options = options_override.unwrap_or(&self.hot_reload_options);
        plan_mod_hot_reload_with_options(
            &self.active.load_plan,
            &self.active.overlay_snapshot,
            events,
            options,
        )
    }

    /// 事务性应用热重载。
    ///
    /// - 若规划器判定必须冷重启，或暂存/本地化校验/提交阶段发生错误或故障注入，
    ///   旧运行时栈保持完整无损回滚，`generation` 与 `runtime_stack_fingerprint_blake3` 均不变；
    /// - 仅在提交成功时切换活跃状态并产出确定性失效事件列表。
    pub fn apply_hot_reload(
        &mut self,
        request: ModRuntimeReloadRequest,
    ) -> ModRuntimeReloadOutcome {
        let generation_before = self.active.generation;
        let fingerprint_before = self.active.runtime_stack_fingerprint_blake3;
        let options = request
            .plan_options
            .as_ref()
            .unwrap_or(&self.hot_reload_options);
        let plan = plan_mod_hot_reload_with_options(
            &self.active.load_plan,
            &self.active.overlay_snapshot,
            &request.change_events,
            options,
        );

        if plan.requires_cold_restart() {
            let mut diagnostics = Vec::with_capacity(plan.cold_restart_reasons.len() + 1);
            for reason in &plan.cold_restart_reasons {
                diagnostics.push(ModRuntimeReloadDiagnostic::new(
                    "MOD_RELOAD_COLD_RESTART_REQUIRED",
                    "plan",
                    format!(
                        "mod '{}' ({}) requires cold restart: {}",
                        reason.mod_id.as_str(),
                        reason.kind.as_str(),
                        reason.message
                    ),
                ));
            }
            diagnostics.push(ModRuntimeReloadDiagnostic::new(
                "MOD_RELOAD_ROLLBACK_PRESERVED",
                "rollback",
                format!(
                    "retained baseline runtime stack generation {} (checkpoint={})",
                    generation_before,
                    plan.rollback_checkpoint.checkpoint_digest_hex()
                ),
            ));
            let summary = format!(
                "hot reload rejected at tick {}: cold restart required ({} reason(s)); baseline generation {} preserved",
                request.tick,
                plan.cold_restart_reasons.len(),
                generation_before
            );
            let outcome = finalize_reload_outcome(
                ModRuntimeReloadStatus::RejectedColdRestartRequired,
                request.tick,
                generation_before,
                generation_before,
                fingerprint_before,
                fingerprint_before,
                true,
                plan,
                Vec::new(),
                diagnostics,
                summary,
            );
            self.reload_history.push(outcome.clone());
            return outcome;
        }

        if let ModRuntimeReloadFault::RejectDuringStaging { code, detail } =
            &request.fault_injection
        {
            let outcome = build_rollback_outcome(
                request.tick,
                generation_before,
                fingerprint_before,
                plan,
                code,
                "stage",
                detail,
            );
            self.reload_history.push(outcome.clone());
            return outcome;
        }

        let candidate_base_i18n = request
            .next_base_i18n
            .unwrap_or_else(|| self.base_i18n.clone());
        let mut candidate_overlays = request
            .next_i18n_overlays
            .unwrap_or_else(|| self.active_i18n_overlays.clone());
        let priority_by_mod: BTreeMap<&ModId, i32> = self
            .active
            .active_mods
            .iter()
            .map(|record| (&record.id, record.priority))
            .collect();
        for overlay in &mut candidate_overlays {
            if let Some(&priority) = priority_by_mod.get(&overlay.mod_id) {
                overlay.priority = priority;
            }
        }
        candidate_overlays.sort_by(|lhs, rhs| {
            lhs.priority
                .cmp(&rhs.priority)
                .then_with(|| lhs.mod_id.cmp(&rhs.mod_id))
        });

        if let ModRuntimeReloadFault::RejectI18nValidation { code, detail } =
            &request.fault_injection
        {
            let outcome = build_rollback_outcome(
                request.tick,
                generation_before,
                fingerprint_before,
                plan,
                code,
                "i18n_overlay",
                detail,
            );
            self.reload_history.push(outcome.clone());
            return outcome;
        }

        let candidate_i18n_snapshot = match merge_mod_i18n_overlays_for_active_mods(
            &candidate_base_i18n,
            &self.active.active_mods,
            &candidate_overlays,
            &self.i18n_options,
        ) {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let outcome = build_rollback_outcome(
                    request.tick,
                    generation_before,
                    fingerprint_before,
                    plan,
                    "MOD_RELOAD_I18N_MERGE_ERROR",
                    "i18n_overlay",
                    &error.to_string(),
                );
                self.reload_history.push(outcome.clone());
                return outcome;
            }
        };

        if candidate_i18n_snapshot.has_errors() {
            let detail = format!(
                "i18n overlay audit reported {} error(s) (digest={})",
                candidate_i18n_snapshot.error_count,
                candidate_i18n_snapshot.snapshot_digest_hex()
            );
            let outcome = build_rollback_outcome(
                request.tick,
                generation_before,
                fingerprint_before,
                plan,
                "MOD_RELOAD_I18N_AUDIT_ERROR",
                "i18n_overlay",
                &detail,
            );
            self.reload_history.push(outcome.clone());
            return outcome;
        }

        let candidate_persist_fp = match build_persist_fingerprint(
            &self.active.active_mods,
            request.next_vfs_snapshot_blake3,
        ) {
            Ok(fp) => fp,
            Err(error) => {
                let outcome = build_rollback_outcome(
                    request.tick,
                    generation_before,
                    fingerprint_before,
                    plan,
                    "MOD_RELOAD_FINGERPRINT_ERROR",
                    "commit",
                    &error.to_string(),
                );
                self.reload_history.push(outcome.clone());
                return outcome;
            }
        };

        let candidate_fingerprint = match compute_runtime_stack_fingerprint(
            MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
            &self.active.load_plan,
            &self.active.active_mods,
            request.next_vfs_snapshot_blake3,
            &request.next_overlay_snapshot,
            &candidate_i18n_snapshot,
            &candidate_persist_fp,
        ) {
            Ok(digest) => digest,
            Err(error) => {
                let outcome = build_rollback_outcome(
                    request.tick,
                    generation_before,
                    fingerprint_before,
                    plan,
                    "MOD_RELOAD_FINGERPRINT_ERROR",
                    "commit",
                    &error.to_string(),
                );
                self.reload_history.push(outcome.clone());
                return outcome;
            }
        };

        if let ModRuntimeReloadFault::RejectDuringCommit { code, detail } =
            &request.fault_injection
        {
            let outcome = build_rollback_outcome(
                request.tick,
                generation_before,
                fingerprint_before,
                plan,
                code,
                "commit",
                detail,
            );
            self.reload_history.push(outcome.clone());
            return outcome;
        }

        let generation_after = generation_before.saturating_add(1);
        let next_stack_snapshot = ModStackSnapshot {
            active_mods: self.active.active_mods.clone(),
            vfs_snapshot_blake3: request.next_vfs_snapshot_blake3,
        };

        self.active = ModRuntimeStackState {
            schema_version: MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
            generation: generation_after,
            applied_at_tick: request.tick,
            load_plan: self.active.load_plan.clone(),
            resolve_diagnostics: self.active.resolve_diagnostics.clone(),
            active_mods: self.active.active_mods.clone(),
            stack_snapshot: next_stack_snapshot,
            overlay_snapshot: request.next_overlay_snapshot,
            i18n_snapshot: candidate_i18n_snapshot,
            persist_fingerprint: candidate_persist_fp,
            runtime_stack_fingerprint_blake3: candidate_fingerprint,
        };
        self.base_i18n = candidate_base_i18n;
        self.active_i18n_overlays = candidate_overlays;

        let invalidation_events: Vec<ModRuntimeInvalidationEvent> = plan
            .invalidation_assets
            .iter()
            .map(|entry| ModRuntimeInvalidationEvent {
                path: entry.path.clone(),
                owner_mod_id: entry.owner_mod_id.clone(),
                owner_mount_id: entry.owner_mount_id.clone(),
                reason: entry.reason,
                dependency_depth: entry.dependency_depth,
                previous_content_blake3: entry.previous_content_blake3.clone(),
            })
            .collect();

        let mut diagnostics = Vec::new();
        for shadowed in &plan.shadowed_events {
            diagnostics.push(ModRuntimeReloadDiagnostic::new(
                "MOD_RELOAD_SHADOWED_CHANGE",
                "plan",
                format!(
                    "change from mod '{}' on '{}' shadowed by mount '{}'",
                    shadowed.mod_id.as_str(),
                    shadowed.path,
                    shadowed.winning_mount_id
                ),
            ));
        }

        let summary = format!(
            "hot reload committed at tick {} (strategy={}, gen {} -> {}, affected_mods={}, invalidations={})",
            request.tick,
            plan.strategy.as_str(),
            generation_before,
            generation_after,
            plan.affected_mods.len(),
            invalidation_events.len()
        );

        let outcome = finalize_reload_outcome(
            ModRuntimeReloadStatus::Committed,
            request.tick,
            generation_before,
            generation_after,
            fingerprint_before,
            candidate_fingerprint,
            false,
            plan,
            invalidation_events,
            diagnostics,
            summary,
        );
        self.reload_history.push(outcome.clone());
        outcome
    }

    /// 存档加载前的单槽位 Mod 兼容性门禁校验。
    pub fn gate_save_slot(
        &self,
        slot_name: &str,
        saved_fingerprint: Option<&PersistModStackFingerprint>,
        policy_override: Option<&ModSavePolicyConfig>,
    ) -> Result<ModRuntimeSaveGateReport, ModRuntimeBridgeError> {
        let policy = policy_override.unwrap_or(&self.save_policy);
        let evaluation = evaluate_slot_mod_policy(
            slot_name,
            saved_fingerprint,
            Some(&self.active.persist_fingerprint),
            policy,
        )?;
        let verdict = ModSaveGateVerdict::from_open_decision(evaluation.decision);
        let gate_digest_blake3 = compute_save_gate_digest(
            MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
            slot_name,
            verdict,
            policy.mode,
            self.active.generation,
            self.active.runtime_stack_fingerprint_blake3,
            &evaluation,
        );
        Ok(ModRuntimeSaveGateReport {
            schema_version: MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
            slot_name: slot_name.to_owned(),
            verdict,
            policy_mode: policy.mode,
            runtime_generation: self.active.generation,
            runtime_stack_fingerprint_blake3: self.active.runtime_stack_fingerprint_blake3,
            evaluation,
            gate_digest_blake3,
        })
    }

    /// 存档加载前的多槽位批量 Mod 兼容性门禁校验。
    pub fn gate_save_slots<'a, I>(
        &self,
        slots: I,
        policy_override: Option<&ModSavePolicyConfig>,
    ) -> Result<ModRuntimeBatchSaveGateReport, ModRuntimeBridgeError>
    where
        I: IntoIterator<Item = (&'a str, Option<&'a PersistModStackFingerprint>)>,
    {
        let policy = policy_override.unwrap_or(&self.save_policy);
        let policy_report =
            evaluate_slots_mod_policy(slots, Some(&self.active.persist_fingerprint), policy)?;
        let mut slot_verdicts = BTreeMap::new();
        for (slot_name, eval) in &policy_report.entries {
            slot_verdicts.insert(
                slot_name.clone(),
                ModSaveGateVerdict::from_open_decision(eval.decision),
            );
        }
        let gate_digest_blake3 = compute_batch_save_gate_digest(
            MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
            policy.mode,
            self.active.generation,
            self.active.runtime_stack_fingerprint_blake3,
            &slot_verdicts,
            &policy_report,
        );
        Ok(ModRuntimeBatchSaveGateReport {
            schema_version: MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
            policy_mode: policy.mode,
            runtime_generation: self.active.generation,
            runtime_stack_fingerprint_blake3: self.active.runtime_stack_fingerprint_blake3,
            slot_verdicts,
            policy_report,
            gate_digest_blake3,
        })
    }

    /// 导出规范 LF JSON 运行时快照到复用缓冲。
    pub fn export_snapshot_json_into(&self, out: &mut String, pretty: bool) {
        self.active.to_canonical_json_into(out, pretty);
    }

    /// 导出规范 LF JSON 运行时快照。
    #[must_use]
    pub fn export_snapshot_json(&self, pretty: bool) -> String {
        self.active.to_canonical_json(pretty)
    }
}

fn build_persist_fingerprint(
    active_mods: &[ActiveModRecord],
    vfs_snapshot_blake3: [u8; 32],
) -> Result<PersistModStackFingerprint, ModRuntimeBridgeError> {
    let mut entries = Vec::with_capacity(active_mods.len());
    for record in active_mods {
        let manifest_sha256 = parse_digest_hex_32(&record.manifest_sha256, "manifest_sha256")?;
        entries.push(PersistModFingerprintEntry::new(
            record.id.as_str(),
            record.version.to_string(),
            manifest_sha256,
        )?);
    }
    Ok(PersistModStackFingerprint::from_unsorted(
        entries,
        vfs_snapshot_blake3,
    )?)
}

fn compute_runtime_stack_fingerprint(
    schema_version: u32,
    load_plan: &ModLoadPlan,
    active_mods: &[ActiveModRecord],
    vfs_snapshot_blake3: [u8; 32],
    overlay_snapshot: &ModOverlaySnapshot,
    i18n_snapshot: &ModI18nOverlaySnapshot,
    persist_fingerprint: &PersistModStackFingerprint,
) -> Result<[u8; 32], ModRuntimeBridgeError> {
    let persist_digest_hex = persist_fingerprint.compute_stack_digest_hex()?;
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_RUNTIME_STACK_FINGERPRINT_DOMAIN);
    hasher.write_u32(schema_version);
    hasher.write_bytes(&load_plan.plan_digest_blake3);
    hasher.write_bytes(&vfs_snapshot_blake3);
    hasher.write_bytes(&overlay_snapshot.audit_digest_blake3);
    hasher.write_bytes(&i18n_snapshot.snapshot_digest_blake3);
    write_str_hash(&mut hasher, &persist_digest_hex);
    hasher.write_u64(active_mods.len() as u64);
    for record in active_mods {
        write_str_hash(&mut hasher, record.id.as_str());
        write_str_hash(&mut hasher, &record.version.to_string());
        write_str_hash(&mut hasher, &record.manifest_sha256);
        write_str_hash(&mut hasher, &record.mount_id);
        hasher.write_bytes(&record.priority.to_le_bytes());
        hasher.write_u64(record.capabilities.len() as u64);
        for cap in &record.capabilities {
            write_str_hash(&mut hasher, cap.as_str());
        }
    }
    Ok(hasher.finalize())
}

fn build_rollback_outcome(
    tick: u64,
    generation_before: u64,
    fingerprint_before: [u8; 32],
    plan: ModHotReloadPlan,
    code: &str,
    stage: &str,
    detail: &str,
) -> ModRuntimeReloadOutcome {
    let diagnostics = vec![
        ModRuntimeReloadDiagnostic::new(code, stage, detail),
        ModRuntimeReloadDiagnostic::new(
            "MOD_RELOAD_ROLLBACK_COMPLETED",
            "rollback",
            format!(
                "restored baseline runtime stack generation {} (checkpoint={}, dropped_planned_invalidations={})",
                generation_before,
                plan.rollback_checkpoint.checkpoint_digest_hex(),
                plan.invalidation_assets.len()
            ),
        ),
    ];
    let summary = format!(
        "hot reload rolled back at tick {} during stage '{stage}' ({code}): {detail}",
        tick
    );
    finalize_reload_outcome(
        ModRuntimeReloadStatus::RolledBack,
        tick,
        generation_before,
        generation_before,
        fingerprint_before,
        fingerprint_before,
        true,
        plan,
        Vec::new(),
        diagnostics,
        summary,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_reload_outcome(
    status: ModRuntimeReloadStatus,
    tick: u64,
    generation_before: u64,
    generation_after: u64,
    stack_fingerprint_before: [u8; 32],
    stack_fingerprint_after: [u8; 32],
    rolled_back: bool,
    plan: ModHotReloadPlan,
    invalidation_events: Vec<ModRuntimeInvalidationEvent>,
    diagnostics: Vec<ModRuntimeReloadDiagnostic>,
    summary: String,
) -> ModRuntimeReloadOutcome {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_RUNTIME_RELOAD_TX_DIGEST_DOMAIN);
    hasher.write_u32(MOD_RUNTIME_BRIDGE_SCHEMA_VERSION);
    hasher.write_bytes(&[status.tag(), u8::from(rolled_back)]);
    hasher.write_u64(tick);
    hasher.write_u64(generation_before);
    hasher.write_u64(generation_after);
    hasher.write_bytes(&stack_fingerprint_before);
    hasher.write_bytes(&stack_fingerprint_after);
    hasher.write_bytes(&plan.plan_digest_blake3);
    hasher.write_bytes(&plan.rollback_checkpoint.checkpoint_digest_blake3);
    hasher.write_u64(invalidation_events.len() as u64);
    for event in &invalidation_events {
        write_str_hash(&mut hasher, &event.path);
        write_opt_str_hash(&mut hasher, event.owner_mod_id.as_ref().map(ModId::as_str));
        write_opt_str_hash(&mut hasher, event.owner_mount_id.as_deref());
        write_str_hash(&mut hasher, event.reason.as_str());
        hasher.write_u64(event.dependency_depth as u64);
        write_opt_str_hash(&mut hasher, event.previous_content_blake3.as_deref());
    }
    hasher.write_u64(diagnostics.len() as u64);
    for diag in &diagnostics {
        write_str_hash(&mut hasher, &diag.code);
        write_str_hash(&mut hasher, &diag.stage);
        write_str_hash(&mut hasher, &diag.message);
    }
    write_str_hash(&mut hasher, &summary);
    let tx_digest_blake3 = hasher.finalize();

    ModRuntimeReloadOutcome {
        schema_version: MOD_RUNTIME_BRIDGE_SCHEMA_VERSION,
        status,
        tick,
        generation_before,
        generation_after,
        stack_fingerprint_before,
        stack_fingerprint_after,
        rolled_back,
        plan,
        invalidation_events,
        diagnostics,
        summary,
        tx_digest_blake3,
    }
}

fn compute_save_gate_digest(
    schema_version: u32,
    slot_name: &str,
    verdict: ModSaveGateVerdict,
    policy_mode: ModSavePolicyMode,
    runtime_generation: u64,
    runtime_stack_fingerprint_blake3: [u8; 32],
    evaluation: &SlotModPolicyEvaluation,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_RUNTIME_SAVE_GATE_DIGEST_DOMAIN);
    hasher.write_u32(schema_version);
    write_str_hash(&mut hasher, slot_name);
    hasher.write_bytes(&[
        verdict.tag(),
        u8::from(evaluation.writable),
        u8::from(evaluation.quarantined),
        u8::from(evaluation.legacy_baseline),
        u8::from(evaluation.vfs_hash_drifted),
    ]);
    write_str_hash(&mut hasher, policy_mode.as_str());
    hasher.write_u64(runtime_generation);
    hasher.write_bytes(&runtime_stack_fingerprint_blake3);
    write_opt_str_hash(&mut hasher, evaluation.saved_stack_digest_hex.as_deref());
    hasher.write_u64(evaluation.diagnostic_codes.len() as u64);
    for code in &evaluation.diagnostic_codes {
        write_str_hash(&mut hasher, code);
    }
    hasher.write_u64(evaluation.degraded_missing_mods.len() as u64);
    for mod_id in &evaluation.degraded_missing_mods {
        write_str_hash(&mut hasher, mod_id);
    }
    hasher.write_u64(evaluation.downgraded_mods.len() as u64);
    for mod_id in &evaluation.downgraded_mods {
        write_str_hash(&mut hasher, mod_id);
    }
    hasher.write_u64(evaluation.hash_drifted_mods.len() as u64);
    for mod_id in &evaluation.hash_drifted_mods {
        write_str_hash(&mut hasher, mod_id);
    }
    write_str_hash(&mut hasher, &evaluation.summary);
    hasher.finalize()
}

fn compute_batch_save_gate_digest(
    schema_version: u32,
    policy_mode: ModSavePolicyMode,
    runtime_generation: u64,
    runtime_stack_fingerprint_blake3: [u8; 32],
    slot_verdicts: &BTreeMap<String, ModSaveGateVerdict>,
    policy_report: &BatchModSavePolicyReport,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_RUNTIME_SAVE_GATE_DIGEST_DOMAIN);
    write_str_hash(&mut hasher, "batch");
    hasher.write_u32(schema_version);
    write_str_hash(&mut hasher, policy_mode.as_str());
    hasher.write_u64(runtime_generation);
    hasher.write_bytes(&runtime_stack_fingerprint_blake3);
    hasher.write_bytes(&policy_report.quarantine_manifest.manifest_digest);
    hasher.write_u64(slot_verdicts.len() as u64);
    for (slot_name, verdict) in slot_verdicts {
        write_str_hash(&mut hasher, slot_name);
        hasher.write_bytes(&[verdict.tag()]);
    }
    hasher.finalize()
}

fn write_str_hash(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

fn write_opt_str_hash(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.write_bytes(&[1]);
            write_str_hash(hasher, text);
        }
        None => hasher.write_bytes(&[0]),
    }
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
        self.out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    use fmt::Write as _;
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => self.write_str(text),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_u64(&mut self, value: u64) {
        use fmt::Write as _;
        let _ = write!(self.out, "{value}");
    }

    fn write_i32(&mut self, value: i32) {
        use fmt::Write as _;
        let _ = write!(self.out, "{value}");
    }
}

fn write_stack_state_json(w: &mut JsonWriter<'_>, state: &ModRuntimeStackState) {
    w.begin_object();
    let mut first = true;

    w.field_prefix(&mut first, "schema_version");
    w.write_u64(u64::from(state.schema_version));

    w.field_prefix(&mut first, "generation");
    w.write_u64(state.generation);

    w.field_prefix(&mut first, "applied_at_tick");
    w.write_u64(state.applied_at_tick);

    w.field_prefix(&mut first, "runtime_stack_fingerprint_blake3");
    w.write_str(&state.runtime_stack_fingerprint_hex());

    w.field_prefix(&mut first, "load_plan_digest_blake3");
    w.write_str(&state.load_plan.plan_digest_hex());

    w.field_prefix(&mut first, "vfs_snapshot_blake3");
    w.write_str(&hash_to_hex(&state.stack_snapshot.vfs_snapshot_blake3));

    w.field_prefix(&mut first, "overlay_audit_digest_blake3");
    w.write_str(&hash_to_hex(&state.overlay_snapshot.audit_digest_blake3));

    w.field_prefix(&mut first, "i18n_snapshot_digest_blake3");
    w.write_str(&state.i18n_snapshot.snapshot_digest_hex());

    w.field_prefix(&mut first, "persist_stack_digest_blake3");
    let persist_hex = state.persist_stack_digest_hex();
    w.write_opt_str(persist_hex.as_deref());

    w.field_prefix(&mut first, "active_mods");
    w.begin_array();
    let mut mod_first = true;
    for record in &state.active_mods {
        w.item_prefix(&mut mod_first);
        w.begin_object();
        let mut rf = true;
        w.field_prefix(&mut rf, "id");
        w.write_str(record.id.as_str());
        w.field_prefix(&mut rf, "version");
        w.write_str(&record.version.to_string());
        w.field_prefix(&mut rf, "manifest_sha256");
        w.write_str(&record.manifest_sha256);
        w.field_prefix(&mut rf, "mount_id");
        w.write_str(&record.mount_id);
        w.field_prefix(&mut rf, "priority");
        w.write_i32(record.priority);
        w.field_prefix(&mut rf, "capabilities");
        w.begin_array();
        let mut cf = true;
        for cap in &record.capabilities {
            w.item_prefix(&mut cf);
            w.write_str(cap.as_str());
        }
        w.end_array(record.capabilities.is_empty());
        w.end_object(false);
    }
    w.end_array(state.active_mods.is_empty());

    w.field_prefix(&mut first, "i18n_default_locale");
    w.write_str(&state.i18n_snapshot.default_locale);

    w.field_prefix(&mut first, "i18n_locale_count");
    w.write_u64(state.i18n_snapshot.entries.len() as u64);

    w.end_object(false);
}

fn write_reload_outcome_json(w: &mut JsonWriter<'_>, outcome: &ModRuntimeReloadOutcome) {
    w.begin_object();
    let mut first = true;

    w.field_prefix(&mut first, "schema_version");
    w.write_u64(u64::from(outcome.schema_version));

    w.field_prefix(&mut first, "status");
    w.write_str(outcome.status.as_str());

    w.field_prefix(&mut first, "tick");
    w.write_u64(outcome.tick);

    w.field_prefix(&mut first, "generation_before");
    w.write_u64(outcome.generation_before);

    w.field_prefix(&mut first, "generation_after");
    w.write_u64(outcome.generation_after);

    w.field_prefix(&mut first, "rolled_back");
    w.write_bool(outcome.rolled_back);

    w.field_prefix(&mut first, "stack_fingerprint_before");
    w.write_str(&outcome.stack_fingerprint_before_hex());

    w.field_prefix(&mut first, "stack_fingerprint_after");
    w.write_str(&outcome.stack_fingerprint_after_hex());

    w.field_prefix(&mut first, "plan_strategy");
    w.write_str(outcome.plan.strategy.as_str());

    w.field_prefix(&mut first, "plan_digest_blake3");
    w.write_str(&outcome.plan.plan_digest_hex());

    w.field_prefix(&mut first, "rollback_checkpoint_digest_blake3");
    w.write_str(&outcome.plan.rollback_checkpoint.checkpoint_digest_hex());

    w.field_prefix(&mut first, "invalidation_events");
    w.begin_array();
    let mut ef = true;
    for event in &outcome.invalidation_events {
        w.item_prefix(&mut ef);
        w.begin_object();
        let mut inner = true;
        w.field_prefix(&mut inner, "path");
        w.write_str(&event.path);
        w.field_prefix(&mut inner, "owner_mod_id");
        w.write_opt_str(event.owner_mod_id.as_ref().map(ModId::as_str));
        w.field_prefix(&mut inner, "owner_mount_id");
        w.write_opt_str(event.owner_mount_id.as_deref());
        w.field_prefix(&mut inner, "reason");
        w.write_str(event.reason.as_str());
        w.field_prefix(&mut inner, "dependency_depth");
        w.write_u64(event.dependency_depth as u64);
        w.field_prefix(&mut inner, "previous_content_blake3");
        w.write_opt_str(event.previous_content_blake3.as_deref());
        w.end_object(false);
    }
    w.end_array(outcome.invalidation_events.is_empty());

    w.field_prefix(&mut first, "diagnostics");
    w.begin_array();
    let mut df = true;
    for diag in &outcome.diagnostics {
        w.item_prefix(&mut df);
        w.begin_object();
        let mut inner = true;
        w.field_prefix(&mut inner, "code");
        w.write_str(&diag.code);
        w.field_prefix(&mut inner, "stage");
        w.write_str(&diag.stage);
        w.field_prefix(&mut inner, "message");
        w.write_str(&diag.message);
        w.end_object(false);
    }
    w.end_array(outcome.diagnostics.is_empty());

    w.field_prefix(&mut first, "summary");
    w.write_str(&outcome.summary);

    w.field_prefix(&mut first, "tx_digest_blake3");
    w.write_str(&outcome.tx_digest_hex());

    w.end_object(false);
}

fn write_save_gate_report_json(w: &mut JsonWriter<'_>, report: &ModRuntimeSaveGateReport) {
    w.begin_object();
    let mut first = true;

    w.field_prefix(&mut first, "schema_version");
    w.write_u64(u64::from(report.schema_version));

    w.field_prefix(&mut first, "slot_name");
    w.write_str(&report.slot_name);

    w.field_prefix(&mut first, "verdict");
    w.write_str(report.verdict.as_str());

    w.field_prefix(&mut first, "open_decision");
    w.write_str(report.evaluation.decision.as_str());

    w.field_prefix(&mut first, "policy_mode");
    w.write_str(report.policy_mode.as_str());

    w.field_prefix(&mut first, "openable");
    w.write_bool(report.is_openable());

    w.field_prefix(&mut first, "writable");
    w.write_bool(report.is_writable());

    w.field_prefix(&mut first, "quarantined");
    w.write_bool(report.is_quarantined());

    w.field_prefix(&mut first, "runtime_generation");
    w.write_u64(report.runtime_generation);

    w.field_prefix(&mut first, "runtime_stack_fingerprint_blake3");
    w.write_str(&hash_to_hex(&report.runtime_stack_fingerprint_blake3));

    w.field_prefix(&mut first, "saved_stack_digest_hex");
    w.write_opt_str(report.evaluation.saved_stack_digest_hex.as_deref());

    w.field_prefix(&mut first, "diagnostic_codes");
    w.begin_array();
    let mut cf = true;
    for code in &report.evaluation.diagnostic_codes {
        w.item_prefix(&mut cf);
        w.write_str(code);
    }
    w.end_array(report.evaluation.diagnostic_codes.is_empty());

    w.field_prefix(&mut first, "degraded_missing_mods");
    w.begin_array();
    let mut mf = true;
    for mod_id in &report.evaluation.degraded_missing_mods {
        w.item_prefix(&mut mf);
        w.write_str(mod_id);
    }
    w.end_array(report.evaluation.degraded_missing_mods.is_empty());

    w.field_prefix(&mut first, "summary");
    w.write_str(&report.evaluation.summary);

    w.field_prefix(&mut first, "gate_digest_blake3");
    w.write_str(&report.gate_digest_hex());

    w.end_object(false);
}

fn write_batch_save_gate_report_json(
    w: &mut JsonWriter<'_>,
    report: &ModRuntimeBatchSaveGateReport,
) {
    w.begin_object();
    let mut first = true;

    w.field_prefix(&mut first, "schema_version");
    w.write_u64(u64::from(report.schema_version));

    w.field_prefix(&mut first, "policy_mode");
    w.write_str(report.policy_mode.as_str());

    w.field_prefix(&mut first, "runtime_generation");
    w.write_u64(report.runtime_generation);

    w.field_prefix(&mut first, "runtime_stack_fingerprint_blake3");
    w.write_str(&hash_to_hex(&report.runtime_stack_fingerprint_blake3));

    w.field_prefix(&mut first, "has_blocked_slots");
    w.write_bool(report.has_blocked_slots());

    w.field_prefix(&mut first, "has_quarantined_slots");
    w.write_bool(report.has_quarantined_slots());

    w.field_prefix(&mut first, "quarantine_manifest_digest_hex");
    w.write_str(&report.policy_report.quarantine_manifest.manifest_digest_hex);

    w.field_prefix(&mut first, "slot_verdicts");
    w.begin_object();
    let mut sf = true;
    for (slot_name, verdict) in &report.slot_verdicts {
        w.field_prefix(&mut sf, slot_name);
        w.write_str(verdict.as_str());
    }
    w.end_object(report.slot_verdicts.is_empty());

    w.field_prefix(&mut first, "gate_digest_blake3");
    w.write_str(&report.gate_digest_hex());

    w.end_object(false);
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{
        MOD_MANIFEST_SCHEMA_VERSION, MemoryMount, ModCapability, ModDependency, ModGameCompat,
        ModManifest, ModSemVer, ModVersionReq, MountDescriptor, MountLayerTier, VirtualMountStack,
        audit_mod_overlay_stack, sha256_hex,
    };

    fn test_manifest(id: &str, version: (u64, u64, u64), deps: Vec<(&str, &str)>) -> ModManifest {
        ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::new(id).expect("valid mod id"),
            name: format!("Mod {id}"),
            version: ModSemVer::new(version.0, version.1, version.2),
            author: "tester".to_owned(),
            description: "unit test mod".to_owned(),
            game_compat: ModGameCompat {
                min: ModSemVer::new(0, 1, 0),
                max: None,
            },
            capabilities: vec![ModCapability::AssetsOverlay],
            dependencies: deps
                .into_iter()
                .map(|(dep_id, req)| ModDependency {
                    id: ModId::new(dep_id).expect("valid dep id"),
                    version_req: ModVersionReq::parse(req).expect("valid req"),
                    optional: false,
                })
                .collect(),
            entry_scripts: Vec::new(),
        }
    }

    fn build_overlay_snapshot(
        mod_a_bytes: &[u8],
        mod_b_bytes: &[u8],
    ) -> (ModOverlaySnapshot, [u8; 32]) {
        let mut stack = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert("data/items.ron", b"base_items".to_vec())
            .expect("insert base");
        stack
            .mount(
                MountDescriptor::new("base", MountLayerTier::Base, 0).expect("base desc"),
                Box::new(base),
            )
            .expect("mount base");

        let mut mod_a = MemoryMount::new();
        mod_a
            .insert("data/items.ron", mod_a_bytes.to_vec())
            .expect("insert mod_a");
        stack
            .mount(
                MountDescriptor::new("mod:alpha_core", MountLayerTier::Mod, 100)
                    .expect("mod_a desc"),
                Box::new(mod_a),
            )
            .expect("mount mod_a");

        let mut mod_b = MemoryMount::new();
        mod_b
            .insert("data/quests.ron", mod_b_bytes.to_vec())
            .expect("insert mod_b");
        stack
            .mount(
                MountDescriptor::new("mod:beta_ext", MountLayerTier::Mod, 200).expect("mod_b desc"),
                Box::new(mod_b),
            )
            .expect("mount mod_b");

        let overlay = audit_mod_overlay_stack(&stack, &[]).expect("audit overlay");
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(mod_a_bytes);
        hasher.write_bytes(mod_b_bytes);
        (overlay, hasher.finalize())
    }

    fn build_sample_entries() -> Vec<ModRuntimeEntryInput> {
        let m_a = test_manifest("alpha_core", (1, 0, 0), vec![]);
        let m_b = test_manifest("beta_ext", (1, 2, 0), vec![("alpha_core", "^1.0.0")]);

        let mut ov_a = ModI18nOverlay::new(ModId::new("alpha_core").expect("id"), 100);
        ov_a.insert_entry("en", "ui.title", "Alpha Core {name}");

        let mut ov_b = ModI18nOverlay::new(ModId::new("beta_ext").expect("id"), 200);
        ov_b.insert_entry("en", "ui.title", "Beta Ext {name}");

        vec![
            ModRuntimeEntryInput::new(
                ModResolveInput::from_manifest(m_b).with_priority(200),
                sha256_hex(b"manifest:beta_ext:1.2.0"),
            )
            .with_i18n_overlay(ov_b),
            ModRuntimeEntryInput::new(
                ModResolveInput::from_manifest(m_a).with_priority(100),
                sha256_hex(b"manifest:alpha_core:1.0.0"),
            )
            .with_i18n_overlay(ov_a),
        ]
    }

    #[test]
    fn bootstrap_resolves_topology_and_is_order_independent() {
        let (overlay, vfs_hash) = build_overlay_snapshot(b"a_v1", b"b_v1");
        let mut base_i18n = BaseI18nCatalog::new("en");
        base_i18n.insert_entry("en", "ui.title", "Base {name}");

        let entries_forward = build_sample_entries();
        let mut entries_reversed = entries_forward.clone();
        entries_reversed.reverse();

        let bridge_a = ModRuntimeBridge::initialize(
            ModRuntimeBootstrapSpec::new(vfs_hash, overlay.clone(), base_i18n.clone())
                .with_mods(entries_forward),
        )
        .expect("init a");
        let bridge_b = ModRuntimeBridge::initialize(
            ModRuntimeBootstrapSpec::new(vfs_hash, overlay, base_i18n).with_mods(entries_reversed),
        )
        .expect("init b");

        assert_eq!(
            bridge_a.active_state().active_mod_ids(),
            vec![
                ModId::new("alpha_core").expect("id"),
                ModId::new("beta_ext").expect("id"),
            ]
        );
        assert_eq!(
            bridge_a.runtime_stack_fingerprint_blake3(),
            bridge_b.runtime_stack_fingerprint_blake3()
        );

        let mut buf_a = String::from("stale");
        let mut buf_b = String::new();
        bridge_a.export_snapshot_json_into(&mut buf_a, true);
        bridge_b.export_snapshot_json_into(&mut buf_b, true);
        assert_eq!(buf_a, buf_b);
        assert!(buf_a.ends_with('\n'));
    }

    #[test]
    fn hot_reload_commits_and_rolls_back_atomically_on_fault() {
        let (overlay_v1, vfs_v1) = build_overlay_snapshot(b"a_v1", b"b_v1");
        let (overlay_v2, vfs_v2) = build_overlay_snapshot(b"a_v2", b"b_v1");
        let mut base_i18n = BaseI18nCatalog::new("en");
        base_i18n.insert_entry("en", "ui.title", "Base {name}");

        let mut bridge = ModRuntimeBridge::initialize(
            ModRuntimeBootstrapSpec::new(vfs_v1, overlay_v1, base_i18n)
                .with_mods(build_sample_entries()),
        )
        .expect("init");
        let baseline_state = bridge.active_state().clone();

        // Injected failure during commit must roll back cleanly.
        let fail_req = ModRuntimeReloadRequest::new(
            10,
            vec![ModChangeEvent::asset_file(
                ModId::new("alpha_core").expect("id"),
                "data/items.ron",
            )],
            vfs_v2,
            overlay_v2.clone(),
        )
        .with_fault_injection(ModRuntimeReloadFault::RejectDuringCommit {
            code: "INJECTED_COMMIT_ERR".to_owned(),
            detail: "simulated commit fault".to_owned(),
        });
        let rollback_outcome = bridge.apply_hot_reload(fail_req);
        assert_eq!(rollback_outcome.status, ModRuntimeReloadStatus::RolledBack);
        assert!(rollback_outcome.is_rolled_back());
        assert!(rollback_outcome.invalidation_events.is_empty());
        assert_eq!(bridge.active_state(), &baseline_state);

        // Clean hot reload commits and emits invalidation events.
        let ok_req = ModRuntimeReloadRequest::new(
            11,
            vec![ModChangeEvent::asset_file(
                ModId::new("alpha_core").expect("id"),
                "data/items.ron",
            )],
            vfs_v2,
            overlay_v2,
        );
        let ok_outcome = bridge.apply_hot_reload(ok_req);
        assert!(ok_outcome.is_committed());
        assert!(!ok_outcome.is_rolled_back());
        assert_eq!(bridge.generation(), 1);
        assert_ne!(
            bridge.runtime_stack_fingerprint_blake3(),
            baseline_state.runtime_stack_fingerprint_blake3
        );
        assert!(!ok_outcome.invalidation_events.is_empty());
    }

    #[test]
    fn save_gate_evaluates_allow_soft_degrade_and_block() {
        let (overlay, vfs_hash) = build_overlay_snapshot(b"a_v1", b"b_v1");
        let mut base_i18n = BaseI18nCatalog::new("en");
        base_i18n.insert_entry("en", "ui.title", "Base {name}");

        let bridge = ModRuntimeBridge::initialize(
            ModRuntimeBootstrapSpec::new(vfs_hash, overlay, base_i18n)
                .with_mods(build_sample_entries()),
        )
        .expect("init");

        let exact_fp = bridge.active_state().persist_fingerprint.clone();
        let allow_report = bridge
            .gate_save_slot("slot_exact", Some(&exact_fp), None)
            .expect("gate exact");
        assert_eq!(allow_report.verdict, ModSaveGateVerdict::Allow);
        assert!(allow_report.is_openable());
        assert!(allow_report.is_writable());

        // Saved slot had an extra mod that is now missing in runtime.
        let mut saved_with_extra = exact_fp.active_mods.clone();
        saved_with_extra.push(
            PersistModFingerprintEntry::from_hex(
                "gamma_removed",
                "1.0.0",
                &sha256_hex(b"manifest:gamma_removed:1.0.0"),
            )
            .expect("entry"),
        );
        let saved_extra_fp =
            PersistModStackFingerprint::from_unsorted(saved_with_extra, vfs_hash).expect("fp");

        let strict_block = bridge
            .gate_save_slot(
                "slot_missing",
                Some(&saved_extra_fp),
                Some(&ModSavePolicyConfig::strict()),
            )
            .expect("gate strict");
        assert_eq!(strict_block.verdict, ModSaveGateVerdict::BlockQuarantined);
        assert!(!strict_block.is_openable());

        let soft_degrade = bridge
            .gate_save_slot(
                "slot_missing",
                Some(&saved_extra_fp),
                Some(&ModSavePolicyConfig::soft_degrade_missing()),
            )
            .expect("gate soft");
        assert_eq!(soft_degrade.verdict, ModSaveGateVerdict::AllowSoftDegraded);
        assert!(soft_degrade.is_openable());
        assert!(soft_degrade.is_writable());
    }
}
