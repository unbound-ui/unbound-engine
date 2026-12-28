use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use unbound_engine_assets::I18nAssetVariantCatalog;
use unbound_engine_core::{
    Blake3Hasher, EvictionPolicy, PieParticipant, TimelineConfig, hash_to_hex,
};

use crate::i18n_hot_reload_bridge::{
    I18nHotReloadBootstrapSpec, I18nHotReloadBridge, I18nHotReloadPolicy,
};
use crate::mod_runtime_bridge::{ModRuntimeBootstrapSpec, ModRuntimeBridge};
use crate::narrative_runtime_bridge::{
    NarrativeGraphSpec, NarrativeNodeProjection, NarrativeRuntimeBridge, NarrativeRuntimePolicy,
    NarrativeSessionStatus,
};
use crate::pie::{EnginePieParticipants, PieTimeMachineAdapter};

pub const READINESS_GATE_SCHEMA_VERSION: u32 = 1;
pub const READINESS_GATE_STAGE_DIGEST_DOMAIN: &[u8] = b"unbound-engine:readiness-gate:stage:v1\0";
pub const READINESS_GATE_SUBSYSTEM_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:readiness-gate:subsystem:v1\0";
pub const READINESS_GATE_AGGREGATE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine:readiness-gate:aggregate:v1\0";
pub const READINESS_GATE_REPORT_DIGEST_DOMAIN: &[u8] = b"unbound-engine:readiness-gate:report:v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadinessStage {
    ModStackLoad,
    NarrativeAdvance,
    LocaleHotSwitch,
    PieRollbackZeroLeak,
    DualRunConsistency,
}

impl ReadinessStage {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModStackLoad => "mod_stack_load",
            Self::NarrativeAdvance => "narrative_advance",
            Self::LocaleHotSwitch => "locale_hot_switch",
            Self::PieRollbackZeroLeak => "pie_rollback_zero_leak",
            Self::DualRunConsistency => "dual_run_consistency",
        }
    }
}

impl fmt::Display for ReadinessStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadinessStageStatus {
    Passed,
    Failed,
    Skipped,
}

impl ReadinessStageStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

impl fmt::Display for ReadinessStageStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadinessVerdict {
    Passed,
    Failed,
}

impl ReadinessVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for ReadinessVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadinessViolationSeverity {
    Error,
    Warning,
}

impl ReadinessViolationSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReadinessViolationCode {
    InvalidScenario,
    ModStackBootstrapFailed,
    ModStackExpectationMismatch,
    I18nBootstrapFailed,
    NarrativeBootstrapFailed,
    NarrativeSessionFailed,
    NarrativeExpectationMismatch,
    LocaleSwitchRolledBack,
    LocaleSwitchDivergence,
    LocaleExpectationMismatch,
    TimeMachineError,
    PieSessionFailed,
    PieRollbackLeak,
    PieTransientStateDirty,
    DualRunDeterminismDivergence,
}

impl ReadinessViolationCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidScenario => "invalid_scenario",
            Self::ModStackBootstrapFailed => "mod_stack_bootstrap_failed",
            Self::ModStackExpectationMismatch => "mod_stack_expectation_mismatch",
            Self::I18nBootstrapFailed => "i18n_bootstrap_failed",
            Self::NarrativeBootstrapFailed => "narrative_bootstrap_failed",
            Self::NarrativeSessionFailed => "narrative_session_failed",
            Self::NarrativeExpectationMismatch => "narrative_expectation_mismatch",
            Self::LocaleSwitchRolledBack => "locale_switch_rolled_back",
            Self::LocaleSwitchDivergence => "locale_switch_divergence",
            Self::LocaleExpectationMismatch => "locale_expectation_mismatch",
            Self::TimeMachineError => "time_machine_error",
            Self::PieSessionFailed => "pie_session_failed",
            Self::PieRollbackLeak => "pie_rollback_leak",
            Self::PieTransientStateDirty => "pie_transient_state_dirty",
            Self::DualRunDeterminismDivergence => "dual_run_determinism_divergence",
        }
    }
}

impl fmt::Display for ReadinessViolationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessViolation {
    pub stage: ReadinessStage,
    pub code: ReadinessViolationCode,
    pub severity: ReadinessViolationSeverity,
    pub subject: String,
    pub message: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

impl ReadinessViolation {
    #[must_use]
    pub fn error(
        stage: ReadinessStage,
        code: ReadinessViolationCode,
        subject: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            code,
            severity: ReadinessViolationSeverity::Error,
            subject: subject.into(),
            message: message.into(),
            expected: None,
            actual: None,
        }
    }

    #[must_use]
    pub fn with_expected_actual(
        mut self,
        expected: impl Into<String>,
        actual: impl Into<String>,
    ) -> Self {
        self.expected = Some(expected.into());
        self.actual = Some(actual.into());
        self
    }
}

impl fmt::Display for ReadinessViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}][{}][{}] {}: {}",
            self.stage.as_str(),
            self.severity.as_str(),
            self.code.as_str(),
            self.subject,
            self.message
        )?;
        if let (Some(expected), Some(actual)) = (&self.expected, &self.actual) {
            write!(f, " (expected={expected}, actual={actual})")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessNarrativeAction {
    SelectChoice { tick: u64, choice_id: String },
    AdvanceLinear { tick: u64 },
    SetQuestTag { tick: u64, tag: String },
    RemoveQuestTag { tick: u64, tag: String },
}

impl ReadinessNarrativeAction {
    #[must_use]
    pub fn select_choice(tick: u64, choice_id: impl Into<String>) -> Self {
        Self::SelectChoice {
            tick,
            choice_id: choice_id.into(),
        }
    }

    #[must_use]
    pub const fn advance_linear(tick: u64) -> Self {
        Self::AdvanceLinear { tick }
    }

    #[must_use]
    pub fn set_quest_tag(tick: u64, tag: impl Into<String>) -> Self {
        Self::SetQuestTag {
            tick,
            tag: tag.into(),
        }
    }

    #[must_use]
    pub fn remove_quest_tag(tick: u64, tag: impl Into<String>) -> Self {
        Self::RemoveQuestTag {
            tick,
            tag: tag.into(),
        }
    }

    #[must_use]
    pub const fn tick(&self) -> u64 {
        match self {
            Self::SelectChoice { tick, .. }
            | Self::AdvanceLinear { tick }
            | Self::SetQuestTag { tick, .. }
            | Self::RemoveQuestTag { tick, .. } => *tick,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadinessModExpectation {
    pub expected_active_mods: Option<Vec<String>>,
    pub expected_i18n_values: BTreeMap<String, String>,
}

impl ReadinessModExpectation {
    #[must_use]
    pub fn with_active_mods<I, S>(mut self, mods: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.expected_active_mods = Some(mods.into_iter().map(Into::into).collect());
        self
    }

    #[must_use]
    pub fn expect_i18n_value(
        mut self,
        key: impl Into<String>,
        expected: impl Into<String>,
    ) -> Self {
        self.expected_i18n_values
            .insert(key.into(), expected.into());
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadinessNarrativeExpectation {
    pub expected_node_id: Option<String>,
    pub expected_session_status: Option<NarrativeSessionStatus>,
    pub required_quest_tags: BTreeSet<String>,
    pub forbidden_quest_tags: BTreeSet<String>,
}

impl ReadinessNarrativeExpectation {
    #[must_use]
    pub fn with_node_id(mut self, node_id: impl Into<String>) -> Self {
        self.expected_node_id = Some(node_id.into());
        self
    }

    #[must_use]
    pub const fn with_session_status(mut self, status: NarrativeSessionStatus) -> Self {
        self.expected_session_status = Some(status);
        self
    }

    #[must_use]
    pub fn require_quest_tag(mut self, tag: impl Into<String>) -> Self {
        self.required_quest_tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn forbid_quest_tag(mut self, tag: impl Into<String>) -> Self {
        self.forbidden_quest_tags.insert(tag.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessLocaleSwitchStep {
    pub tick: u64,
    pub target_locale: String,
    pub require_exact_pack: bool,
    pub expected_i18n_values: BTreeMap<String, String>,
    pub expected_narrative_body: Option<String>,
    pub expected_narrative_speaker: Option<String>,
    pub expected_variant_paths: BTreeMap<String, String>,
}

impl ReadinessLocaleSwitchStep {
    #[must_use]
    pub fn new(tick: u64, target_locale: impl Into<String>) -> Self {
        Self {
            tick,
            target_locale: target_locale.into(),
            require_exact_pack: false,
            expected_i18n_values: BTreeMap::new(),
            expected_narrative_body: None,
            expected_narrative_speaker: None,
            expected_variant_paths: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_require_exact_pack(mut self, require_exact_pack: bool) -> Self {
        self.require_exact_pack = require_exact_pack;
        self
    }

    #[must_use]
    pub fn expect_i18n_value(
        mut self,
        key: impl Into<String>,
        expected: impl Into<String>,
    ) -> Self {
        self.expected_i18n_values
            .insert(key.into(), expected.into());
        self
    }

    #[must_use]
    pub fn expect_narrative_body(mut self, expected: impl Into<String>) -> Self {
        self.expected_narrative_body = Some(expected.into());
        self
    }

    #[must_use]
    pub fn expect_narrative_speaker(mut self, expected: impl Into<String>) -> Self {
        self.expected_narrative_speaker = Some(expected.into());
        self
    }

    #[must_use]
    pub fn expect_variant_path(
        mut self,
        slot_name: impl Into<String>,
        variant_path: impl Into<String>,
    ) -> Self {
        self.expected_variant_paths
            .insert(slot_name.into(), variant_path.into());
        self
    }
}

#[derive(Debug, Clone)]
pub struct ReadinessScenario {
    pub scenario_id: String,
    pub rng_seed: u64,
    pub baseline_tick: u64,
    pub initial_locale: String,
    pub mod_bootstrap: ModRuntimeBootstrapSpec,
    pub i18n_policy: I18nHotReloadPolicy,
    pub variant_catalog: Option<I18nAssetVariantCatalog>,
    pub narrative_policy: NarrativeRuntimePolicy,
    pub narrative_graph: NarrativeGraphSpec,
    pub narrative_start_tick: u64,
    pub narrative_actions: Vec<ReadinessNarrativeAction>,
    pub locale_switches: Vec<ReadinessLocaleSwitchStep>,
    pub mod_expectation: ReadinessModExpectation,
    pub narrative_expectation: ReadinessNarrativeExpectation,
    pub verify_dual_run: bool,
}

impl ReadinessScenario {
    #[must_use]
    pub fn new(
        scenario_id: impl Into<String>,
        initial_locale: impl Into<String>,
        mod_bootstrap: ModRuntimeBootstrapSpec,
        narrative_graph: NarrativeGraphSpec,
    ) -> Self {
        Self {
            scenario_id: scenario_id.into(),
            rng_seed: 0x2026_0700,
            baseline_tick: 0,
            initial_locale: initial_locale.into(),
            mod_bootstrap,
            i18n_policy: I18nHotReloadPolicy::default(),
            variant_catalog: None,
            narrative_policy: NarrativeRuntimePolicy::default(),
            narrative_graph,
            narrative_start_tick: 1,
            narrative_actions: Vec::new(),
            locale_switches: Vec::new(),
            mod_expectation: ReadinessModExpectation::default(),
            narrative_expectation: ReadinessNarrativeExpectation::default(),
            verify_dual_run: true,
        }
    }

    #[must_use]
    pub const fn with_rng_seed(mut self, rng_seed: u64) -> Self {
        self.rng_seed = rng_seed;
        self
    }

    #[must_use]
    pub const fn with_baseline_tick(mut self, baseline_tick: u64) -> Self {
        self.baseline_tick = baseline_tick;
        self
    }

    #[must_use]
    pub fn with_i18n_policy(mut self, policy: I18nHotReloadPolicy) -> Self {
        self.i18n_policy = policy;
        self
    }

    #[must_use]
    pub fn with_variant_catalog(mut self, catalog: I18nAssetVariantCatalog) -> Self {
        self.variant_catalog = Some(catalog);
        self
    }

    #[must_use]
    pub fn with_narrative_policy(mut self, policy: NarrativeRuntimePolicy) -> Self {
        self.narrative_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_narrative_start_tick(mut self, tick: u64) -> Self {
        self.narrative_start_tick = tick;
        self
    }

    #[must_use]
    pub fn with_narrative_action(mut self, action: ReadinessNarrativeAction) -> Self {
        self.narrative_actions.push(action);
        self
    }

    #[must_use]
    pub fn with_narrative_actions(
        mut self,
        actions: impl IntoIterator<Item = ReadinessNarrativeAction>,
    ) -> Self {
        self.narrative_actions.extend(actions);
        self
    }

    #[must_use]
    pub fn with_locale_switch(mut self, step: ReadinessLocaleSwitchStep) -> Self {
        self.locale_switches.push(step);
        self
    }

    #[must_use]
    pub fn with_locale_switches(
        mut self,
        steps: impl IntoIterator<Item = ReadinessLocaleSwitchStep>,
    ) -> Self {
        self.locale_switches.extend(steps);
        self
    }

    #[must_use]
    pub fn with_mod_expectation(mut self, expectation: ReadinessModExpectation) -> Self {
        self.mod_expectation = expectation;
        self
    }

    #[must_use]
    pub fn with_narrative_expectation(
        mut self,
        expectation: ReadinessNarrativeExpectation,
    ) -> Self {
        self.narrative_expectation = expectation;
        self
    }

    #[must_use]
    pub const fn with_verify_dual_run(mut self, verify_dual_run: bool) -> Self {
        self.verify_dual_run = verify_dual_run;
        self
    }

    #[must_use]
    pub fn execute(&self) -> ReadinessReport {
        ReadinessGateRunner::execute(self)
    }

    pub fn verify(&self) -> Result<ReadinessReport, ReadinessGateError> {
        ReadinessGateRunner::verify(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessStageRecord {
    pub stage: ReadinessStage,
    pub status: ReadinessStageStatus,
    pub stage_digest_blake3: [u8; 32],
    pub stage_digest_hex: String,
    pub metrics: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PieParticipantLeakRecord {
    pub participant_name: String,
    pub pre_pie_hash_hex: String,
    pub post_pie_hash_hex: String,
    pub mutated_during_pie: bool,
    pub leaked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleSwitchCheckRecord {
    pub tick: u64,
    pub requested_locale: String,
    pub active_locale: String,
    pub committed: bool,
    pub narrative_synced: bool,
    pub i18n_digest_hex: String,
    pub narrative_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessRunSnapshot {
    pub stages: Vec<ReadinessStageRecord>,
    pub subsystem_fingerprints: BTreeMap<String, [u8; 32]>,
    pub subsystem_fingerprints_hex: BTreeMap<String, String>,
    pub pie_participant_checks: BTreeMap<String, PieParticipantLeakRecord>,
    pub locale_switches: Vec<LocaleSwitchCheckRecord>,
    pub active_mods: Vec<String>,
    pub aggregate_digest_blake3: [u8; 32],
    pub aggregate_digest_hex: String,
    pub violations: Vec<ReadinessViolation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessReport {
    pub schema_version: u32,
    pub scenario_id: String,
    pub verdict: ReadinessVerdict,
    pub dual_run_verified: bool,
    pub dual_run_bit_exact: bool,
    pub active_mods: Vec<String>,
    pub stages: Vec<ReadinessStageRecord>,
    pub subsystem_fingerprints: BTreeMap<String, [u8; 32]>,
    pub subsystem_fingerprints_hex: BTreeMap<String, String>,
    pub pie_participant_checks: BTreeMap<String, PieParticipantLeakRecord>,
    pub locale_switches: Vec<LocaleSwitchCheckRecord>,
    pub violations: Vec<ReadinessViolation>,
    pub aggregate_digest_blake3: [u8; 32],
    pub aggregate_digest_hex: String,
    pub report_digest_blake3: [u8; 32],
    pub report_digest_hex: String,
}

impl ReadinessReport {
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self.verdict, ReadinessVerdict::Passed)
    }

    #[must_use]
    pub fn verify_report_digest(&self) -> bool {
        let recomputed = compute_report_digest(self);
        recomputed == self.report_digest_blake3
            && hash_to_hex(&recomputed) == self.report_digest_hex
    }

    pub fn to_canonical_json_into(&self, out: &mut String, pretty: bool) {
        let mut w = JsonWriter::new(out, pretty);
        w.begin_object();
        let mut first = true;

        w.field(&mut first, "schema_version");
        w.write_u64(u64::from(self.schema_version));

        w.field(&mut first, "scenario_id");
        w.write_str(&self.scenario_id);

        w.field(&mut first, "verdict");
        w.write_str(self.verdict.as_str());

        w.field(&mut first, "passed");
        w.write_bool(self.is_passed());

        w.field(&mut first, "dual_run_verified");
        w.write_bool(self.dual_run_verified);

        w.field(&mut first, "dual_run_bit_exact");
        w.write_bool(self.dual_run_bit_exact);

        w.field(&mut first, "aggregate_digest_hex");
        w.write_str(&self.aggregate_digest_hex);

        w.field(&mut first, "report_digest_hex");
        w.write_str(&self.report_digest_hex);

        w.field(&mut first, "active_mods");
        w.begin_array();
        for (idx, mod_id) in self.active_mods.iter().enumerate() {
            w.array_item(idx == 0);
            w.write_str(mod_id);
        }
        w.end_array(!self.active_mods.is_empty());

        w.field(&mut first, "subsystem_fingerprints");
        w.begin_object();
        let mut sf_first = true;
        for (domain, hex) in &self.subsystem_fingerprints_hex {
            w.field(&mut sf_first, domain);
            w.write_str(hex);
        }
        w.end_object(!self.subsystem_fingerprints_hex.is_empty());

        w.field(&mut first, "stages");
        w.begin_array();
        for (idx, stage) in self.stages.iter().enumerate() {
            w.array_item(idx == 0);
            w.begin_object();
            let mut st_first = true;
            w.field(&mut st_first, "stage");
            w.write_str(stage.stage.as_str());
            w.field(&mut st_first, "status");
            w.write_str(stage.status.as_str());
            w.field(&mut st_first, "stage_digest_hex");
            w.write_str(&stage.stage_digest_hex);
            w.field(&mut st_first, "metrics");
            w.begin_object();
            let mut m_first = true;
            for (k, v) in &stage.metrics {
                w.field(&mut m_first, k);
                w.write_str(v);
            }
            w.end_object(!stage.metrics.is_empty());
            w.end_object(true);
        }
        w.end_array(!self.stages.is_empty());

        w.field(&mut first, "locale_switches");
        w.begin_array();
        for (idx, sw) in self.locale_switches.iter().enumerate() {
            w.array_item(idx == 0);
            w.begin_object();
            let mut sw_first = true;
            w.field(&mut sw_first, "tick");
            w.write_u64(sw.tick);
            w.field(&mut sw_first, "requested_locale");
            w.write_str(&sw.requested_locale);
            w.field(&mut sw_first, "active_locale");
            w.write_str(&sw.active_locale);
            w.field(&mut sw_first, "committed");
            w.write_bool(sw.committed);
            w.field(&mut sw_first, "narrative_synced");
            w.write_bool(sw.narrative_synced);
            w.field(&mut sw_first, "i18n_digest_hex");
            w.write_str(&sw.i18n_digest_hex);
            w.field(&mut sw_first, "narrative_digest_hex");
            w.write_str(&sw.narrative_digest_hex);
            w.end_object(true);
        }
        w.end_array(!self.locale_switches.is_empty());

        w.field(&mut first, "pie_participant_checks");
        w.begin_object();
        let mut p_first = true;
        for (name, rec) in &self.pie_participant_checks {
            w.field(&mut p_first, name);
            w.begin_object();
            let mut r_first = true;
            w.field(&mut r_first, "pre_pie_hash_hex");
            w.write_str(&rec.pre_pie_hash_hex);
            w.field(&mut r_first, "post_pie_hash_hex");
            w.write_str(&rec.post_pie_hash_hex);
            w.field(&mut r_first, "mutated_during_pie");
            w.write_bool(rec.mutated_during_pie);
            w.field(&mut r_first, "leaked");
            w.write_bool(rec.leaked);
            w.end_object(true);
        }
        w.end_object(!self.pie_participant_checks.is_empty());

        w.field(&mut first, "violations");
        w.begin_array();
        for (idx, v) in self.violations.iter().enumerate() {
            w.array_item(idx == 0);
            w.begin_object();
            let mut v_first = true;
            w.field(&mut v_first, "stage");
            w.write_str(v.stage.as_str());
            w.field(&mut v_first, "code");
            w.write_str(v.code.as_str());
            w.field(&mut v_first, "severity");
            w.write_str(v.severity.as_str());
            w.field(&mut v_first, "subject");
            w.write_str(&v.subject);
            w.field(&mut v_first, "message");
            w.write_str(&v.message);
            w.field(&mut v_first, "expected");
            w.write_opt_str(v.expected.as_deref());
            w.field(&mut v_first, "actual");
            w.write_opt_str(v.actual.as_deref());
            w.end_object(true);
        }
        w.end_array(!self.violations.is_empty());

        w.end_object(true);
    }

    #[must_use]
    pub fn to_canonical_json(&self, pretty: bool) -> String {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out, pretty);
        out
    }

    pub fn to_markdown_into(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# Product Readiness Gate Report: `{}`",
            self.scenario_id
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "- Schema Version: `{}`", self.schema_version);
        let _ = writeln!(out, "- Verdict: `{}`", self.verdict.as_str());
        let _ = writeln!(out, "- Dual-Run Verified: `{}`", self.dual_run_verified);
        let _ = writeln!(out, "- Dual-Run Bit-Exact: `{}`", self.dual_run_bit_exact);
        let _ = writeln!(out, "- Aggregate BLAKE3: `{}`", self.aggregate_digest_hex);
        let _ = writeln!(out, "- Report BLAKE3: `{}`", self.report_digest_hex);
        let _ = writeln!(
            out,
            "- Active Mods ({}): {}",
            self.active_mods.len(),
            if self.active_mods.is_empty() {
                String::from("(none)")
            } else {
                self.active_mods.join(", ")
            }
        );

        let _ = writeln!(out);
        let _ = writeln!(out, "## Stages");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Stage | Status | Stage BLAKE3 |");
        let _ = writeln!(out, "| --- | --- | --- |");
        for stage in &self.stages {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` |",
                stage.stage.as_str(),
                stage.status.as_str(),
                stage.stage_digest_hex
            );
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Subsystem BLAKE3 Fingerprints");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Domain | BLAKE3 Hex |");
        let _ = writeln!(out, "| --- | --- |");
        for (domain, hex) in &self.subsystem_fingerprints_hex {
            let _ = writeln!(out, "| `{domain}` | `{hex}` |");
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Locale Hot-Switches");
        let _ = writeln!(out);
        if self.locale_switches.is_empty() {
            let _ = writeln!(out, "_No locale hot-switches recorded._");
        } else {
            let _ = writeln!(
                out,
                "| Tick | Requested | Active | Committed | Narrative Synced |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
            for sw in &self.locale_switches {
                let _ = writeln!(
                    out,
                    "| {} | `{}` | `{}` | `{}` | `{}` |",
                    sw.tick,
                    sw.requested_locale,
                    sw.active_locale,
                    sw.committed,
                    sw.narrative_synced
                );
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## PIE Rollback Zero-Leak Checks");
        let _ = writeln!(out);
        if self.pie_participant_checks.is_empty() {
            let _ = writeln!(out, "_No PIE participants audited._");
        } else {
            let _ = writeln!(out, "| Participant | Mutated | Leaked | Pre-PIE BLAKE3 |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for (name, rec) in &self.pie_participant_checks {
                let _ = writeln!(
                    out,
                    "| `{name}` | `{}` | `{}` | `{}` |",
                    rec.mutated_during_pie, rec.leaked, rec.pre_pie_hash_hex
                );
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Violations ({})", self.violations.len());
        let _ = writeln!(out);
        if self.violations.is_empty() {
            let _ = writeln!(out, "_None._");
        } else {
            for violation in &self.violations {
                let _ = writeln!(out, "- {violation}");
            }
        }
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        self.to_markdown_into(&mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessGateError {
    GateFailed { report: Box<ReadinessReport> },
}

impl ReadinessGateError {
    #[must_use]
    pub fn report(&self) -> &ReadinessReport {
        match self {
            Self::GateFailed { report } => report,
        }
    }
}

impl fmt::Display for ReadinessGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GateFailed { report } => write!(
                f,
                "readiness gate failed for scenario `{}` with {} violation(s)",
                report.scenario_id,
                report.violations.len()
            ),
        }
    }
}

impl std::error::Error for ReadinessGateError {}

pub struct ReadinessGateRunner;

impl ReadinessGateRunner {
    #[must_use]
    pub fn execute(scenario: &ReadinessScenario) -> ReadinessReport {
        let run_a = execute_single_run(scenario);
        let mut stages = run_a.stages.clone();
        let mut violations = run_a.violations.clone();
        let mut dual_run_bit_exact = true;

        if scenario.verify_dual_run {
            let run_b = execute_single_run(scenario);
            let diff_violations = Self::compare_runs(&run_a, &run_b);
            let dual_ok = diff_violations.is_empty();
            dual_run_bit_exact = dual_ok;
            violations.extend(diff_violations);

            let mut metrics = BTreeMap::new();
            metrics.insert(
                String::from("run_a_aggregate_digest"),
                run_a.aggregate_digest_hex.clone(),
            );
            metrics.insert(
                String::from("run_b_aggregate_digest"),
                run_b.aggregate_digest_hex.clone(),
            );
            metrics.insert(String::from("bit_exact"), dual_ok.to_string());
            let stage_status = if dual_ok {
                ReadinessStageStatus::Passed
            } else {
                ReadinessStageStatus::Failed
            };
            let stage_digest = compute_stage_digest(
                ReadinessStage::DualRunConsistency,
                stage_status,
                &metrics,
                &[run_a.aggregate_digest_blake3, run_b.aggregate_digest_blake3],
            );
            stages.push(ReadinessStageRecord {
                stage: ReadinessStage::DualRunConsistency,
                status: stage_status,
                stage_digest_blake3: stage_digest,
                stage_digest_hex: hash_to_hex(&stage_digest),
                metrics,
            });
        } else {
            let mut metrics = BTreeMap::new();
            metrics.insert(String::from("dual_run_enabled"), String::from("false"));
            let stage_digest = compute_stage_digest(
                ReadinessStage::DualRunConsistency,
                ReadinessStageStatus::Skipped,
                &metrics,
                &[],
            );
            stages.push(ReadinessStageRecord {
                stage: ReadinessStage::DualRunConsistency,
                status: ReadinessStageStatus::Skipped,
                stage_digest_blake3: stage_digest,
                stage_digest_hex: hash_to_hex(&stage_digest),
                metrics,
            });
        }

        let aggregate_digest_blake3 =
            compute_aggregate_digest(&run_a.subsystem_fingerprints, &stages);
        let aggregate_digest_hex = hash_to_hex(&aggregate_digest_blake3);
        let has_error = violations
            .iter()
            .any(|v| v.severity == ReadinessViolationSeverity::Error);
        let verdict = if has_error {
            ReadinessVerdict::Failed
        } else {
            ReadinessVerdict::Passed
        };

        let mut report = ReadinessReport {
            schema_version: READINESS_GATE_SCHEMA_VERSION,
            scenario_id: scenario.scenario_id.clone(),
            verdict,
            dual_run_verified: scenario.verify_dual_run,
            dual_run_bit_exact,
            active_mods: run_a.active_mods,
            stages,
            subsystem_fingerprints: run_a.subsystem_fingerprints,
            subsystem_fingerprints_hex: run_a.subsystem_fingerprints_hex,
            pie_participant_checks: run_a.pie_participant_checks,
            locale_switches: run_a.locale_switches,
            violations,
            aggregate_digest_blake3,
            aggregate_digest_hex,
            report_digest_blake3: [0_u8; 32],
            report_digest_hex: String::new(),
        };
        let report_digest = compute_report_digest(&report);
        report.report_digest_blake3 = report_digest;
        report.report_digest_hex = hash_to_hex(&report_digest);
        report
    }

    pub fn verify(scenario: &ReadinessScenario) -> Result<ReadinessReport, ReadinessGateError> {
        let report = Self::execute(scenario);
        if report.is_passed() {
            Ok(report)
        } else {
            Err(ReadinessGateError::GateFailed {
                report: Box::new(report),
            })
        }
    }

    #[must_use]
    pub fn compare_runs(
        run_a: &ReadinessRunSnapshot,
        run_b: &ReadinessRunSnapshot,
    ) -> Vec<ReadinessViolation> {
        let mut violations = Vec::new();

        if run_a.aggregate_digest_blake3 != run_b.aggregate_digest_blake3 {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::DualRunConsistency,
                    ReadinessViolationCode::DualRunDeterminismDivergence,
                    "aggregate_digest_blake3",
                    "dual-run aggregate BLAKE3 digest diverged",
                )
                .with_expected_actual(&run_a.aggregate_digest_hex, &run_b.aggregate_digest_hex),
            );
        }

        let all_domains: BTreeSet<&str> = run_a
            .subsystem_fingerprints
            .keys()
            .chain(run_b.subsystem_fingerprints.keys())
            .map(String::as_str)
            .collect();
        for domain in all_domains {
            let hash_a = run_a.subsystem_fingerprints.get(domain);
            let hash_b = run_b.subsystem_fingerprints.get(domain);
            if hash_a != hash_b {
                let hex_a = hash_a.map_or_else(|| String::from("<missing>"), hash_to_hex);
                let hex_b = hash_b.map_or_else(|| String::from("<missing>"), hash_to_hex);
                violations.push(
                    ReadinessViolation::error(
                        ReadinessStage::DualRunConsistency,
                        ReadinessViolationCode::DualRunDeterminismDivergence,
                        format!("subsystem:{domain}"),
                        "dual-run subsystem BLAKE3 fingerprint diverged",
                    )
                    .with_expected_actual(hex_a, hex_b),
                );
            }
        }

        if run_a.stages.len() != run_b.stages.len() {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::DualRunConsistency,
                    ReadinessViolationCode::DualRunDeterminismDivergence,
                    "stages.len",
                    "dual-run stage count diverged",
                )
                .with_expected_actual(
                    run_a.stages.len().to_string(),
                    run_b.stages.len().to_string(),
                ),
            );
        } else {
            for (stage_a, stage_b) in run_a.stages.iter().zip(run_b.stages.iter()) {
                if stage_a.stage != stage_b.stage
                    || stage_a.status != stage_b.status
                    || stage_a.stage_digest_blake3 != stage_b.stage_digest_blake3
                {
                    violations.push(
                        ReadinessViolation::error(
                            ReadinessStage::DualRunConsistency,
                            ReadinessViolationCode::DualRunDeterminismDivergence,
                            format!("stage:{}", stage_a.stage.as_str()),
                            "dual-run stage digest or status diverged",
                        )
                        .with_expected_actual(
                            format!("{}:{}", stage_a.status.as_str(), stage_a.stage_digest_hex),
                            format!("{}:{}", stage_b.status.as_str(), stage_b.stage_digest_hex),
                        ),
                    );
                }
            }
        }

        if run_a.pie_participant_checks != run_b.pie_participant_checks {
            violations.push(ReadinessViolation::error(
                ReadinessStage::DualRunConsistency,
                ReadinessViolationCode::DualRunDeterminismDivergence,
                "pie_participant_checks",
                "dual-run PIE rollback participant audit diverged",
            ));
        }

        if run_a.locale_switches != run_b.locale_switches {
            violations.push(ReadinessViolation::error(
                ReadinessStage::DualRunConsistency,
                ReadinessViolationCode::DualRunDeterminismDivergence,
                "locale_switches",
                "dual-run locale hot-switch trace diverged",
            ));
        }

        violations
    }
}

fn execute_single_run(scenario: &ReadinessScenario) -> ReadinessRunSnapshot {
    let mut stages = Vec::new();
    let mut subsystem_fingerprints: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    let mut pie_participant_checks: BTreeMap<String, PieParticipantLeakRecord> = BTreeMap::new();
    let mut locale_switches: Vec<LocaleSwitchCheckRecord> = Vec::new();
    let mut active_mods: Vec<String> = Vec::new();
    let mut violations: Vec<ReadinessViolation> = Vec::new();

    if scenario.scenario_id.trim().is_empty() {
        violations.push(ReadinessViolation::error(
            ReadinessStage::ModStackLoad,
            ReadinessViolationCode::InvalidScenario,
            "scenario_id",
            "scenario_id must not be empty",
        ));
    }
    if scenario.initial_locale.trim().is_empty() {
        violations.push(ReadinessViolation::error(
            ReadinessStage::ModStackLoad,
            ReadinessViolationCode::InvalidScenario,
            "initial_locale",
            "initial_locale must not be empty",
        ));
    }

    if !violations.is_empty() {
        push_failed_or_skipped_stages(&mut stages, ReadinessStage::ModStackLoad);
        return finalize_run_snapshot(
            stages,
            subsystem_fingerprints,
            pie_participant_checks,
            locale_switches,
            active_mods,
            violations,
        );
    }

    let mod_bridge = match ModRuntimeBridge::initialize(scenario.mod_bootstrap.clone()) {
        Ok(bridge) => bridge,
        Err(err) => {
            violations.push(ReadinessViolation::error(
                ReadinessStage::ModStackLoad,
                ReadinessViolationCode::ModStackBootstrapFailed,
                "mod_runtime_bridge",
                err.to_string(),
            ));
            push_failed_or_skipped_stages(&mut stages, ReadinessStage::ModStackLoad);
            return finalize_run_snapshot(
                stages,
                subsystem_fingerprints,
                pie_participant_checks,
                locale_switches,
                active_mods,
                violations,
            );
        }
    };

    let pre_mod_fingerprint = mod_bridge.runtime_stack_fingerprint_blake3();
    active_mods = mod_bridge
        .active_state()
        .active_mod_ids()
        .into_iter()
        .map(|id| id.as_str().to_owned())
        .collect();
    subsystem_fingerprints.insert(
        String::from("mod_stack"),
        domain_wrap_digest("mod_stack", &pre_mod_fingerprint),
    );

    if let Some(expected_mods) = &scenario.mod_expectation.expected_active_mods
        && expected_mods != &active_mods
    {
        violations.push(
            ReadinessViolation::error(
                ReadinessStage::ModStackLoad,
                ReadinessViolationCode::ModStackExpectationMismatch,
                "active_mods",
                "active mod load order did not match expectation",
            )
            .with_expected_actual(expected_mods.join(","), active_mods.join(",")),
        );
    }

    let mod_overlays = scenario
        .mod_bootstrap
        .mods
        .iter()
        .filter_map(|entry| entry.i18n_overlay.clone())
        .collect();
    let i18n_spec = I18nHotReloadBootstrapSpec::from_active_mods(
        scenario.initial_locale.clone(),
        scenario.mod_bootstrap.base_i18n.clone(),
        mod_bridge.active_state().active_mods.clone(),
        mod_overlays,
    )
    .with_policy(scenario.i18n_policy.clone());

    let mut i18n_bridge = match I18nHotReloadBridge::initialize(i18n_spec) {
        Ok(bridge) => bridge,
        Err(err) => {
            violations.push(ReadinessViolation::error(
                ReadinessStage::ModStackLoad,
                ReadinessViolationCode::I18nBootstrapFailed,
                "i18n_hot_reload_bridge",
                err.to_string(),
            ));
            push_failed_or_skipped_stages(&mut stages, ReadinessStage::ModStackLoad);
            return finalize_run_snapshot(
                stages,
                subsystem_fingerprints,
                pie_participant_checks,
                locale_switches,
                active_mods,
                violations,
            );
        }
    };

    for (key, expected_val) in &scenario.mod_expectation.expected_i18n_values {
        match i18n_bridge.resolve_value(key) {
            Ok(Some(actual_val)) if &actual_val == expected_val => {}
            Ok(actual_opt) => {
                violations.push(
                    ReadinessViolation::error(
                        ReadinessStage::ModStackLoad,
                        ReadinessViolationCode::ModStackExpectationMismatch,
                        format!("i18n:{key}"),
                        "initial mod-overlaid i18n value mismatch",
                    )
                    .with_expected_actual(
                        expected_val,
                        actual_opt.unwrap_or_else(|| String::from("<missing>")),
                    ),
                );
            }
            Err(err) => {
                violations.push(ReadinessViolation::error(
                    ReadinessStage::ModStackLoad,
                    ReadinessViolationCode::ModStackExpectationMismatch,
                    format!("i18n:{key}"),
                    err.to_string(),
                ));
            }
        }
    }

    let mod_stage_failed = violations
        .iter()
        .any(|v| v.stage == ReadinessStage::ModStackLoad);
    let mut mod_metrics = BTreeMap::new();
    mod_metrics.insert(
        String::from("active_mod_count"),
        active_mods.len().to_string(),
    );
    mod_metrics.insert(
        String::from("runtime_stack_fingerprint_hex"),
        hash_to_hex(&pre_mod_fingerprint),
    );
    mod_metrics.insert(
        String::from("initial_locale"),
        i18n_bridge.active_locale().to_owned(),
    );
    let mod_stage_status = if mod_stage_failed {
        ReadinessStageStatus::Failed
    } else {
        ReadinessStageStatus::Passed
    };
    let mod_stage_digest = compute_stage_digest(
        ReadinessStage::ModStackLoad,
        mod_stage_status,
        &mod_metrics,
        &[pre_mod_fingerprint, i18n_bridge.state_digest_blake3()],
    );
    stages.push(ReadinessStageRecord {
        stage: ReadinessStage::ModStackLoad,
        status: mod_stage_status,
        stage_digest_blake3: mod_stage_digest,
        stage_digest_hex: hash_to_hex(&mod_stage_digest),
        metrics: mod_metrics,
    });

    let variant_catalog = match &scenario.variant_catalog {
        Some(catalog) => catalog.clone(),
        None => match I18nAssetVariantCatalog::builder()
            .with_default_locale(i18n_bridge.default_locale())
            .build()
        {
            Ok(catalog) => catalog,
            Err(err) => {
                violations.push(ReadinessViolation::error(
                    ReadinessStage::NarrativeAdvance,
                    ReadinessViolationCode::NarrativeBootstrapFailed,
                    "variant_catalog",
                    err.to_string(),
                ));
                push_failed_or_skipped_stages(&mut stages, ReadinessStage::NarrativeAdvance);
                return finalize_run_snapshot(
                    stages,
                    subsystem_fingerprints,
                    pie_participant_checks,
                    locale_switches,
                    active_mods,
                    violations,
                );
            }
        },
    };

    let mut narrative_bridge = match NarrativeRuntimeBridge::new(
        i18n_bridge.active_locale(),
        i18n_bridge.snapshot().clone(),
        variant_catalog,
        scenario.narrative_policy.clone(),
    ) {
        Ok(bridge) => bridge,
        Err(err) => {
            violations.push(ReadinessViolation::error(
                ReadinessStage::NarrativeAdvance,
                ReadinessViolationCode::NarrativeBootstrapFailed,
                "narrative_runtime_bridge",
                err.to_string(),
            ));
            push_failed_or_skipped_stages(&mut stages, ReadinessStage::NarrativeAdvance);
            return finalize_run_snapshot(
                stages,
                subsystem_fingerprints,
                pie_participant_checks,
                locale_switches,
                active_mods,
                violations,
            );
        }
    };

    let mut engine_pie = EnginePieParticipants::new_headless(scenario.rng_seed);
    let timeline_cfg =
        TimelineConfig::new(1, 64, 16 * 1024 * 1024, EvictionPolicy::RingOldest, true);
    let mut time_machine = match PieTimeMachineAdapter::new(1, timeline_cfg) {
        Ok(adapter) => adapter,
        Err(err) => {
            violations.push(ReadinessViolation::error(
                ReadinessStage::NarrativeAdvance,
                ReadinessViolationCode::TimeMachineError,
                "pie_time_machine_adapter",
                err.to_string(),
            ));
            push_failed_or_skipped_stages(&mut stages, ReadinessStage::NarrativeAdvance);
            return finalize_run_snapshot(
                stages,
                subsystem_fingerprints,
                pie_participant_checks,
                locale_switches,
                active_mods,
                violations,
            );
        }
    };

    let mut pre_pie_hashes: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    for participant in engine_pie.all_participants_mut() {
        pre_pie_hashes.insert(
            participant.participant_name().to_owned(),
            participant.state_hash(),
        );
    }
    let pre_narrative_hash = narrative_bridge.state_hash();
    let pre_narrative_locale = narrative_bridge.active_locale().to_owned();
    pre_pie_hashes.insert(
        narrative_bridge.participant_name().to_owned(),
        pre_narrative_hash,
    );

    if let Err(err) = time_machine.capture_engine_keyframe(scenario.baseline_tick, &mut engine_pie)
    {
        violations.push(ReadinessViolation::error(
            ReadinessStage::NarrativeAdvance,
            ReadinessViolationCode::TimeMachineError,
            "capture_engine_keyframe",
            err.to_string(),
        ));
    }
    let baseline_world_hash = time_machine
        .timeline()
        .keyframe_at(scenario.baseline_tick)
        .map(|kf| kf.world_hash);

    for participant in engine_pie.all_participants_mut() {
        participant.capture_pie_snapshot();
    }
    if let Err(err) = narrative_bridge.enter_pie_session() {
        violations.push(ReadinessViolation::error(
            ReadinessStage::NarrativeAdvance,
            ReadinessViolationCode::PieSessionFailed,
            "narrative_enter_pie_session",
            err.to_string(),
        ));
    }

    let mut current_tick = scenario.baseline_tick;
    let mut narrative_steps_executed: u64 = 0;

    if let Err(err) = narrative_bridge.start_session(
        scenario.narrative_start_tick,
        scenario.narrative_graph.clone(),
    ) {
        violations.push(ReadinessViolation::error(
            ReadinessStage::NarrativeAdvance,
            ReadinessViolationCode::NarrativeSessionFailed,
            "start_session",
            err.to_string(),
        ));
    } else {
        narrative_steps_executed = narrative_steps_executed.saturating_add(1);
        current_tick = advance_engine_pie_tick(
            &mut engine_pie,
            &mut time_machine,
            current_tick,
            scenario.narrative_start_tick,
            &mut violations,
            ReadinessStage::NarrativeAdvance,
        );
    }

    for action in &scenario.narrative_actions {
        let action_tick = action.tick();
        match action {
            ReadinessNarrativeAction::SelectChoice { tick, choice_id } => {
                if let Err(err) = narrative_bridge.select_choice(*tick, choice_id) {
                    violations.push(ReadinessViolation::error(
                        ReadinessStage::NarrativeAdvance,
                        ReadinessViolationCode::NarrativeSessionFailed,
                        format!("select_choice:{choice_id}"),
                        err.to_string(),
                    ));
                } else {
                    narrative_steps_executed = narrative_steps_executed.saturating_add(1);
                }
            }
            ReadinessNarrativeAction::AdvanceLinear { tick } => {
                if let Err(err) = narrative_bridge.advance_linear(*tick) {
                    violations.push(ReadinessViolation::error(
                        ReadinessStage::NarrativeAdvance,
                        ReadinessViolationCode::NarrativeSessionFailed,
                        "advance_linear",
                        err.to_string(),
                    ));
                } else {
                    narrative_steps_executed = narrative_steps_executed.saturating_add(1);
                }
            }
            ReadinessNarrativeAction::SetQuestTag { tick, tag } => {
                narrative_bridge.set_quest_tag(*tick, tag.clone());
                narrative_steps_executed = narrative_steps_executed.saturating_add(1);
            }
            ReadinessNarrativeAction::RemoveQuestTag { tick, tag } => {
                let _ = narrative_bridge.remove_quest_tag(*tick, tag);
                narrative_steps_executed = narrative_steps_executed.saturating_add(1);
            }
        }
        current_tick = advance_engine_pie_tick(
            &mut engine_pie,
            &mut time_machine,
            current_tick,
            action_tick,
            &mut violations,
            ReadinessStage::NarrativeAdvance,
        );
    }

    verify_narrative_expectations(
        &narrative_bridge,
        &scenario.narrative_expectation,
        &mut violations,
    );

    let narrative_stage_digest_raw = narrative_bridge.state_digest_blake3();
    let narrative_stage_failed = violations
        .iter()
        .any(|v| v.stage == ReadinessStage::NarrativeAdvance);
    let mut narrative_metrics = BTreeMap::new();
    narrative_metrics.insert(
        String::from("steps_executed"),
        narrative_steps_executed.to_string(),
    );
    narrative_metrics.insert(
        String::from("session_status"),
        narrative_bridge.session_status().as_str().to_owned(),
    );
    narrative_metrics.insert(
        String::from("current_node_id"),
        narrative_bridge
            .current_node_id()
            .unwrap_or("<none>")
            .to_owned(),
    );
    narrative_metrics.insert(
        String::from("quest_tag_count"),
        narrative_bridge.quest_tags().len().to_string(),
    );
    let narrative_stage_status = if narrative_stage_failed {
        ReadinessStageStatus::Failed
    } else {
        ReadinessStageStatus::Passed
    };
    let narrative_stage_digest = compute_stage_digest(
        ReadinessStage::NarrativeAdvance,
        narrative_stage_status,
        &narrative_metrics,
        &[narrative_stage_digest_raw],
    );
    stages.push(ReadinessStageRecord {
        stage: ReadinessStage::NarrativeAdvance,
        status: narrative_stage_status,
        stage_digest_blake3: narrative_stage_digest,
        stage_digest_hex: hash_to_hex(&narrative_stage_digest),
        metrics: narrative_metrics,
    });

    for switch_step in &scenario.locale_switches {
        let i18n_outcome = i18n_bridge.switch_locale_with_pack_requirement(
            switch_step.tick,
            &switch_step.target_locale,
            switch_step.require_exact_pack,
        );
        let committed = i18n_outcome.is_committed();
        let mut narrative_synced = false;

        if !committed {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::LocaleHotSwitch,
                    ReadinessViolationCode::LocaleSwitchRolledBack,
                    format!("locale:{}", switch_step.target_locale),
                    format!(
                        "i18n locale switch rolled back ({})",
                        i18n_outcome.rollback_reason.as_str()
                    ),
                )
                .with_expected_actual(&switch_step.target_locale, &i18n_outcome.active_locale),
            );
        } else {
            match narrative_bridge.switch_locale(switch_step.tick, &i18n_outcome.active_locale) {
                Ok(projection_opt) => {
                    narrative_synced =
                        narrative_bridge.active_locale() == i18n_bridge.active_locale();
                    if !narrative_synced {
                        violations.push(
                            ReadinessViolation::error(
                                ReadinessStage::LocaleHotSwitch,
                                ReadinessViolationCode::LocaleSwitchDivergence,
                                format!("locale:{}", switch_step.target_locale),
                                "narrative active_locale diverged from i18n active_locale",
                            )
                            .with_expected_actual(
                                i18n_bridge.active_locale(),
                                narrative_bridge.active_locale(),
                            ),
                        );
                    }
                    verify_locale_switch_expectations(
                        switch_step,
                        &i18n_bridge,
                        projection_opt.as_ref(),
                        &mut violations,
                    );
                }
                Err(err) => {
                    violations.push(ReadinessViolation::error(
                        ReadinessStage::LocaleHotSwitch,
                        ReadinessViolationCode::LocaleSwitchDivergence,
                        format!("narrative_switch_locale:{}", switch_step.target_locale),
                        err.to_string(),
                    ));
                }
            }
        }

        current_tick = advance_engine_pie_tick(
            &mut engine_pie,
            &mut time_machine,
            current_tick,
            switch_step.tick,
            &mut violations,
            ReadinessStage::LocaleHotSwitch,
        );

        locale_switches.push(LocaleSwitchCheckRecord {
            tick: switch_step.tick,
            requested_locale: switch_step.target_locale.clone(),
            active_locale: i18n_bridge.active_locale().to_owned(),
            committed,
            narrative_synced,
            i18n_digest_hex: i18n_bridge.state_digest_hex(),
            narrative_digest_hex: narrative_bridge.state_digest_hex(),
        });
    }

    subsystem_fingerprints.insert(
        String::from("i18n_runtime"),
        domain_wrap_digest("i18n_runtime", &i18n_bridge.state_digest_blake3()),
    );
    subsystem_fingerprints.insert(
        String::from("narrative_runtime"),
        domain_wrap_digest("narrative_runtime", &narrative_bridge.state_digest_blake3()),
    );

    let locale_stage_failed = violations
        .iter()
        .any(|v| v.stage == ReadinessStage::LocaleHotSwitch);
    let mut locale_metrics = BTreeMap::new();
    locale_metrics.insert(
        String::from("switch_count"),
        locale_switches.len().to_string(),
    );
    locale_metrics.insert(
        String::from("final_active_locale"),
        i18n_bridge.active_locale().to_owned(),
    );
    locale_metrics.insert(
        String::from("i18n_generation"),
        i18n_bridge.generation().to_string(),
    );
    let locale_stage_status = if locale_stage_failed {
        ReadinessStageStatus::Failed
    } else {
        ReadinessStageStatus::Passed
    };
    let locale_stage_digest = compute_stage_digest(
        ReadinessStage::LocaleHotSwitch,
        locale_stage_status,
        &locale_metrics,
        &[
            i18n_bridge.state_digest_blake3(),
            narrative_bridge.state_digest_blake3(),
        ],
    );
    stages.push(ReadinessStageRecord {
        stage: ReadinessStage::LocaleHotSwitch,
        status: locale_stage_status,
        stage_digest_blake3: locale_stage_digest,
        stage_digest_hex: hash_to_hex(&locale_stage_digest),
        metrics: locale_metrics,
    });

    let mut mutated_flags: BTreeMap<String, bool> = BTreeMap::new();
    for participant in engine_pie.all_participants_mut() {
        let name = participant.participant_name();
        let mutated = pre_pie_hashes
            .get(name)
            .is_some_and(|pre| *pre != participant.state_hash());
        mutated_flags.insert(name.to_owned(), mutated);
    }
    mutated_flags.insert(
        narrative_bridge.participant_name().to_owned(),
        narrative_bridge.state_hash() != pre_narrative_hash,
    );

    for participant in engine_pie.all_participants_mut() {
        participant.reset_pie_state();
        participant.restore_pie_snapshot();
    }

    match narrative_bridge.exit_pie_session() {
        Ok(post_digest) => {
            if post_digest != pre_narrative_hash {
                violations.push(
                    ReadinessViolation::error(
                        ReadinessStage::PieRollbackZeroLeak,
                        ReadinessViolationCode::PieRollbackLeak,
                        narrative_bridge.participant_name(),
                        "narrative participant state digest leaked after PIE exit",
                    )
                    .with_expected_actual(
                        hash_to_hex(&pre_narrative_hash),
                        hash_to_hex(&post_digest),
                    ),
                );
            }
            if narrative_bridge.active_locale() != pre_narrative_locale {
                violations.push(
                    ReadinessViolation::error(
                        ReadinessStage::PieRollbackZeroLeak,
                        ReadinessViolationCode::PieRollbackLeak,
                        "narrative.active_locale",
                        "narrative active locale leaked after PIE exit",
                    )
                    .with_expected_actual(&pre_narrative_locale, narrative_bridge.active_locale()),
                );
            }
        }
        Err(err) => {
            violations.push(ReadinessViolation::error(
                ReadinessStage::PieRollbackZeroLeak,
                ReadinessViolationCode::PieSessionFailed,
                "narrative_exit_pie_session",
                err.to_string(),
            ));
        }
    }

    if !engine_pie.all_transient_states_clean() {
        violations.push(ReadinessViolation::error(
            ReadinessStage::PieRollbackZeroLeak,
            ReadinessViolationCode::PieTransientStateDirty,
            "engine_pie.transient_states",
            "transient PIE queues or dirty sets were not clean after rollback",
        ));
    }

    let restored_world_hash =
        match time_machine.restore_engine_keyframe(scenario.baseline_tick, &mut engine_pie) {
            Ok(restored) => {
                if let Some(expected_world) = baseline_world_hash
                    && restored.world_hash != expected_world.world_hash
                {
                    violations.push(
                        ReadinessViolation::error(
                            ReadinessStage::PieRollbackZeroLeak,
                            ReadinessViolationCode::PieRollbackLeak,
                            "time_machine.world_hash",
                            "time-machine restored world hash diverged from baseline keyframe",
                        )
                        .with_expected_actual(
                            hash_to_hex(&expected_world.world_hash),
                            hash_to_hex(&restored.world_hash),
                        ),
                    );
                }
                restored.world_hash
            }
            Err(err) => {
                violations.push(ReadinessViolation::error(
                    ReadinessStage::PieRollbackZeroLeak,
                    ReadinessViolationCode::TimeMachineError,
                    "restore_engine_keyframe",
                    err.to_string(),
                ));
                [0_u8; 32]
            }
        };

    let mut post_pie_hasher = Blake3Hasher::new();
    post_pie_hasher.write_bytes(READINESS_GATE_SUBSYSTEM_DIGEST_DOMAIN);
    post_pie_hasher.write_str("pie_engine");

    for participant in engine_pie.all_participants_mut() {
        let name = participant.participant_name().to_owned();
        let post_hash = participant.state_hash();
        post_pie_hasher.write_str(&name);
        post_pie_hasher.write_bytes(&post_hash);

        let pre_hash = pre_pie_hashes.get(&name).copied().unwrap_or([0_u8; 32]);
        let leaked = pre_hash != post_hash;
        if leaked {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::PieRollbackZeroLeak,
                    ReadinessViolationCode::PieRollbackLeak,
                    name.clone(),
                    "engine PIE participant state leaked after rollback",
                )
                .with_expected_actual(hash_to_hex(&pre_hash), hash_to_hex(&post_hash)),
            );
        }
        pie_participant_checks.insert(
            name.clone(),
            PieParticipantLeakRecord {
                participant_name: name.clone(),
                pre_pie_hash_hex: hash_to_hex(&pre_hash),
                post_pie_hash_hex: hash_to_hex(&post_hash),
                mutated_during_pie: mutated_flags.get(&name).copied().unwrap_or(false),
                leaked,
            },
        );
    }

    let narrative_name = narrative_bridge.participant_name().to_owned();
    let narrative_post_hash = narrative_bridge.state_hash();
    pie_participant_checks.insert(
        narrative_name.clone(),
        PieParticipantLeakRecord {
            participant_name: narrative_name.clone(),
            pre_pie_hash_hex: hash_to_hex(&pre_narrative_hash),
            post_pie_hash_hex: hash_to_hex(&narrative_post_hash),
            mutated_during_pie: mutated_flags.get(&narrative_name).copied().unwrap_or(false),
            leaked: narrative_post_hash != pre_narrative_hash,
        },
    );

    let post_mod_fingerprint = mod_bridge.runtime_stack_fingerprint_blake3();
    if post_mod_fingerprint != pre_mod_fingerprint {
        violations.push(
            ReadinessViolation::error(
                ReadinessStage::PieRollbackZeroLeak,
                ReadinessViolationCode::PieRollbackLeak,
                "mod_stack_fingerprint",
                "mod runtime stack fingerprint drifted during PIE lifecycle",
            )
            .with_expected_actual(
                hash_to_hex(&pre_mod_fingerprint),
                hash_to_hex(&post_mod_fingerprint),
            ),
        );
    }

    let pie_engine_digest = post_pie_hasher.finalize();
    subsystem_fingerprints.insert(String::from("pie_engine"), pie_engine_digest);
    subsystem_fingerprints.insert(
        String::from("pie_time_machine"),
        domain_wrap_digest("pie_time_machine", &restored_world_hash),
    );

    let pie_stage_failed = violations
        .iter()
        .any(|v| v.stage == ReadinessStage::PieRollbackZeroLeak);
    let leaked_count = pie_participant_checks
        .values()
        .filter(|rec| rec.leaked)
        .count();
    let mut pie_metrics = BTreeMap::new();
    pie_metrics.insert(
        String::from("participants_audited"),
        pie_participant_checks.len().to_string(),
    );
    pie_metrics.insert(String::from("leaked_count"), leaked_count.to_string());
    pie_metrics.insert(
        String::from("restored_world_hash_hex"),
        hash_to_hex(&restored_world_hash),
    );
    let pie_stage_status = if pie_stage_failed {
        ReadinessStageStatus::Failed
    } else {
        ReadinessStageStatus::Passed
    };
    let pie_stage_digest = compute_stage_digest(
        ReadinessStage::PieRollbackZeroLeak,
        pie_stage_status,
        &pie_metrics,
        &[pie_engine_digest, restored_world_hash, narrative_post_hash],
    );
    stages.push(ReadinessStageRecord {
        stage: ReadinessStage::PieRollbackZeroLeak,
        status: pie_stage_status,
        stage_digest_blake3: pie_stage_digest,
        stage_digest_hex: hash_to_hex(&pie_stage_digest),
        metrics: pie_metrics,
    });

    finalize_run_snapshot(
        stages,
        subsystem_fingerprints,
        pie_participant_checks,
        locale_switches,
        active_mods,
        violations,
    )
}

fn advance_engine_pie_tick(
    engine_pie: &mut EnginePieParticipants,
    time_machine: &mut PieTimeMachineAdapter,
    current_tick: u64,
    requested_tick: u64,
    violations: &mut Vec<ReadinessViolation>,
    stage: ReadinessStage,
) -> u64 {
    let next_tick = requested_tick.max(current_tick.saturating_add(1));
    let _ = engine_pie.core_runtime.rng_mut().next_u64();
    engine_pie.core_runtime.clock_mut().advance_one_fixed_step();
    if let Err(err) = time_machine.record_engine_tick(next_tick, engine_pie) {
        violations.push(ReadinessViolation::error(
            stage,
            ReadinessViolationCode::TimeMachineError,
            format!("record_engine_tick:{next_tick}"),
            err.to_string(),
        ));
    }
    next_tick
}

fn verify_narrative_expectations(
    narrative_bridge: &NarrativeRuntimeBridge,
    expectation: &ReadinessNarrativeExpectation,
    violations: &mut Vec<ReadinessViolation>,
) {
    if let Some(expected_node) = &expectation.expected_node_id {
        let actual = narrative_bridge.current_node_id().unwrap_or("<none>");
        if actual != expected_node {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::NarrativeAdvance,
                    ReadinessViolationCode::NarrativeExpectationMismatch,
                    "current_node_id",
                    "narrative current node did not match expectation",
                )
                .with_expected_actual(expected_node, actual),
            );
        }
    }
    if let Some(expected_status) = expectation.expected_session_status
        && narrative_bridge.session_status() != expected_status
    {
        violations.push(
            ReadinessViolation::error(
                ReadinessStage::NarrativeAdvance,
                ReadinessViolationCode::NarrativeExpectationMismatch,
                "session_status",
                "narrative session status did not match expectation",
            )
            .with_expected_actual(
                expected_status.as_str(),
                narrative_bridge.session_status().as_str(),
            ),
        );
    }
    for required_tag in &expectation.required_quest_tags {
        if !narrative_bridge.has_quest_tag(required_tag) {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::NarrativeAdvance,
                    ReadinessViolationCode::NarrativeExpectationMismatch,
                    format!("quest_tag:{required_tag}"),
                    "required quest tag missing after narrative advance",
                )
                .with_expected_actual("present", "absent"),
            );
        }
    }
    for forbidden_tag in &expectation.forbidden_quest_tags {
        if narrative_bridge.has_quest_tag(forbidden_tag) {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::NarrativeAdvance,
                    ReadinessViolationCode::NarrativeExpectationMismatch,
                    format!("quest_tag:{forbidden_tag}"),
                    "forbidden quest tag present after narrative advance",
                )
                .with_expected_actual("absent", "present"),
            );
        }
    }
}

fn verify_locale_switch_expectations(
    step: &ReadinessLocaleSwitchStep,
    i18n_bridge: &I18nHotReloadBridge,
    projection: Option<&NarrativeNodeProjection>,
    violations: &mut Vec<ReadinessViolation>,
) {
    for (key, expected_val) in &step.expected_i18n_values {
        match i18n_bridge.resolve_value(key) {
            Ok(Some(actual_val)) if &actual_val == expected_val => {}
            Ok(actual_opt) => {
                violations.push(
                    ReadinessViolation::error(
                        ReadinessStage::LocaleHotSwitch,
                        ReadinessViolationCode::LocaleExpectationMismatch,
                        format!("i18n:{}:{key}", step.target_locale),
                        "resolved i18n value mismatch after locale hot-switch",
                    )
                    .with_expected_actual(
                        expected_val,
                        actual_opt.unwrap_or_else(|| String::from("<missing>")),
                    ),
                );
            }
            Err(err) => {
                violations.push(ReadinessViolation::error(
                    ReadinessStage::LocaleHotSwitch,
                    ReadinessViolationCode::LocaleExpectationMismatch,
                    format!("i18n:{}:{key}", step.target_locale),
                    err.to_string(),
                ));
            }
        }
    }

    if let Some(expected_body) = &step.expected_narrative_body {
        let actual_body = projection.map_or("<no_active_projection>", |p| p.body.text.as_str());
        if actual_body != expected_body {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::LocaleHotSwitch,
                    ReadinessViolationCode::LocaleExpectationMismatch,
                    format!("narrative.body:{}", step.target_locale),
                    "narrative body text mismatch after locale hot-switch",
                )
                .with_expected_actual(expected_body, actual_body),
            );
        }
    }

    if let Some(expected_speaker) = &step.expected_narrative_speaker {
        let actual_speaker =
            projection.map_or("<no_active_projection>", |p| p.speaker_name.text.as_str());
        if actual_speaker != expected_speaker {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::LocaleHotSwitch,
                    ReadinessViolationCode::LocaleExpectationMismatch,
                    format!("narrative.speaker:{}", step.target_locale),
                    "narrative speaker name mismatch after locale hot-switch",
                )
                .with_expected_actual(expected_speaker, actual_speaker),
            );
        }
    }

    for (slot_name, expected_path) in &step.expected_variant_paths {
        let actual_path = projection
            .and_then(|p| {
                p.asset_variants
                    .iter()
                    .find(|v| v.slot_name == *slot_name)
                    .and_then(|v| v.variant_path.as_deref())
            })
            .unwrap_or("<missing>");
        if actual_path != expected_path {
            violations.push(
                ReadinessViolation::error(
                    ReadinessStage::LocaleHotSwitch,
                    ReadinessViolationCode::LocaleExpectationMismatch,
                    format!("narrative.variant:{}:{slot_name}", step.target_locale),
                    "narrative asset variant path mismatch after locale hot-switch",
                )
                .with_expected_actual(expected_path, actual_path),
            );
        }
    }
}

fn push_failed_or_skipped_stages(
    stages: &mut Vec<ReadinessStageRecord>,
    failed_stage: ReadinessStage,
) {
    let ordered = [
        ReadinessStage::ModStackLoad,
        ReadinessStage::NarrativeAdvance,
        ReadinessStage::LocaleHotSwitch,
        ReadinessStage::PieRollbackZeroLeak,
    ];
    for stage in ordered {
        if stages.iter().any(|existing| existing.stage == stage) {
            continue;
        }
        let status = if stage == failed_stage {
            ReadinessStageStatus::Failed
        } else {
            ReadinessStageStatus::Skipped
        };
        let metrics = BTreeMap::new();
        let digest = compute_stage_digest(stage, status, &metrics, &[]);
        stages.push(ReadinessStageRecord {
            stage,
            status,
            stage_digest_blake3: digest,
            stage_digest_hex: hash_to_hex(&digest),
            metrics,
        });
    }
}

fn finalize_run_snapshot(
    stages: Vec<ReadinessStageRecord>,
    subsystem_fingerprints: BTreeMap<String, [u8; 32]>,
    pie_participant_checks: BTreeMap<String, PieParticipantLeakRecord>,
    locale_switches: Vec<LocaleSwitchCheckRecord>,
    active_mods: Vec<String>,
    violations: Vec<ReadinessViolation>,
) -> ReadinessRunSnapshot {
    let subsystem_fingerprints_hex = subsystem_fingerprints
        .iter()
        .map(|(k, v)| (k.clone(), hash_to_hex(v)))
        .collect();
    let aggregate_digest_blake3 = compute_aggregate_digest(&subsystem_fingerprints, &stages);
    let aggregate_digest_hex = hash_to_hex(&aggregate_digest_blake3);
    ReadinessRunSnapshot {
        stages,
        subsystem_fingerprints,
        subsystem_fingerprints_hex,
        pie_participant_checks,
        locale_switches,
        active_mods,
        aggregate_digest_blake3,
        aggregate_digest_hex,
        violations,
    }
}

fn domain_wrap_digest(domain: &str, raw_digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(READINESS_GATE_SUBSYSTEM_DIGEST_DOMAIN);
    hasher.write_str(domain);
    hasher.write_bytes(raw_digest);
    hasher.finalize()
}

fn compute_stage_digest(
    stage: ReadinessStage,
    status: ReadinessStageStatus,
    metrics: &BTreeMap<String, String>,
    digests: &[[u8; 32]],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(READINESS_GATE_STAGE_DIGEST_DOMAIN);
    hasher.write_str(stage.as_str());
    hasher.write_str(status.as_str());
    hasher.write_u64(metrics.len() as u64);
    for (k, v) in metrics {
        hasher.write_str(k);
        hasher.write_str(v);
    }
    hasher.write_u64(digests.len() as u64);
    for digest in digests {
        hasher.write_bytes(digest);
    }
    hasher.finalize()
}

fn compute_aggregate_digest(
    subsystem_fingerprints: &BTreeMap<String, [u8; 32]>,
    stages: &[ReadinessStageRecord],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(READINESS_GATE_AGGREGATE_DIGEST_DOMAIN);
    hasher.write_u64(subsystem_fingerprints.len() as u64);
    for (domain, digest) in subsystem_fingerprints {
        hasher.write_str(domain);
        hasher.write_bytes(digest);
    }
    hasher.write_u64(stages.len() as u64);
    for stage in stages {
        hasher.write_str(stage.stage.as_str());
        hasher.write_str(stage.status.as_str());
        hasher.write_bytes(&stage.stage_digest_blake3);
    }
    hasher.finalize()
}

fn compute_report_digest(report: &ReadinessReport) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(READINESS_GATE_REPORT_DIGEST_DOMAIN);
    hasher.write_u32(report.schema_version);
    hasher.write_str(&report.scenario_id);
    hasher.write_str(report.verdict.as_str());
    hasher.write_bool(report.dual_run_verified);
    hasher.write_bool(report.dual_run_bit_exact);
    hasher.write_bytes(&report.aggregate_digest_blake3);
    hasher.write_u64(report.active_mods.len() as u64);
    for mod_id in &report.active_mods {
        hasher.write_str(mod_id);
    }
    hasher.write_u64(report.pie_participant_checks.len() as u64);
    for (name, rec) in &report.pie_participant_checks {
        hasher.write_str(name);
        hasher.write_str(&rec.pre_pie_hash_hex);
        hasher.write_str(&rec.post_pie_hash_hex);
        hasher.write_bool(rec.mutated_during_pie);
        hasher.write_bool(rec.leaked);
    }
    hasher.write_u64(report.locale_switches.len() as u64);
    for sw in &report.locale_switches {
        hasher.write_u64(sw.tick);
        hasher.write_str(&sw.requested_locale);
        hasher.write_str(&sw.active_locale);
        hasher.write_bool(sw.committed);
        hasher.write_bool(sw.narrative_synced);
        hasher.write_str(&sw.i18n_digest_hex);
        hasher.write_str(&sw.narrative_digest_hex);
    }
    hasher.write_u64(report.violations.len() as u64);
    for v in &report.violations {
        hasher.write_str(v.stage.as_str());
        hasher.write_str(v.code.as_str());
        hasher.write_str(v.severity.as_str());
        hasher.write_str(&v.subject);
        hasher.write_str(&v.message);
        write_opt_str(&mut hasher, v.expected.as_deref());
        write_opt_str(&mut hasher, v.actual.as_deref());
    }
    hasher.finalize()
}

fn write_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(text) => {
            hasher.write_bool(true);
            hasher.write_str(text);
        }
        None => hasher.write_bool(false),
    }
}

struct JsonWriter<'a> {
    out: &'a mut String,
    pretty: bool,
    indent: usize,
}

impl<'a> JsonWriter<'a> {
    const fn new(out: &'a mut String, pretty: bool) -> Self {
        Self {
            out,
            pretty,
            indent: 0,
        }
    }

    fn write_indent(&mut self) {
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

    fn end_object(&mut self, non_empty: bool) {
        self.indent = self.indent.saturating_sub(1);
        if self.pretty && non_empty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push('}');
    }

    fn begin_array(&mut self) {
        self.out.push('[');
        self.indent += 1;
    }

    fn end_array(&mut self, non_empty: bool) {
        self.indent = self.indent.saturating_sub(1);
        if self.pretty && non_empty {
            self.out.push('\n');
            self.write_indent();
        }
        self.out.push(']');
    }

    fn field(&mut self, first: &mut bool, name: &str) {
        if !*first {
            self.out.push(',');
        }
        *first = false;
        if self.pretty {
            self.out.push('\n');
            self.write_indent();
        }
        self.write_str(name);
        if self.pretty {
            self.out.push_str(": ");
        } else {
            self.out.push(':');
        }
    }

    fn array_item(&mut self, first: bool) {
        if !first {
            self.out.push(',');
        }
        if self.pretty {
            self.out.push('\n');
            self.write_indent();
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
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(s) => self.write_str(s),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }
}
