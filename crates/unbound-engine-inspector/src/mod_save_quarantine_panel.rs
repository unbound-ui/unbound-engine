//! Deterministic save-slot Mod compatibility and quarantine policy inspection panel.
//!
//! Aggregates per-slot Mod compatibility verdicts, quarantine hazard attributions
//! (missing Mods, protected missing Mods, version downgrades, manifest/VFS hash drift,
//! extra Mods, version upgrades, and corrupted envelopes), and side-by-side policy mode
//! comparison previews (`StrictBlock`, `SoftDegradeMissing`, `QuarantineReadOnly`) into
//! a strongly-typed, read-only snapshot with deterministic filtering, domain-separated
//! `blake3` state digests, canonical LF JSON serialization (including reusable-buffer
//! interfaces), and dual-snapshot diffing.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::InspectorError;
use crate::protocol::deserialize_json;

/// Schema version for serialized [`ModSaveQuarantinePanelSnapshot`] documents.
pub const MOD_SAVE_QUARANTINE_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`ModSaveQuarantinePanelSnapshot`] `blake3` state digests.
pub const MOD_SAVE_QUARANTINE_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-save-quarantine-panel:v1\0";

/// Policy mode evaluated for save-slot Mod compatibility enforcement.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModSavePolicyModeView {
    /// Block and quarantine any save slot with Mod mismatches.
    #[default]
    StrictBlock,
    /// Allow soft-degraded read-write loading when only non-protected Mods are missing.
    SoftDegradeMissing,
    /// Open mismatched save slots in read-only quarantine mode without allowing overwrites.
    QuarantineReadOnly,
}

impl ModSavePolicyModeView {
    /// All supported policy modes in canonical deterministic order.
    pub const ALL: [Self; 3] = [
        Self::StrictBlock,
        Self::SoftDegradeMissing,
        Self::QuarantineReadOnly,
    ];

    /// Returns the canonical snake_case label for this policy mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictBlock => "strict_block",
            Self::SoftDegradeMissing => "soft_degrade_missing",
            Self::QuarantineReadOnly => "quarantine_read_only",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::StrictBlock => 0,
            Self::SoftDegradeMissing => 1,
            Self::QuarantineReadOnly => 2,
        }
    }
}

/// Effective open decision for a save slot under a specific policy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSaveOpenDecisionView {
    /// Slot is fully compatible and openable in read-write mode.
    AllowReadWrite,
    /// Slot is openable in soft-degraded read-write mode with missing non-protected Mods.
    AllowSoftDegraded,
    /// Slot is quarantined and openable only in read-only inspection mode.
    OpenQuarantineReadOnly,
    /// Slot is blocked from opening and placed in quarantine.
    BlockAndQuarantine,
}

impl ModSaveOpenDecisionView {
    /// Returns the canonical snake_case label for this open decision.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowReadWrite => "allow_read_write",
            Self::AllowSoftDegraded => "allow_soft_degraded",
            Self::OpenQuarantineReadOnly => "open_quarantine_read_only",
            Self::BlockAndQuarantine => "block_and_quarantine",
        }
    }

    /// Returns `true` when the slot can still be opened (read-write or read-only).
    #[must_use]
    pub const fn is_openable(self) -> bool {
        !matches!(self, Self::BlockAndQuarantine)
    }

    /// Returns `true` when saving back to the slot is permitted.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::AllowReadWrite | Self::AllowSoftDegraded)
    }

    /// Returns `true` when this decision requires a quarantine manifest entry.
    #[must_use]
    pub const fn requires_quarantine(self) -> bool {
        matches!(
            self,
            Self::OpenQuarantineReadOnly | Self::BlockAndQuarantine
        )
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AllowReadWrite => 0,
            Self::AllowSoftDegraded => 1,
            Self::OpenQuarantineReadOnly => 2,
            Self::BlockAndQuarantine => 3,
        }
    }
}

/// Risk level classifying save-slot Mod compatibility health and quarantine severity.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModSaveRiskLevel {
    /// Fully compatible slot with zero quarantine hazards.
    #[default]
    Clean,
    /// Low-risk advisory state (for example, extra Mod or version upgrade).
    Advisory,
    /// Elevated risk requiring review (for example, soft-degraded missing Mod or read-only quarantine).
    Warning,
    /// Blocking critical risk (for example, version downgrade, hash drift, protected missing Mod, or corruption).
    Critical,
}

impl ModSaveRiskLevel {
    /// Returns the canonical lowercase string label for this risk level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Advisory => "advisory",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Clean, `1` = Advisory, `2` = Warning, `3` = Critical).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Advisory => 1,
            Self::Warning => 2,
            Self::Critical => 3,
        }
    }

    /// Returns `true` for [`Self::Warning`] and [`Self::Critical`].
    #[must_use]
    pub const fn is_elevated(self) -> bool {
        matches!(self, Self::Warning | Self::Critical)
    }

    /// Returns `true` only for [`Self::Critical`].
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Critical)
    }
}

/// Canonical quarantine or compatibility hazard reason attributed to a save slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSaveQuarantineReason {
    /// A Mod recorded in the save slot is missing from the active runtime stack.
    MissingMod,
    /// A protected/mandatory Mod recorded in the save slot is missing.
    ProtectedModMissing,
    /// An active Mod has a lower semantic version than recorded in the save slot.
    VersionDowngrade,
    /// A Mod's manifest digest drifted while its ID remained present.
    ManifestHashDrift,
    /// The aggregate VFS asset snapshot hash drifted from the saved stack.
    VfsHashDrift,
    /// An active Mod was upgraded relative to the save slot's recorded version.
    VersionUpgrade,
    /// An additional Mod not present in the save slot is active at runtime.
    ExtraMod,
    /// Save slot envelope or Mod fingerprint metadata is corrupted.
    CorruptedSlot,
}

impl ModSaveQuarantineReason {
    /// Returns the canonical snake_case label for this quarantine reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingMod => "missing_mod",
            Self::ProtectedModMissing => "protected_mod_missing",
            Self::VersionDowngrade => "version_downgrade",
            Self::ManifestHashDrift => "manifest_hash_drift",
            Self::VfsHashDrift => "vfs_hash_drift",
            Self::VersionUpgrade => "version_upgrade",
            Self::ExtraMod => "extra_mod",
            Self::CorruptedSlot => "corrupted_slot",
        }
    }

    /// Returns the default [`ModSaveRiskLevel`] associated with this reason.
    #[must_use]
    pub const fn default_risk_level(self) -> ModSaveRiskLevel {
        classify_reason_risk_level(self)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MissingMod => 0,
            Self::ProtectedModMissing => 1,
            Self::VersionDowngrade => 2,
            Self::ManifestHashDrift => 3,
            Self::VfsHashDrift => 4,
            Self::VersionUpgrade => 5,
            Self::ExtraMod => 6,
            Self::CorruptedSlot => 7,
        }
    }
}

/// Maps a [`ModSaveOpenDecisionView`] to its baseline [`ModSaveRiskLevel`].
#[must_use]
pub const fn classify_decision_risk_level(decision: ModSaveOpenDecisionView) -> ModSaveRiskLevel {
    match decision {
        ModSaveOpenDecisionView::AllowReadWrite => ModSaveRiskLevel::Clean,
        ModSaveOpenDecisionView::AllowSoftDegraded
        | ModSaveOpenDecisionView::OpenQuarantineReadOnly => ModSaveRiskLevel::Warning,
        ModSaveOpenDecisionView::BlockAndQuarantine => ModSaveRiskLevel::Critical,
    }
}

/// Maps a [`ModSaveQuarantineReason`] to its baseline [`ModSaveRiskLevel`].
#[must_use]
pub const fn classify_reason_risk_level(reason: ModSaveQuarantineReason) -> ModSaveRiskLevel {
    match reason {
        ModSaveQuarantineReason::VersionUpgrade | ModSaveQuarantineReason::ExtraMod => {
            ModSaveRiskLevel::Advisory
        }
        ModSaveQuarantineReason::MissingMod => ModSaveRiskLevel::Warning,
        ModSaveQuarantineReason::ProtectedModMissing
        | ModSaveQuarantineReason::VersionDowngrade
        | ModSaveQuarantineReason::ManifestHashDrift
        | ModSaveQuarantineReason::VfsHashDrift
        | ModSaveQuarantineReason::CorruptedSlot => ModSaveRiskLevel::Critical,
    }
}

/// Deterministic ordering mode for [`ModSaveSlotEntry`] rows in the panel.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModSaveSlotSortOrder {
    /// Sort lexicographically by slot ID ascending.
    #[default]
    SlotIdAscending,
    /// Sort by risk level descending, then quarantined first, then slot ID ascending.
    RiskLevelDescending,
    /// Sort by hazard count descending, then risk level descending, then slot ID ascending.
    HazardCountDescending,
    /// Sort quarantined slots first, then risk level descending, then slot ID ascending.
    QuarantinedFirst,
}

/// Structured Mod compatibility or quarantine hazard entry attributed to a save slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveSlotHazardEntry {
    /// Canonical quarantine reason category.
    pub reason: ModSaveQuarantineReason,
    /// Mod identifier attributed to this hazard, if applicable (`None` for VFS or envelope errors).
    pub mod_id: Option<String>,
    /// Canonical policy diagnostic code (for example, `MOD_POLICY_VERSION_DOWNGRADE`).
    pub diagnostic_code: String,
    /// Whether this hazard blocks opening under the active policy.
    pub blocking: bool,
    /// Derived risk level for this hazard.
    pub risk_level: ModSaveRiskLevel,
    /// Deterministic human-readable diagnostic detail.
    pub detail: String,
}

impl ModSaveSlotHazardEntry {
    /// Creates a new hazard entry with risk level derived from `reason` and `blocking`.
    #[must_use]
    pub fn new(
        reason: ModSaveQuarantineReason,
        mod_id: Option<impl Into<String>>,
        diagnostic_code: impl Into<String>,
        blocking: bool,
        detail: impl Into<String>,
    ) -> Self {
        let base_risk = classify_reason_risk_level(reason);
        let risk_level = if blocking && base_risk < ModSaveRiskLevel::Warning {
            ModSaveRiskLevel::Warning
        } else {
            base_risk
        };
        Self {
            reason,
            mod_id: mod_id.map(|raw| raw.into().trim().to_owned()).filter(|s| !s.is_empty()),
            diagnostic_code: diagnostic_code.into().trim().to_owned(),
            blocking,
            risk_level,
            detail: detail.into(),
        }
    }
}

/// Outcome of evaluating a single save slot under a specific [`ModSavePolicyModeView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveSlotPolicyOutcome {
    /// Policy mode evaluated.
    pub policy_mode: ModSavePolicyModeView,
    /// Effective open decision under this policy mode.
    pub decision: ModSaveOpenDecisionView,
    /// Whether writing back to the slot is allowed under this policy mode.
    pub writable: bool,
    /// Whether the slot is placed in quarantine under this policy mode.
    pub quarantined: bool,
    /// Effective risk level under this policy mode.
    pub risk_level: ModSaveRiskLevel,
    /// Canonical diagnostic codes produced under this policy mode, sorted ascending.
    pub diagnostic_codes: Vec<String>,
    /// Human-readable deterministic summary for this policy outcome.
    pub summary: String,
}

/// Input record describing a single save slot's Mod compatibility evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveSlotRecordInput {
    /// Save slot identifier (for example, `"slot_01"`, `"autosave"`).
    pub slot_id: String,
    /// Active open decision under the panel's active policy mode.
    pub active_decision: ModSaveOpenDecisionView,
    /// Whether the slot is a legacy baseline save without a Mod stack fingerprint.
    pub legacy_baseline: bool,
    /// Lowercase hex `blake3` digest of the saved Mod stack, if present.
    pub saved_stack_digest_hex: Option<String>,
    /// Missing Mod identifiers (non-protected or protected).
    pub missing_mods: Vec<String>,
    /// Protected missing Mod identifiers that cannot be soft-degraded.
    pub protected_missing_mods: Vec<String>,
    /// Downgraded Mod identifiers.
    pub downgraded_mods: Vec<String>,
    /// Upgraded Mod identifiers.
    pub upgraded_mods: Vec<String>,
    /// Extra runtime Mod identifiers not present in the save slot.
    pub extra_mods: Vec<String>,
    /// Mod identifiers whose manifest hash drifted.
    pub hash_drifted_mods: Vec<String>,
    /// Whether the VFS asset snapshot hash drifted.
    pub vfs_hash_drifted: bool,
    /// Structured hazards observed on this slot.
    pub hazards: Vec<ModSaveSlotHazardEntry>,
    /// Policy diagnostic codes observed on this slot.
    pub diagnostic_codes: Vec<String>,
    /// Optional explicit per-mode policy outcomes (missing modes are deterministically simulated).
    pub policy_outcomes: BTreeMap<ModSavePolicyModeView, ModSaveSlotPolicyOutcome>,
    /// Deterministic human-readable summary for the slot.
    pub summary: String,
}

impl ModSaveSlotRecordInput {
    /// Creates a clean, fully compatible save slot input record.
    #[must_use]
    pub fn clean(slot_id: impl Into<String>, saved_stack_digest_hex: Option<String>) -> Self {
        Self {
            slot_id: slot_id.into(),
            active_decision: ModSaveOpenDecisionView::AllowReadWrite,
            legacy_baseline: saved_stack_digest_hex.is_none(),
            saved_stack_digest_hex,
            missing_mods: Vec::new(),
            protected_missing_mods: Vec::new(),
            downgraded_mods: Vec::new(),
            upgraded_mods: Vec::new(),
            extra_mods: Vec::new(),
            hash_drifted_mods: Vec::new(),
            vfs_hash_drifted: false,
            hazards: Vec::new(),
            diagnostic_codes: Vec::new(),
            policy_outcomes: BTreeMap::new(),
            summary: String::from("exact mod stack match; read-write open allowed"),
        }
    }
}

/// Optional explicit policy-mode preview input supplied alongside slot records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSavePolicyModePreviewInput {
    /// Policy mode represented by this preview.
    pub policy_mode: ModSavePolicyModeView,
    /// Optional digest hex of the underlying batch policy report.
    pub report_digest_hex: Option<String>,
    /// Optional digest hex of the underlying quarantine manifest.
    pub quarantine_manifest_digest_hex: Option<String>,
    /// Explicit per-slot outcomes under this policy mode.
    pub slot_outcomes: BTreeMap<String, ModSaveSlotPolicyOutcome>,
}

/// Input payload used to construct a canonical [`ModSaveQuarantinePanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveQuarantinePanelInput {
    /// Currently active save-slot Mod enforcement policy mode.
    pub active_policy_mode: ModSavePolicyModeView,
    /// Lowercase hex digest of the current runtime target Mod stack, if any.
    pub target_stack_digest_hex: Option<String>,
    /// Lowercase hex digest of the active batch policy report, if available.
    pub active_report_digest_hex: Option<String>,
    /// Lowercase hex digest of the active quarantine manifest, if available.
    pub quarantine_manifest_digest_hex: Option<String>,
    /// Raw save slot compatibility records (canonicalized and deduplicated by `slot_id`).
    pub slots: Vec<ModSaveSlotRecordInput>,
    /// Optional explicit policy-mode previews for side-by-side comparison.
    pub policy_previews: Vec<ModSavePolicyModePreviewInput>,
}

/// Canonical, deterministically ordered inspection record for a single save slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveSlotEntry {
    /// Canonical save slot identifier.
    pub slot_id: String,
    /// Active open decision under the snapshot's active policy mode.
    pub active_decision: ModSaveOpenDecisionView,
    /// Effective risk level for this slot.
    pub risk_level: ModSaveRiskLevel,
    /// Whether saving back to this slot is permitted under the active policy.
    pub writable: bool,
    /// Whether this slot is quarantined under the active policy.
    pub quarantined: bool,
    /// Whether this slot is a legacy baseline save without a Mod fingerprint.
    pub legacy_baseline: bool,
    /// Lowercase hex `blake3` digest of the saved Mod stack, if present.
    pub saved_stack_digest_hex: Option<String>,
    /// Distinct quarantine/compatibility reasons observed on this slot, sorted ascending.
    pub quarantine_reasons: BTreeSet<ModSaveQuarantineReason>,
    /// Missing Mod identifiers, sorted ascending and deduplicated.
    pub missing_mods: Vec<String>,
    /// Protected missing Mod identifiers, sorted ascending and deduplicated.
    pub protected_missing_mods: Vec<String>,
    /// Downgraded Mod identifiers, sorted ascending and deduplicated.
    pub downgraded_mods: Vec<String>,
    /// Upgraded Mod identifiers, sorted ascending and deduplicated.
    pub upgraded_mods: Vec<String>,
    /// Extra runtime Mod identifiers, sorted ascending and deduplicated.
    pub extra_mods: Vec<String>,
    /// Manifest-hash-drifted Mod identifiers, sorted ascending and deduplicated.
    pub hash_drifted_mods: Vec<String>,
    /// Whether VFS snapshot hash drift was detected.
    pub vfs_hash_drifted: bool,
    /// Union of all Mod identifiers referenced by this slot's hazards and mismatch lists.
    pub affected_mod_ids: BTreeSet<String>,
    /// Deterministically sorted and deduplicated hazards for this slot.
    pub hazards: Vec<ModSaveSlotHazardEntry>,
    /// Canonical diagnostic codes for this slot, sorted ascending and deduplicated.
    pub diagnostic_codes: Vec<String>,
    /// Per-policy-mode comparison outcomes (`StrictBlock`, `SoftDegradeMissing`, `QuarantineReadOnly`).
    pub policy_outcomes: BTreeMap<ModSavePolicyModeView, ModSaveSlotPolicyOutcome>,
    /// Deterministic human-readable summary for this slot.
    pub summary: String,
}

impl ModSaveSlotEntry {
    /// Returns `true` if this slot can be opened under the active policy.
    #[must_use]
    pub const fn is_openable(&self) -> bool {
        self.active_decision.is_openable()
    }

    /// Returns `true` if this slot has zero hazards and is clean.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.risk_level == ModSaveRiskLevel::Clean
            && !self.quarantined
            && self.hazards.is_empty()
    }

    /// Returns the open decision for this slot under the specified policy mode, if available.
    #[must_use]
    pub fn decision_under(&self, mode: ModSavePolicyModeView) -> Option<ModSaveOpenDecisionView> {
        self.policy_outcomes.get(&mode).map(|outcome| outcome.decision)
    }
}

/// Flattened quarantine/compatibility alert entry across all inspected save slots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveQuarantineAlertEntry {
    /// Save slot identifier where this alert occurred.
    pub slot_id: String,
    /// Canonical quarantine reason category.
    pub reason: ModSaveQuarantineReason,
    /// Attributed Mod identifier, if any.
    pub mod_id: Option<String>,
    /// Derived risk level for this alert.
    pub risk_level: ModSaveRiskLevel,
    /// Whether this alert blocks opening under the active policy.
    pub blocking: bool,
    /// Canonical policy diagnostic code.
    pub diagnostic_code: String,
    /// Deterministic human-readable detail message.
    pub detail: String,
}

impl ModSaveQuarantineAlertEntry {
    /// Returns a canonical stable identifier for diffing and log reporting.
    #[must_use]
    pub fn alert_id(&self) -> String {
        let mod_part = self.mod_id.as_deref().unwrap_or("-");
        format!(
            "{}::{}::{}::{}",
            self.slot_id,
            self.reason.as_str(),
            mod_part,
            self.diagnostic_code
        )
    }
}

/// Aggregate panel preview for a single [`ModSavePolicyModeView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSavePolicyModePreview {
    /// Policy mode being previewed.
    pub policy_mode: ModSavePolicyModeView,
    /// Underlying batch policy report digest hex, if sourced from a persisted report.
    pub report_digest_hex: Option<String>,
    /// Underlying quarantine manifest digest hex, if sourced from a persisted report.
    pub quarantine_manifest_digest_hex: Option<String>,
    /// Total number of slots evaluated under this mode.
    pub total_slots: usize,
    /// Number of slots allowed read-write under this mode.
    pub allow_read_write_count: usize,
    /// Number of slots allowed soft-degraded read-write under this mode.
    pub allow_soft_degraded_count: usize,
    /// Number of slots opened in quarantine read-only mode.
    pub quarantine_read_only_count: usize,
    /// Number of slots hard-blocked and quarantined under this mode.
    pub blocked_count: usize,
    /// Total number of quarantined slots (`quarantine_read_only_count + blocked_count`).
    pub quarantined_slot_count: usize,
    /// Total number of openable slots (`total_slots - blocked_count`).
    pub openable_slot_count: usize,
    /// Total number of writable slots (`allow_read_write_count + allow_soft_degraded_count`).
    pub writable_slot_count: usize,
    /// Deterministic map of `slot_id -> decision` under this policy mode.
    pub slot_decisions: BTreeMap<String, ModSaveOpenDecisionView>,
}

/// Per-slot decision delta when previewing a switch between two policy modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSavePolicySwitchSlotDelta {
    /// Save slot identifier whose outcome changes.
    pub slot_id: String,
    /// Decision under the source (`from_mode`) policy.
    pub from_decision: ModSaveOpenDecisionView,
    /// Decision under the target (`to_mode`) policy.
    pub to_decision: ModSaveOpenDecisionView,
    /// Writability under `from_mode`.
    pub from_writable: bool,
    /// Writability under `to_mode`.
    pub to_writable: bool,
    /// Quarantine status under `from_mode`.
    pub from_quarantined: bool,
    /// Quarantine status under `to_mode`.
    pub to_quarantined: bool,
}

/// Deterministic comparison preview of switching from the active policy mode to a target mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSavePolicySwitchPreview {
    /// Current active policy mode.
    pub from_mode: ModSavePolicyModeView,
    /// Target policy mode being previewed.
    pub to_mode: ModSavePolicyModeView,
    /// Slots whose open decision changes under `to_mode`, sorted by `slot_id` ascending.
    pub changed_slots: Vec<ModSavePolicySwitchSlotDelta>,
    /// Slot IDs that become openable under `to_mode`, sorted ascending.
    pub newly_openable_slots: Vec<String>,
    /// Slot IDs that become blocked under `to_mode`, sorted ascending.
    pub newly_blocked_slots: Vec<String>,
    /// Slot IDs that enter quarantine under `to_mode`, sorted ascending.
    pub newly_quarantined_slots: Vec<String>,
    /// Slot IDs released from quarantine under `to_mode`, sorted ascending.
    pub released_from_quarantine_slots: Vec<String>,
}

impl ModSavePolicySwitchPreview {
    /// Returns `true` if switching to `to_mode` changes no slot decisions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.changed_slots.is_empty()
    }
}

/// Filter criteria for querying a deterministic sub-view of [`ModSaveQuarantinePanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveQuarantinePanelFilter {
    /// Exact save slot ID allow-list (empty means all slots).
    pub slot_ids: BTreeSet<String>,
    /// Case-insensitive save slot ID prefix filter.
    pub slot_id_prefix: Option<String>,
    /// Exact Mod ID allow-list (empty means all Mods).
    pub mod_ids: BTreeSet<String>,
    /// Case-insensitive Mod ID prefix filter.
    pub mod_id_prefix: Option<String>,
    /// Minimum risk level threshold (inclusive).
    pub min_risk_level: Option<ModSaveRiskLevel>,
    /// Exact risk level allow-list (empty means all risk levels).
    pub risk_levels: BTreeSet<ModSaveRiskLevel>,
    /// Exact quarantine reason allow-list (empty means all reasons).
    pub reasons: BTreeSet<ModSaveQuarantineReason>,
    /// Retain only slots quarantined under the active policy.
    pub only_quarantined: bool,
    /// Retain only slots hard-blocked under the active policy.
    pub only_blocked: bool,
    /// Deterministic sort order for `slots`.
    pub sort_order: ModSaveSlotSortOrder,
}

impl ModSaveQuarantinePanelFilter {
    /// Creates an empty filter retaining all slots and alerts in default order.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an exact save slot ID to the allow-list.
    #[must_use]
    pub fn with_slot_id(mut self, slot_id: impl Into<String>) -> Self {
        let trimmed = slot_id.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.slot_ids.insert(trimmed);
        }
        self
    }

    /// Sets a case-insensitive save slot ID prefix filter.
    #[must_use]
    pub fn with_slot_id_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.slot_id_prefix = Some(prefix.into());
        self
    }

    /// Adds an exact Mod ID to the allow-list.
    #[must_use]
    pub fn with_mod_id(mut self, mod_id: impl Into<String>) -> Self {
        let trimmed = mod_id.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.mod_ids.insert(trimmed);
        }
        self
    }

    /// Sets a case-insensitive Mod ID prefix filter.
    #[must_use]
    pub fn with_mod_id_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mod_id_prefix = Some(prefix.into());
        self
    }

    /// Sets the minimum risk level threshold (inclusive).
    #[must_use]
    pub const fn with_min_risk_level(mut self, risk_level: ModSaveRiskLevel) -> Self {
        self.min_risk_level = Some(risk_level);
        self
    }

    /// Adds an exact risk level to the allow-list.
    #[must_use]
    pub fn with_risk_level(mut self, risk_level: ModSaveRiskLevel) -> Self {
        self.risk_levels.insert(risk_level);
        self
    }

    /// Adds a quarantine reason to the allow-list.
    #[must_use]
    pub fn with_reason(mut self, reason: ModSaveQuarantineReason) -> Self {
        self.reasons.insert(reason);
        self
    }

    /// Toggles filtering to quarantined slots only.
    #[must_use]
    pub const fn with_only_quarantined(mut self, only_quarantined: bool) -> Self {
        self.only_quarantined = only_quarantined;
        self
    }

    /// Toggles filtering to hard-blocked slots only.
    #[must_use]
    pub const fn with_only_blocked(mut self, only_blocked: bool) -> Self {
        self.only_blocked = only_blocked;
        self
    }

    /// Sets the deterministic sort order for `slots`.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModSaveSlotSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` if no filtering predicates are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slot_ids.is_empty()
            && self.normalized_slot_id_prefix().is_none()
            && self.mod_ids.is_empty()
            && self.normalized_mod_id_prefix().is_none()
            && self.min_risk_level.is_none()
            && self.risk_levels.is_empty()
            && self.reasons.is_empty()
            && !self.only_quarantined
            && !self.only_blocked
    }

    fn normalized_slot_id_prefix(&self) -> Option<String> {
        self.slot_id_prefix
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn normalized_mod_id_prefix(&self) -> Option<String> {
        self.mod_id_prefix
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn matches_slot_id(&self, slot_id: &str) -> bool {
        if !self.slot_ids.is_empty() && !self.slot_ids.contains(slot_id) {
            return false;
        }
        if let Some(prefix) = self.normalized_slot_id_prefix()
            && !slot_id.to_ascii_lowercase().starts_with(&prefix)
        {
            return false;
        }
        true
    }

    fn matches_risk_level(&self, risk: ModSaveRiskLevel) -> bool {
        if let Some(min) = self.min_risk_level
            && risk < min
        {
            return false;
        }
        if !self.risk_levels.is_empty() && !self.risk_levels.contains(&risk) {
            return false;
        }
        true
    }

    fn matches_mod_set(&self, affected_mods: &BTreeSet<String>) -> bool {
        if !self.mod_ids.is_empty() && !affected_mods.iter().any(|id| self.mod_ids.contains(id)) {
            return false;
        }
        if let Some(prefix) = self.normalized_mod_id_prefix()
            && !affected_mods
                .iter()
                .any(|id| id.to_ascii_lowercase().starts_with(&prefix))
        {
            return false;
        }
        true
    }

    fn matches_opt_mod(&self, mod_id: Option<&str>) -> bool {
        if !self.mod_ids.is_empty() {
            let Some(id) = mod_id else {
                return false;
            };
            if !self.mod_ids.contains(id) {
                return false;
            }
        }
        if let Some(prefix) = self.normalized_mod_id_prefix() {
            let Some(id) = mod_id else {
                return false;
            };
            if !id.to_ascii_lowercase().starts_with(&prefix) {
                return false;
            }
        }
        true
    }

    fn matches_reason(&self, reason: ModSaveQuarantineReason) -> bool {
        self.reasons.is_empty() || self.reasons.contains(&reason)
    }

    fn matches_slot(&self, slot: &ModSaveSlotEntry) -> bool {
        if !self.matches_slot_id(&slot.slot_id) {
            return false;
        }
        if self.only_quarantined && !slot.quarantined {
            return false;
        }
        if self.only_blocked && slot.active_decision != ModSaveOpenDecisionView::BlockAndQuarantine
        {
            return false;
        }
        if !self.matches_risk_level(slot.risk_level) {
            return false;
        }
        if !self.matches_mod_set(&slot.affected_mod_ids) {
            return false;
        }
        if !self.reasons.is_empty()
            && !slot
                .quarantine_reasons
                .iter()
                .any(|reason| self.reasons.contains(reason))
        {
            return false;
        }
        true
    }
}

/// Aggregate summary metrics computed deterministically for a [`ModSaveQuarantinePanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveQuarantinePanelSummary {
    /// Active policy mode evaluated for this snapshot.
    pub active_policy_mode: ModSavePolicyModeView,
    /// Total number of save slots represented in `slots`.
    pub total_slot_count: usize,
    /// Number of completely clean slots (`risk_level == Clean` and zero hazards).
    pub clean_slot_count: usize,
    /// Number of slots with `AllowReadWrite` decision.
    pub allow_read_write_count: usize,
    /// Number of slots with `AllowSoftDegraded` decision.
    pub allow_soft_degraded_count: usize,
    /// Number of slots with `OpenQuarantineReadOnly` decision.
    pub quarantine_read_only_count: usize,
    /// Number of slots with `BlockAndQuarantine` decision.
    pub blocked_count: usize,
    /// Total number of quarantined slots (`quarantine_read_only_count + blocked_count`).
    pub quarantined_slot_count: usize,
    /// Number of slots with one or more missing Mods (regular or protected).
    pub missing_mod_slot_count: usize,
    /// Number of slots with one or more downgraded Mods.
    pub downgraded_mod_slot_count: usize,
    /// Number of slots with manifest hash drift or VFS snapshot hash drift.
    pub hash_drifted_slot_count: usize,
    /// Number of slots with VFS snapshot hash drift specifically.
    pub vfs_drifted_slot_count: usize,
    /// Number of slots with corrupted envelope or metadata.
    pub corrupted_slot_count: usize,
    /// Total number of flattened quarantine/compatibility alerts in `quarantine_alerts`.
    pub total_alert_count: usize,
    /// Slot counts grouped by canonical risk label (`"advisory"`, `"clean"`, `"critical"`, `"warning"`).
    pub risk_counts: BTreeMap<String, usize>,
    /// Alert counts grouped by canonical quarantine reason label.
    pub reason_counts: BTreeMap<String, usize>,
    /// Highest risk level observed across all slots and alerts.
    pub highest_risk_level: ModSaveRiskLevel,
    /// Canonical health status (`"clean"`, `"advisory"`, `"warning"`, or `"critical"`).
    pub health_status: String,
    /// Compact deterministic one-line status summary.
    pub one_line_summary: String,
}

/// Strongly-typed, read-only save-slot Mod compatibility and quarantine policy panel snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveQuarantinePanelSnapshot {
    /// Schema version (always [`MOD_SAVE_QUARANTINE_PANEL_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Currently active enforcement policy mode.
    pub active_policy_mode: ModSavePolicyModeView,
    /// Lowercase hex digest of the current runtime target Mod stack, if any.
    pub target_stack_digest_hex: Option<String>,
    /// Lowercase hex digest of the active batch policy report, if provided.
    pub active_report_digest_hex: Option<String>,
    /// Lowercase hex digest of the active quarantine manifest, if provided.
    pub quarantine_manifest_digest_hex: Option<String>,
    /// Deterministically sorted save-slot inspection records.
    pub slots: Vec<ModSaveSlotEntry>,
    /// Deterministically sorted and deduplicated flattened quarantine alerts.
    pub quarantine_alerts: Vec<ModSaveQuarantineAlertEntry>,
    /// Side-by-side policy comparison previews for all three enforcement modes.
    pub policy_previews: BTreeMap<ModSavePolicyModeView, ModSavePolicyModePreview>,
    /// Aggregate summary metrics.
    pub summary: ModSaveQuarantinePanelSummary,
    /// Domain-separated lowercase hex `blake3` state digest.
    pub state_hash_blake3: String,
}

/// Per-slot decision or risk-level change captured in [`ModSaveQuarantinePanelDiff`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveSlotDecisionChange {
    /// Save slot identifier.
    pub slot_id: String,
    /// Open decision in the `before` snapshot.
    pub before_decision: ModSaveOpenDecisionView,
    /// Open decision in the `after` snapshot.
    pub after_decision: ModSaveOpenDecisionView,
    /// Risk level in the `before` snapshot.
    pub before_risk_level: ModSaveRiskLevel,
    /// Risk level in the `after` snapshot.
    pub after_risk_level: ModSaveRiskLevel,
}

/// Deterministic structural difference report between two [`ModSaveQuarantinePanelSnapshot`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModSaveQuarantinePanelDiff {
    /// State hash of the `before` snapshot.
    pub before_state_hash: String,
    /// State hash of the `after` snapshot.
    pub after_state_hash: String,
    /// Whether the canonical state hash changed.
    pub state_hash_changed: bool,
    /// Whether `active_policy_mode` changed between snapshots.
    pub active_policy_mode_changed: bool,
    /// Active policy mode in `before`.
    pub before_policy_mode: ModSavePolicyModeView,
    /// Active policy mode in `after`.
    pub after_policy_mode: ModSavePolicyModeView,
    /// Save slot IDs newly added in `after`, sorted ascending.
    pub added_slots: Vec<String>,
    /// Save slot IDs removed since `before`, sorted ascending.
    pub removed_slots: Vec<String>,
    /// Slots present in both snapshots whose open decision or risk level changed, sorted by `slot_id`.
    pub decision_changes: Vec<ModSaveSlotDecisionChange>,
    /// Slot IDs that entered quarantine in `after`, sorted ascending.
    pub newly_quarantined_slots: Vec<String>,
    /// Slot IDs that exited quarantine since `before`, sorted ascending.
    pub released_quarantined_slots: Vec<String>,
    /// Canonical alert IDs newly introduced in `after`, sorted ascending.
    pub added_alerts: Vec<String>,
    /// Canonical alert IDs resolved since `before`, sorted ascending.
    pub resolved_alerts: Vec<String>,
}

impl ModSaveQuarantinePanelDiff {
    /// Returns `true` if no tracked state or hash differences were observed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.state_hash_changed
            && !self.active_policy_mode_changed
            && self.added_slots.is_empty()
            && self.removed_slots.is_empty()
            && self.decision_changes.is_empty()
            && self.newly_quarantined_slots.is_empty()
            && self.released_quarantined_slots.is_empty()
            && self.added_alerts.is_empty()
            && self.resolved_alerts.is_empty()
    }

    /// Serializes this diff to pretty LF-terminated deterministic JSON into `out`.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_pretty_lf_json_into(self, out)
    }

    /// Serializes this diff to a pretty LF-terminated deterministic JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization or UTF-8 conversion fails.
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::with_capacity(256);
        self.to_deterministic_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }
}

/// Computes a deterministic structural diff between `before` and `after` quarantine panel snapshots.
#[must_use]
pub fn diff_mod_save_quarantine_panels(
    before: &ModSaveQuarantinePanelSnapshot,
    after: &ModSaveQuarantinePanelSnapshot,
) -> ModSaveQuarantinePanelDiff {
    let before_slots: BTreeMap<&str, &ModSaveSlotEntry> = before
        .slots
        .iter()
        .map(|slot| (slot.slot_id.as_str(), slot))
        .collect();
    let after_slots: BTreeMap<&str, &ModSaveSlotEntry> = after
        .slots
        .iter()
        .map(|slot| (slot.slot_id.as_str(), slot))
        .collect();

    let mut added_slots = Vec::new();
    let mut removed_slots = Vec::new();
    let mut decision_changes = Vec::new();
    let mut newly_quarantined_slots = Vec::new();
    let mut released_quarantined_slots = Vec::new();

    for (&slot_id, &after_slot) in &after_slots {
        match before_slots.get(slot_id) {
            None => {
                added_slots.push(slot_id.to_owned());
                if after_slot.quarantined {
                    newly_quarantined_slots.push(slot_id.to_owned());
                }
            }
            Some(&before_slot) => {
                if before_slot.active_decision != after_slot.active_decision
                    || before_slot.risk_level != after_slot.risk_level
                {
                    decision_changes.push(ModSaveSlotDecisionChange {
                        slot_id: slot_id.to_owned(),
                        before_decision: before_slot.active_decision,
                        after_decision: after_slot.active_decision,
                        before_risk_level: before_slot.risk_level,
                        after_risk_level: after_slot.risk_level,
                    });
                }
                if !before_slot.quarantined && after_slot.quarantined {
                    newly_quarantined_slots.push(slot_id.to_owned());
                } else if before_slot.quarantined && !after_slot.quarantined {
                    released_quarantined_slots.push(slot_id.to_owned());
                }
            }
        }
    }

    for (&slot_id, &before_slot) in &before_slots {
        if !after_slots.contains_key(slot_id) {
            removed_slots.push(slot_id.to_owned());
            if before_slot.quarantined {
                released_quarantined_slots.push(slot_id.to_owned());
            }
        }
    }

    newly_quarantined_slots.sort();
    newly_quarantined_slots.dedup();
    released_quarantined_slots.sort();
    released_quarantined_slots.dedup();

    let before_alerts: BTreeSet<String> = before
        .quarantine_alerts
        .iter()
        .map(ModSaveQuarantineAlertEntry::alert_id)
        .collect();
    let after_alerts: BTreeSet<String> = after
        .quarantine_alerts
        .iter()
        .map(ModSaveQuarantineAlertEntry::alert_id)
        .collect();
    let added_alerts: Vec<String> = after_alerts.difference(&before_alerts).cloned().collect();
    let resolved_alerts: Vec<String> = before_alerts.difference(&after_alerts).cloned().collect();

    ModSaveQuarantinePanelDiff {
        before_state_hash: before.state_hash_blake3.clone(),
        after_state_hash: after.state_hash_blake3.clone(),
        state_hash_changed: before.state_hash_blake3 != after.state_hash_blake3,
        active_policy_mode_changed: before.active_policy_mode != after.active_policy_mode,
        before_policy_mode: before.active_policy_mode,
        after_policy_mode: after.active_policy_mode,
        added_slots,
        removed_slots,
        decision_changes,
        newly_quarantined_slots,
        released_quarantined_slots,
        added_alerts,
        resolved_alerts,
    }
}

/// Deterministically simulates a slot's outcome under `mode` when an explicit preview was not supplied.
///
/// Follows the canonical `unbound-engine-persist` save-slot Mod policy semantics:
/// - Compatible slots (zero hazards) are `AllowReadWrite` under every mode.
/// - Corrupted slots are `BlockAndQuarantine` under every mode.
/// - Under `StrictBlock`, any non-empty hazard set yields `BlockAndQuarantine`.
/// - Under `SoftDegradeMissing`, non-protected missing Mods (and VFS drift explained by them)
///   yield `AllowSoftDegraded`; protected missing Mods, version downgrades, manifest hash drift,
///   unexplained VFS drift, version upgrades, or extra Mods yield `BlockAndQuarantine`.
/// - Under `QuarantineReadOnly`, non-corrupted mismatched slots yield `OpenQuarantineReadOnly`.
#[must_use]
pub fn simulate_slot_policy_outcome(
    slot: &ModSaveSlotEntry,
    mode: ModSavePolicyModeView,
) -> ModSaveSlotPolicyOutcome {
    let has_corrupted = slot
        .quarantine_reasons
        .contains(&ModSaveQuarantineReason::CorruptedSlot);
    if has_corrupted {
        return ModSaveSlotPolicyOutcome {
            policy_mode: mode,
            decision: ModSaveOpenDecisionView::BlockAndQuarantine,
            writable: false,
            quarantined: true,
            risk_level: ModSaveRiskLevel::Critical,
            diagnostic_codes: vec![String::from("MOD_POLICY_CORRUPTED_SLOT")],
            summary: String::from("blocked and quarantined due to corrupted save slot"),
        };
    }

    let has_any_issue = !slot.hazards.is_empty()
        || !slot.quarantine_reasons.is_empty()
        || !slot.missing_mods.is_empty()
        || !slot.protected_missing_mods.is_empty()
        || !slot.downgraded_mods.is_empty()
        || !slot.upgraded_mods.is_empty()
        || !slot.extra_mods.is_empty()
        || !slot.hash_drifted_mods.is_empty()
        || slot.vfs_hash_drifted;

    if !has_any_issue {
        return ModSaveSlotPolicyOutcome {
            policy_mode: mode,
            decision: ModSaveOpenDecisionView::AllowReadWrite,
            writable: true,
            quarantined: false,
            risk_level: ModSaveRiskLevel::Clean,
            diagnostic_codes: Vec::new(),
            summary: if slot.legacy_baseline {
                String::from("compatible legacy baseline save; read-write open allowed")
            } else {
                String::from("exact mod stack match; read-write open allowed")
            },
        };
    }

    let mut codes: BTreeSet<String> = BTreeSet::new();
    let has_protected_missing = !slot.protected_missing_mods.is_empty()
        || slot
            .quarantine_reasons
            .contains(&ModSaveQuarantineReason::ProtectedModMissing);
    let has_downgrade = !slot.downgraded_mods.is_empty()
        || slot
            .quarantine_reasons
            .contains(&ModSaveQuarantineReason::VersionDowngrade);
    let has_manifest_drift = !slot.hash_drifted_mods.is_empty()
        || slot
            .quarantine_reasons
            .contains(&ModSaveQuarantineReason::ManifestHashDrift);
    let has_extra = !slot.extra_mods.is_empty()
        || slot
            .quarantine_reasons
            .contains(&ModSaveQuarantineReason::ExtraMod);
    let has_upgrade = !slot.upgraded_mods.is_empty()
        || slot
            .quarantine_reasons
            .contains(&ModSaveQuarantineReason::VersionUpgrade);
    let has_missing = !slot.missing_mods.is_empty()
        || slot
            .quarantine_reasons
            .contains(&ModSaveQuarantineReason::MissingMod);
    let unexplained_vfs_drift = slot.vfs_hash_drifted && !has_missing;

    if has_protected_missing {
        codes.insert(String::from("MOD_POLICY_PROTECTED_MOD_MISSING"));
    }
    if has_downgrade {
        codes.insert(String::from("MOD_POLICY_VERSION_DOWNGRADE"));
    }
    if has_manifest_drift {
        codes.insert(String::from("MOD_POLICY_MANIFEST_HASH_DRIFT"));
    }
    if has_extra {
        codes.insert(String::from("MOD_POLICY_EXTRA_MOD"));
    }
    if has_upgrade {
        codes.insert(String::from("MOD_POLICY_VERSION_UPGRADE"));
    }

    let decision = match mode {
        ModSavePolicyModeView::StrictBlock => {
            if slot.vfs_hash_drifted {
                codes.insert(String::from("MOD_POLICY_VFS_HASH_DRIFT"));
            }
            codes.insert(String::from("MOD_POLICY_STRICT_BLOCKED"));
            ModSaveOpenDecisionView::BlockAndQuarantine
        }
        ModSavePolicyModeView::SoftDegradeMissing => {
            if unexplained_vfs_drift {
                codes.insert(String::from("MOD_POLICY_VFS_HASH_DRIFT"));
            }
            if has_missing && !has_protected_missing {
                codes.insert(String::from("MOD_POLICY_SOFT_DEGRADE_MISSING"));
            }
            let blocked = has_protected_missing
                || has_downgrade
                || has_manifest_drift
                || has_extra
                || has_upgrade
                || unexplained_vfs_drift;
            if blocked {
                ModSaveOpenDecisionView::BlockAndQuarantine
            } else {
                ModSaveOpenDecisionView::AllowSoftDegraded
            }
        }
        ModSavePolicyModeView::QuarantineReadOnly => {
            if slot.vfs_hash_drifted {
                codes.insert(String::from("MOD_POLICY_VFS_HASH_DRIFT"));
            }
            codes.insert(String::from("MOD_POLICY_QUARANTINE_READ_ONLY"));
            ModSaveOpenDecisionView::OpenQuarantineReadOnly
        }
    };

    let risk_level = compute_outcome_risk_level(decision, &slot.quarantine_reasons);
    let summary = match decision {
        ModSaveOpenDecisionView::AllowReadWrite => {
            String::from("exact mod stack match; read-write open allowed")
        }
        ModSaveOpenDecisionView::AllowSoftDegraded => format!(
            "soft-degraded open allowed with {} missing mod(s)",
            slot.missing_mods.len()
        ),
        ModSaveOpenDecisionView::OpenQuarantineReadOnly => format!(
            "quarantined read-only ({} hazard(s); missing={} downgraded={} hash_drifted={} vfs_drifted={})",
            slot.hazards.len(),
            slot.missing_mods.len(),
            slot.downgraded_mods.len(),
            slot.hash_drifted_mods.len(),
            slot.vfs_hash_drifted
        ),
        ModSaveOpenDecisionView::BlockAndQuarantine => format!(
            "blocked and quarantined (missing={} protected_missing={} downgraded={} hash_drifted={} vfs_drifted={})",
            slot.missing_mods.len(),
            slot.protected_missing_mods.len(),
            slot.downgraded_mods.len(),
            slot.hash_drifted_mods.len(),
            slot.vfs_hash_drifted
        ),
    };

    ModSaveSlotPolicyOutcome {
        policy_mode: mode,
        decision,
        writable: decision.is_writable(),
        quarantined: decision.requires_quarantine(),
        risk_level,
        diagnostic_codes: codes.into_iter().collect(),
        summary,
    }
}

impl ModSaveQuarantinePanelSnapshot {
    /// Builds a clean, empty save-slot Mod quarantine inspection snapshot.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_input(&ModSaveQuarantinePanelInput::default())
    }

    /// Builds a canonical, deterministically ordered and hashed snapshot from raw panel inputs.
    #[must_use]
    pub fn from_input(input: &ModSaveQuarantinePanelInput) -> Self {
        let mut preview_meta: BTreeMap<ModSavePolicyModeView, (Option<String>, Option<String>)> =
            BTreeMap::new();
        let mut preview_outcomes_by_slot: BTreeMap<
            String,
            BTreeMap<ModSavePolicyModeView, ModSaveSlotPolicyOutcome>,
        > = BTreeMap::new();

        for preview in &input.policy_previews {
            preview_meta.insert(
                preview.policy_mode,
                (
                    normalize_opt_string(preview.report_digest_hex.as_deref()),
                    normalize_opt_string(preview.quarantine_manifest_digest_hex.as_deref()),
                ),
            );
            for (slot_id, outcome) in &preview.slot_outcomes {
                let canonical_slot_id = slot_id.trim().to_owned();
                if canonical_slot_id.is_empty() {
                    continue;
                }
                preview_outcomes_by_slot
                    .entry(canonical_slot_id)
                    .or_default()
                    .insert(preview.policy_mode, canonicalize_policy_outcome(outcome));
            }
        }

        // Deduplicate by canonical slot_id in a BTreeMap so input order never affects output.
        let mut slots_by_id: BTreeMap<String, ModSaveSlotEntry> = BTreeMap::new();
        for raw_slot in &input.slots {
            let slot_id = raw_slot.slot_id.trim().to_owned();
            if slot_id.is_empty() {
                continue;
            }
            let extra_outcomes = preview_outcomes_by_slot.get(&slot_id);
            let entry = canonicalize_slot_entry(
                raw_slot,
                input.active_policy_mode,
                extra_outcomes,
            );
            slots_by_id.insert(slot_id, entry);
        }

        let mut slots: Vec<ModSaveSlotEntry> = slots_by_id.into_values().collect();
        sort_slots(&mut slots, ModSaveSlotSortOrder::SlotIdAscending);

        let quarantine_alerts = build_quarantine_alerts(&slots);
        let policy_previews = build_policy_previews(
            &slots,
            input.active_policy_mode,
            &preview_meta,
            normalize_opt_string(input.active_report_digest_hex.as_deref()),
            normalize_opt_string(input.quarantine_manifest_digest_hex.as_deref()),
        );

        let mut snapshot = Self {
            schema_version: MOD_SAVE_QUARANTINE_PANEL_SCHEMA_VERSION,
            active_policy_mode: input.active_policy_mode,
            target_stack_digest_hex: normalize_opt_string(input.target_stack_digest_hex.as_deref()),
            active_report_digest_hex: normalize_opt_string(
                input.active_report_digest_hex.as_deref(),
            ),
            quarantine_manifest_digest_hex: normalize_opt_string(
                input.quarantine_manifest_digest_hex.as_deref(),
            ),
            slots,
            quarantine_alerts,
            policy_previews,
            summary: empty_summary(input.active_policy_mode),
            state_hash_blake3: String::new(),
        };
        snapshot.recompute_summary_and_hash();
        snapshot
    }

    /// Produces a deterministically filtered and re-hashed sub-snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &ModSaveQuarantinePanelFilter) -> Self {
        let mut slots: Vec<ModSaveSlotEntry> = self
            .slots
            .iter()
            .filter(|slot| filter.matches_slot(slot))
            .cloned()
            .collect();
        sort_slots(&mut slots, filter.sort_order);

        let retained_slot_ids: BTreeSet<&str> =
            slots.iter().map(|slot| slot.slot_id.as_str()).collect();

        let mut quarantine_alerts: Vec<ModSaveQuarantineAlertEntry> = self
            .quarantine_alerts
            .iter()
            .filter(|alert| {
                if !retained_slot_ids.contains(alert.slot_id.as_str()) {
                    return false;
                }
                if !filter.matches_risk_level(alert.risk_level) {
                    return false;
                }
                if !filter.matches_reason(alert.reason) {
                    return false;
                }
                if !filter.matches_opt_mod(alert.mod_id.as_deref()) {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        quarantine_alerts.sort_by(compare_alerts);
        quarantine_alerts.dedup();

        let preview_meta: BTreeMap<ModSavePolicyModeView, (Option<String>, Option<String>)> = self
            .policy_previews
            .iter()
            .map(|(&mode, preview)| {
                (
                    mode,
                    (
                        preview.report_digest_hex.clone(),
                        preview.quarantine_manifest_digest_hex.clone(),
                    ),
                )
            })
            .collect();

        let policy_previews = build_policy_previews(
            &slots,
            self.active_policy_mode,
            &preview_meta,
            self.active_report_digest_hex.clone(),
            self.quarantine_manifest_digest_hex.clone(),
        );

        let mut out = Self {
            schema_version: self.schema_version,
            active_policy_mode: self.active_policy_mode,
            target_stack_digest_hex: self.target_stack_digest_hex.clone(),
            active_report_digest_hex: self.active_report_digest_hex.clone(),
            quarantine_manifest_digest_hex: self.quarantine_manifest_digest_hex.clone(),
            slots,
            quarantine_alerts,
            policy_previews,
            summary: empty_summary(self.active_policy_mode),
            state_hash_blake3: String::new(),
        };
        out.recompute_summary_and_hash();
        out
    }

    /// Looks up a save slot record by exact slot ID.
    #[must_use]
    pub fn slot_by_id(&self, slot_id: &str) -> Option<&ModSaveSlotEntry> {
        self.slots.iter().find(|slot| slot.slot_id == slot_id)
    }

    /// Returns all save slots whose hazards or mismatch sets reference `mod_id`.
    #[must_use]
    pub fn slots_affecting_mod(&self, mod_id: &str) -> Vec<&ModSaveSlotEntry> {
        self.slots
            .iter()
            .filter(|slot| slot.affected_mod_ids.contains(mod_id))
            .collect()
    }

    /// Returns all quarantine alerts attributed to `slot_id` in canonical order.
    #[must_use]
    pub fn alerts_for_slot(&self, slot_id: &str) -> Vec<&ModSaveQuarantineAlertEntry> {
        self.quarantine_alerts
            .iter()
            .filter(|alert| alert.slot_id == slot_id)
            .collect()
    }

    /// Returns the aggregate policy comparison preview for `mode`.
    #[must_use]
    pub fn policy_preview(&self, mode: ModSavePolicyModeView) -> Option<&ModSavePolicyModePreview> {
        self.policy_previews.get(&mode)
    }

    /// Computes a deterministic preview of switching from `active_policy_mode` to `target_mode`.
    #[must_use]
    pub fn preview_policy_switch(
        &self,
        target_mode: ModSavePolicyModeView,
    ) -> ModSavePolicySwitchPreview {
        let from_mode = self.active_policy_mode;
        let mut changed_slots = Vec::new();
        let mut newly_openable_slots = Vec::new();
        let mut newly_blocked_slots = Vec::new();
        let mut newly_quarantined_slots = Vec::new();
        let mut released_from_quarantine_slots = Vec::new();

        let mut slots_ordered: Vec<&ModSaveSlotEntry> = self.slots.iter().collect();
        slots_ordered.sort_by(|lhs, rhs| lhs.slot_id.cmp(&rhs.slot_id));

        for slot in slots_ordered {
            let from_decision = slot.active_decision;
            let to_outcome = slot
                .policy_outcomes
                .get(&target_mode)
                .cloned()
                .unwrap_or_else(|| simulate_slot_policy_outcome(slot, target_mode));
            let to_decision = to_outcome.decision;

            if from_decision != to_decision {
                let from_openable = from_decision.is_openable();
                let to_openable = to_decision.is_openable();
                let from_quarantined = from_decision.requires_quarantine();
                let to_quarantined = to_decision.requires_quarantine();

                if !from_openable && to_openable {
                    newly_openable_slots.push(slot.slot_id.clone());
                } else if from_openable && !to_openable {
                    newly_blocked_slots.push(slot.slot_id.clone());
                }

                if !from_quarantined && to_quarantined {
                    newly_quarantined_slots.push(slot.slot_id.clone());
                } else if from_quarantined && !to_quarantined {
                    released_from_quarantine_slots.push(slot.slot_id.clone());
                }

                changed_slots.push(ModSavePolicySwitchSlotDelta {
                    slot_id: slot.slot_id.clone(),
                    from_decision,
                    to_decision,
                    from_writable: from_decision.is_writable(),
                    to_writable: to_decision.is_writable(),
                    from_quarantined,
                    to_quarantined,
                });
            }
        }

        ModSavePolicySwitchPreview {
            from_mode,
            to_mode: target_mode,
            changed_slots,
            newly_openable_slots,
            newly_blocked_slots,
            newly_quarantined_slots,
            released_from_quarantine_slots,
        }
    }

    /// Formats a deterministic LF-only diagnostic summary suitable for clipboard or bug reports.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = writeln!(
            out,
            "Mod Save Quarantine Summary ({}, mode={})",
            self.summary.health_status,
            self.active_policy_mode.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "target_stack_digest_blake3: {}",
            self.target_stack_digest_hex.as_deref().unwrap_or("-")
        );
        let _ = writeln!(
            out,
            "active_report_digest_blake3: {}",
            self.active_report_digest_hex.as_deref().unwrap_or("-")
        );
        let _ = writeln!(
            out,
            "quarantine_manifest_digest_blake3: {}",
            self.quarantine_manifest_digest_hex
                .as_deref()
                .unwrap_or("-")
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for preview in self.policy_previews.values() {
            let _ = writeln!(
                out,
                "policy[{}] rw={} soft_degraded={} ro_quarantine={} blocked={}",
                preview.policy_mode.as_str(),
                preview.allow_read_write_count,
                preview.allow_soft_degraded_count,
                preview.quarantine_read_only_count,
                preview.blocked_count
            );
        }
        for slot in &self.slots {
            let _ = writeln!(
                out,
                "slot[{}] risk={} decision={} writable={} quarantined={} missing={} downgraded={} hash_drifted={} vfs_drifted={}",
                slot.slot_id,
                slot.risk_level.as_str(),
                slot.active_decision.as_str(),
                slot.writable,
                slot.quarantined,
                slot.missing_mods.len(),
                slot.downgraded_mods.len(),
                slot.hash_drifted_mods.len(),
                slot.vfs_hash_drifted
            );
        }
        for alert in &self.quarantine_alerts {
            let _ = writeln!(
                out,
                "alert [{}] {}: {}",
                alert.risk_level.as_str(),
                alert.alert_id(),
                alert.detail
            );
        }
        out
    }

    /// Computes the domain-separated `blake3` state digest using a caller-provided scratch buffer.
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        encode_panel_canonical_bytes_into(self, scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// Computes the domain-separated `blake3` state digest of this snapshot.
    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_state_hash_into(&mut scratch)
    }

    /// Returns the lowercase hex-encoded `blake3` state digest.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        self.state_hash_blake3.clone()
    }

    /// Serializes this snapshot into `out` as pretty LF-terminated deterministic JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_pretty_lf_json_into(self, out)
    }

    /// Serializes this snapshot to a pretty LF-terminated deterministic JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization or UTF-8 conversion fails.
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::with_capacity(1024);
        self.to_deterministic_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Serializes this snapshot into `out` as compact single-line deterministic JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_compact_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        out.clear();
        if let Err(err) = serde_json::to_writer(&mut *out, self) {
            out.clear();
            return Err(InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            });
        }
        Ok(())
    }

    /// Deserializes a snapshot from JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Deserialization`] if the JSON input is malformed.
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    fn recompute_summary_and_hash(&mut self) {
        let mut risk_counts: BTreeMap<String, usize> = BTreeMap::new();
        risk_counts.insert(String::from(ModSaveRiskLevel::Advisory.as_str()), 0);
        risk_counts.insert(String::from(ModSaveRiskLevel::Clean.as_str()), 0);
        risk_counts.insert(String::from(ModSaveRiskLevel::Critical.as_str()), 0);
        risk_counts.insert(String::from(ModSaveRiskLevel::Warning.as_str()), 0);

        let mut reason_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_risk_level = ModSaveRiskLevel::Clean;

        let mut clean_slot_count = 0usize;
        let mut allow_read_write_count = 0usize;
        let mut allow_soft_degraded_count = 0usize;
        let mut quarantine_read_only_count = 0usize;
        let mut blocked_count = 0usize;
        let mut missing_mod_slot_count = 0usize;
        let mut downgraded_mod_slot_count = 0usize;
        let mut hash_drifted_slot_count = 0usize;
        let mut vfs_drifted_slot_count = 0usize;
        let mut corrupted_slot_count = 0usize;

        for slot in &self.slots {
            *risk_counts
                .entry(slot.risk_level.as_str().to_owned())
                .or_insert(0) += 1;
            if slot.risk_level > highest_risk_level {
                highest_risk_level = slot.risk_level;
            }
            if slot.is_clean() {
                clean_slot_count += 1;
            }
            match slot.active_decision {
                ModSaveOpenDecisionView::AllowReadWrite => allow_read_write_count += 1,
                ModSaveOpenDecisionView::AllowSoftDegraded => allow_soft_degraded_count += 1,
                ModSaveOpenDecisionView::OpenQuarantineReadOnly => quarantine_read_only_count += 1,
                ModSaveOpenDecisionView::BlockAndQuarantine => blocked_count += 1,
            }
            if !slot.missing_mods.is_empty()
                || !slot.protected_missing_mods.is_empty()
                || slot
                    .quarantine_reasons
                    .contains(&ModSaveQuarantineReason::MissingMod)
                || slot
                    .quarantine_reasons
                    .contains(&ModSaveQuarantineReason::ProtectedModMissing)
            {
                missing_mod_slot_count += 1;
            }
            if !slot.downgraded_mods.is_empty()
                || slot
                    .quarantine_reasons
                    .contains(&ModSaveQuarantineReason::VersionDowngrade)
            {
                downgraded_mod_slot_count += 1;
            }
            if !slot.hash_drifted_mods.is_empty()
                || slot.vfs_hash_drifted
                || slot
                    .quarantine_reasons
                    .contains(&ModSaveQuarantineReason::ManifestHashDrift)
                || slot
                    .quarantine_reasons
                    .contains(&ModSaveQuarantineReason::VfsHashDrift)
            {
                hash_drifted_slot_count += 1;
            }
            if slot.vfs_hash_drifted
                || slot
                    .quarantine_reasons
                    .contains(&ModSaveQuarantineReason::VfsHashDrift)
            {
                vfs_drifted_slot_count += 1;
            }
            if slot
                .quarantine_reasons
                .contains(&ModSaveQuarantineReason::CorruptedSlot)
            {
                corrupted_slot_count += 1;
            }
        }

        for alert in &self.quarantine_alerts {
            *reason_counts
                .entry(alert.reason.as_str().to_owned())
                .or_insert(0) += 1;
            if alert.risk_level > highest_risk_level {
                highest_risk_level = alert.risk_level;
            }
        }

        let total_slot_count = self.slots.len();
        let quarantined_slot_count = quarantine_read_only_count.saturating_add(blocked_count);
        let total_alert_count = self.quarantine_alerts.len();
        let health_status = String::from(highest_risk_level.as_str());
        let one_line_summary = format!(
            "status={health_status}; mode={}; slots={total_slot_count}; clean={clean_slot_count}; rw={allow_read_write_count}; soft={allow_soft_degraded_count}; ro_quarantine={quarantine_read_only_count}; blocked={blocked_count}; alerts={total_alert_count}",
            self.active_policy_mode.as_str()
        );

        self.summary = ModSaveQuarantinePanelSummary {
            active_policy_mode: self.active_policy_mode,
            total_slot_count,
            clean_slot_count,
            allow_read_write_count,
            allow_soft_degraded_count,
            quarantine_read_only_count,
            blocked_count,
            quarantined_slot_count,
            missing_mod_slot_count,
            downgraded_mod_slot_count,
            hash_drifted_slot_count,
            vfs_drifted_slot_count,
            corrupted_slot_count,
            total_alert_count,
            risk_counts,
            reason_counts,
            highest_risk_level,
            health_status,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::ModSavePolicyMode> for ModSavePolicyModeView {
    fn from(value: unbound_engine_persist::ModSavePolicyMode) -> Self {
        match value {
            unbound_engine_persist::ModSavePolicyMode::StrictBlock => Self::StrictBlock,
            unbound_engine_persist::ModSavePolicyMode::SoftDegradeMissing => {
                Self::SoftDegradeMissing
            }
            unbound_engine_persist::ModSavePolicyMode::QuarantineReadOnly => {
                Self::QuarantineReadOnly
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModSavePolicyModeView> for unbound_engine_persist::ModSavePolicyMode {
    fn from(value: ModSavePolicyModeView) -> Self {
        match value {
            ModSavePolicyModeView::StrictBlock => Self::StrictBlock,
            ModSavePolicyModeView::SoftDegradeMissing => Self::SoftDegradeMissing,
            ModSavePolicyModeView::QuarantineReadOnly => Self::QuarantineReadOnly,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::ModSaveOpenDecision> for ModSaveOpenDecisionView {
    fn from(value: unbound_engine_persist::ModSaveOpenDecision) -> Self {
        match value {
            unbound_engine_persist::ModSaveOpenDecision::AllowReadWrite => Self::AllowReadWrite,
            unbound_engine_persist::ModSaveOpenDecision::AllowSoftDegraded => {
                Self::AllowSoftDegraded
            }
            unbound_engine_persist::ModSaveOpenDecision::OpenQuarantineReadOnly => {
                Self::OpenQuarantineReadOnly
            }
            unbound_engine_persist::ModSaveOpenDecision::BlockAndQuarantine => {
                Self::BlockAndQuarantine
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::ModHazardKind> for ModSaveQuarantineReason {
    fn from(value: unbound_engine_persist::ModHazardKind) -> Self {
        match value {
            unbound_engine_persist::ModHazardKind::MissingMod => Self::MissingMod,
            unbound_engine_persist::ModHazardKind::ProtectedModMissing => Self::ProtectedModMissing,
            unbound_engine_persist::ModHazardKind::ExtraMod => Self::ExtraMod,
            unbound_engine_persist::ModHazardKind::VersionDowngrade => Self::VersionDowngrade,
            unbound_engine_persist::ModHazardKind::VersionUpgrade => Self::VersionUpgrade,
            unbound_engine_persist::ModHazardKind::ManifestHashDrift => Self::ManifestHashDrift,
            unbound_engine_persist::ModHazardKind::VfsHashDrift => Self::VfsHashDrift,
            unbound_engine_persist::ModHazardKind::CorruptedEnvelope
            | unbound_engine_persist::ModHazardKind::CorruptedMetadata => Self::CorruptedSlot,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl ModSaveQuarantinePanelSnapshot {
    /// Builds a panel snapshot directly from `unbound-engine-persist` batch policy reports.
    ///
    /// `active` provides the primary active-policy evaluation and quarantine manifest, while
    /// `comparison_reports` supplies optional authoritative evaluations under other policy modes
    /// (any omitted mode is deterministically simulated from slot hazards).
    #[must_use]
    pub fn from_persist_policy_reports(
        active: &unbound_engine_persist::BatchModSavePolicyReport,
        comparison_reports: &[&unbound_engine_persist::BatchModSavePolicyReport],
    ) -> Self {
        let mut slots = Vec::with_capacity(active.entries.len());
        for eval in active.entries.values() {
            slots.push(slot_input_from_persist_evaluation(eval));
        }

        let mut policy_previews = Vec::with_capacity(1 + comparison_reports.len());
        policy_previews.push(preview_input_from_persist_report(active));
        for report in comparison_reports {
            policy_previews.push(preview_input_from_persist_report(report));
        }

        let input = ModSaveQuarantinePanelInput {
            active_policy_mode: ModSavePolicyModeView::from(active.policy.mode),
            target_stack_digest_hex: active.target_stack_digest_hex.clone(),
            active_report_digest_hex: Some(active.report_digest_hex.clone()),
            quarantine_manifest_digest_hex: Some(
                active.quarantine_manifest.manifest_digest_hex.clone(),
            ),
            slots,
            policy_previews,
        };
        Self::from_input(&input)
    }

    /// Evaluates a `BatchModMigrationAuditReport` under `active_config` and all three policy modes
    /// (`StrictBlock`, `SoftDegradeMissing`, `QuarantineReadOnly`) to produce a full comparison panel.
    ///
    /// # Errors
    /// Returns [`unbound_engine_persist::PersistError`] if `active_config` or the audit report fails
    /// policy validation.
    pub fn from_persist_audit_report(
        audit_report: &unbound_engine_persist::BatchModMigrationAuditReport,
        active_config: &unbound_engine_persist::ModSavePolicyConfig,
    ) -> Result<Self, unbound_engine_persist::PersistError> {
        let active_report =
            unbound_engine_persist::evaluate_audit_report_mod_policy(audit_report, active_config)?;

        let mut strict_cfg = active_config.clone();
        strict_cfg.mode = unbound_engine_persist::ModSavePolicyMode::StrictBlock;
        let strict_report =
            unbound_engine_persist::evaluate_audit_report_mod_policy(audit_report, &strict_cfg)?;

        let mut soft_cfg = active_config.clone();
        soft_cfg.mode = unbound_engine_persist::ModSavePolicyMode::SoftDegradeMissing;
        let soft_report =
            unbound_engine_persist::evaluate_audit_report_mod_policy(audit_report, &soft_cfg)?;

        let mut ro_cfg = active_config.clone();
        ro_cfg.mode = unbound_engine_persist::ModSavePolicyMode::QuarantineReadOnly;
        let ro_report =
            unbound_engine_persist::evaluate_audit_report_mod_policy(audit_report, &ro_cfg)?;

        Ok(Self::from_persist_policy_reports(
            &active_report,
            &[&strict_report, &soft_report, &ro_report],
        ))
    }
}

#[cfg(feature = "debug-overlay")]
fn slot_input_from_persist_evaluation(
    eval: &unbound_engine_persist::SlotModPolicyEvaluation,
) -> ModSaveSlotRecordInput {
    let mut missing_mods: BTreeSet<String> = eval.degraded_missing_mods.iter().cloned().collect();
    let mut protected_missing_mods: BTreeSet<String> = BTreeSet::new();
    let mut downgraded_mods: BTreeSet<String> = eval.downgraded_mods.iter().cloned().collect();
    let mut upgraded_mods: BTreeSet<String> = BTreeSet::new();
    let mut extra_mods: BTreeSet<String> = BTreeSet::new();
    let mut hash_drifted_mods: BTreeSet<String> = eval.hash_drifted_mods.iter().cloned().collect();

    let mut hazards = Vec::with_capacity(eval.hazards.len());
    for hazard in &eval.hazards {
        let reason = ModSaveQuarantineReason::from(hazard.kind);
        if let Some(mod_id) = &hazard.mod_id {
            match reason {
                ModSaveQuarantineReason::MissingMod => {
                    missing_mods.insert(mod_id.clone());
                }
                ModSaveQuarantineReason::ProtectedModMissing => {
                    missing_mods.insert(mod_id.clone());
                    protected_missing_mods.insert(mod_id.clone());
                }
                ModSaveQuarantineReason::VersionDowngrade => {
                    downgraded_mods.insert(mod_id.clone());
                }
                ModSaveQuarantineReason::VersionUpgrade => {
                    upgraded_mods.insert(mod_id.clone());
                }
                ModSaveQuarantineReason::ExtraMod => {
                    extra_mods.insert(mod_id.clone());
                }
                ModSaveQuarantineReason::ManifestHashDrift => {
                    hash_drifted_mods.insert(mod_id.clone());
                }
                ModSaveQuarantineReason::VfsHashDrift | ModSaveQuarantineReason::CorruptedSlot => {}
            }
        }
        hazards.push(ModSaveSlotHazardEntry::new(
            reason,
            hazard.mod_id.as_deref(),
            &hazard.diagnostic_code,
            hazard.blocking,
            &hazard.detail,
        ));
    }

    ModSaveSlotRecordInput {
        slot_id: eval.slot_name.clone(),
        active_decision: ModSaveOpenDecisionView::from(eval.decision),
        legacy_baseline: eval.legacy_baseline,
        saved_stack_digest_hex: eval.saved_stack_digest_hex.clone(),
        missing_mods: missing_mods.into_iter().collect(),
        protected_missing_mods: protected_missing_mods.into_iter().collect(),
        downgraded_mods: downgraded_mods.into_iter().collect(),
        upgraded_mods: upgraded_mods.into_iter().collect(),
        extra_mods: extra_mods.into_iter().collect(),
        hash_drifted_mods: hash_drifted_mods.into_iter().collect(),
        vfs_hash_drifted: eval.vfs_hash_drifted,
        hazards,
        diagnostic_codes: eval.diagnostic_codes.clone(),
        policy_outcomes: BTreeMap::new(),
        summary: eval.summary.clone(),
    }
}

#[cfg(feature = "debug-overlay")]
fn preview_input_from_persist_report(
    report: &unbound_engine_persist::BatchModSavePolicyReport,
) -> ModSavePolicyModePreviewInput {
    let mode = ModSavePolicyModeView::from(report.policy.mode);
    let mut slot_outcomes = BTreeMap::new();
    for (slot_name, eval) in &report.entries {
        let decision = ModSaveOpenDecisionView::from(eval.decision);
        let reasons: BTreeSet<ModSaveQuarantineReason> = eval
            .hazards
            .iter()
            .map(|h| ModSaveQuarantineReason::from(h.kind))
            .collect();
        let risk_level = compute_outcome_risk_level(decision, &reasons);
        slot_outcomes.insert(
            slot_name.clone(),
            ModSaveSlotPolicyOutcome {
                policy_mode: mode,
                decision,
                writable: eval.writable,
                quarantined: eval.quarantined,
                risk_level,
                diagnostic_codes: eval.diagnostic_codes.clone(),
                summary: eval.summary.clone(),
            },
        );
    }

    ModSavePolicyModePreviewInput {
        policy_mode: mode,
        report_digest_hex: Some(report.report_digest_hex.clone()),
        quarantine_manifest_digest_hex: Some(
            report.quarantine_manifest.manifest_digest_hex.clone(),
        ),
        slot_outcomes,
    }
}

fn canonicalize_slot_entry(
    raw: &ModSaveSlotRecordInput,
    active_mode: ModSavePolicyModeView,
    extra_outcomes: Option<&BTreeMap<ModSavePolicyModeView, ModSaveSlotPolicyOutcome>>,
) -> ModSaveSlotEntry {
    let slot_id = raw.slot_id.trim().to_owned();
    let mut missing_set: BTreeSet<String> = normalize_string_list(&raw.missing_mods);
    let mut protected_missing_set: BTreeSet<String> =
        normalize_string_list(&raw.protected_missing_mods);
    let mut downgraded_set: BTreeSet<String> = normalize_string_list(&raw.downgraded_mods);
    let mut upgraded_set: BTreeSet<String> = normalize_string_list(&raw.upgraded_mods);
    let mut extra_set: BTreeSet<String> = normalize_string_list(&raw.extra_mods);
    let mut hash_drifted_set: BTreeSet<String> = normalize_string_list(&raw.hash_drifted_mods);
    let mut vfs_hash_drifted = raw.vfs_hash_drifted;

    let mut quarantine_reasons: BTreeSet<ModSaveQuarantineReason> = BTreeSet::new();
    let mut affected_mod_ids: BTreeSet<String> = BTreeSet::new();
    let mut diagnostic_codes_set: BTreeSet<String> = normalize_string_list(&raw.diagnostic_codes);

    let mut hazards: Vec<ModSaveSlotHazardEntry> = raw
        .hazards
        .iter()
        .map(|h| {
            let mut normalized = h.clone();
            normalized.mod_id = normalize_opt_string(h.mod_id.as_deref());
            normalized.diagnostic_code = h.diagnostic_code.trim().to_owned();
            quarantine_reasons.insert(normalized.reason);
            if !normalized.diagnostic_code.is_empty() {
                diagnostic_codes_set.insert(normalized.diagnostic_code.clone());
            }
            if let Some(mod_id) = &normalized.mod_id {
                affected_mod_ids.insert(mod_id.clone());
                match normalized.reason {
                    ModSaveQuarantineReason::MissingMod => {
                        missing_set.insert(mod_id.clone());
                    }
                    ModSaveQuarantineReason::ProtectedModMissing => {
                        missing_set.insert(mod_id.clone());
                        protected_missing_set.insert(mod_id.clone());
                    }
                    ModSaveQuarantineReason::VersionDowngrade => {
                        downgraded_set.insert(mod_id.clone());
                    }
                    ModSaveQuarantineReason::VersionUpgrade => {
                        upgraded_set.insert(mod_id.clone());
                    }
                    ModSaveQuarantineReason::ExtraMod => {
                        extra_set.insert(mod_id.clone());
                    }
                    ModSaveQuarantineReason::ManifestHashDrift => {
                        hash_drifted_set.insert(mod_id.clone());
                    }
                    ModSaveQuarantineReason::VfsHashDrift
                    | ModSaveQuarantineReason::CorruptedSlot => {}
                }
            }
            if normalized.reason == ModSaveQuarantineReason::VfsHashDrift {
                vfs_hash_drifted = true;
            }
            normalized
        })
        .collect();

    // Ensure protected missing mods are also reflected in missing_set and quarantine_reasons.
    for mod_id in &protected_missing_set {
        missing_set.insert(mod_id.clone());
    }
    if !missing_set.is_empty() && protected_missing_set.len() < missing_set.len() {
        quarantine_reasons.insert(ModSaveQuarantineReason::MissingMod);
    }
    if !protected_missing_set.is_empty() {
        quarantine_reasons.insert(ModSaveQuarantineReason::ProtectedModMissing);
    }
    if !downgraded_set.is_empty() {
        quarantine_reasons.insert(ModSaveQuarantineReason::VersionDowngrade);
    }
    if !upgraded_set.is_empty() {
        quarantine_reasons.insert(ModSaveQuarantineReason::VersionUpgrade);
    }
    if !extra_set.is_empty() {
        quarantine_reasons.insert(ModSaveQuarantineReason::ExtraMod);
    }
    if !hash_drifted_set.is_empty() {
        quarantine_reasons.insert(ModSaveQuarantineReason::ManifestHashDrift);
    }
    if vfs_hash_drifted {
        quarantine_reasons.insert(ModSaveQuarantineReason::VfsHashDrift);
    }

    affected_mod_ids.extend(missing_set.iter().cloned());
    affected_mod_ids.extend(protected_missing_set.iter().cloned());
    affected_mod_ids.extend(downgraded_set.iter().cloned());
    affected_mod_ids.extend(upgraded_set.iter().cloned());
    affected_mod_ids.extend(extra_set.iter().cloned());
    affected_mod_ids.extend(hash_drifted_set.iter().cloned());

    hazards.sort_by(compare_hazards);
    hazards.dedup();

    let mut risk_level = compute_outcome_risk_level(raw.active_decision, &quarantine_reasons);
    for hazard in &hazards {
        if hazard.risk_level > risk_level {
            risk_level = hazard.risk_level;
        }
    }

    let mut entry = ModSaveSlotEntry {
        slot_id,
        active_decision: raw.active_decision,
        risk_level,
        writable: raw.active_decision.is_writable(),
        quarantined: raw.active_decision.requires_quarantine(),
        legacy_baseline: raw.legacy_baseline,
        saved_stack_digest_hex: normalize_opt_string(raw.saved_stack_digest_hex.as_deref()),
        quarantine_reasons,
        missing_mods: missing_set.into_iter().collect(),
        protected_missing_mods: protected_missing_set.into_iter().collect(),
        downgraded_mods: downgraded_set.into_iter().collect(),
        upgraded_mods: upgraded_set.into_iter().collect(),
        extra_mods: extra_set.into_iter().collect(),
        hash_drifted_mods: hash_drifted_set.into_iter().collect(),
        vfs_hash_drifted,
        affected_mod_ids,
        hazards,
        diagnostic_codes: diagnostic_codes_set.into_iter().collect(),
        policy_outcomes: BTreeMap::new(),
        summary: raw.summary.clone(),
    };

    // Populate all 3 policy outcomes: explicit preview > raw slot outcome > active mode > simulated.
    for mode in ModSavePolicyModeView::ALL {
        let outcome = extra_outcomes
            .and_then(|map| map.get(&mode))
            .cloned()
            .or_else(|| {
                raw.policy_outcomes
                    .get(&mode)
                    .map(canonicalize_policy_outcome)
            })
            .unwrap_or_else(|| {
                if mode == active_mode {
                    ModSaveSlotPolicyOutcome {
                        policy_mode: active_mode,
                        decision: entry.active_decision,
                        writable: entry.writable,
                        quarantined: entry.quarantined,
                        risk_level: entry.risk_level,
                        diagnostic_codes: entry.diagnostic_codes.clone(),
                        summary: entry.summary.clone(),
                    }
                } else {
                    simulate_slot_policy_outcome(&entry, mode)
                }
            });
        entry.policy_outcomes.insert(mode, outcome);
    }

    entry
}

fn canonicalize_policy_outcome(raw: &ModSaveSlotPolicyOutcome) -> ModSaveSlotPolicyOutcome {
    let codes: Vec<String> = normalize_string_list(&raw.diagnostic_codes)
        .into_iter()
        .collect();
    ModSaveSlotPolicyOutcome {
        policy_mode: raw.policy_mode,
        decision: raw.decision,
        writable: raw.decision.is_writable(),
        quarantined: raw.decision.requires_quarantine(),
        risk_level: raw.risk_level,
        diagnostic_codes: codes,
        summary: raw.summary.clone(),
    }
}

fn compute_outcome_risk_level(
    decision: ModSaveOpenDecisionView,
    reasons: &BTreeSet<ModSaveQuarantineReason>,
) -> ModSaveRiskLevel {
    let mut risk = classify_decision_risk_level(decision);
    for &reason in reasons {
        let candidate = classify_reason_risk_level(reason);
        if candidate > risk {
            risk = candidate;
        }
    }
    risk
}

fn build_quarantine_alerts(slots: &[ModSaveSlotEntry]) -> Vec<ModSaveQuarantineAlertEntry> {
    let mut alerts = Vec::new();
    for slot in slots {
        for hazard in &slot.hazards {
            alerts.push(ModSaveQuarantineAlertEntry {
                slot_id: slot.slot_id.clone(),
                reason: hazard.reason,
                mod_id: hazard.mod_id.clone(),
                risk_level: hazard.risk_level,
                blocking: hazard.blocking,
                diagnostic_code: hazard.diagnostic_code.clone(),
                detail: hazard.detail.clone(),
            });
        }
    }
    alerts.sort_by(compare_alerts);
    alerts.dedup();
    alerts
}

fn build_policy_previews(
    slots: &[ModSaveSlotEntry],
    active_mode: ModSavePolicyModeView,
    preview_meta: &BTreeMap<ModSavePolicyModeView, (Option<String>, Option<String>)>,
    active_report_digest_hex: Option<String>,
    active_quarantine_manifest_digest_hex: Option<String>,
) -> BTreeMap<ModSavePolicyModeView, ModSavePolicyModePreview> {
    let mut previews = BTreeMap::new();
    for mode in ModSavePolicyModeView::ALL {
        let mut allow_read_write_count = 0usize;
        let mut allow_soft_degraded_count = 0usize;
        let mut quarantine_read_only_count = 0usize;
        let mut blocked_count = 0usize;
        let mut slot_decisions = BTreeMap::new();

        for slot in slots {
            let decision = slot
                .policy_outcomes
                .get(&mode)
                .map_or_else(|| simulate_slot_policy_outcome(slot, mode).decision, |o| o.decision);
            match decision {
                ModSaveOpenDecisionView::AllowReadWrite => allow_read_write_count += 1,
                ModSaveOpenDecisionView::AllowSoftDegraded => allow_soft_degraded_count += 1,
                ModSaveOpenDecisionView::OpenQuarantineReadOnly => quarantine_read_only_count += 1,
                ModSaveOpenDecisionView::BlockAndQuarantine => blocked_count += 1,
            }
            slot_decisions.insert(slot.slot_id.clone(), decision);
        }

        let total_slots = slots.len();
        let quarantined_slot_count = quarantine_read_only_count.saturating_add(blocked_count);
        let openable_slot_count = total_slots.saturating_sub(blocked_count);
        let writable_slot_count = allow_read_write_count.saturating_add(allow_soft_degraded_count);

        let (report_digest_hex, quarantine_manifest_digest_hex) = preview_meta
            .get(&mode)
            .cloned()
            .unwrap_or_else(|| {
                if mode == active_mode {
                    (
                        active_report_digest_hex.clone(),
                        active_quarantine_manifest_digest_hex.clone(),
                    )
                } else {
                    (None, None)
                }
            });

        previews.insert(
            mode,
            ModSavePolicyModePreview {
                policy_mode: mode,
                report_digest_hex,
                quarantine_manifest_digest_hex,
                total_slots,
                allow_read_write_count,
                allow_soft_degraded_count,
                quarantine_read_only_count,
                blocked_count,
                quarantined_slot_count,
                openable_slot_count,
                writable_slot_count,
                slot_decisions,
            },
        );
    }
    previews
}

fn empty_summary(active_policy_mode: ModSavePolicyModeView) -> ModSaveQuarantinePanelSummary {
    ModSaveQuarantinePanelSummary {
        active_policy_mode,
        total_slot_count: 0,
        clean_slot_count: 0,
        allow_read_write_count: 0,
        allow_soft_degraded_count: 0,
        quarantine_read_only_count: 0,
        blocked_count: 0,
        quarantined_slot_count: 0,
        missing_mod_slot_count: 0,
        downgraded_mod_slot_count: 0,
        hash_drifted_slot_count: 0,
        vfs_drifted_slot_count: 0,
        corrupted_slot_count: 0,
        total_alert_count: 0,
        risk_counts: BTreeMap::new(),
        reason_counts: BTreeMap::new(),
        highest_risk_level: ModSaveRiskLevel::Clean,
        health_status: String::from("clean"),
        one_line_summary: String::new(),
    }
}

fn sort_slots(slots: &mut [ModSaveSlotEntry], order: ModSaveSlotSortOrder) {
    slots.sort_by(|lhs, rhs| match order {
        ModSaveSlotSortOrder::SlotIdAscending => lhs.slot_id.cmp(&rhs.slot_id),
        ModSaveSlotSortOrder::RiskLevelDescending => rhs
            .risk_level
            .cmp(&lhs.risk_level)
            .then_with(|| rhs.quarantined.cmp(&lhs.quarantined))
            .then_with(|| lhs.slot_id.cmp(&rhs.slot_id)),
        ModSaveSlotSortOrder::HazardCountDescending => rhs
            .hazards
            .len()
            .cmp(&lhs.hazards.len())
            .then_with(|| rhs.risk_level.cmp(&lhs.risk_level))
            .then_with(|| lhs.slot_id.cmp(&rhs.slot_id)),
        ModSaveSlotSortOrder::QuarantinedFirst => rhs
            .quarantined
            .cmp(&lhs.quarantined)
            .then_with(|| rhs.risk_level.cmp(&lhs.risk_level))
            .then_with(|| lhs.slot_id.cmp(&rhs.slot_id)),
    });
}

fn compare_hazards(lhs: &ModSaveSlotHazardEntry, rhs: &ModSaveSlotHazardEntry) -> Ordering {
    rhs.risk_level
        .cmp(&lhs.risk_level)
        .then_with(|| rhs.blocking.cmp(&lhs.blocking))
        .then_with(|| lhs.reason.cmp(&rhs.reason))
        .then_with(|| lhs.mod_id.cmp(&rhs.mod_id))
        .then_with(|| lhs.diagnostic_code.cmp(&rhs.diagnostic_code))
        .then_with(|| lhs.detail.cmp(&rhs.detail))
}

fn compare_alerts(
    lhs: &ModSaveQuarantineAlertEntry,
    rhs: &ModSaveQuarantineAlertEntry,
) -> Ordering {
    rhs.risk_level
        .cmp(&lhs.risk_level)
        .then_with(|| rhs.blocking.cmp(&lhs.blocking))
        .then_with(|| lhs.slot_id.cmp(&rhs.slot_id))
        .then_with(|| lhs.reason.cmp(&rhs.reason))
        .then_with(|| lhs.mod_id.cmp(&rhs.mod_id))
        .then_with(|| lhs.diagnostic_code.cmp(&rhs.diagnostic_code))
        .then_with(|| lhs.detail.cmp(&rhs.detail))
}

fn normalize_string_list(values: &[String]) -> BTreeSet<String> {
    values
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn normalize_opt_string(value: Option<&str>) -> Option<String> {
    value.map(|raw| raw.trim().to_owned()).filter(|s| !s.is_empty())
}

fn serialize_pretty_lf_json_into<T: Serialize>(
    value: &T,
    out: &mut Vec<u8>,
) -> Result<(), InspectorError> {
    out.clear();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"  ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut *out, formatter);
    if let Err(err) = value.serialize(&mut serializer) {
        out.clear();
        return Err(InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        });
    }
    out.push(b'\n');
    Ok(())
}

fn encode_panel_canonical_bytes_into(snapshot: &ModSaveQuarantinePanelSnapshot, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(MOD_SAVE_QUARANTINE_PANEL_DIGEST_DOMAIN);
    out.extend_from_slice(&snapshot.schema_version.to_le_bytes());
    out.push(snapshot.active_policy_mode.tag());
    write_opt_str(out, snapshot.target_stack_digest_hex.as_deref());
    write_opt_str(out, snapshot.active_report_digest_hex.as_deref());
    write_opt_str(out, snapshot.quarantine_manifest_digest_hex.as_deref());

    out.extend_from_slice(&(snapshot.slots.len() as u64).to_le_bytes());
    for slot in &snapshot.slots {
        write_len_str(out, &slot.slot_id);
        out.push(slot.active_decision.tag());
        out.push(slot.risk_level.rank());
        out.push(u8::from(slot.writable));
        out.push(u8::from(slot.quarantined));
        out.push(u8::from(slot.legacy_baseline));
        write_opt_str(out, slot.saved_stack_digest_hex.as_deref());

        out.extend_from_slice(&(slot.quarantine_reasons.len() as u64).to_le_bytes());
        for reason in &slot.quarantine_reasons {
            out.push(reason.tag());
        }

        write_str_slice(out, &slot.missing_mods);
        write_str_slice(out, &slot.protected_missing_mods);
        write_str_slice(out, &slot.downgraded_mods);
        write_str_slice(out, &slot.upgraded_mods);
        write_str_slice(out, &slot.extra_mods);
        write_str_slice(out, &slot.hash_drifted_mods);
        out.push(u8::from(slot.vfs_hash_drifted));

        out.extend_from_slice(&(slot.hazards.len() as u64).to_le_bytes());
        for hazard in &slot.hazards {
            out.push(hazard.reason.tag());
            write_opt_str(out, hazard.mod_id.as_deref());
            write_len_str(out, &hazard.diagnostic_code);
            out.push(u8::from(hazard.blocking));
            out.push(hazard.risk_level.rank());
            write_len_str(out, &hazard.detail);
        }

        write_str_slice(out, &slot.diagnostic_codes);

        out.extend_from_slice(&(slot.policy_outcomes.len() as u64).to_le_bytes());
        for (mode, outcome) in &slot.policy_outcomes {
            out.push(mode.tag());
            out.push(outcome.decision.tag());
            out.push(u8::from(outcome.writable));
            out.push(u8::from(outcome.quarantined));
            out.push(outcome.risk_level.rank());
            write_str_slice(out, &outcome.diagnostic_codes);
            write_len_str(out, &outcome.summary);
        }

        write_len_str(out, &slot.summary);
    }

    out.extend_from_slice(&(snapshot.quarantine_alerts.len() as u64).to_le_bytes());
    for alert in &snapshot.quarantine_alerts {
        write_len_str(out, &alert.slot_id);
        out.push(alert.reason.tag());
        write_opt_str(out, alert.mod_id.as_deref());
        out.push(alert.risk_level.rank());
        out.push(u8::from(alert.blocking));
        write_len_str(out, &alert.diagnostic_code);
        write_len_str(out, &alert.detail);
    }

    out.extend_from_slice(&(snapshot.policy_previews.len() as u64).to_le_bytes());
    for (mode, preview) in &snapshot.policy_previews {
        out.push(mode.tag());
        write_opt_str(out, preview.report_digest_hex.as_deref());
        write_opt_str(out, preview.quarantine_manifest_digest_hex.as_deref());
        out.extend_from_slice(&(preview.total_slots as u64).to_le_bytes());
        out.extend_from_slice(&(preview.allow_read_write_count as u64).to_le_bytes());
        out.extend_from_slice(&(preview.allow_soft_degraded_count as u64).to_le_bytes());
        out.extend_from_slice(&(preview.quarantine_read_only_count as u64).to_le_bytes());
        out.extend_from_slice(&(preview.blocked_count as u64).to_le_bytes());
        out.extend_from_slice(&(preview.slot_decisions.len() as u64).to_le_bytes());
        for (slot_id, decision) in &preview.slot_decisions {
            write_len_str(out, slot_id);
            out.push(decision.tag());
        }
    }
}

fn write_str_slice(out: &mut Vec<u8>, values: &[String]) {
    out.extend_from_slice(&(values.len() as u64).to_le_bytes());
    for value in values {
        write_len_str(out, value);
    }
}

fn write_len_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push(1);
            write_len_str(out, s);
        }
        None => out.push(0),
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_missing_slot(slot_id: &str) -> ModSaveSlotRecordInput {
        ModSaveSlotRecordInput {
            slot_id: slot_id.to_owned(),
            active_decision: ModSaveOpenDecisionView::BlockAndQuarantine,
            legacy_baseline: false,
            saved_stack_digest_hex: Some(String::from(
                "1111111111111111111111111111111111111111111111111111111111111111",
            )),
            missing_mods: vec![String::from("weather_fx")],
            protected_missing_mods: Vec::new(),
            downgraded_mods: Vec::new(),
            upgraded_mods: Vec::new(),
            extra_mods: Vec::new(),
            hash_drifted_mods: Vec::new(),
            vfs_hash_drifted: false,
            hazards: vec![ModSaveSlotHazardEntry::new(
                ModSaveQuarantineReason::MissingMod,
                Some("weather_fx"),
                "MOD_POLICY_STRICT_BLOCKED",
                true,
                "mod 'weather_fx' recorded in save is missing",
            )],
            diagnostic_codes: vec![String::from("MOD_POLICY_STRICT_BLOCKED")],
            policy_outcomes: BTreeMap::new(),
            summary: String::from("blocked under strict mode due to missing mod 'weather_fx'"),
        }
    }

    fn sample_downgrade_and_drift_slot(slot_id: &str) -> ModSaveSlotRecordInput {
        ModSaveSlotRecordInput {
            slot_id: slot_id.to_owned(),
            active_decision: ModSaveOpenDecisionView::BlockAndQuarantine,
            legacy_baseline: false,
            saved_stack_digest_hex: Some(String::from(
                "2222222222222222222222222222222222222222222222222222222222222222",
            )),
            missing_mods: Vec::new(),
            protected_missing_mods: Vec::new(),
            downgraded_mods: vec![String::from("combat_overhaul")],
            upgraded_mods: Vec::new(),
            extra_mods: Vec::new(),
            hash_drifted_mods: vec![String::from("weapons_pack")],
            vfs_hash_drifted: true,
            hazards: vec![
                ModSaveSlotHazardEntry::new(
                    ModSaveQuarantineReason::VersionDowngrade,
                    Some("combat_overhaul"),
                    "MOD_POLICY_VERSION_DOWNGRADE",
                    true,
                    "mod 'combat_overhaul' downgraded from 2.1.0 to 2.0.0",
                ),
                ModSaveSlotHazardEntry::new(
                    ModSaveQuarantineReason::ManifestHashDrift,
                    Some("weapons_pack"),
                    "MOD_POLICY_MANIFEST_HASH_DRIFT",
                    true,
                    "mod 'weapons_pack' manifest sha256 mismatch",
                ),
                ModSaveSlotHazardEntry::new(
                    ModSaveQuarantineReason::VfsHashDrift,
                    None::<&str>,
                    "MOD_POLICY_VFS_HASH_DRIFT",
                    true,
                    "vfs snapshot blake3 digest mismatch",
                ),
            ],
            diagnostic_codes: vec![
                String::from("MOD_POLICY_MANIFEST_HASH_DRIFT"),
                String::from("MOD_POLICY_VERSION_DOWNGRADE"),
                String::from("MOD_POLICY_VFS_HASH_DRIFT"),
            ],
            policy_outcomes: BTreeMap::new(),
            summary: String::from("blocked due to version downgrade and hash drift"),
        }
    }

    #[test]
    fn empty_and_all_clean_slots_report_zero_quarantine_alerts() {
        let empty = ModSaveQuarantinePanelSnapshot::empty();
        assert_eq!(empty.schema_version, MOD_SAVE_QUARANTINE_PANEL_SCHEMA_VERSION);
        assert_eq!(empty.summary.health_status, "clean");
        assert_eq!(empty.summary.total_slot_count, 0);
        assert_eq!(empty.summary.quarantined_slot_count, 0);
        assert_eq!(empty.summary.total_alert_count, 0);
        assert_eq!(empty.state_hash_blake3.len(), 64);

        let clean_input = ModSaveQuarantinePanelInput {
            active_policy_mode: ModSavePolicyModeView::StrictBlock,
            target_stack_digest_hex: Some(String::from("aaaa")),
            active_report_digest_hex: None,
            quarantine_manifest_digest_hex: None,
            slots: vec![
                ModSaveSlotRecordInput::clean("slot_02", Some(String::from("aaaa"))),
                ModSaveSlotRecordInput::clean("slot_01", Some(String::from("aaaa"))),
            ],
            policy_previews: Vec::new(),
        };
        let snapshot = ModSaveQuarantinePanelSnapshot::from_input(&clean_input);
        assert_eq!(snapshot.summary.health_status, "clean");
        assert_eq!(snapshot.summary.highest_risk_level, ModSaveRiskLevel::Clean);
        assert_eq!(snapshot.summary.total_slot_count, 2);
        assert_eq!(snapshot.summary.clean_slot_count, 2);
        assert_eq!(snapshot.summary.allow_read_write_count, 2);
        assert_eq!(snapshot.summary.quarantined_slot_count, 0);
        assert_eq!(snapshot.summary.total_alert_count, 0);
        assert!(snapshot.quarantine_alerts.is_empty());

        for mode in ModSavePolicyModeView::ALL {
            let preview = snapshot.policy_preview(mode).expect("policy preview");
            assert_eq!(preview.allow_read_write_count, 2);
            assert_eq!(preview.quarantined_slot_count, 0);
            assert_eq!(preview.blocked_count, 0);
        }
        assert!(
            snapshot
                .preview_policy_switch(ModSavePolicyModeView::SoftDegradeMissing)
                .is_empty()
        );
    }

    #[test]
    fn fault_slots_aggregate_reasons_and_preview_three_policy_modes() {
        let input = ModSaveQuarantinePanelInput {
            active_policy_mode: ModSavePolicyModeView::StrictBlock,
            target_stack_digest_hex: Some(String::from("deadbeef")),
            active_report_digest_hex: None,
            quarantine_manifest_digest_hex: None,
            slots: vec![
                ModSaveSlotRecordInput::clean("slot_clean", Some(String::from("deadbeef"))),
                sample_missing_slot("slot_missing"),
                sample_downgrade_and_drift_slot("slot_drift"),
            ],
            policy_previews: Vec::new(),
        };

        let snapshot = ModSaveQuarantinePanelSnapshot::from_input(&input);
        assert_eq!(snapshot.summary.total_slot_count, 3);
        assert_eq!(snapshot.summary.clean_slot_count, 1);
        assert_eq!(snapshot.summary.blocked_count, 2);
        assert_eq!(snapshot.summary.quarantined_slot_count, 2);
        assert_eq!(snapshot.summary.missing_mod_slot_count, 1);
        assert_eq!(snapshot.summary.downgraded_mod_slot_count, 1);
        assert_eq!(snapshot.summary.hash_drifted_slot_count, 1);
        assert_eq!(snapshot.summary.vfs_drifted_slot_count, 1);
        assert_eq!(snapshot.summary.total_alert_count, 4);

        let strict_preview = snapshot
            .policy_preview(ModSavePolicyModeView::StrictBlock)
            .expect("strict preview");
        assert_eq!(strict_preview.allow_read_write_count, 1);
        assert_eq!(strict_preview.blocked_count, 2);

        let soft_preview = snapshot
            .policy_preview(ModSavePolicyModeView::SoftDegradeMissing)
            .expect("soft preview");
        assert_eq!(soft_preview.allow_read_write_count, 1);
        assert_eq!(soft_preview.allow_soft_degraded_count, 1);
        assert_eq!(soft_preview.blocked_count, 1);

        let ro_preview = snapshot
            .policy_preview(ModSavePolicyModeView::QuarantineReadOnly)
            .expect("ro preview");
        assert_eq!(ro_preview.allow_read_write_count, 1);
        assert_eq!(ro_preview.quarantine_read_only_count, 2);
        assert_eq!(ro_preview.blocked_count, 0);

        let switch_to_soft =
            snapshot.preview_policy_switch(ModSavePolicyModeView::SoftDegradeMissing);
        assert_eq!(switch_to_soft.changed_slots.len(), 1);
        assert_eq!(switch_to_soft.newly_openable_slots, vec!["slot_missing"]);
        assert_eq!(
            switch_to_soft.released_from_quarantine_slots,
            vec!["slot_missing"]
        );

        let switch_to_ro =
            snapshot.preview_policy_switch(ModSavePolicyModeView::QuarantineReadOnly);
        assert_eq!(switch_to_ro.changed_slots.len(), 2);
        assert_eq!(
            switch_to_ro.newly_openable_slots,
            vec!["slot_drift", "slot_missing"]
        );
        assert!(switch_to_ro.released_from_quarantine_slots.is_empty());
    }

    #[test]
    fn filter_by_slot_mod_and_risk_level_and_diff_two_snapshots() {
        let before_input = ModSaveQuarantinePanelInput {
            active_policy_mode: ModSavePolicyModeView::StrictBlock,
            slots: vec![
                ModSaveSlotRecordInput::clean("slot_01", Some(String::from("aa"))),
                sample_missing_slot("slot_02"),
                sample_downgrade_and_drift_slot("slot_03"),
            ],
            ..ModSaveQuarantinePanelInput::default()
        };
        let before = ModSaveQuarantinePanelSnapshot::from_input(&before_input);

        let by_mod = before.filtered(
            &ModSaveQuarantinePanelFilter::new()
                .with_mod_id("combat_overhaul")
                .with_min_risk_level(ModSaveRiskLevel::Critical),
        );
        assert_eq!(by_mod.slots.len(), 1);
        assert_eq!(by_mod.slots[0].slot_id, "slot_03");
        assert_eq!(by_mod.quarantine_alerts.len(), 1);
        assert_eq!(
            by_mod.quarantine_alerts[0].reason,
            ModSaveQuarantineReason::VersionDowngrade
        );

        let by_slot = before.filtered(
            &ModSaveQuarantinePanelFilter::new()
                .with_slot_id("slot_02")
                .with_only_quarantined(true),
        );
        assert_eq!(by_slot.slots.len(), 1);
        assert_eq!(by_slot.slots[0].slot_id, "slot_02");

        let mut after_input = before_input;
        after_input.active_policy_mode = ModSavePolicyModeView::SoftDegradeMissing;
        after_input.slots[1].active_decision = ModSaveOpenDecisionView::AllowSoftDegraded;
        after_input.slots[1].hazards[0].blocking = false;
        after_input.slots[1].hazards[0].diagnostic_code =
            String::from("MOD_POLICY_SOFT_DEGRADE_MISSING");
        let after = ModSaveQuarantinePanelSnapshot::from_input(&after_input);

        let diff = diff_mod_save_quarantine_panels(&before, &after);
        assert!(diff.state_hash_changed);
        assert!(diff.active_policy_mode_changed);
        assert_eq!(diff.released_quarantined_slots, vec!["slot_02"]);
        assert_eq!(diff.decision_changes.len(), 1);
        assert_eq!(diff.decision_changes[0].slot_id, "slot_02");
        assert_eq!(
            diff.decision_changes[0].after_decision,
            ModSaveOpenDecisionView::AllowSoftDegraded
        );
        assert!(!diff.is_empty());

        let self_diff = diff_mod_save_quarantine_panels(&before, &before);
        assert!(self_diff.is_empty());
    }

    #[test]
    fn input_order_invariance_and_reusable_buffer_lf_json_byte_identity() {
        let input_a = ModSaveQuarantinePanelInput {
            active_policy_mode: ModSavePolicyModeView::StrictBlock,
            slots: vec![
                sample_downgrade_and_drift_slot("slot_z"),
                sample_missing_slot("slot_m"),
                ModSaveSlotRecordInput::clean("slot_a", Some(String::from("cafe"))),
            ],
            ..ModSaveQuarantinePanelInput::default()
        };

        let mut drift_reversed = sample_downgrade_and_drift_slot("slot_z");
        drift_reversed.hazards.reverse();
        drift_reversed.diagnostic_codes.reverse();
        let input_b = ModSaveQuarantinePanelInput {
            active_policy_mode: ModSavePolicyModeView::StrictBlock,
            slots: vec![
                ModSaveSlotRecordInput::clean("slot_a", Some(String::from("cafe"))),
                drift_reversed,
                sample_missing_slot("slot_m"),
            ],
            ..ModSaveQuarantinePanelInput::default()
        };

        let snap_a = ModSaveQuarantinePanelSnapshot::from_input(&input_a);
        let snap_b = ModSaveQuarantinePanelSnapshot::from_input(&input_b);
        assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
        assert_eq!(snap_a, snap_b);

        let json_a = snap_a.to_deterministic_json().expect("json a");
        let json_b = snap_b.to_deterministic_json().expect("json b");
        assert_eq!(json_a.as_bytes(), json_b.as_bytes());
        assert!(!json_a.contains('\r'));
        assert!(json_a.ends_with('\n'));

        let mut reusable = b"stale-prefix-bytes".to_vec();
        snap_a
            .to_deterministic_json_into(&mut reusable)
            .expect("json into 1");
        assert_eq!(reusable.as_slice(), json_a.as_bytes());

        reusable.extend_from_slice(b"trailing-garbage");
        snap_b
            .to_deterministic_json_into(&mut reusable)
            .expect("json into 2");
        assert_eq!(reusable.as_slice(), json_a.as_bytes());

        let parsed = ModSaveQuarantinePanelSnapshot::from_json(&json_a).expect("roundtrip");
        assert_eq!(parsed, snap_a);
        assert_eq!(parsed.compute_state_hash(), snap_a.compute_state_hash());
    }
}
