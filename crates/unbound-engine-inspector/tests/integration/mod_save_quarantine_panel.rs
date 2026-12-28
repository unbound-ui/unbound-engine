use std::collections::BTreeMap;

use unbound_engine_inspector::{
    MOD_SAVE_QUARANTINE_PANEL_SCHEMA_VERSION, ModSaveOpenDecisionView,
    ModSavePolicyModePreviewInput, ModSavePolicyModeView, ModSaveQuarantinePanelFilter,
    ModSaveQuarantinePanelInput, ModSaveQuarantinePanelSnapshot, ModSaveQuarantineReason,
    ModSaveRiskLevel, ModSaveSlotHazardEntry, ModSaveSlotPolicyOutcome, ModSaveSlotRecordInput,
    ModSaveSlotSortOrder, diff_mod_save_quarantine_panels,
};

fn build_missing_mod_slot(slot_id: &str, mod_id: &str) -> ModSaveSlotRecordInput {
    ModSaveSlotRecordInput {
        slot_id: slot_id.to_owned(),
        active_decision: ModSaveOpenDecisionView::BlockAndQuarantine,
        legacy_baseline: false,
        saved_stack_digest_hex: Some(String::from(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        )),
        missing_mods: vec![mod_id.to_owned()],
        protected_missing_mods: Vec::new(),
        downgraded_mods: Vec::new(),
        upgraded_mods: Vec::new(),
        extra_mods: Vec::new(),
        hash_drifted_mods: Vec::new(),
        vfs_hash_drifted: true,
        hazards: vec![
            ModSaveSlotHazardEntry::new(
                ModSaveQuarantineReason::MissingMod,
                Some(mod_id),
                "MOD_POLICY_STRICT_BLOCKED",
                true,
                format!("mod '{mod_id}' recorded in save is missing from runtime"),
            ),
            ModSaveSlotHazardEntry::new(
                ModSaveQuarantineReason::VfsHashDrift,
                None::<&str>,
                "MOD_POLICY_VFS_HASH_DRIFT",
                true,
                "vfs snapshot blake3 mismatch caused by missing mod",
            ),
        ],
        diagnostic_codes: vec![
            String::from("MOD_POLICY_STRICT_BLOCKED"),
            String::from("MOD_POLICY_VFS_HASH_DRIFT"),
        ],
        policy_outcomes: BTreeMap::new(),
        summary: format!("strictly blocked: missing mod '{mod_id}'"),
    }
}

fn build_protected_missing_slot(slot_id: &str, mod_id: &str) -> ModSaveSlotRecordInput {
    ModSaveSlotRecordInput {
        slot_id: slot_id.to_owned(),
        active_decision: ModSaveOpenDecisionView::BlockAndQuarantine,
        legacy_baseline: false,
        saved_stack_digest_hex: Some(String::from(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        )),
        missing_mods: vec![mod_id.to_owned()],
        protected_missing_mods: vec![mod_id.to_owned()],
        downgraded_mods: Vec::new(),
        upgraded_mods: Vec::new(),
        extra_mods: Vec::new(),
        hash_drifted_mods: Vec::new(),
        vfs_hash_drifted: false,
        hazards: vec![ModSaveSlotHazardEntry::new(
            ModSaveQuarantineReason::ProtectedModMissing,
            Some(mod_id),
            "MOD_POLICY_PROTECTED_MOD_MISSING",
            true,
            format!("protected mod '{mod_id}' is missing"),
        )],
        diagnostic_codes: vec![String::from("MOD_POLICY_PROTECTED_MOD_MISSING")],
        policy_outcomes: BTreeMap::new(),
        summary: format!("blocked: protected mod '{mod_id}' is missing"),
    }
}

fn build_downgrade_and_hash_drift_slot(slot_id: &str) -> ModSaveSlotRecordInput {
    ModSaveSlotRecordInput {
        slot_id: slot_id.to_owned(),
        active_decision: ModSaveOpenDecisionView::BlockAndQuarantine,
        legacy_baseline: false,
        saved_stack_digest_hex: Some(String::from(
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        )),
        missing_mods: Vec::new(),
        protected_missing_mods: Vec::new(),
        downgraded_mods: vec![String::from("quest_overhaul")],
        upgraded_mods: Vec::new(),
        extra_mods: Vec::new(),
        hash_drifted_mods: vec![String::from("loot_tables")],
        vfs_hash_drifted: true,
        hazards: vec![
            ModSaveSlotHazardEntry::new(
                ModSaveQuarantineReason::VersionDowngrade,
                Some("quest_overhaul"),
                "MOD_POLICY_VERSION_DOWNGRADE",
                true,
                "mod 'quest_overhaul' downgraded from 3.2.0 to 3.1.0",
            ),
            ModSaveSlotHazardEntry::new(
                ModSaveQuarantineReason::ManifestHashDrift,
                Some("loot_tables"),
                "MOD_POLICY_MANIFEST_HASH_DRIFT",
                true,
                "mod 'loot_tables' manifest sha256 drifted",
            ),
            ModSaveSlotHazardEntry::new(
                ModSaveQuarantineReason::VfsHashDrift,
                None::<&str>,
                "MOD_POLICY_VFS_HASH_DRIFT",
                true,
                "vfs asset snapshot blake3 drifted",
            ),
        ],
        diagnostic_codes: vec![
            String::from("MOD_POLICY_MANIFEST_HASH_DRIFT"),
            String::from("MOD_POLICY_VERSION_DOWNGRADE"),
            String::from("MOD_POLICY_VFS_HASH_DRIFT"),
        ],
        policy_outcomes: BTreeMap::new(),
        summary: String::from("blocked: version downgrade and manifest/VFS hash drift"),
    }
}

fn build_corrupted_slot(slot_id: &str) -> ModSaveSlotRecordInput {
    ModSaveSlotRecordInput {
        slot_id: slot_id.to_owned(),
        active_decision: ModSaveOpenDecisionView::BlockAndQuarantine,
        legacy_baseline: false,
        saved_stack_digest_hex: None,
        missing_mods: Vec::new(),
        protected_missing_mods: Vec::new(),
        downgraded_mods: Vec::new(),
        upgraded_mods: Vec::new(),
        extra_mods: Vec::new(),
        hash_drifted_mods: Vec::new(),
        vfs_hash_drifted: false,
        hazards: vec![ModSaveSlotHazardEntry::new(
            ModSaveQuarantineReason::CorruptedSlot,
            None::<&str>,
            "MOD_POLICY_CORRUPTED_SLOT",
            true,
            "envelope checksum verification failed",
        )],
        diagnostic_codes: vec![String::from("MOD_POLICY_CORRUPTED_SLOT")],
        policy_outcomes: BTreeMap::new(),
        summary: String::from("blocked and quarantined due to corrupted save slot"),
    }
}

#[test]
fn all_clean_slots_produce_zero_quarantine_alerts_and_uniform_policy_previews() {
    let target_digest =
        String::from("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    let input = ModSaveQuarantinePanelInput {
        active_policy_mode: ModSavePolicyModeView::StrictBlock,
        target_stack_digest_hex: Some(target_digest.clone()),
        active_report_digest_hex: Some(String::from("report_clean_digest")),
        quarantine_manifest_digest_hex: Some(String::from("manifest_empty_digest")),
        slots: vec![
            ModSaveSlotRecordInput::clean("slot_02", Some(target_digest.clone())),
            ModSaveSlotRecordInput::clean("autosave", None),
            ModSaveSlotRecordInput::clean("slot_01", Some(target_digest)),
        ],
        policy_previews: Vec::new(),
    };

    let snapshot = ModSaveQuarantinePanelSnapshot::from_input(&input);
    assert_eq!(
        snapshot.schema_version,
        MOD_SAVE_QUARANTINE_PANEL_SCHEMA_VERSION
    );
    assert_eq!(snapshot.summary.health_status, "clean");
    assert_eq!(snapshot.summary.highest_risk_level, ModSaveRiskLevel::Clean);
    assert_eq!(snapshot.summary.total_slot_count, 3);
    assert_eq!(snapshot.summary.clean_slot_count, 3);
    assert_eq!(snapshot.summary.allow_read_write_count, 3);
    assert_eq!(snapshot.summary.allow_soft_degraded_count, 0);
    assert_eq!(snapshot.summary.quarantine_read_only_count, 0);
    assert_eq!(snapshot.summary.blocked_count, 0);
    assert_eq!(snapshot.summary.quarantined_slot_count, 0);
    assert_eq!(snapshot.summary.total_alert_count, 0);
    assert!(snapshot.quarantine_alerts.is_empty());

    let slot_ids: Vec<&str> = snapshot.slots.iter().map(|s| s.slot_id.as_str()).collect();
    assert_eq!(slot_ids, vec!["autosave", "slot_01", "slot_02"]);
    assert!(
        snapshot
            .slot_by_id("autosave")
            .expect("autosave")
            .legacy_baseline
    );

    for mode in ModSavePolicyModeView::ALL {
        let preview = snapshot.policy_preview(mode).expect("policy preview");
        assert_eq!(preview.total_slots, 3);
        assert_eq!(preview.allow_read_write_count, 3);
        assert_eq!(preview.quarantined_slot_count, 0);
        assert_eq!(preview.blocked_count, 0);
        assert_eq!(preview.openable_slot_count, 3);
        assert_eq!(preview.writable_slot_count, 3);
        assert!(snapshot.preview_policy_switch(mode).is_empty());
    }

    let summary_text = snapshot.one_click_diagnostic_summary();
    assert!(summary_text.contains("Mod Save Quarantine Summary (clean, mode=strict_block)"));
    assert!(!summary_text.contains('\r'));
}

#[test]
fn fault_slots_aggregate_quarantine_reasons_and_compare_all_three_policy_modes() {
    let input = ModSaveQuarantinePanelInput {
        active_policy_mode: ModSavePolicyModeView::StrictBlock,
        target_stack_digest_hex: Some(String::from("target_stack_hex")),
        active_report_digest_hex: Some(String::from("active_strict_report")),
        quarantine_manifest_digest_hex: Some(String::from("active_strict_manifest")),
        slots: vec![
            ModSaveSlotRecordInput::clean("slot_01_clean", Some(String::from("target_stack_hex"))),
            build_missing_mod_slot("slot_02_missing", "foliage_hd"),
            build_protected_missing_slot("slot_03_protected", "core_campaign"),
            build_downgrade_and_hash_drift_slot("slot_04_drift"),
            build_corrupted_slot("slot_05_corrupt"),
        ],
        policy_previews: Vec::new(),
    };

    let snapshot = ModSaveQuarantinePanelSnapshot::from_input(&input);
    assert_eq!(snapshot.summary.total_slot_count, 5);
    assert_eq!(snapshot.summary.clean_slot_count, 1);
    assert_eq!(snapshot.summary.allow_read_write_count, 1);
    assert_eq!(snapshot.summary.blocked_count, 4);
    assert_eq!(snapshot.summary.quarantined_slot_count, 4);
    assert_eq!(snapshot.summary.missing_mod_slot_count, 2);
    assert_eq!(snapshot.summary.downgraded_mod_slot_count, 1);
    assert_eq!(snapshot.summary.hash_drifted_slot_count, 2);
    assert_eq!(snapshot.summary.vfs_drifted_slot_count, 2);
    assert_eq!(snapshot.summary.corrupted_slot_count, 1);
    assert_eq!(
        snapshot.summary.highest_risk_level,
        ModSaveRiskLevel::Critical
    );
    assert_eq!(snapshot.summary.health_status, "critical");

    // Verify all 3 policy mode previews.
    let strict = snapshot
        .policy_preview(ModSavePolicyModeView::StrictBlock)
        .expect("strict preview");
    assert_eq!(strict.allow_read_write_count, 1);
    assert_eq!(strict.allow_soft_degraded_count, 0);
    assert_eq!(strict.quarantine_read_only_count, 0);
    assert_eq!(strict.blocked_count, 4);

    let soft = snapshot
        .policy_preview(ModSavePolicyModeView::SoftDegradeMissing)
        .expect("soft preview");
    assert_eq!(soft.allow_read_write_count, 1);
    assert_eq!(soft.allow_soft_degraded_count, 1);
    assert_eq!(soft.blocked_count, 3);
    assert_eq!(
        soft.slot_decisions.get("slot_02_missing"),
        Some(&ModSaveOpenDecisionView::AllowSoftDegraded)
    );
    assert_eq!(
        soft.slot_decisions.get("slot_03_protected"),
        Some(&ModSaveOpenDecisionView::BlockAndQuarantine)
    );
    assert_eq!(
        soft.slot_decisions.get("slot_04_drift"),
        Some(&ModSaveOpenDecisionView::BlockAndQuarantine)
    );

    let ro = snapshot
        .policy_preview(ModSavePolicyModeView::QuarantineReadOnly)
        .expect("ro preview");
    assert_eq!(ro.allow_read_write_count, 1);
    assert_eq!(ro.quarantine_read_only_count, 3);
    assert_eq!(ro.blocked_count, 1);
    assert_eq!(
        ro.slot_decisions.get("slot_05_corrupt"),
        Some(&ModSaveOpenDecisionView::BlockAndQuarantine)
    );
    assert_eq!(
        ro.slot_decisions.get("slot_04_drift"),
        Some(&ModSaveOpenDecisionView::OpenQuarantineReadOnly)
    );

    // Verify policy switch previews.
    let to_soft = snapshot.preview_policy_switch(ModSavePolicyModeView::SoftDegradeMissing);
    assert_eq!(to_soft.changed_slots.len(), 1);
    assert_eq!(to_soft.newly_openable_slots, vec!["slot_02_missing"]);
    assert_eq!(
        to_soft.released_from_quarantine_slots,
        vec!["slot_02_missing"]
    );

    let to_ro = snapshot.preview_policy_switch(ModSavePolicyModeView::QuarantineReadOnly);
    assert_eq!(to_ro.changed_slots.len(), 3);
    assert_eq!(
        to_ro.newly_openable_slots,
        vec!["slot_02_missing", "slot_03_protected", "slot_04_drift"]
    );
    assert!(to_ro.released_from_quarantine_slots.is_empty());
}

#[test]
fn filtering_by_slot_mod_risk_reason_and_dual_snapshot_diff_work_deterministically() {
    let before_input = ModSaveQuarantinePanelInput {
        active_policy_mode: ModSavePolicyModeView::StrictBlock,
        slots: vec![
            ModSaveSlotRecordInput::clean("campaign_01", Some(String::from("1111"))),
            build_missing_mod_slot("campaign_02", "foliage_hd"),
            build_downgrade_and_hash_drift_slot("quick_01"),
        ],
        ..ModSaveQuarantinePanelInput::default()
    };
    let before = ModSaveQuarantinePanelSnapshot::from_input(&before_input);

    // Filter by slot prefix + quarantined only.
    let campaign_quarantined = before.filtered(
        &ModSaveQuarantinePanelFilter::new()
            .with_slot_id_prefix("CAMPAIGN_")
            .with_only_quarantined(true),
    );
    assert_eq!(campaign_quarantined.slots.len(), 1);
    assert_eq!(campaign_quarantined.slots[0].slot_id, "campaign_02");

    // Filter by Mod ID prefix + reason.
    let by_mod_prefix = before.filtered(
        &ModSaveQuarantinePanelFilter::new()
            .with_mod_id_prefix("quest_")
            .with_reason(ModSaveQuarantineReason::VersionDowngrade),
    );
    assert_eq!(by_mod_prefix.slots.len(), 1);
    assert_eq!(by_mod_prefix.slots[0].slot_id, "quick_01");
    assert_eq!(by_mod_prefix.quarantine_alerts.len(), 1);
    assert_eq!(
        by_mod_prefix.quarantine_alerts[0].mod_id.as_deref(),
        Some("quest_overhaul")
    );

    // Filter by risk level + sort order.
    let sorted_by_hazards = before.filtered(
        &ModSaveQuarantinePanelFilter::new()
            .with_min_risk_level(ModSaveRiskLevel::Clean)
            .with_sort_order(ModSaveSlotSortOrder::HazardCountDescending),
    );
    let ordered_ids: Vec<&str> = sorted_by_hazards
        .slots
        .iter()
        .map(|s| s.slot_id.as_str())
        .collect();
    assert_eq!(ordered_ids, vec!["quick_01", "campaign_02", "campaign_01"]);

    // Construct an `after` snapshot where `campaign_02` is soft-degraded, `quick_01` is removed,
    // and `slot_new_corrupt` is added.
    let mut soft_slot = build_missing_mod_slot("campaign_02", "foliage_hd");
    soft_slot.active_decision = ModSaveOpenDecisionView::AllowSoftDegraded;
    soft_slot
        .hazards
        .retain(|h| h.reason == ModSaveQuarantineReason::MissingMod);
    soft_slot.hazards[0].blocking = false;
    soft_slot.hazards[0].diagnostic_code = String::from("MOD_POLICY_SOFT_DEGRADE_MISSING");
    soft_slot.vfs_hash_drifted = false;
    soft_slot.diagnostic_codes = vec![String::from("MOD_POLICY_SOFT_DEGRADE_MISSING")];

    let after = ModSaveQuarantinePanelSnapshot::from_input(&ModSaveQuarantinePanelInput {
        active_policy_mode: ModSavePolicyModeView::SoftDegradeMissing,
        slots: vec![
            ModSaveSlotRecordInput::clean("campaign_01", Some(String::from("1111"))),
            soft_slot,
            build_corrupted_slot("slot_new_corrupt"),
        ],
        ..ModSaveQuarantinePanelInput::default()
    });

    let diff = diff_mod_save_quarantine_panels(&before, &after);
    assert!(!diff.is_empty());
    assert!(diff.state_hash_changed);
    assert!(diff.active_policy_mode_changed);
    assert_eq!(diff.before_policy_mode, ModSavePolicyModeView::StrictBlock);
    assert_eq!(
        diff.after_policy_mode,
        ModSavePolicyModeView::SoftDegradeMissing
    );
    assert_eq!(diff.added_slots, vec!["slot_new_corrupt"]);
    assert_eq!(diff.removed_slots, vec!["quick_01"]);
    assert_eq!(diff.newly_quarantined_slots, vec!["slot_new_corrupt"]);
    assert_eq!(
        diff.released_quarantined_slots,
        vec!["campaign_02", "quick_01"]
    );
    assert_eq!(diff.decision_changes.len(), 1);
    assert_eq!(diff.decision_changes[0].slot_id, "campaign_02");
    assert_eq!(
        diff.decision_changes[0].after_decision,
        ModSaveOpenDecisionView::AllowSoftDegraded
    );

    let mut diff_buf = b"dirty".to_vec();
    diff.to_deterministic_json_into(&mut diff_buf)
        .expect("diff json into");
    let diff_json = diff.to_deterministic_json().expect("diff json");
    assert_eq!(diff_buf.as_slice(), diff_json.as_bytes());
    assert!(!diff_json.contains('\r'));
    assert!(diff_json.ends_with('\n'));
}

#[test]
fn cross_input_order_and_reusable_buffer_exports_are_byte_identical() {
    let mut preview_outcomes_a = BTreeMap::new();
    preview_outcomes_a.insert(
        String::from("slot_b"),
        ModSaveSlotPolicyOutcome {
            policy_mode: ModSavePolicyModeView::QuarantineReadOnly,
            decision: ModSaveOpenDecisionView::OpenQuarantineReadOnly,
            writable: false,
            quarantined: true,
            risk_level: ModSaveRiskLevel::Critical,
            diagnostic_codes: vec![
                String::from("MOD_POLICY_QUARANTINE_READ_ONLY"),
                String::from("MOD_POLICY_VERSION_DOWNGRADE"),
            ],
            summary: String::from("quarantined read-only"),
        },
    );

    let mut preview_outcomes_b = BTreeMap::new();
    preview_outcomes_b.insert(
        String::from("slot_b"),
        ModSaveSlotPolicyOutcome {
            policy_mode: ModSavePolicyModeView::QuarantineReadOnly,
            decision: ModSaveOpenDecisionView::OpenQuarantineReadOnly,
            writable: false,
            quarantined: true,
            risk_level: ModSaveRiskLevel::Critical,
            diagnostic_codes: vec![
                String::from("MOD_POLICY_VERSION_DOWNGRADE"),
                String::from("MOD_POLICY_QUARANTINE_READ_ONLY"),
            ],
            summary: String::from("quarantined read-only"),
        },
    );

    let input_a = ModSaveQuarantinePanelInput {
        active_policy_mode: ModSavePolicyModeView::StrictBlock,
        target_stack_digest_hex: Some(String::from("abcdef01")),
        active_report_digest_hex: Some(String::from("rep01")),
        quarantine_manifest_digest_hex: Some(String::from("man01")),
        slots: vec![
            build_downgrade_and_hash_drift_slot("slot_b"),
            ModSaveSlotRecordInput::clean("slot_a", Some(String::from("abcdef01"))),
            build_missing_mod_slot("slot_c", "weather_fx"),
        ],
        policy_previews: vec![ModSavePolicyModePreviewInput {
            policy_mode: ModSavePolicyModeView::QuarantineReadOnly,
            report_digest_hex: Some(String::from("ro_rep_digest")),
            quarantine_manifest_digest_hex: Some(String::from("ro_man_digest")),
            slot_outcomes: preview_outcomes_a,
        }],
    };

    let mut reversed_drift = build_downgrade_and_hash_drift_slot("slot_b");
    reversed_drift.hazards.reverse();
    reversed_drift.diagnostic_codes.reverse();
    let mut reversed_missing = build_missing_mod_slot("slot_c", "weather_fx");
    reversed_missing.hazards.reverse();
    reversed_missing.diagnostic_codes.reverse();

    let input_b = ModSaveQuarantinePanelInput {
        active_policy_mode: ModSavePolicyModeView::StrictBlock,
        target_stack_digest_hex: Some(String::from("  abcdef01  ")),
        active_report_digest_hex: Some(String::from("rep01")),
        quarantine_manifest_digest_hex: Some(String::from("man01")),
        slots: vec![
            reversed_missing,
            reversed_drift,
            ModSaveSlotRecordInput::clean("slot_a", Some(String::from("abcdef01"))),
        ],
        policy_previews: vec![ModSavePolicyModePreviewInput {
            policy_mode: ModSavePolicyModeView::QuarantineReadOnly,
            report_digest_hex: Some(String::from("ro_rep_digest")),
            quarantine_manifest_digest_hex: Some(String::from("ro_man_digest")),
            slot_outcomes: preview_outcomes_b,
        }],
    };

    let snap_a = ModSaveQuarantinePanelSnapshot::from_input(&input_a);
    let snap_b = ModSaveQuarantinePanelSnapshot::from_input(&input_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
    assert_eq!(snap_a, snap_b);

    let mut hash_scratch = b"dirty-scratch-bytes".to_vec();
    let h1 = snap_a.compute_state_hash_into(&mut hash_scratch);
    hash_scratch.extend_from_slice(b"more-noise");
    let h2 = snap_b.compute_state_hash_into(&mut hash_scratch);
    assert_eq!(h1, h2);

    let json_a = snap_a.to_deterministic_json().expect("json a");
    let json_b = snap_b.to_deterministic_json().expect("json b");
    assert_eq!(json_a.as_bytes(), json_b.as_bytes());
    assert!(!json_a.contains('\r'));
    assert!(json_a.ends_with('\n'));

    let mut reusable_json = b"stale-buffer-content".to_vec();
    snap_a
        .to_deterministic_json_into(&mut reusable_json)
        .expect("reusable 1");
    assert_eq!(reusable_json.as_slice(), json_a.as_bytes());

    reusable_json.extend_from_slice(b"\r\nextra");
    snap_b
        .to_deterministic_json_into(&mut reusable_json)
        .expect("reusable 2");
    assert_eq!(reusable_json.as_slice(), json_a.as_bytes());

    let mut compact_buf = b"dirty".to_vec();
    snap_a
        .to_compact_json_into(&mut compact_buf)
        .expect("compact a");
    let compact_a = compact_buf.clone();
    snap_b
        .to_compact_json_into(&mut compact_buf)
        .expect("compact b");
    assert_eq!(compact_a, compact_buf);

    let roundtrip = ModSaveQuarantinePanelSnapshot::from_json(&json_a).expect("roundtrip");
    assert_eq!(roundtrip, snap_a);
}

#[cfg(feature = "debug-overlay")]
#[test]
fn persist_policy_reports_ingest_directly_into_panel_with_three_mode_comparison() {
    use unbound_engine_persist::{
        ModFingerprintEntry, ModSavePolicyConfig, ModStackFingerprint, evaluate_slots_mod_policy,
    };

    let core_v2 = ModFingerprintEntry {
        id: String::from("core_framework"),
        version: String::from("2.0.0"),
        manifest_sha256: [0x11; 32],
    };
    let core_v1 = ModFingerprintEntry {
        id: String::from("core_framework"),
        version: String::from("1.0.0"),
        manifest_sha256: [0x11; 32],
    };
    let fx_v1 = ModFingerprintEntry {
        id: String::from("weather_fx"),
        version: String::from("1.0.0"),
        manifest_sha256: [0x22; 32],
    };
    let weapons_saved = ModFingerprintEntry {
        id: String::from("weapons_pack"),
        version: String::from("1.0.0"),
        manifest_sha256: [0x33; 32],
    };
    let weapons_drifted = ModFingerprintEntry {
        id: String::from("weapons_pack"),
        version: String::from("1.0.0"),
        manifest_sha256: [0x44; 32],
    };

    let current_stack =
        ModStackFingerprint::new(vec![core_v1.clone(), weapons_drifted.clone()], [0xaa; 32])
            .expect("valid current stack");
    let clean_saved = current_stack.clone();
    let missing_saved = ModStackFingerprint::new(vec![core_v1, weapons_drifted, fx_v1], [0xbb; 32])
        .expect("valid missing saved");
    let downgrade_drift_saved = ModStackFingerprint::new(vec![core_v2, weapons_saved], [0xcc; 32])
        .expect("valid downgrade drift saved");

    let slots = [
        ("slot_clean", Some(&clean_saved)),
        ("slot_missing", Some(&missing_saved)),
        ("slot_downgrade_drift", Some(&downgrade_drift_saved)),
    ];

    let strict_report =
        evaluate_slots_mod_policy(slots, Some(&current_stack), &ModSavePolicyConfig::strict())
            .expect("strict report");
    let soft_report = evaluate_slots_mod_policy(
        slots,
        Some(&current_stack),
        &ModSavePolicyConfig::soft_degrade_missing(),
    )
    .expect("soft report");
    let ro_report = evaluate_slots_mod_policy(
        slots,
        Some(&current_stack),
        &ModSavePolicyConfig::quarantine_read_only(),
    )
    .expect("ro report");

    let panel = ModSaveQuarantinePanelSnapshot::from_persist_policy_reports(
        &strict_report,
        &[&soft_report, &ro_report],
    );

    assert_eq!(panel.summary.total_slot_count, 3);
    assert_eq!(panel.summary.clean_slot_count, 1);
    assert_eq!(panel.summary.blocked_count, 2);
    assert_eq!(
        panel
            .policy_preview(ModSavePolicyModeView::SoftDegradeMissing)
            .expect("soft")
            .allow_soft_degraded_count,
        1
    );
    assert_eq!(
        panel
            .policy_preview(ModSavePolicyModeView::QuarantineReadOnly)
            .expect("ro")
            .quarantine_read_only_count,
        2
    );
    assert_eq!(
        panel.active_report_digest_hex.as_deref(),
        Some(strict_report.report_digest_hex.as_str())
    );
}
