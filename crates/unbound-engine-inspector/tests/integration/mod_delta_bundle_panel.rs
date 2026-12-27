use std::collections::BTreeSet;

use unbound_engine_assets::{
    ModDeltaEntry, ModDeltaFileDigest, ModDeltaManifest, ModDeltaOpKind, ModDeltaPlan, ModId,
    ModSemVer, plan_mod_delta, verify_mod_delta,
};
use unbound_engine_inspector::{
    MOD_DELTA_BUNDLE_PANEL_DIGEST_DOMAIN, MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION, ModDeltaAlertKind,
    ModDeltaAlertSeverity, ModDeltaApplyVerdict, ModDeltaBundleFilter, ModDeltaBundlePanel,
    ModDeltaBundlePanelInput, ModDeltaBundlePanelSnapshot, ModDeltaChangeKind,
    ModDeltaEntryRollbackFeasibility, ModDeltaRollbackStatus, ModDeltaSortOrder,
    classify_delta_alert_severity,
};

fn mod_id(raw: &str) -> ModId {
    ModId::parse(raw).expect("valid mod id")
}

fn build_manifest(id: &str, version: ModSemVer, files: &[(&str, &[u8])]) -> ModDeltaManifest {
    ModDeltaManifest::build(
        mod_id(id),
        version,
        files
            .iter()
            .map(|(path, bytes)| ModDeltaFileDigest::from_bytes(*path, bytes)),
    )
    .expect("build delta manifest")
}

fn sample_upgrade_fixture() -> (ModDeltaManifest, ModDeltaManifest, ModDeltaPlan) {
    let base = build_manifest(
        "community.armory",
        ModSemVer::new(1, 0, 0),
        &[
            ("data/unchanged.ron", b"unchanged-content"),
            ("data/weapons.ron", b"weapons-v1-short"),
            ("textures/legacy_icon.png", b"legacy-icon-payload-bytes"),
            ("scripts/ai.cha", b"fn ai() { 1 }"),
        ],
    );
    let target = build_manifest(
        "community.armory",
        ModSemVer::new(1, 2, 0),
        &[
            ("data/unchanged.ron", b"unchanged-content"),
            (
                "data/weapons.ron",
                b"weapons-v2-with-extended-damage-table-payload",
            ),
            ("audio/reload.ogg", b"reload-sfx-ogg"),
            ("scripts/ai.cha", b"fn ai() { 2 }"),
        ],
    );
    let plan = plan_mod_delta(&base, &target).expect("plan delta");
    (base, target, plan)
}

#[test]
fn full_projection_clean_upgrade_with_full_backup_and_stateful_panel() {
    let (base, target, plan) = sample_upgrade_fixture();
    let verification = verify_mod_delta(&base, &plan).expect("verify delta");

    let input = ModDeltaBundlePanelInput::new(&plan)
        .with_bundle_label("armory-1.0-to-1.2")
        .with_current_manifest(&base)
        .with_target_manifest(&target)
        .with_verification_report(&verification)
        .with_rollback_snapshot_available(true);

    let panel = ModDeltaBundlePanel::from_input(&input);
    let snapshot = panel.snapshot();

    assert_eq!(
        snapshot.schema_version,
        MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION
    );
    assert_eq!(
        MOD_DELTA_BUNDLE_PANEL_DIGEST_DOMAIN,
        b"unbound-engine-inspector:mod-delta-bundle-panel:v1\0"
    );
    assert_eq!(snapshot.bundle_label.as_deref(), Some("armory-1.0-to-1.2"));
    assert_eq!(snapshot.mod_id, mod_id("community.armory"));
    assert_eq!(snapshot.base_version, ModSemVer::new(1, 0, 0));
    assert_eq!(snapshot.target_version, ModSemVer::new(1, 2, 0));
    assert_eq!(snapshot.current_version, Some(ModSemVer::new(1, 0, 0)));
    assert!(snapshot.plan_self_digest_valid);
    assert_eq!(snapshot.base_digest_matched, Some(true));
    assert_eq!(snapshot.target_digest_matched, Some(true));
    assert_eq!(
        snapshot.verification_report_digest_blake3.as_deref(),
        Some(verification.report_digest_hex().as_str())
    );

    assert_eq!(snapshot.entries.len(), 4);
    assert_eq!(snapshot.summary.added_count, 1);
    assert_eq!(snapshot.summary.modified_count, 2);
    assert_eq!(snapshot.summary.deleted_count, 1);
    assert_eq!(snapshot.summary.unchanged_count, 1);
    assert_eq!(
        snapshot.summary.patch_payload_bytes,
        plan.stats.patch_payload_bytes
    );
    assert_eq!(snapshot.summary.net_byte_delta, plan.stats.net_byte_delta);
    assert_eq!(snapshot.summary.health_score_permille, 1000);
    assert_eq!(snapshot.summary.risk_score_permille, 0);
    assert_eq!(panel.apply_verdict(), ModDeltaApplyVerdict::ReadyToApply);
    assert!(panel.can_apply());
    assert_eq!(panel.rollback_status(), ModDeltaRollbackStatus::Reversible);
    assert!(snapshot.alerts.is_empty());
    assert!(snapshot.rollback_preview.can_rollback_cleanly);
    assert!(snapshot.rollback_preview.reverse_plan_available);
    assert!(
        snapshot
            .rollback_preview
            .reverse_plan_digest_blake3
            .is_some()
    );
    assert_eq!(snapshot.rollback_preview.files_to_remove_on_rollback, 1);
    assert_eq!(snapshot.rollback_preview.files_to_restore_on_rollback, 3);
    assert_eq!(snapshot.rollback_preview.backup_covered_count, 3);
    assert_eq!(snapshot.rollback_preview.backup_missing_count, 0);
    assert!(snapshot.verify_self_digest());

    let diag = snapshot.one_click_diagnostic_summary();
    assert!(diag.contains("ready_to_apply"));
    assert!(diag.contains("community.armory"));
    assert!(!diag.contains('\r'));
}

#[test]
fn alert_grading_covers_drift_tamper_reserved_path_and_missing_delete_target() {
    assert_eq!(
        classify_delta_alert_severity(ModDeltaAlertKind::PlanDigestTampered),
        ModDeltaAlertSeverity::Critical
    );
    assert_eq!(
        classify_delta_alert_severity(ModDeltaAlertKind::ReservedOrInvalidPath),
        ModDeltaAlertSeverity::Critical
    );
    assert_eq!(
        classify_delta_alert_severity(ModDeltaAlertKind::MissingDeleteTarget),
        ModDeltaAlertSeverity::Error
    );
    assert_eq!(
        classify_delta_alert_severity(ModDeltaAlertKind::RollbackIrreversibleRisk),
        ModDeltaAlertSeverity::Warning
    );
    assert_eq!(
        classify_delta_alert_severity(ModDeltaAlertKind::VersionDowngradeOrNoOp),
        ModDeltaAlertSeverity::Info
    );

    let (base, target, plan) = sample_upgrade_fixture();

    // Case 1: Drifted installed baseline (modified file drifted, delete target missing, add path already exists).
    let drifted_current = build_manifest(
        "community.armory",
        ModSemVer::new(1, 0, 1),
        &[
            ("data/unchanged.ron", b"unchanged-content"),
            ("data/weapons.ron", b"weapons-drifted-locally"),
            ("audio/reload.ogg", b"pre-existing-audio-collision"),
            ("scripts/ai.cha", b"fn ai() { 1 }"),
        ],
    );
    let drift_snap = ModDeltaBundlePanel::project(
        &ModDeltaBundlePanelInput::new(&plan)
            .with_current_manifest(&drifted_current)
            .with_rollback_snapshot_available(true),
    );
    assert_eq!(
        drift_snap.summary.apply_verdict,
        ModDeltaApplyVerdict::BlockedDrift
    );
    assert!(!drift_snap.summary.can_apply);
    assert_eq!(drift_snap.base_digest_matched, Some(false));
    assert_eq!(
        drift_snap.rollback_preview.status,
        ModDeltaRollbackStatus::Irreversible
    );
    assert!(drift_snap.summary.risk_score_permille > 0);
    assert_eq!(
        drift_snap.summary.health_score_permille + drift_snap.summary.risk_score_permille,
        1000
    );

    let drift_kinds: BTreeSet<ModDeltaAlertKind> =
        drift_snap.alerts.iter().map(|a| a.kind).collect();
    assert!(drift_kinds.contains(&ModDeltaAlertKind::BaseManifestDrift));
    assert!(drift_kinds.contains(&ModDeltaAlertKind::PreconditionFileMismatch));
    assert!(drift_kinds.contains(&ModDeltaAlertKind::MissingDeleteTarget));

    // Case 2: Tampered plan self-digest + reserved engine path + path traversal escape.
    let mut unsafe_plan = plan.clone();
    unsafe_plan.plan_digest_blake3[0] ^= 0xff;
    unsafe_plan.entries.push(ModDeltaEntry {
        virtual_path: String::from("engine/internal/boot.ron"),
        op: ModDeltaOpKind::Add,
        base_byte_len: None,
        target_byte_len: Some(12),
        base_blake3: None,
        target_blake3: Some([0x11_u8; 32]),
    });
    unsafe_plan.entries.push(ModDeltaEntry {
        virtual_path: String::from("../escape/secret.ron"),
        op: ModDeltaOpKind::Add,
        base_byte_len: None,
        target_byte_len: Some(8),
        base_blake3: None,
        target_blake3: Some([0x22_u8; 32]),
    });

    let mut wrong_target = target.clone();
    wrong_target.manifest_digest_blake3[0] ^= 0xaa;

    let unsafe_snap = ModDeltaBundlePanel::project(
        &ModDeltaBundlePanelInput::new(&unsafe_plan)
            .with_current_manifest(&base)
            .with_target_manifest(&wrong_target),
    );
    assert!(!unsafe_snap.plan_self_digest_valid);
    assert_eq!(
        unsafe_snap.summary.apply_verdict,
        ModDeltaApplyVerdict::BlockedTamperedOrUnsafe
    );
    assert!(!unsafe_snap.summary.can_apply);
    assert_eq!(
        unsafe_snap.summary.highest_severity,
        Some(ModDeltaAlertSeverity::Critical)
    );

    let unsafe_kinds: BTreeSet<ModDeltaAlertKind> =
        unsafe_snap.alerts.iter().map(|a| a.kind).collect();
    assert!(unsafe_kinds.contains(&ModDeltaAlertKind::PlanDigestTampered));
    assert!(unsafe_kinds.contains(&ModDeltaAlertKind::ManifestDigestTampered));
    assert!(unsafe_kinds.contains(&ModDeltaAlertKind::TargetDigestMismatch));
    assert!(unsafe_kinds.contains(&ModDeltaAlertKind::ReservedOrInvalidPath));
}

#[test]
fn filtering_sorting_and_partial_rollback_preview_are_deterministic() {
    let (base, _, plan) = sample_upgrade_fixture();

    // Only back up one of the three Modify/Delete files so rollback is PartiallyReversible.
    let mut panel = ModDeltaBundlePanel::from_input(
        &ModDeltaBundlePanelInput::new(&plan)
            .with_current_manifest(&base)
            .with_rollback_backed_up_paths(["data/weapons.ron"]),
    );

    let full = panel.snapshot();
    assert_eq!(
        full.summary.apply_verdict,
        ModDeltaApplyVerdict::ReadyWithRollbackRisk
    );
    assert!(full.summary.can_apply);
    assert_eq!(
        full.rollback_preview.status,
        ModDeltaRollbackStatus::PartiallyReversible
    );
    assert!(!full.rollback_preview.can_rollback_cleanly);
    assert_eq!(full.rollback_preview.reversible_entry_count, 2);
    assert_eq!(full.rollback_preview.irreversible_entry_count, 2);
    assert_eq!(full.rollback_preview.backup_covered_count, 1);
    assert_eq!(full.rollback_preview.backup_missing_count, 2);
    assert_eq!(
        full.rollback_preview.missing_backup_paths,
        vec![
            String::from("scripts/ai.cha"),
            String::from("textures/legacy_icon.png"),
        ]
    );

    // Filter: only_rollback_risk + ChangeKindThenPath
    let risk_only = full.filtered(
        &ModDeltaBundleFilter::new()
            .with_only_rollback_risk(true)
            .with_sort_order(ModDeltaSortOrder::ChangeKindThenPath),
    );
    assert_eq!(risk_only.entries.len(), 2);
    assert_eq!(risk_only.entries[0].virtual_path, "scripts/ai.cha");
    assert_eq!(risk_only.entries[0].change_kind, ModDeltaChangeKind::Modify);
    assert_eq!(
        risk_only.entries[0].rollback_feasibility,
        ModDeltaEntryRollbackFeasibility::BackupMissing
    );
    assert_eq!(
        risk_only.entries[1].virtual_path,
        "textures/legacy_icon.png"
    );
    assert_eq!(risk_only.entries[1].change_kind, ModDeltaChangeKind::Delete);
    assert!(risk_only.alerts.iter().all(|a| a.is_rollback_risk));
    assert!(risk_only.verify_self_digest());

    // Filter: domain_keyword + change_kind
    let data_modifies = full.filtered(
        &ModDeltaBundleFilter::new()
            .with_domain_keyword("DATA")
            .with_change_kind(ModDeltaChangeKind::Modify),
    );
    assert_eq!(data_modifies.entries.len(), 1);
    assert_eq!(data_modifies.entries[0].virtual_path, "data/weapons.ron");
    assert_eq!(
        data_modifies.entries[0].rollback_feasibility,
        ModDeltaEntryRollbackFeasibility::ReversibleFromBackup
    );

    // Sort: ByteDeltaDescending and PayloadBytesDescending
    let by_delta = full.filtered(
        &ModDeltaBundleFilter::new().with_sort_order(ModDeltaSortOrder::ByteDeltaDescending),
    );
    let abs_deltas: Vec<u64> = by_delta
        .entries
        .iter()
        .map(|e| e.net_byte_delta.unsigned_abs())
        .collect();
    assert!(abs_deltas.windows(2).all(|w| w[0] >= w[1]));

    let by_payload = full.filtered(
        &ModDeltaBundleFilter::new().with_sort_order(ModDeltaSortOrder::PayloadBytesDescending),
    );
    let payloads: Vec<u64> = by_payload
        .entries
        .iter()
        .map(|e| e.patch_transfer_bytes)
        .collect();
    assert!(payloads.windows(2).all(|w| w[0] >= w[1]));
    assert_eq!(by_payload.entries[0].virtual_path, "data/weapons.ron");

    // Escalate strict rollback via stateful panel and filter only_blocking.
    panel.set_require_reversible_rollback(true);
    assert_eq!(panel.apply_verdict(), ModDeltaApplyVerdict::BlockedDrift);
    panel.set_filter(
        ModDeltaBundleFilter::new()
            .with_only_blocking(true)
            .with_min_alert_severity(ModDeltaAlertSeverity::Error)
            .with_sort_order(ModDeltaSortOrder::SeverityDescending),
    );
    let active = panel.active_snapshot();
    assert_eq!(active.entries.len(), 2);
    assert!(active.entries.iter().all(|e| e.is_blocking));
    assert!(active.alerts.iter().all(|a| a.is_blocking));
}

#[test]
fn cross_input_order_produces_byte_identical_snapshots_and_digests() {
    let base_a = build_manifest(
        "community.armory",
        ModSemVer::new(1, 0, 0),
        &[
            ("textures/legacy.png", b"legacy-bytes"),
            ("data/weapons.ron", b"weapons-v1"),
            ("scripts/ai.cha", b"fn ai() { 1 }"),
        ],
    );
    let base_b = build_manifest(
        "community.armory",
        ModSemVer::new(1, 0, 0),
        &[
            ("scripts/ai.cha", b"fn ai() { 1 }"),
            ("data/weapons.ron", b"weapons-v1"),
            ("./textures\\legacy.png", b"legacy-bytes"),
        ],
    );
    let target = build_manifest(
        "community.armory",
        ModSemVer::new(1, 1, 0),
        &[
            ("audio/reload.ogg", b"reload-sfx"),
            ("data/weapons.ron", b"weapons-v2"),
            ("scripts/ai.cha", b"fn ai() { 2 }"),
        ],
    );

    let plan_a = plan_mod_delta(&base_a, &target).expect("plan a");
    let plan_b = plan_mod_delta(&base_b, &target).expect("plan b");

    let snap_a = ModDeltaBundlePanel::project(
        &ModDeltaBundlePanelInput::new(&plan_a)
            .with_bundle_label("deterministic-check")
            .with_current_manifest(&base_a)
            .with_rollback_backed_up_paths(["scripts/ai.cha", "data/weapons.ron"]),
    );
    let snap_b = ModDeltaBundlePanel::project(
        &ModDeltaBundlePanelInput::new(&plan_b)
            .with_bundle_label("deterministic-check")
            .with_current_manifest(&base_b)
            .with_rollback_backed_up_paths(["./data\\weapons.ron", "scripts/ai.cha"]),
    );

    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
    assert_eq!(
        snap_a.to_canonical_ron().expect("ron a"),
        snap_b.to_canonical_ron().expect("ron b")
    );
    assert_eq!(
        snap_a.to_canonical_json().expect("json a"),
        snap_b.to_canonical_json().expect("json b")
    );
}

#[test]
fn ron_and_json_roundtrip_tamper_rejection_and_into_buffer_reuse() {
    let (base, target, plan) = sample_upgrade_fixture();
    let panel = ModDeltaBundlePanel::from_input(
        &ModDeltaBundlePanelInput::new(&plan)
            .with_bundle_label("roundtrip-qa")
            .with_current_manifest(&base)
            .with_target_manifest(&target)
            .with_rollback_snapshot_available(true),
    );
    let snapshot = panel.snapshot();

    // RON roundtrip & reusable buffer parity
    let ron_fresh = panel.to_canonical_ron().expect("panel ron");
    let mut ron_buf = String::from("dirty-prefix-bytes-must-be-cleared");
    panel
        .to_canonical_ron_into(&mut ron_buf)
        .expect("panel ron_into");
    assert_eq!(ron_fresh, ron_buf);
    assert!(!ron_fresh.contains('\r'));
    assert!(ron_fresh.ends_with('\n'));
    let parsed_ron = ModDeltaBundlePanelSnapshot::from_ron_str(&ron_fresh).expect("from_ron");
    assert_eq!(parsed_ron, *snapshot);

    // JSON pretty & compact roundtrip & reusable buffer parity
    let json_pretty = panel.to_canonical_json().expect("panel json pretty");
    let mut json_buf = String::from("dirty-json-prefix");
    panel
        .to_canonical_json_into(&mut json_buf)
        .expect("panel json_into");
    assert_eq!(json_pretty, json_buf);
    assert!(!json_pretty.contains('\r'));
    assert!(json_pretty.ends_with('\n'));
    let parsed_json_pretty =
        ModDeltaBundlePanelSnapshot::from_json_str(&json_pretty).expect("from_json pretty");
    assert_eq!(parsed_json_pretty, *snapshot);

    let json_compact = panel.to_deterministic_json(false).expect("json compact");
    panel
        .to_deterministic_json_into(&mut json_buf, false)
        .expect("json compact into");
    assert_eq!(json_compact, json_buf);
    let parsed_json_compact =
        ModDeltaBundlePanelSnapshot::from_json_str(&json_compact).expect("from_json compact");
    assert_eq!(parsed_json_compact, *snapshot);

    // Tampered payload & unsupported schema version must be rejected
    let tampered_json = json_pretty.replace("\"roundtrip-qa\"", "\"tampered-label\"");
    assert!(ModDeltaBundlePanelSnapshot::from_json_str(&tampered_json).is_err());

    let bad_schema_ron = ron_fresh.replace("schema_version: 1", "schema_version: 99");
    assert!(ModDeltaBundlePanelSnapshot::from_ron_str(&bad_schema_ron).is_err());
}
