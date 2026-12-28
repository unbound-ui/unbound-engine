use unbound_engine_assets::{
    BidiDirection, BidiIsolationMode, HudMirrorStrategy, I18nBidiReflowBudgetApplyOptions,
    I18nBidiReflowBudgetApplyStatus, I18nBidiReflowBudgetConflictKind,
    I18nBidiReflowBudgetDeltaPatch, I18nBidiReflowBudgetDeltaPatchError,
    I18nBidiReflowBudgetIssueCode, I18nBidiReflowBudgetPreflightStatus,
    I18nBidiReflowBudgetRollbackPlan, I18nBidiReflowBudgetSnapshot,
    I18nBidiReflowBudgetSnapshotBuilder, LocaleBidiPolicy, PseudoLocQaGatePolicy,
    ReflowOverflowPolicy, SlotReflowBudgetEntry, apply_i18n_bidi_reflow_budget_delta,
    apply_i18n_bidi_reflow_budget_delta_cloned, apply_i18n_bidi_reflow_budget_delta_rollback,
    apply_i18n_bidi_reflow_budget_delta_rollback_cloned_with_options,
    apply_i18n_bidi_reflow_budget_delta_rollback_with_options,
    apply_i18n_bidi_reflow_budget_delta_with_options, bidi_reflow_entry_key,
    detect_i18n_bidi_reflow_budget_patch_conflicts, diagnose_i18n_bidi_reflow_budget_delta,
    diagnose_i18n_bidi_reflow_budget_delta_with_options, plan_i18n_bidi_reflow_budget_delta,
    plan_i18n_bidi_reflow_budget_delta_with_rollback, preflight_i18n_bidi_reflow_budget_delta,
    preflight_i18n_bidi_reflow_budget_delta_with_options, verify_i18n_bidi_reflow_budget_delta,
    verify_i18n_bidi_reflow_budget_delta_with_options,
};

fn make_locale_policy(
    locale: &str,
    direction: BidiDirection,
    isolation_mode: BidiIsolationMode,
    mirror_strategy: HudMirrorStrategy,
    expansion_bps: u32,
) -> LocaleBidiPolicy {
    LocaleBidiPolicy::new(
        locale,
        direction,
        isolation_mode,
        mirror_strategy,
        direction == BidiDirection::Rtl,
        direction == BidiDirection::Rtl,
        true,
        expansion_bps,
        7_500,
        500,
    )
    .expect("valid locale bidi policy")
}

fn make_slot_entry(
    locale: &str,
    slot_id: &str,
    max_width_px: u32,
    max_lines: u32,
    max_expansion_bps: u32,
    protected_hud_slot: bool,
) -> SlotReflowBudgetEntry {
    SlotReflowBudgetEntry::new(
        locale,
        slot_id,
        None,
        Some(BidiIsolationMode::FsiIsolate),
        if locale.starts_with("ar") {
            HudMirrorStrategy::MirrorLayoutKeepIcons
        } else {
            HudMirrorStrategy::None
        },
        max_width_px,
        max_lines,
        8_000,
        max_expansion_bps,
        7_000,
        11_500,
        ReflowOverflowPolicy::WrapThenEllipsis,
        protected_hud_slot,
    )
    .expect("valid slot reflow budget entry")
}

fn build_baseline_snapshot() -> I18nBidiReflowBudgetSnapshot {
    I18nBidiReflowBudgetSnapshotBuilder::new("survivor-i18n-ws", "en-US")
        .with_revision(1)
        .with_pseudo_loc_qa_gate(PseudoLocQaGatePolicy::default())
        .with_locked_locale("en-US")
        .with_protected_slot("hud.minimap.title")
        .with_locale_policy(make_locale_policy(
            "en-US",
            BidiDirection::Ltr,
            BidiIsolationMode::FsiIsolate,
            HudMirrorStrategy::None,
            10_000,
        ))
        .with_locale_policy(make_locale_policy(
            "ar-SA",
            BidiDirection::Rtl,
            BidiIsolationMode::DirectionalIsolate,
            HudMirrorStrategy::MirrorLayoutKeepIcons,
            12_500,
        ))
        .with_locale_policy(make_locale_policy(
            "de-DE",
            BidiDirection::Ltr,
            BidiIsolationMode::FsiIsolate,
            HudMirrorStrategy::None,
            14_000,
        ))
        .with_slot_entry(make_slot_entry(
            "en-US",
            "hud.minimap.title",
            220,
            1,
            10_000,
            true,
        ))
        .with_slot_entry(make_slot_entry(
            "ar-SA",
            "hud.minimap.title",
            240,
            1,
            12_500,
            true,
        ))
        .with_slot_entry(make_slot_entry(
            "de-DE",
            "menu.settings.title",
            320,
            2,
            14_000,
            false,
        ))
        .build()
        .expect("baseline snapshot builds cleanly")
}

#[test]
fn end_to_end_plan_preflight_diagnose_apply_idempotent_verify_and_rollback() {
    let base = build_baseline_snapshot();
    let target = I18nBidiReflowBudgetSnapshotBuilder::new("survivor-i18n-ws", "en-US")
        .with_revision(2)
        .with_pseudo_loc_qa_gate(PseudoLocQaGatePolicy {
            expansion_factor_bps: 14_000,
            max_allowed_truncation_rate_bps: 100,
            ..PseudoLocQaGatePolicy::default()
        })
        .with_locked_locale("en-US")
        .with_protected_slot("hud.minimap.title")
        .with_locale_policy(make_locale_policy(
            "en-US",
            BidiDirection::Ltr,
            BidiIsolationMode::FsiIsolate,
            HudMirrorStrategy::None,
            10_000,
        ))
        .with_locale_policy(make_locale_policy(
            "ar-SA",
            BidiDirection::Rtl,
            BidiIsolationMode::DirectionalIsolate,
            HudMirrorStrategy::MirrorHorizontal,
            13_000,
        ))
        .with_locale_policy(make_locale_policy(
            "de-DE",
            BidiDirection::Ltr,
            BidiIsolationMode::FsiIsolate,
            HudMirrorStrategy::None,
            14_500,
        ))
        .with_locale_policy(make_locale_policy(
            "ja-JP",
            BidiDirection::Auto,
            BidiIsolationMode::FsiIsolate,
            HudMirrorStrategy::KeepPhysicalOrientation,
            11_500,
        ))
        .with_slot_entry(make_slot_entry(
            "en-US",
            "hud.minimap.title",
            220,
            1,
            10_000,
            true,
        ))
        .with_slot_entry(make_slot_entry(
            "ar-SA",
            "hud.minimap.title",
            240,
            1,
            12_500,
            true,
        ))
        .with_slot_entry(make_slot_entry(
            "de-DE",
            "menu.settings.title",
            360,
            2,
            14_500,
            false,
        ))
        .with_slot_entry(make_slot_entry(
            "ja-JP",
            "dialog.subtitle.main",
            640,
            2,
            11_500,
            false,
        ))
        .build()
        .expect("target snapshot builds cleanly");

    let (patch, rollback) =
        plan_i18n_bidi_reflow_budget_delta_with_rollback(&base, &target, "patch-bidi-001")
            .expect("plan with rollback");
    assert!(patch.stats.qa_gate_changed);
    assert_eq!(patch.stats.locale_policies_added, 1);
    assert_eq!(patch.stats.locale_policies_updated, 2);
    assert_eq!(patch.stats.entries_added, 1);
    assert_eq!(patch.stats.entries_updated, 1);

    let preflight = preflight_i18n_bidi_reflow_budget_delta(&base, &patch).expect("preflight");
    assert_eq!(preflight.status, I18nBidiReflowBudgetPreflightStatus::Ready);
    assert!(preflight.issues.is_empty());

    let diag = diagnose_i18n_bidi_reflow_budget_delta(&base, &patch).expect("diagnose");
    assert_eq!(diag.error_count, 0);
    assert_eq!(diag.warning_count, 0);

    let verify = verify_i18n_bidi_reflow_budget_delta(&base, &patch).expect("verify");
    assert!(verify.verified);
    assert_eq!(verify.simulated_target_digest, target.snapshot_digest);

    let (cloned_after, cloned_outcome) =
        apply_i18n_bidi_reflow_budget_delta_cloned(&base, &patch).expect("apply cloned");
    assert_eq!(
        cloned_outcome.status,
        I18nBidiReflowBudgetApplyStatus::Applied
    );
    assert_eq!(cloned_after, target);

    let mut working = base.clone();
    let outcome = apply_i18n_bidi_reflow_budget_delta(&mut working, &patch).expect("apply inplace");
    assert_eq!(outcome.status, I18nBidiReflowBudgetApplyStatus::Applied);
    assert_eq!(working, target);

    let replay = apply_i18n_bidi_reflow_budget_delta(&mut working, &patch).expect("idempotent");
    assert_eq!(
        replay.status,
        I18nBidiReflowBudgetApplyStatus::AlreadyApplied
    );

    let no_replay_opts = I18nBidiReflowBudgetApplyOptions {
        allow_idempotent_replay: false,
        ..I18nBidiReflowBudgetApplyOptions::default()
    };
    let err =
        apply_i18n_bidi_reflow_budget_delta_with_options(&mut working, &patch, &no_replay_opts)
            .expect_err("replay disabled must fail");
    assert!(matches!(
        err,
        I18nBidiReflowBudgetDeltaPatchError::IdempotentReplayDisabled { .. }
    ));

    let rb_outcome =
        apply_i18n_bidi_reflow_budget_delta_rollback(&mut working, &rollback).expect("rollback");
    assert_eq!(rb_outcome.status, I18nBidiReflowBudgetApplyStatus::Applied);
    assert_eq!(working, base);
}

#[test]
fn locked_locale_and_protected_slot_gates_enforce_approval_with_zero_side_effects() {
    let base = build_baseline_snapshot();
    let target = I18nBidiReflowBudgetSnapshotBuilder::new("survivor-i18n-ws", "en-US")
        .with_revision(2)
        .with_pseudo_loc_qa_gate(PseudoLocQaGatePolicy::default())
        .with_locked_locale("en-US")
        .with_protected_slot("hud.minimap.title")
        .with_locale_policy(make_locale_policy(
            "en-US",
            BidiDirection::Ltr,
            BidiIsolationMode::DirectionalIsolate,
            HudMirrorStrategy::None,
            10_500,
        ))
        .with_locale_policy(make_locale_policy(
            "ar-SA",
            BidiDirection::Rtl,
            BidiIsolationMode::DirectionalIsolate,
            HudMirrorStrategy::MirrorLayoutKeepIcons,
            12_500,
        ))
        .with_locale_policy(make_locale_policy(
            "de-DE",
            BidiDirection::Ltr,
            BidiIsolationMode::FsiIsolate,
            HudMirrorStrategy::None,
            14_000,
        ))
        .with_slot_entry(make_slot_entry(
            "en-US",
            "hud.minimap.title",
            260,
            1,
            10_500,
            true,
        ))
        .with_slot_entry(make_slot_entry(
            "ar-SA",
            "hud.minimap.title",
            240,
            1,
            12_500,
            true,
        ))
        .with_slot_entry(make_slot_entry(
            "de-DE",
            "menu.settings.title",
            320,
            2,
            14_000,
            false,
        ))
        .build()
        .expect("target with protected mutations");

    let (patch, rollback) =
        plan_i18n_bidi_reflow_budget_delta_with_rollback(&base, &target, "patch-protected-001")
            .expect("plan protected patch");

    let blocked = preflight_i18n_bidi_reflow_budget_delta(&base, &patch).expect("preflight");
    assert_eq!(blocked.status, I18nBidiReflowBudgetPreflightStatus::Blocked);
    assert!(blocked.touched_locked_locales.contains("en-US"));
    assert!(
        blocked
            .touched_protected_slots
            .contains("hud.minimap.title")
    );
    assert!(
        blocked
            .issues
            .iter()
            .any(|i| i.code == I18nBidiReflowBudgetIssueCode::LockedLocaleGateBlocked)
    );
    assert!(
        blocked
            .issues
            .iter()
            .any(|i| i.code == I18nBidiReflowBudgetIssueCode::ProtectedSlotGateBlocked)
    );
    assert!(
        blocked
            .issues
            .iter()
            .any(|i| i.code == I18nBidiReflowBudgetIssueCode::InvalidApprovalToken)
    );

    let mut working = base.clone();
    let err = apply_i18n_bidi_reflow_budget_delta(&mut working, &patch)
        .expect_err("default options must reject locked locale mutation");
    assert!(matches!(
        err,
        I18nBidiReflowBudgetDeltaPatchError::LockedLocaleApprovalRequired { .. }
    ));
    assert_eq!(working, base, "rejected apply must have zero side effects");

    let only_locale_opts =
        I18nBidiReflowBudgetApplyOptions::with_locked_locale_approval("APPROVE-2026-LOC");
    let err =
        apply_i18n_bidi_reflow_budget_delta_with_options(&mut working, &patch, &only_locale_opts)
            .expect_err("must still require protected slot approval");
    assert!(matches!(
        err,
        I18nBidiReflowBudgetDeltaPatchError::ProtectedSlotApprovalRequired { .. }
    ));
    assert_eq!(working, base, "rejected apply must have zero side effects");

    let bad_token_opts = I18nBidiReflowBudgetApplyOptions::with_full_approval("short");
    let err =
        apply_i18n_bidi_reflow_budget_delta_with_options(&mut working, &patch, &bad_token_opts)
            .expect_err("short token must be rejected");
    assert!(matches!(
        err,
        I18nBidiReflowBudgetDeltaPatchError::InvalidApprovalToken
    ));
    assert_eq!(working, base, "rejected apply must have zero side effects");

    let full_opts = I18nBidiReflowBudgetApplyOptions::with_full_approval("QA-BIDI-APPROVAL-2026");
    let preflight_ok =
        preflight_i18n_bidi_reflow_budget_delta_with_options(&base, &patch, &full_opts)
            .expect("preflight with approval");
    assert_eq!(
        preflight_ok.status,
        I18nBidiReflowBudgetPreflightStatus::Ready
    );
    let diag_ok = diagnose_i18n_bidi_reflow_budget_delta_with_options(&base, &patch, &full_opts)
        .expect("diagnose with approval");
    assert_eq!(diag_ok.error_count, 0);
    let verify_ok = verify_i18n_bidi_reflow_budget_delta_with_options(&base, &patch, &full_opts)
        .expect("verify with approval");
    assert!(verify_ok.verified);

    let applied =
        apply_i18n_bidi_reflow_budget_delta_with_options(&mut working, &patch, &full_opts)
            .expect("apply with full approval");
    assert_eq!(applied.status, I18nBidiReflowBudgetApplyStatus::Applied);
    assert_eq!(working, target);

    let (rolled_cloned, _) = apply_i18n_bidi_reflow_budget_delta_rollback_cloned_with_options(
        &working, &rollback, &full_opts,
    )
    .expect("rollback cloned with approval");
    assert_eq!(rolled_cloned, base);

    apply_i18n_bidi_reflow_budget_delta_rollback_with_options(&mut working, &rollback, &full_opts)
        .expect("rollback inplace with approval");
    assert_eq!(working, base);
}

#[test]
fn detect_concurrent_patch_conflicts_and_disjoint_merge() {
    let base = build_baseline_snapshot();

    let mut left_target = base.clone();
    left_target.revision = 2;
    let left_entry = make_slot_entry("de-DE", "menu.settings.title", 350, 2, 14_200, false);
    left_target
        .entries
        .insert(left_entry.composite_key(), left_entry);
    left_target.snapshot_digest = left_target.compute_digest();

    let mut right_conflict_target = base.clone();
    right_conflict_target.revision = 2;
    let right_entry = make_slot_entry("de-DE", "menu.settings.title", 390, 3, 14_800, false);
    right_conflict_target
        .entries
        .insert(right_entry.composite_key(), right_entry);
    right_conflict_target.snapshot_digest = right_conflict_target.compute_digest();

    let left_patch =
        plan_i18n_bidi_reflow_budget_delta(&base, &left_target, "patch-left").expect("left patch");
    let right_conflict_patch =
        plan_i18n_bidi_reflow_budget_delta(&base, &right_conflict_target, "patch-right-conflict")
            .expect("right conflict patch");

    let conflict_report =
        detect_i18n_bidi_reflow_budget_patch_conflicts(&left_patch, &right_conflict_patch)
            .expect("conflict detection");
    assert!(conflict_report.has_conflicts);
    assert_eq!(conflict_report.conflicts.len(), 1);
    assert_eq!(
        conflict_report.conflicts[0].kind,
        I18nBidiReflowBudgetConflictKind::SlotEntryConflict
    );
    assert_eq!(
        conflict_report.conflicts[0].subject,
        bidi_reflow_entry_key("de-DE", "menu.settings.title")
    );

    let mut disjoint_target = base.clone();
    disjoint_target.revision = 2;
    let ar_extra = make_slot_entry("ar-SA", "dialog.choice.primary", 420, 2, 13_000, false);
    disjoint_target
        .entries
        .insert(ar_extra.composite_key(), ar_extra);
    disjoint_target.snapshot_digest = disjoint_target.compute_digest();

    let disjoint_patch =
        plan_i18n_bidi_reflow_budget_delta(&base, &disjoint_target, "patch-disjoint")
            .expect("disjoint patch");
    let clean_report = detect_i18n_bidi_reflow_budget_patch_conflicts(&left_patch, &disjoint_patch)
        .expect("disjoint check");
    assert!(!clean_report.has_conflicts);
    assert!(clean_report.conflicts.is_empty());
}

#[test]
fn rejects_bps_overflow_dual_layer_blake3_tampering_and_strict_ron_json_malformed_inputs() {
    assert!(matches!(
        SlotReflowBudgetEntry::new(
            "de-DE",
            "menu.settings.title",
            None,
            None,
            HudMirrorStrategy::None,
            0,
            2,
            8_000,
            13_000,
            7_000,
            11_500,
            ReflowOverflowPolicy::WrapThenEllipsis,
            false,
        ),
        Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "slot_entry.max_width_px",
            ..
        })
    ));

    assert!(matches!(
        SlotReflowBudgetEntry::new(
            "de-DE",
            "menu.settings.title",
            None,
            None,
            HudMirrorStrategy::None,
            320,
            2,
            8_000,
            9_500,
            7_000,
            11_500,
            ReflowOverflowPolicy::WrapThenEllipsis,
            false,
        ),
        Err(I18nBidiReflowBudgetDeltaPatchError::InvalidBudgetValue {
            field: "slot_entry.max_expansion_bps",
            ..
        })
    ));

    let base = build_baseline_snapshot();
    let mut target = base.clone();
    target.revision = 2;
    let updated_de = make_slot_entry("de-DE", "menu.settings.title", 340, 2, 14_200, false);
    target
        .entries
        .insert(updated_de.composite_key(), updated_de);
    target.snapshot_digest = target.compute_digest();

    let (patch, rollback) =
        plan_i18n_bidi_reflow_budget_delta_with_rollback(&base, &target, "patch-codec-001")
            .expect("plan");

    // Canonical LF RON round-trips
    let snap_ron = base.to_ron_canonical().expect("snap ron");
    assert!(!snap_ron.contains('\r') && snap_ron.ends_with('\n'));
    assert_eq!(
        I18nBidiReflowBudgetSnapshot::from_ron_strict(&snap_ron).expect("snap ron parse"),
        base
    );

    let patch_ron = patch.to_ron_canonical().expect("patch ron");
    assert!(!patch_ron.contains('\r') && patch_ron.ends_with('\n'));
    assert_eq!(
        I18nBidiReflowBudgetDeltaPatch::from_ron_strict(&patch_ron).expect("patch ron parse"),
        patch
    );

    let rb_ron = rollback.to_ron_canonical().expect("rb ron");
    assert!(!rb_ron.contains('\r') && rb_ron.ends_with('\n'));
    assert_eq!(
        I18nBidiReflowBudgetRollbackPlan::from_ron_strict(&rb_ron).expect("rb ron parse"),
        rollback
    );

    // Deterministic strict JSON round-trips
    let snap_json = base.to_json_deterministic().expect("snap json");
    assert_eq!(
        snap_json,
        base.to_json_deterministic().expect("snap json repeat")
    );
    assert_eq!(
        I18nBidiReflowBudgetSnapshot::from_json_strict(&snap_json).expect("snap json parse"),
        base
    );

    let patch_json = patch.to_json_deterministic().expect("patch json");
    assert_eq!(
        I18nBidiReflowBudgetDeltaPatch::from_json_strict(&patch_json).expect("patch json parse"),
        patch
    );

    let rb_json = rollback.to_json_deterministic().expect("rb json");
    assert_eq!(
        I18nBidiReflowBudgetRollbackPlan::from_json_strict(&rb_json).expect("rb json parse"),
        rollback
    );

    // Reject float in strict JSON
    let float_json = snap_json.replacen("\"revision\":1", "\"revision\":1.5", 1);
    assert!(matches!(
        I18nBidiReflowBudgetSnapshot::from_json_strict(&float_json),
        Err(I18nBidiReflowBudgetDeltaPatchError::Deserialize { format: "JSON", .. })
    ));

    // Reject duplicate key in strict JSON
    let dup_key_json = snap_json.replacen("\"revision\":1", "\"revision\":1,\"revision\":1", 1);
    assert!(matches!(
        I18nBidiReflowBudgetSnapshot::from_json_strict(&dup_key_json),
        Err(I18nBidiReflowBudgetDeltaPatchError::Deserialize { format: "JSON", .. })
    ));

    // Reject unknown field in strict JSON
    let unknown_field_json =
        snap_json.replacen("\"revision\":1", "\"revision\":1,\"extra_unknown\":42", 1);
    assert!(matches!(
        I18nBidiReflowBudgetSnapshot::from_json_strict(&unknown_field_json),
        Err(I18nBidiReflowBudgetDeltaPatchError::Deserialize { format: "JSON", .. })
    ));

    // Dual-layer BLAKE3 tampering: inner entry digest + outer patch digest
    let mut tampered_snap = base.clone();
    let key = bidi_reflow_entry_key("de-DE", "menu.settings.title");
    tampered_snap
        .entries
        .get_mut(&key)
        .expect("entry exists")
        .max_width_px = 999;
    tampered_snap.snapshot_digest = tampered_snap.compute_digest();
    assert!(matches!(
        tampered_snap.validate(),
        Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
            entity: "SlotReflowBudgetEntry",
            ..
        })
    ));

    let mut tampered_patch = patch.clone();
    tampered_patch.payload_digest[0] ^= 0xff;
    assert!(matches!(
        tampered_patch.validate(),
        Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
            entity: "I18nBidiReflowBudgetDeltaPayload",
            ..
        })
    ));

    let mut tampered_rb = rollback.clone();
    tampered_rb.rollback_digest[0] ^= 0xff;
    assert!(matches!(
        tampered_rb.validate(),
        Err(I18nBidiReflowBudgetDeltaPatchError::DigestMismatch {
            entity: "I18nBidiReflowBudgetRollbackPlan",
            ..
        })
    ));
}
