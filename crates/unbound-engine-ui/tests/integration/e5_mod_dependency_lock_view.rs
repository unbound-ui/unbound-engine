use unbound_engine_core::{Blake3Hasher, hash_to_hex};
use unbound_engine_ui::{
    MOD_DEPENDENCY_LOCK_VIEW_SCHEMA_VERSION, ModDependencyLockAction, ModDependencyLockChangeInput,
    ModDependencyLockCodecError, ModDependencyLockError, ModDependencyLockFilter,
    ModDependencyLockIntent, ModDependencyLockSortOrder, ModDependencyLockViewModel,
    ModLockChangeKind, ModLockConflictKind, ModLockConflictSeverity, ModLockConflictView,
    ModLockDispositionTarget, ModLockReviewPhase, ModLockReviewStatus, ModLockRiskLevel,
    ModLockVerdict, compute_mod_dependency_lock_confirmation_token,
    format_mod_dependency_lock_summary, format_mod_dependency_lock_summary_into,
    format_mod_dependency_lock_view_json, format_mod_dependency_lock_view_json_into,
    format_mod_dependency_lock_view_ron, format_mod_dependency_lock_view_ron_into,
    parse_mod_dependency_lock_view_json_strict, parse_mod_dependency_lock_view_ron_strict,
};

fn digest_of(tag: &str) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(tag.as_bytes());
    hash_to_hex(&hasher.finalize())
}

#[allow(clippy::too_many_arguments)]
fn build_change(
    change_id: &str,
    mod_id: &str,
    display_name: &str,
    change_kind: ModLockChangeKind,
    baseline_version: Option<&str>,
    target_version: Option<&str>,
    load_order_rank: u16,
    engine_compatible: bool,
    integrity_verified: bool,
    breaking_api_change: bool,
) -> ModDependencyLockChangeInput {
    ModDependencyLockChangeInput {
        change_id: change_id.to_string(),
        mod_id: mod_id.to_string(),
        display_name: display_name.to_string(),
        change_kind,
        baseline_version: baseline_version.map(str::to_string),
        target_version: target_version.map(str::to_string),
        version_req: Some("^1.0.0".to_string()),
        baseline_digest_blake3: baseline_version.map(|v| digest_of(&format!("base:{mod_id}:{v}"))),
        target_digest_blake3: target_version.map(|v| digest_of(&format!("target:{mod_id}:{v}"))),
        load_order_rank,
        is_direct_dependency: true,
        engine_compatible,
        integrity_verified,
        breaking_api_change,
        conflicts: Vec::new(),
        tags: vec!["stable".to_string()],
    }
}

#[test]
fn e5_mod_dependency_lock_projects_all_change_kinds_risk_levels_and_verdicts() {
    let pin_item = build_change(
        "chg-01-pin",
        "mod.core_lib",
        "Core Library",
        ModLockChangeKind::Pin,
        Some("1.4.0"),
        Some("1.4.0"),
        1,
        true,
        true,
        false,
    );
    let patch_upgrade = build_change(
        "chg-02-patch",
        "mod.ui_icons",
        "UI Icons",
        ModLockChangeKind::Upgrade,
        Some("1.2.0"),
        Some("1.2.4"),
        2,
        true,
        true,
        false,
    );
    let minor_add = build_change(
        "chg-03-add",
        "mod.weather_fx",
        "Weather FX",
        ModLockChangeKind::Add,
        None,
        Some("1.0.0"),
        3,
        true,
        true,
        false,
    );
    let minor_upgrade = build_change(
        "chg-04-minor",
        "mod.audio_pack",
        "Audio Pack",
        ModLockChangeKind::Upgrade,
        Some("1.1.0"),
        Some("1.3.0"),
        4,
        true,
        true,
        false,
    );
    let major_upgrade = build_change(
        "chg-05-major",
        "mod.combat_rules",
        "Combat Rules",
        ModLockChangeKind::Upgrade,
        Some("1.9.0"),
        Some("2.0.0"),
        5,
        true,
        true,
        false,
    );
    let downgrade = build_change(
        "chg-06-downgrade",
        "mod.loot_table",
        "Loot Table",
        ModLockChangeKind::Downgrade,
        Some("1.5.0"),
        Some("1.4.2"),
        6,
        true,
        true,
        false,
    );
    let remove = build_change(
        "chg-07-remove",
        "mod.legacy_bridge",
        "Legacy Bridge",
        ModLockChangeKind::Remove,
        Some("0.9.0"),
        None,
        7,
        true,
        true,
        false,
    );
    let mut blocked_conflict = build_change(
        "chg-08-blocked",
        "mod.overhaul",
        "World Overhaul",
        ModLockChangeKind::Upgrade,
        Some("1.0.0"),
        Some("1.1.0"),
        8,
        true,
        false,
        false,
    );
    blocked_conflict.conflicts.push(ModLockConflictView {
        code: "E_MOD_DEP_CYCLE".to_string(),
        kind: ModLockConflictKind::CyclicDependency,
        severity: ModLockConflictSeverity::Blocker,
        related_mod_id: "mod.combat_rules".to_string(),
        resolved: false,
        detail: "检测到循环依赖环路".to_string(),
    });
    blocked_conflict.tags = vec!["beta".to_string(), "alpha".to_string(), "beta".to_string()];

    let vm = ModDependencyLockViewModel::new(vec![
        pin_item,
        patch_upgrade,
        minor_add,
        minor_upgrade,
        major_upgrade,
        downgrade,
        remove,
        blocked_conflict,
    ]);
    let snap = vm.snapshot();

    assert_eq!(snap.schema_version, MOD_DEPENDENCY_LOCK_VIEW_SCHEMA_VERSION);
    assert_eq!(snap.summary.total_count, 8);
    assert_eq!(snap.summary.visible_count, 8);
    assert_eq!(snap.summary.add_count, 1);
    assert_eq!(snap.summary.upgrade_count, 4);
    assert_eq!(snap.summary.downgrade_count, 1);
    assert_eq!(snap.summary.pin_count, 1);
    assert_eq!(snap.summary.remove_count, 1);
    assert_eq!(snap.summary.compatible_count, 2);
    assert_eq!(snap.summary.minor_upgrade_count, 2);
    assert_eq!(snap.summary.breaking_risk_count, 3);
    assert_eq!(snap.summary.blocked_count, 1);
    assert_eq!(snap.summary.unresolved_conflict_item_count, 1);
    assert_eq!(snap.summary.pending_count, 8);
    assert_eq!(snap.summary.overall_verdict, ModLockVerdict::Reject);

    let find = |id: &str| {
        snap.items
            .iter()
            .find(|i| i.change_id == id)
            .expect("item must exist")
    };

    assert_eq!(find("chg-01-pin").risk_level, ModLockRiskLevel::Compatible);
    assert_eq!(find("chg-01-pin").verdict, ModLockVerdict::Approve);
    assert!(find("chg-01-pin").apply_allowed);

    assert_eq!(
        find("chg-02-patch").risk_level,
        ModLockRiskLevel::Compatible
    );
    assert_eq!(find("chg-02-patch").verdict, ModLockVerdict::Approve);

    assert_eq!(
        find("chg-03-add").risk_level,
        ModLockRiskLevel::MinorUpgrade
    );
    assert_eq!(
        find("chg-03-add").verdict,
        ModLockVerdict::ApproveWithWarnings
    );

    assert_eq!(
        find("chg-04-minor").risk_level,
        ModLockRiskLevel::MinorUpgrade
    );
    assert_eq!(
        find("chg-04-minor").verdict,
        ModLockVerdict::ApproveWithWarnings
    );

    assert_eq!(
        find("chg-05-major").risk_level,
        ModLockRiskLevel::BreakingRisk
    );
    assert_eq!(
        find("chg-05-major").verdict,
        ModLockVerdict::RequireManualReview
    );
    assert!(find("chg-05-major").apply_allowed);

    assert_eq!(
        find("chg-06-downgrade").risk_level,
        ModLockRiskLevel::BreakingRisk
    );
    assert_eq!(
        find("chg-07-remove").risk_level,
        ModLockRiskLevel::BreakingRisk
    );

    let blocked = find("chg-08-blocked");
    assert_eq!(blocked.risk_level, ModLockRiskLevel::Blocked);
    assert_eq!(blocked.verdict, ModLockVerdict::Reject);
    assert!(!blocked.apply_allowed);
    assert_eq!(blocked.tags, vec!["alpha".to_string(), "beta".to_string()]);
    assert!(
        blocked
            .apply_block_reasons
            .iter()
            .any(|r| r == "integrity:unverified")
    );
    assert!(
        blocked
            .apply_block_reasons
            .iter()
            .any(|r| r == "conflict:unresolved_blockers:1")
    );
}

#[test]
fn e5_mod_dependency_lock_filtering_sorting_and_cross_order_digest_invariance() {
    let e1 = build_change(
        "chg-a-compat",
        "mod.zeta",
        "Zeta Core",
        ModLockChangeKind::Pin,
        Some("1.0.0"),
        Some("1.0.0"),
        30,
        true,
        true,
        false,
    );
    let mut e2 = build_change(
        "chg-b-minor",
        "mod.alpha",
        "Alpha Expansion",
        ModLockChangeKind::Add,
        None,
        Some("1.2.0"),
        10,
        true,
        true,
        false,
    );
    e2.conflicts.push(ModLockConflictView {
        code: "W_LOAD_ORDER".to_string(),
        kind: ModLockConflictKind::VersionIncompatible,
        severity: ModLockConflictSeverity::Warning,
        related_mod_id: "mod.zeta".to_string(),
        resolved: false,
        detail: "建议调整装载顺序".to_string(),
    });
    let mut e3 = build_change(
        "chg-c-blocked",
        "mod.beta",
        "Beta Engine Hook",
        ModLockChangeKind::Upgrade,
        Some("1.0.0"),
        Some("2.0.0"),
        20,
        false,
        true,
        true,
    );
    e3.conflicts.push(ModLockConflictView {
        code: "E_ENGINE_VER".to_string(),
        kind: ModLockConflictKind::EngineIncompatible,
        severity: ModLockConflictSeverity::Blocker,
        related_mod_id: "engine.core".to_string(),
        resolved: false,
        detail: "引擎版本过低".to_string(),
    });
    e3.conflicts.push(ModLockConflictView {
        code: "E_MUTUAL_EX".to_string(),
        kind: ModLockConflictKind::MutualExclusion,
        severity: ModLockConflictSeverity::Blocker,
        related_mod_id: "mod.alpha".to_string(),
        resolved: false,
        detail: "与 Alpha 互斥".to_string(),
    });

    let vm_forward = ModDependencyLockViewModel::new(vec![e1.clone(), e2.clone(), e3.clone()]);
    let vm_reversed = ModDependencyLockViewModel::new(vec![e3, e2, e1]);

    let snap_f = vm_forward.snapshot();
    let snap_r = vm_reversed.snapshot();
    assert_eq!(snap_f.state_digest_blake3, snap_r.state_digest_blake3);
    assert_eq!(snap_f.view_digest_blake3, snap_r.view_digest_blake3);
    assert_eq!(
        format_mod_dependency_lock_view_json(&snap_f),
        format_mod_dependency_lock_view_json(&snap_r)
    );
    assert_eq!(
        format_mod_dependency_lock_view_ron(&snap_f),
        format_mod_dependency_lock_view_ron(&snap_r)
    );

    let ids_default: Vec<&str> = snap_f.items.iter().map(|i| i.change_id.as_str()).collect();
    assert_eq!(
        ids_default,
        vec!["chg-c-blocked", "chg-b-minor", "chg-a-compat"]
    );

    let (vm_load_order, _) = vm_forward
        .with_action(ModDependencyLockAction::SetSortOrder {
            sort_order: ModDependencyLockSortOrder::LoadOrderAscThenIdAsc,
        })
        .expect("sort by load order");
    let snap_load = vm_load_order.snapshot();
    let ids_load: Vec<&str> = snap_load
        .items
        .iter()
        .map(|i| i.change_id.as_str())
        .collect();
    assert_eq!(
        ids_load,
        vec!["chg-b-minor", "chg-c-blocked", "chg-a-compat"]
    );

    let (vm_conflicts_sort, _) = vm_forward
        .with_action(ModDependencyLockAction::SetSortOrder {
            sort_order: ModDependencyLockSortOrder::UnresolvedConflictsDescThenIdAsc,
        })
        .expect("sort by unresolved conflicts");
    let snap_conf = vm_conflicts_sort.snapshot();
    let ids_conf: Vec<&str> = snap_conf
        .items
        .iter()
        .map(|i| i.change_id.as_str())
        .collect();
    assert_eq!(
        ids_conf,
        vec!["chg-c-blocked", "chg-b-minor", "chg-a-compat"]
    );

    let (vm_filtered, _) = vm_forward
        .with_action(ModDependencyLockAction::SetFilter {
            filter: ModDependencyLockFilter {
                change_kind: Some(ModLockChangeKind::Upgrade),
                risk_level: Some(ModLockRiskLevel::Blocked),
                review_status: Some(ModLockReviewStatus::Pending),
                unresolved_conflicts_only: true,
                keyword: "MUTUAL_EX".to_string(),
                ..ModDependencyLockFilter::default()
            },
        })
        .expect("multi-dimensional filter");
    let f_snap = vm_filtered.snapshot();
    assert_eq!(f_snap.summary.visible_count, 1);
    assert_eq!(f_snap.items[0].change_id, "chg-c-blocked");

    let (vm_reset, _) = vm_filtered
        .with_action(ModDependencyLockAction::ResetFilter)
        .expect("reset filter");
    assert_eq!(vm_reset.snapshot().summary.visible_count, 3);
}

#[test]
fn e5_mod_dependency_lock_two_stage_state_machine_blocks_apply_on_blocked_and_unresolved_conflicts()
{
    let safe = build_change(
        "chg-safe",
        "mod.safe",
        "Safe Upgrade",
        ModLockChangeKind::Upgrade,
        Some("1.0.0"),
        Some("1.0.2"),
        1,
        true,
        true,
        false,
    );
    let blocked = build_change(
        "chg-blocked",
        "mod.broken",
        "Broken Integrity",
        ModLockChangeKind::Upgrade,
        Some("1.0.0"),
        Some("1.1.0"),
        2,
        true,
        false,
        false,
    );
    let mut warning_conflict = build_change(
        "chg-conflict",
        "mod.conflict",
        "Soft Conflict Mod",
        ModLockChangeKind::Upgrade,
        Some("1.0.0"),
        Some("1.2.0"),
        3,
        true,
        true,
        false,
    );
    warning_conflict.conflicts.push(ModLockConflictView {
        code: "W_DEP_RANGE".to_string(),
        kind: ModLockConflictKind::VersionIncompatible,
        severity: ModLockConflictSeverity::Warning,
        related_mod_id: "mod.safe".to_string(),
        resolved: false,
        detail: "依赖区间存在软冲突".to_string(),
    });

    let mut vm = ModDependencyLockViewModel::new(vec![safe, blocked, warning_conflict]);

    let err_blocked = vm
        .dispatch(ModDependencyLockAction::PreviewTransition {
            change_id: "chg-blocked".to_string(),
            target: ModLockDispositionTarget::Apply,
            reason: Some("尝试强行应用".to_string()),
        })
        .expect_err("blocked item must forbid Apply");
    assert!(matches!(
        err_blocked,
        ModDependencyLockError::ApplyBlocked { ref change_id, ref reasons }
            if change_id == "chg-blocked" && reasons.iter().any(|r| r == "integrity:unverified")
    ));
    assert_eq!(vm.snapshot().review_state.phase, ModLockReviewPhase::Idle);

    let err_conflict = vm
        .dispatch(ModDependencyLockAction::PreviewTransition {
            change_id: "chg-conflict".to_string(),
            target: ModLockDispositionTarget::Apply,
            reason: None,
        })
        .expect_err("unresolved conflict item must forbid Apply");
    assert!(matches!(
        err_conflict,
        ModDependencyLockError::ApplyBlocked { ref change_id, ref reasons }
            if change_id == "chg-conflict"
                && reasons.iter().any(|r| r == "conflict:unresolved_warnings:1")
    ));

    let prev_pin = vm
        .dispatch(ModDependencyLockAction::PreviewTransition {
            change_id: "chg-blocked".to_string(),
            target: ModLockDispositionTarget::Pin,
            reason: Some("锁定旧版本基线".to_string()),
        })
        .expect("Pin allowed on blocked item");
    assert_eq!(prev_pin.phase, ModLockReviewPhase::Previewed);

    let req_pin = vm
        .dispatch(ModDependencyLockAction::RequestTransitionConfirmation)
        .expect("request Pin confirmation");
    assert_eq!(req_pin.phase, ModLockReviewPhase::AwaitingConfirmation);
    let pin_token = req_pin.confirmation_token.expect("pin token issued");
    assert_eq!(pin_token.len(), 64);

    let bad_tok = vm
        .dispatch(ModDependencyLockAction::ConfirmTransition {
            confirmation_token: "deadbeef".to_string(),
        })
        .expect_err("invalid token rejected");
    assert!(matches!(
        bad_tok,
        ModDependencyLockError::InvalidConfirmationToken { .. }
    ));

    let pinned = vm
        .dispatch(ModDependencyLockAction::ConfirmTransition {
            confirmation_token: pin_token,
        })
        .expect("confirm Pin");
    assert_eq!(pinned.phase, ModLockReviewPhase::Pinned);
    assert!(matches!(
        pinned.emitted_intent,
        Some(ModDependencyLockIntent::CommitTransition {
            ref change_id,
            disposition: ModLockDispositionTarget::Pin,
            ..
        }) if change_id == "chg-blocked"
    ));

    vm.dispatch(ModDependencyLockAction::ResetTransitionReview)
        .expect("reset review");
    vm.dispatch(ModDependencyLockAction::PreviewTransition {
        change_id: "chg-conflict".to_string(),
        target: ModLockDispositionTarget::Reject,
        reason: Some("暂不接受冲突升级".to_string()),
    })
    .expect("Reject allowed on conflict item");
    let cancel_out = vm
        .dispatch(ModDependencyLockAction::CancelTransition)
        .expect("cancel transition");
    assert_eq!(cancel_out.phase, ModLockReviewPhase::Cancelled);

    vm.dispatch(ModDependencyLockAction::MarkConflictResolved {
        change_id: "chg-conflict".to_string(),
        conflict_code: "W_DEP_RANGE".to_string(),
        resolved: true,
    })
    .expect("mark conflict resolved");

    vm.dispatch(ModDependencyLockAction::PreviewTransition {
        change_id: "chg-conflict".to_string(),
        target: ModLockDispositionTarget::Apply,
        reason: Some("冲突已解决，放行升级".to_string()),
    })
    .expect("Apply allowed once conflict resolved");
    let req_apply = vm
        .dispatch(ModDependencyLockAction::RequestTransitionConfirmation)
        .expect("request Apply confirmation");
    let apply_token = req_apply.confirmation_token.expect("apply token");

    let snap_before = vm.snapshot();
    let conflict_item = snap_before
        .items
        .iter()
        .find(|i| i.change_id == "chg-conflict")
        .expect("chg-conflict");
    let recomputed = compute_mod_dependency_lock_confirmation_token(
        "chg-conflict",
        &conflict_item.item_digest_blake3,
        ModLockDispositionTarget::Apply,
        &snap_before.state_digest_blake3,
    );
    assert_eq!(apply_token, recomputed);

    let mut vm_reopened = vm.clone();
    vm_reopened
        .dispatch(ModDependencyLockAction::MarkConflictResolved {
            change_id: "chg-conflict".to_string(),
            conflict_code: "W_DEP_RANGE".to_string(),
            resolved: false,
        })
        .expect("reopen conflict");
    assert_eq!(
        vm_reopened.snapshot().review_state.phase,
        ModLockReviewPhase::Previewed
    );
    assert!(matches!(
        vm_reopened.dispatch(ModDependencyLockAction::RequestTransitionConfirmation),
        Err(ModDependencyLockError::ApplyBlocked { .. })
    ));

    let applied = vm
        .dispatch(ModDependencyLockAction::ConfirmTransition {
            confirmation_token: apply_token,
        })
        .expect("confirm Apply");
    assert_eq!(applied.phase, ModLockReviewPhase::Applied);
    assert_eq!(vm.pending_intents().len(), 2);
    assert_eq!(vm.drain_pending_intents().len(), 2);
    assert!(vm.pending_intents().is_empty());

    let (vm_applied_filter, _) = vm
        .with_action(ModDependencyLockAction::SetFilter {
            filter: ModDependencyLockFilter {
                review_status: Some(ModLockReviewStatus::Applied),
                ..ModDependencyLockFilter::default()
            },
        })
        .expect("filter by applied status");
    let applied_snap = vm_applied_filter.snapshot();
    assert_eq!(applied_snap.items.len(), 1);
    assert_eq!(applied_snap.items[0].change_id, "chg-conflict");
    assert_eq!(applied_snap.summary.applied_count, 1);
    assert_eq!(applied_snap.summary.pinned_count, 1);
    assert_eq!(applied_snap.summary.pending_count, 1);
}

#[test]
fn e5_mod_dependency_lock_diff_preview_and_strict_json_ron_roundtrip_and_tamper_rejection() {
    let mut base = build_change(
        "chg-base",
        "mod.campaign",
        "Campaign Pack",
        ModLockChangeKind::Pin,
        Some("1.0.0"),
        Some("1.0.0"),
        10,
        true,
        true,
        false,
    );
    base.conflicts.push(ModLockConflictView {
        code: "W_OLD".to_string(),
        kind: ModLockConflictKind::VersionIncompatible,
        severity: ModLockConflictSeverity::Warning,
        related_mod_id: "mod.old".to_string(),
        resolved: false,
        detail: "旧告警".to_string(),
    });
    base.tags = vec!["campaign".to_string(), "legacy".to_string()];

    let mut target = build_change(
        "chg-target",
        "mod.campaign",
        "Campaign Pack",
        ModLockChangeKind::Upgrade,
        Some("1.0.0"),
        Some("2.0.0"),
        15,
        false,
        false,
        true,
    );
    target.conflicts.push(ModLockConflictView {
        code: "E_NEW_BLK".to_string(),
        kind: ModLockConflictKind::MissingDependency,
        severity: ModLockConflictSeverity::Blocker,
        related_mod_id: "mod.dep_v2".to_string(),
        resolved: false,
        detail: "缺少 v2 依赖".to_string(),
    });
    target.tags = vec!["campaign".to_string(), "v2".to_string()];

    let mut vm = ModDependencyLockViewModel::new(vec![base, target]);
    vm.dispatch(ModDependencyLockAction::SetDiffBaseline {
        change_id: Some("chg-base".to_string()),
    })
    .expect("set baseline");
    vm.dispatch(ModDependencyLockAction::SelectChange {
        change_id: Some("chg-target".to_string()),
    })
    .expect("select target");

    let snap = vm.snapshot();
    let diff = snap.diff_preview.as_ref().expect("diff preview present");
    assert_eq!(diff.baseline_change_id, "chg-base");
    assert_eq!(diff.target_change_id, "chg-target");
    assert!(!diff.mod_id_changed);
    assert!(diff.change_kind_changed);
    assert!(diff.risk_level_changed);
    assert!(diff.verdict_changed);
    assert!(diff.integrity_changed);
    assert!(diff.engine_compat_changed);
    assert_eq!(diff.baseline_effective_version.as_deref(), Some("1.0.0"));
    assert_eq!(diff.target_effective_version.as_deref(), Some("2.0.0"));
    assert_eq!(diff.load_order_rank_delta, 5);
    assert_eq!(diff.unresolved_conflict_delta, 0);
    assert_eq!(diff.unresolved_blocker_delta, 1);
    assert_eq!(diff.added_conflict_codes, vec!["E_NEW_BLK".to_string()]);
    assert_eq!(diff.removed_conflict_codes, vec!["W_OLD".to_string()]);
    assert_eq!(diff.added_tags, vec!["v2".to_string()]);
    assert_eq!(diff.removed_tags, vec!["legacy".to_string()]);

    let json = format_mod_dependency_lock_view_json(&snap);
    let mut json_buf = String::from("stale_prefix");
    format_mod_dependency_lock_view_json_into(&snap, &mut json_buf);
    assert_eq!(json, json_buf);
    assert!(json.ends_with('\n'));
    assert!(!json.contains('\r'));

    let ron = format_mod_dependency_lock_view_ron(&snap);
    let mut ron_buf = String::from("stale_prefix");
    format_mod_dependency_lock_view_ron_into(&snap, &mut ron_buf);
    assert_eq!(ron, ron_buf);
    assert!(ron.ends_with('\n'));
    assert!(!ron.contains('\r'));

    let summary_text = format_mod_dependency_lock_summary(&snap);
    let mut summary_buf = String::from("stale");
    format_mod_dependency_lock_summary_into(&snap, &mut summary_buf);
    assert_eq!(summary_text, summary_buf);
    assert!(summary_text.contains(&snap.view_digest_blake3));

    assert_eq!(
        parse_mod_dependency_lock_view_json_strict(&json).expect("json strict roundtrip"),
        snap
    );
    assert_eq!(
        parse_mod_dependency_lock_view_ron_strict(&ron).expect("ron strict roundtrip"),
        snap
    );

    let bad_unknown = json.replacen('{', "{\"unknown_extra\":42,", 1);
    assert!(matches!(
        parse_mod_dependency_lock_view_json_strict(&bad_unknown),
        Err(ModDependencyLockCodecError::UnknownField { ref field }) if field == "unknown_extra"
    ));

    let bad_dup = json.replacen(
        "\"schema_version\":1,",
        "\"schema_version\":1,\"schema_version\":1,",
        1,
    );
    assert!(matches!(
        parse_mod_dependency_lock_view_json_strict(&bad_dup),
        Err(ModDependencyLockCodecError::DuplicateField { ref field }) if field == "schema_version"
    ));

    let bad_ver = ron.replacen("schema_version:1,", "schema_version:99,", 1);
    assert!(matches!(
        parse_mod_dependency_lock_view_ron_strict(&bad_ver),
        Err(ModDependencyLockCodecError::UnsupportedSchemaVersion {
            found: 99,
            expected: 1
        })
    ));

    let bad_view_digest = json.replacen("\"view_revision\":2", "\"view_revision\":999", 1);
    assert!(matches!(
        parse_mod_dependency_lock_view_json_strict(&bad_view_digest),
        Err(ModDependencyLockCodecError::DigestMismatch { ref field, .. })
            if field == "view_digest_blake3"
    ));

    let bad_diff_digest = ron.replacen("load_order_rank_delta:5", "load_order_rank_delta:6", 1);
    assert!(matches!(
        parse_mod_dependency_lock_view_ron_strict(&bad_diff_digest),
        Err(ModDependencyLockCodecError::DigestMismatch { ref field, .. })
            if field == "diff_digest_blake3"
    ));
}
