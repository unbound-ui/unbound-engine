use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_assets::{
    MigrationHookRule, MissingModStrategy, ModSaveCompatApplyOptions, ModSaveCompatApplyStatus,
    ModSaveCompatBudgetPolicy, ModSaveCompatConflictKind, ModSaveCompatDeltaPatch,
    ModSaveCompatDeltaPatchError, ModSaveCompatIssueCode, ModSaveCompatPreflightStatus,
    ModSaveCompatRollbackPlan, ModSaveCompatRuleEntry, ModSaveCompatSnapshot,
    ModSaveCompatSnapshotBuilder, SaveSchemaVersionRange, apply_mod_save_compat_delta,
    apply_mod_save_compat_delta_cloned_with_options, apply_mod_save_compat_delta_rollback,
    apply_mod_save_compat_delta_rollback_with_options, apply_mod_save_compat_delta_with_options,
    detect_mod_save_compat_patch_conflicts, diagnose_mod_save_compat_delta,
    plan_mod_save_compat_delta, plan_mod_save_compat_delta_with_rollback,
    preflight_mod_save_compat_delta, preflight_mod_save_compat_delta_with_options,
    verify_mod_save_compat_delta, verify_mod_save_compat_delta_with_options,
};

fn make_rule(
    mod_id: &str,
    min_ver: u32,
    max_ver: u32,
    strategy: MissingModStrategy,
    fallback: Option<&str>,
    namespaces: &[&str],
    hooks: Vec<MigrationHookRule>,
) -> ModSaveCompatRuleEntry {
    let mut owned = BTreeSet::new();
    for ns in namespaces {
        owned.insert((*ns).to_owned());
    }
    let mut hook_map = BTreeMap::new();
    for h in hooks {
        hook_map.insert(h.hook_id.clone(), h);
    }
    let mut entry = ModSaveCompatRuleEntry {
        mod_id: mod_id.to_owned(),
        schema_range: SaveSchemaVersionRange::new(min_ver, max_ver),
        missing_mod_strategy: strategy,
        fallback_mod_id: fallback.map(str::to_owned),
        owned_save_namespaces: owned,
        migration_hooks: hook_map,
        max_data_loss_bps_override: None,
        entry_digest_blake3: [0_u8; 32],
    };
    entry.recompute_digest();
    entry
}

fn build_baseline_snapshot() -> ModSaveCompatSnapshot {
    ModSaveCompatSnapshotBuilder::new("ws.rpg.mod_save_compat")
        .revision(1)
        .budget_policy(ModSaveCompatBudgetPolicy {
            max_single_hook_data_loss_bps: 500,
            max_cumulative_mod_data_loss_bps: 1_200,
            max_migration_hops_per_mod: 6,
            max_hooks_per_mod: 8,
            allow_lossy_fallback_on_core_namespace: false,
        })
        .lock_core_mod("core.engine.base")
        .lock_core_mod("core.story.campaign")
        .protect_save_namespace("core.player.profile")
        .protect_save_namespace("core.world.progression")
        .add_rule(make_rule(
            "core.engine.base",
            1,
            4,
            MissingModStrategy::BlockLoad,
            None,
            &["core.player.profile"],
            vec![MigrationHookRule {
                hook_id: String::from("core_profile_v1_v2"),
                from_schema_version: 1,
                to_schema_version: 2,
                target_namespace: String::from("core.player.profile"),
                handler_symbol: String::from("core_save::migrate_profile_v1_v2"),
                estimated_data_loss_bps: 0,
                preserve_unknown_fields: true,
            }],
        ))
        .expect("add core rule")
        .add_rule(make_rule(
            "community.weapons_plus",
            1,
            3,
            MissingModStrategy::WarnAndStrip,
            None,
            &["mod.weapons_plus.inventory"],
            vec![MigrationHookRule {
                hook_id: String::from("wp_inv_v1_v2"),
                from_schema_version: 1,
                to_schema_version: 2,
                target_namespace: String::from("mod.weapons_plus.inventory"),
                handler_symbol: String::from("weapons_plus::migrate_v1_v2"),
                estimated_data_loss_bps: 250,
                preserve_unknown_fields: true,
            }],
        ))
        .expect("add community rule")
        .build()
        .expect("build baseline snapshot")
}

#[test]
fn end_to_end_plan_preflight_diagnose_apply_idempotent_verify_and_rollback() {
    let base = build_baseline_snapshot();
    let mut target = base.clone();
    target.revision = 2;
    target.rules.insert(
        String::from("community.biome_overhaul"),
        make_rule(
            "community.biome_overhaul",
            1,
            2,
            MissingModStrategy::MigrateToFallback,
            Some("core.engine.base"),
            &["mod.biome_overhaul.weather"],
            vec![MigrationHookRule {
                hook_id: String::from("biome_v1_v2"),
                from_schema_version: 1,
                to_schema_version: 2,
                target_namespace: String::from("mod.biome_overhaul.weather"),
                handler_symbol: String::from("biome_overhaul::migrate_v1_v2"),
                estimated_data_loss_bps: 150,
                preserve_unknown_fields: false,
            }],
        ),
    );
    target.recompute_digest();

    let (patch, rollback_plan) = plan_mod_save_compat_delta_with_rollback(
        "patch.save_compat.add_biome",
        "patch.save_compat.add_biome.rb",
        &base,
        &target,
    )
    .expect("plan with rollback");

    assert_eq!(patch.stats.added_rules, 1);
    assert_eq!(patch.stats.total_changes, 1);

    let preflight = preflight_mod_save_compat_delta(&base, &patch);
    assert_eq!(preflight.status, ModSaveCompatPreflightStatus::Ready);
    assert!(preflight.issues.is_empty());
    assert!(preflight.touched_locked_core_mods.is_empty());
    assert!(preflight.touched_protected_save_namespaces.is_empty());

    let diag = diagnose_mod_save_compat_delta(&base, &patch);
    assert!(diag.is_applicable);
    assert!(!diag.already_applied);

    let mut working = base.clone();
    let outcome = apply_mod_save_compat_delta(&mut working, &patch).expect("apply");
    assert_eq!(outcome.status, ModSaveCompatApplyStatus::Applied);
    assert_eq!(outcome.previous_revision, 1);
    assert_eq!(outcome.new_revision, 2);
    assert_eq!(working, target);

    let replay_pre = preflight_mod_save_compat_delta(&working, &patch);
    assert_eq!(
        replay_pre.status,
        ModSaveCompatPreflightStatus::AlreadyApplied
    );
    let replay_out = apply_mod_save_compat_delta(&mut working, &patch).expect("idempotent replay");
    assert_eq!(replay_out.status, ModSaveCompatApplyStatus::AlreadyApplied);

    let verify = verify_mod_save_compat_delta(&base, &working, &patch);
    assert!(verify.verified);
    assert!(verify.issues.is_empty());

    let rb_out =
        apply_mod_save_compat_delta_rollback(&mut working, &rollback_plan).expect("rollback apply");
    assert_eq!(rb_out.status, ModSaveCompatApplyStatus::Applied);
    assert_eq!(working, base);
}

#[test]
fn locked_core_mod_and_protected_namespace_gates_enforce_approval_with_zero_side_effects() {
    let base = build_baseline_snapshot();
    let mut target = base.clone();
    target.revision = 2;
    let core_rule = target.rules.get_mut("core.engine.base").expect("core rule");
    core_rule.schema_range = SaveSchemaVersionRange::new(1, 5);
    core_rule.recompute_digest();
    target.recompute_digest();

    let (patch, rollback_plan) = plan_mod_save_compat_delta_with_rollback(
        "patch.core_schema_bump",
        "patch.core_schema_bump.rb",
        &base,
        &target,
    )
    .expect("plan core bump");

    let blocked = preflight_mod_save_compat_delta(&base, &patch);
    assert_eq!(blocked.status, ModSaveCompatPreflightStatus::Blocked);
    assert_eq!(blocked.touched_locked_core_mods, vec!["core.engine.base"]);
    assert_eq!(
        blocked.touched_protected_save_namespaces,
        vec!["core.player.profile"]
    );
    assert!(
        blocked
            .issues
            .iter()
            .any(|i| i.code == ModSaveCompatIssueCode::LockedCoreModMutationDenied)
    );
    assert!(
        blocked
            .issues
            .iter()
            .any(|i| i.code == ModSaveCompatIssueCode::ProtectedSaveNamespaceMutationDenied)
    );

    let mut untouched = base.clone();
    let strict_err =
        apply_mod_save_compat_delta(&mut untouched, &patch).expect_err("strict apply must fail");
    assert!(matches!(
        strict_err,
        ModSaveCompatDeltaPatchError::LockedCoreModMutationDenied { .. }
    ));
    assert_eq!(
        untouched, base,
        "rejected apply must leave snapshot untouched"
    );

    let flags_without_token = ModSaveCompatApplyOptions {
        allow_locked_core_mod_mutation: true,
        allow_protected_namespace_mutation: true,
        approval_token: None,
        required_approval_token: None,
    };
    let no_token_err =
        apply_mod_save_compat_delta_with_options(&mut untouched, &patch, &flags_without_token)
            .expect_err("missing approval token must fail");
    assert!(matches!(
        no_token_err,
        ModSaveCompatDeltaPatchError::LockedCoreModMutationDenied { .. }
    ));
    assert_eq!(untouched, base);

    let wrong_token = ModSaveCompatApplyOptions::strict()
        .with_approval(true, true, "APPR-2026-WRONG")
        .require_token("APPR-2026-SAVE-COMPAT-001");
    let wrong_pre = preflight_mod_save_compat_delta_with_options(&base, &patch, &wrong_token);
    assert_eq!(wrong_pre.status, ModSaveCompatPreflightStatus::Blocked);
    assert!(
        wrong_pre
            .issues
            .iter()
            .any(|i| i.code == ModSaveCompatIssueCode::ApprovalTokenMismatch)
    );

    let approved = ModSaveCompatApplyOptions::strict()
        .with_approval(true, true, "APPR-2026-SAVE-COMPAT-001")
        .require_token("APPR-2026-SAVE-COMPAT-001");
    let ok_pre = preflight_mod_save_compat_delta_with_options(&base, &patch, &approved);
    assert_eq!(ok_pre.status, ModSaveCompatPreflightStatus::Ready);

    let (applied, outcome) =
        apply_mod_save_compat_delta_cloned_with_options(&base, &patch, &approved)
            .expect("approved apply");
    assert_eq!(outcome.status, ModSaveCompatApplyStatus::Applied);
    assert_eq!(applied, target);

    let verify = verify_mod_save_compat_delta_with_options(&base, &applied, &patch, &approved);
    assert!(verify.verified);

    let mut rollback_working = applied;
    let strict_rb_err = apply_mod_save_compat_delta_rollback(&mut rollback_working, &rollback_plan)
        .expect_err("rollback of locked core mod without approval must fail");
    assert!(matches!(
        strict_rb_err,
        ModSaveCompatDeltaPatchError::LockedCoreModMutationDenied { .. }
    ));
    assert_eq!(rollback_working, target);

    apply_mod_save_compat_delta_rollback_with_options(
        &mut rollback_working,
        &rollback_plan,
        &approved,
    )
    .expect("approved rollback");
    assert_eq!(rollback_working, base);
}

#[test]
fn detect_concurrent_patch_conflicts_and_disjoint_merge() {
    let base = build_baseline_snapshot();

    let mut target_a = base.clone();
    target_a.revision = 2;
    target_a
        .rules
        .get_mut("community.weapons_plus")
        .expect("wp")
        .schema_range = SaveSchemaVersionRange::new(1, 4);
    target_a.budget_policy.max_single_hook_data_loss_bps = 450;
    target_a.recompute_digest();

    let mut target_b = base.clone();
    target_b.revision = 2;
    target_b
        .rules
        .get_mut("community.weapons_plus")
        .expect("wp")
        .schema_range = SaveSchemaVersionRange::new(1, 5);
    target_b.budget_policy.max_single_hook_data_loss_bps = 600;
    target_b.recompute_digest();

    let mut target_c = base.clone();
    target_c.revision = 2;
    target_c.rules.insert(
        String::from("community.ui_tweaks"),
        make_rule(
            "community.ui_tweaks",
            1,
            2,
            MissingModStrategy::WarnAndStrip,
            None,
            &["mod.ui_tweaks.layout"],
            Vec::new(),
        ),
    );
    target_c.recompute_digest();

    let patch_a = plan_mod_save_compat_delta("patch.a", &base, &target_a).expect("patch a");
    let patch_b = plan_mod_save_compat_delta("patch.b", &base, &target_b).expect("patch b");
    let patch_c = plan_mod_save_compat_delta("patch.c", &base, &target_c).expect("patch c");

    let disjoint =
        detect_mod_save_compat_patch_conflicts(&[patch_a.clone(), patch_c]).expect("disjoint");
    assert!(!disjoint.has_conflicts);
    assert!(disjoint.conflicts.is_empty());

    let conflicted =
        detect_mod_save_compat_patch_conflicts(&[patch_a, patch_b]).expect("conflict report");
    assert!(conflicted.has_conflicts);
    assert!(conflicted.conflicts.iter().any(|c| {
        c.kind == ModSaveCompatConflictKind::BudgetPolicyConflict && c.key == "budget_policy"
    }));
    assert!(conflicted.conflicts.iter().any(|c| {
        c.kind == ModSaveCompatConflictKind::ModRuleConflict && c.key == "community.weapons_plus"
    }));
}

#[test]
fn rejects_bps_overflow_dual_layer_blake3_tampering_and_strict_ron_json_malformed_inputs() {
    let base = build_baseline_snapshot();

    let mut bad_cumulative = base.clone();
    let wp = bad_cumulative
        .rules
        .get_mut("community.weapons_plus")
        .expect("wp");
    wp.max_data_loss_bps_override = Some(200);
    bad_cumulative.recompute_digest();
    assert!(matches!(
        bad_cumulative.validate(),
        Err(ModSaveCompatDeltaPatchError::DataLossBudgetExceeded {
            actual_bps: 250,
            max_bps: 200,
            ..
        })
    ));

    let mut target = base.clone();
    target.revision = 2;
    target.rules.insert(
        String::from("community.quests_extra"),
        make_rule(
            "community.quests_extra",
            1,
            2,
            MissingModStrategy::WarnAndStrip,
            None,
            &["mod.quests_extra.flags"],
            Vec::new(),
        ),
    );
    target.recompute_digest();

    let (patch, rollback) =
        plan_mod_save_compat_delta_with_rollback("patch.quests", "patch.quests.rb", &base, &target)
            .expect("plan");

    let mut tampered_entry = base.clone();
    tampered_entry
        .rules
        .get_mut("community.weapons_plus")
        .expect("wp")
        .entry_digest_blake3[0] ^= 0xff;
    assert!(matches!(
        tampered_entry.validate(),
        Err(ModSaveCompatDeltaPatchError::EntryDigestMismatch { .. })
    ));

    let mut tampered_snapshot = base.clone();
    tampered_snapshot.snapshot_digest_blake3[31] ^= 0x01;
    assert!(matches!(
        tampered_snapshot.validate(),
        Err(ModSaveCompatDeltaPatchError::SnapshotDigestMismatch { .. })
    ));

    let mut tampered_payload = patch.clone();
    tampered_payload
        .payload
        .added_locked_core_mods
        .insert(String::from("community.rogue_mod"));
    assert!(matches!(
        tampered_payload.validate(),
        Err(ModSaveCompatDeltaPatchError::StatsMismatch { .. })
    ));

    let mut tampered_payload_digest = patch.clone();
    tampered_payload_digest.payload_digest_blake3[0] ^= 0xaa;
    assert!(matches!(
        tampered_payload_digest.validate(),
        Err(ModSaveCompatDeltaPatchError::PayloadDigestMismatch { .. })
    ));

    let mut tampered_envelope = patch.clone();
    tampered_envelope.patch_id = String::from("patch.quests.forged");
    assert!(matches!(
        tampered_envelope.validate(),
        Err(ModSaveCompatDeltaPatchError::PatchDigestMismatch { .. })
    ));

    let mut tampered_rb = rollback.clone();
    tampered_rb.forward_patch_id = String::from("patch.forged");
    assert!(matches!(
        tampered_rb.validate(),
        Err(ModSaveCompatDeltaPatchError::RollbackPlanDigestMismatch { .. })
    ));

    let snap_ron = base.to_ron_canonical().expect("snap ron");
    let snap_json = base.to_json_canonical().expect("snap json");
    assert!(!snap_ron.contains('\r') && snap_ron.ends_with('\n'));
    assert!(!snap_json.contains('\r') && snap_json.ends_with('\n'));
    assert_eq!(
        ModSaveCompatSnapshot::from_ron_str(&snap_ron).expect("snap from ron"),
        base
    );
    assert_eq!(
        ModSaveCompatSnapshot::from_json_str(&snap_json).expect("snap from json"),
        base
    );

    let patch_ron = patch.to_ron_canonical().expect("patch ron");
    let patch_json = patch.to_json_canonical().expect("patch json");
    assert_eq!(
        ModSaveCompatDeltaPatch::from_ron_str(&patch_ron).expect("patch from ron"),
        patch
    );
    assert_eq!(
        ModSaveCompatDeltaPatch::from_json_str(&patch_json).expect("patch from json"),
        patch
    );

    let rb_ron = rollback.to_ron_canonical().expect("rb ron");
    let rb_json = rollback.to_json_canonical().expect("rb json");
    assert_eq!(
        ModSaveCompatRollbackPlan::from_ron_str(&rb_ron).expect("rb from ron"),
        rollback
    );
    assert_eq!(
        ModSaveCompatRollbackPlan::from_json_str(&rb_json).expect("rb from json"),
        rollback
    );

    let ron_unknown = snap_ron.replacen("schema_version: 1,", "schema_version: 1, rogue: 99,", 1);
    assert!(matches!(
        ModSaveCompatSnapshot::from_ron_str(&ron_unknown),
        Err(ModSaveCompatDeltaPatchError::Deserialize { format: "RON", .. })
    ));

    let json_unknown = snap_json.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"rogue\":99",
        1,
    );
    assert!(matches!(
        ModSaveCompatSnapshot::from_json_str(&json_unknown),
        Err(ModSaveCompatDeltaPatchError::Deserialize { format: "JSON", .. })
    ));

    let json_float = snap_json.replacen("\"schema_version\":1", "\"schema_version\":1.0", 1);
    assert!(matches!(
        ModSaveCompatSnapshot::from_json_str(&json_float),
        Err(ModSaveCompatDeltaPatchError::Deserialize { format: "JSON", .. })
    ));

    let json_dup = snap_json.replacen(
        "\"schema_version\":1",
        "\"schema_version\":1,\"schema_version\":1",
        1,
    );
    assert!(matches!(
        ModSaveCompatSnapshot::from_json_str(&json_dup),
        Err(ModSaveCompatDeltaPatchError::Deserialize { format: "JSON", .. })
    ));
}
